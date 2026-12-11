package agentvault

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	stdlog "log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

const (
	mcpEndpointPath = "/mcp"
	prmPath         = "/.well-known/oauth-protected-resource"

	mcpReadHeaderTimeout = 10 * time.Second
	mcpIdleTimeout       = 2 * time.Minute
	mcpMaxHeaderBytes    = 64 << 10
	mcpMaxConns          = 256
	mcpMaxRequestBody    = 32 << 20
	mcpBufferedBytes     = 256 << 20
	mcpMaxCallsInFlight  = 16
	mcpEvictEvery        = time.Minute
	mcpKeepAliveEvery    = 15 * time.Second
	mcpMaxLoggedTool     = 128
	mcpLoggedTokenKeyLen = 12
	mcpUnavailableRetry  = "5"
	mcpUnparsedName      = "unparsed"
	mcpSignInBudgetSpent = "sign-in budget spent"
)

// One sign-in's share of mcpBufferedBytes for request bodies, so slow uploads from one app can't refuse everyone.
const mcpSessionUploadBytes = 64 << 20

// One sign-in's share of mcpBufferedBytes for the listings it holds, so slow readers of large catalogs can't refuse
// everyone else's.
const mcpSessionListBytes = 64 << 20

// One sign-in's share of mcpBufferedBytes for the tool and listing replies it holds, so one app's large replies
// can't refuse everyone else's requests.
const mcpSessionReplyBytes = 64 << 20

// Requests that may wait on token checks at once, as many as the endpoint has connections.
const mcpMaxTokenWaits = 256

// Legacy cancel notifications that may be in flight at once, across the endpoint and per sign-in.
const (
	mcpGlobalCancels     = 64
	mcpCancelsPerSession = 4
)

// How long a request's body may take to arrive, counted from when the request does. A variable so tests can
// shorten it.
var mcpBodyReadTimeout = 60 * time.Second

// MCPEndpointOptions is an MCP gateway's listener.
type MCPEndpointOptions struct {
	Port int
	// Empty binds every interface.
	ListenHost string
	// Nil serves plain HTTP, for a TLS terminator or tunnel in front.
	Cert *ListenerCert
}

func proxyConfigFrom(wire api.AgentVaultProxyConfig) ProxyConfig {
	cfg := ProxyConfig{
		TrafficPolicy: wire.TrafficPolicy,
		AllowedHosts:  wire.AllowedHosts,
		PollInterval:  wire.PollInterval,
	}
	if wire.MCP != nil {
		cfg.MCP = checkedMCPConfig(MCPConfig{
			Enabled:             wire.MCP.Enabled,
			PublicURL:           wire.MCP.PublicURL,
			AuthorizationServer: wire.MCP.AuthorizationServer,
		})
	}
	return cfg
}

var lastInvalidMCPConfig atomic.Value

// checkedMCPConfig turns the endpoint off when its settings can't be served safely: the public URL has to be an
// https origin (http only on loopback) and the authorization server an https URL, each used exactly as sent.
func checkedMCPConfig(cfg MCPConfig) MCPConfig {
	if !cfg.Enabled {
		return MCPConfig{}
	}
	problem := ""
	switch {
	case !validMCPOrigin(cfg.PublicURL):
		problem = "its public URL isn't an https origin without a path"
	case !validAuthorizationServer(cfg.AuthorizationServer):
		problem = "its authorization server isn't an https URL"
	}
	if problem == "" {
		return cfg
	}
	key := cfg.PublicURL + "\x00" + cfg.AuthorizationServer
	if last, _ := lastInvalidMCPConfig.Load().(string); last != key {
		lastInvalidMCPConfig.Store(key)
		log.Error().Msgf("agent-vault: the MCP gateway's settings in Infisical can't be served because %s, so it keeps serving with its previous settings until they're fixed", problem)
	}
	return MCPConfig{}
}

func validMCPOrigin(raw string) bool {
	u, ok := parseServedURL(raw)
	return ok && u.Path == "" && raw == u.Scheme+"://"+u.Host
}

func validAuthorizationServer(raw string) bool {
	_, ok := parseServedURL(raw)
	return ok
}

func parseServedURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, false
	}
	switch u.Scheme {
	case "https":
		return u, true
	case "http":
		return u, isLoopbackHost(u.Hostname())
	}
	return nil, false
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// mcpEndpoint is the proxy's MCP server for apps it doesn't run. Toward clients it keeps no state: every request
// is authenticated and resolved on its own, and the only per-user state is upstream, keyed by the Agent Vault
// session Infisical resolved the token to.
type mcpEndpoint struct {
	ps        *proxyServer
	budget    *mcpMissBudget
	upstreams *mcpUpstreamPool
	buffered  *byteBudget
	uploads   *sessionBytes
	listed    *sessionBytes
	replies   *sessionBytes
	calls     *sessionSlots
	listens   *sessionSlots
	// tools/list requests each sign-in has running. Each fans out to every service, so a few at once are plenty.
	listings *sessionSlots
	// Listings each sign-in has running, so one app can't hold every one of listSlots.
	signInLists *sessionQueues
	listSlots   chan struct{}
	// Open listens across every session, which hold a connection each for up to mcpListenMaxLife.
	listenSlots chan struct{}
	// Legacy cancel notifications in flight, across the endpoint and per sign-in.
	cancelSlots chan struct{}
	cancels     *sessionSlots
	// Requests waiting on a token check, which share one lookup per token and so aren't bounded by the budget.
	tokenWaits atomic.Int64
	// Set while a pass of idle cleanup still ends legacy sessions upstream.
	cleaning atomic.Bool
	// The longest one tool call may run, mcpCallMaxDuration outside tests.
	callMax   time.Duration
	closing   chan struct{}
	closeOnce sync.Once
}

func newMCPEndpoint(ps *proxyServer) *mcpEndpoint {
	return &mcpEndpoint{
		ps:          ps,
		budget:      newMCPMissBudget(),
		upstreams:   newMCPUpstreamPool(),
		buffered:    newByteBudget(mcpBufferedBytes),
		uploads:     newSessionBytes(mcpSessionUploadBytes),
		listed:      newSessionBytes(mcpSessionListBytes),
		replies:     newSessionBytes(mcpSessionReplyBytes),
		calls:       newSessionSlots(mcpMaxCallsInFlight),
		listens:     newSessionSlots(mcpMaxListens),
		listings:    newSessionSlots(mcpListingsPerSession),
		signInLists: newSessionQueues(mcpListSlotsPerSession),
		listSlots:   make(chan struct{}, mcpGlobalListSlots),
		listenSlots: make(chan struct{}, mcpGlobalListens),
		cancelSlots: make(chan struct{}, mcpGlobalCancels),
		cancels:     newSessionSlots(mcpCancelsPerSession),
		callMax:     mcpCallMaxDuration,
		closing:     make(chan struct{}),
	}
}

func (e *mcpEndpoint) close() {
	e.closeOnce.Do(func() { close(e.closing) })
}

func (e *mcpEndpoint) evictLoop(stop <-chan struct{}) {
	ticker := time.NewTicker(mcpEvictEvery)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-ticker.C:
			e.evictUpstreams(now)
		}
	}
}

func newMCPServer(e *mcpEndpoint) *http.Server {
	return &http.Server{
		Handler:           e,
		ReadHeaderTimeout: mcpReadHeaderTimeout,
		IdleTimeout:       mcpIdleTimeout,
		MaxHeaderBytes:    mcpMaxHeaderBytes,
		ErrorLog:          stdlog.New(debugLogWriter{}, "", 0),
	}
}

func mcpTLSConfig(cert *ListenerCert) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert.certificate},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}
}

// listenMCP opens the endpoint's port. The port is local: turning the endpoint on in Infisical can't open one.
func listenMCP(opts *MCPEndpointOptions) (net.Listener, error) {
	addr := net.JoinHostPort(opts.ListenHost, strconv.Itoa(opts.Port))
	raw, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("failed to listen for the MCP gateway on %s: %w", addr, err)
	}
	limited := newLimitListener(raw, mcpMaxConns, func() {
		log.Warn().Int("limit", mcpMaxConns).Str("door", "mcp").
			Msg("agent-vault: MCP gateway connection limit reached, new connections are waiting for a slot")
	})
	if opts.Cert != nil {
		return tls.NewListener(limited, mcpTLSConfig(opts.Cert)), nil
	}
	return limited, nil
}

func (e *mcpEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Set before any refusal: the server drains an unread body after the handler returns, and a client that never
	// sends it would otherwise hold the connection with no deadline. readBody clears it once the body is in.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(mcpBodyReadTimeout))
	// The forward proxy drains first during shutdown; a call started now could change something upstream and
	// lose its reply when the process exits, and the app's retry would make the change twice.
	select {
	case <-e.closing:
		e.writeUnavailable(w, "The MCP gateway is shutting down. Try again in a moment.", mcpUnavailableRetry)
		return
	default:
	}
	cfg := e.ps.currentConfig().MCP
	// The server sets no write timeout, for long tool calls. Everything else answers at once, so a client that stops
	// reading gets the same limit as on the endpoint's own replies.
	if !cfg.Enabled || r.URL.Path != mcpEndpointPath {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(streamIdleTimeout))
	}
	if !cfg.Enabled {
		http.NotFound(w, r)
		return
	}
	switch r.URL.Path {
	case mcpEndpointPath:
		e.serveMCP(w, r, cfg)
	case prmPath, prmPath + mcpEndpointPath:
		e.servePRM(w, r, cfg)
	default:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprintf(w, "Not found. The MCP URL is %s\n", mcpResourceURL(cfg))
	}
}

// Origin is absent for every app that isn't a browser page. A page may only call from the endpoint's own origin,
// which stops a site the user visits from reaching the endpoint through DNS rebinding.
func originAllowed(r *http.Request, cfg MCPConfig) bool {
	values := r.Header.Values("Origin")
	return len(values) == 0 || (len(values) == 1 && values[0] == cfg.PublicURL)
}

func tokenKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])[:mcpLoggedTokenKeyLen]
}

// What the log line for one inbound request says. Never the bearer, arguments, results or upstream session ids.
type mcpRequestLog struct {
	method   string
	tool     string
	service  string
	decision string
	status   int
	reason   string
}

func (e *mcpEndpoint) serveMCP(w http.ResponseWriter, r *http.Request, cfg MCPConfig) {
	start := time.Now()
	entry := &mcpRequestLog{decision: decisionBlocked}
	var rc *mcpRequestCtx
	defer func() { e.logRequest(entry, rc, r, start) }()

	if !originAllowed(r, cfg) {
		entry.status, entry.reason = http.StatusForbidden, "origin"
		writeMCPJSON(w, http.StatusForbidden, jsonrpcErrorBody(nil, jsonrpcInvalidRequest, "This origin may not call the MCP gateway.", nil))
		return
	}
	if r.Method != http.MethodPost {
		entry.status, entry.reason = http.StatusMethodNotAllowed, "method"
		w.Header().Set("Allow", http.MethodPost)
		writeMCPJSON(w, http.StatusMethodNotAllowed, jsonrpcErrorBody(nil, jsonrpcInvalidRequest, "Send MCP messages as POST requests.", nil))
		return
	}

	token, ok, malformed := mcpBearer(r)
	switch {
	case malformed:
		entry.status, entry.reason = http.StatusBadRequest, "malformed authorization"
		writeBearerChallenge(w, cfg, http.StatusBadRequest, "invalid_request", "The Authorization header must carry one Bearer token.")
		return
	case !ok:
		entry.status, entry.reason = http.StatusUnauthorized, "no token"
		writeBearerChallenge(w, cfg, http.StatusUnauthorized, "", "Sign in to use this MCP server.")
		return
	}
	claims, plausible := plausibleMCPToken(token, mcpResourceURL(cfg), time.Now())
	if !plausible {
		entry.status, entry.reason = http.StatusUnauthorized, "token refused before asking Infisical"
		writeBearerChallenge(w, cfg, http.StatusUnauthorized, "invalid_token", "The access token isn't valid for this MCP server. Sign in again.")
		return
	}

	rc = &mcpRequestCtx{e: e, cfg: cfg, token: token, acceptsSSE: acceptsEventStream(r.Header)}
	// While Infisical is slow, requests with one token all wait on its single lookup, so their number is capped. A
	// token answered from memory waits on nothing, so it neither counts nor is turned away.
	waits := !e.ps.mcpCache.cached(token)
	if waits && e.tokenWaits.Add(1) > mcpMaxTokenWaits {
		e.tokenWaits.Add(-1)
		entry.decision, entry.status, entry.reason = decisionError, http.StatusServiceUnavailable, mcpSignInBudgetSpent
		e.writeUnavailable(w, "Too many sign-ins are being checked right now. Try again in a moment.", "1")
		return
	}
	found, err := e.ps.mcpCache.lookup(token, func() bool { return e.budget.admit(claims.TokenVersionID) })
	if waits {
		e.tokenWaits.Add(-1)
	}
	refused := false
	switch {
	// Tool call slots and server connections are keyed by the session, so sign-ins without one would share them.
	case err == nil && found.sessionID == "":
		entry.decision, entry.status, entry.reason = decisionError, http.StatusServiceUnavailable, "Infisical unreachable"
		log.Warn().Str("door", "mcp").Str("tokenKey", tokenKey(token)).Msg("agent-vault: Infisical answered an MCP access token check without a session id")
		e.writeUnavailable(w, "Agent Vault can't check your sign-in right now. Try again in a moment.", mcpUnavailableRetry)
		return
	case err == nil:
		e.budget.recordSuccess(claims.TokenVersionID)
		rc.found = found
	case isSessionGone(err):
		entry.status, entry.reason = http.StatusUnauthorized, "Infisical refused the token"
		writeBearerChallenge(w, cfg, http.StatusUnauthorized, "invalid_token", "The access token isn't valid any more. Sign in again.")
		return
	case isInfisicalRefusal(err):
		refused = true
		rc.refusalErr = err
	case errors.Is(err, errResolveBudget):
		entry.decision, entry.status, entry.reason = decisionError, http.StatusServiceUnavailable, mcpSignInBudgetSpent
		e.writeUnavailable(w, "Too many sign-ins are being checked right now. Try again in a moment.", "1")
		return
	case isProxyTokenRejected(err):
		entry.decision, entry.status, entry.reason = decisionError, http.StatusServiceUnavailable, "Infisical rejected this MCP gateway's token"
		e.writeUnavailable(w, "This Agent Vault MCP gateway can't serve requests right now.", mcpUnavailableRetry)
		return
	case isProxyTypeMismatch(err):
		entry.decision, entry.status, entry.reason = decisionError, http.StatusServiceUnavailable, "Infisical refused this token for the MCP gateway"
		log.Error().Err(err).Msg("agent-vault: Infisical refused this token for an MCP gateway's sessions. Start it with an MCP gateway token from the MCP Gateways page")
		e.writeUnavailable(w, "This Agent Vault MCP gateway can't serve requests right now.", mcpUnavailableRetry)
		return
	default:
		entry.decision, entry.status, entry.reason = decisionError, http.StatusServiceUnavailable, "Infisical unreachable"
		log.Warn().Err(err).Str("door", "mcp").Str("tokenKey", tokenKey(token)).Msg("agent-vault: could not check an MCP access token with Infisical")
		e.writeUnavailable(w, "Agent Vault can't check your sign-in right now. Try again in a moment.", mcpUnavailableRetry)
		return
	}

	uploader := found.sessionID
	if uploader == "" {
		uploader = "token:" + tokenKey(token)
	}
	body, release, fail := e.readBody(w, r, uploader)
	defer release()
	rc.releaseBody = release
	if fail != nil {
		entry.status, entry.reason = fail.status, fail.message
		writeMCPHTTPError(w, nil, fail)
		return
	}
	// The body may have taken a while: a call must not go out after the public URL moved.
	if now := e.ps.currentConfig().MCP; !now.Enabled || now.PublicURL != cfg.PublicURL {
		entry.status, entry.reason = http.StatusNotFound, "public URL changed in Infisical"
		http.NotFound(w, r)
		return
	}
	msg, fail := parseInboundMCP(body)
	if fail != nil {
		entry.status, entry.reason = fail.status, "unreadable message"
		writeMCPHTTPError(w, nil, fail)
		return
	}
	entry.method = msg.method
	era, version, fail := detectEra(msg, r.Header)
	if fail == nil && era == mcpEraModern {
		fail = validateMCPRoutingHeaders(msg, r.Header)
	}
	if fail != nil {
		entry.status, entry.reason = fail.status, fail.message
		writeMCPHTTPError(w, msg.id, fail)
		return
	}
	rc.msg, rc.era, rc.version = msg, era, version
	rc.refused = refused
	rc.log = entry

	e.dispatch(w, r, rc)
}

func (e *mcpEndpoint) writeUnavailable(w http.ResponseWriter, message, retryAfter string) {
	w.Header().Set("Retry-After", retryAfter)
	writeMCPJSON(w, http.StatusServiceUnavailable, jsonrpcErrorBody(nil, jsonrpcInternalError, message, nil))
}

// readBody reads a JSON body whole, after the token checked out, within the endpoint's per-request and overall
// byte limits, the uploader's share of them, and the read deadline ServeHTTP set when the request arrived.
func (e *mcpEndpoint) readBody(w http.ResponseWriter, r *http.Request, uploader string) ([]byte, func(), *mcpHTTPError) {
	noop := func() {}
	if len(r.Header.Values("Content-Type")) != 1 {
		return nil, noop, &mcpHTTPError{status: http.StatusUnsupportedMediaType, code: jsonrpcInvalidRequest, message: "Send the message as application/json."}
	}
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || hasExtendedParameter(r.Header.Get("Content-Type")) {
		return nil, noop, &mcpHTTPError{status: http.StatusUnsupportedMediaType, code: jsonrpcInvalidRequest, message: "Send the message as application/json."}
	}
	if charset, named := params["charset"]; named && !strings.EqualFold(charset, "utf-8") && !strings.EqualFold(charset, "utf8") {
		return nil, noop, &mcpHTTPError{status: http.StatusUnsupportedMediaType, code: jsonrpcInvalidRequest, message: "Send the message in UTF-8."}
	}
	if enc := r.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		return nil, noop, &mcpHTTPError{status: http.StatusUnsupportedMediaType, code: jsonrpcInvalidRequest, message: "Send the message uncompressed."}
	}
	if r.ContentLength > mcpMaxRequestBody {
		return nil, noop, &mcpHTTPError{status: http.StatusRequestEntityTooLarge, code: jsonrpcInvalidRequest, message: fmt.Sprintf("The message is larger than the %d MiB this endpoint accepts.", mcpMaxRequestBody>>20)}
	}
	budget := &sessionShare{shared: e.buffered, shares: e.uploads, session: uploader}
	body, release, err := readWithBudget(r.Body, mcpMaxRequestBody, budget, false)
	if err == nil {
		// Only then: the server drains the rest of a refused body, and the deadline still has to cut that off.
		_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	}
	switch {
	case errors.Is(err, errMCPBodyTooLarge):
		return nil, release, &mcpHTTPError{status: http.StatusRequestEntityTooLarge, code: jsonrpcInvalidRequest, message: fmt.Sprintf("The message is larger than the %d MiB this endpoint accepts.", mcpMaxRequestBody>>20)}
	case errors.Is(err, errMCPBusy):
		return nil, release, &mcpHTTPError{status: http.StatusServiceUnavailable, code: jsonrpcInternalError, message: mcpBusyText}
	case err != nil:
		return nil, release, mcpBadRequest(jsonrpcParseError, "The message couldn't be read.")
	}
	return body, release, nil
}

func acceptsEventStream(header http.Header) bool {
	for _, value := range header.Values("Accept") {
		for _, part := range strings.Split(value, ",") {
			if mediaType, _, err := mime.ParseMediaType(strings.TrimSpace(part)); err == nil && mediaType == "text/event-stream" {
				return true
			}
		}
	}
	return false
}

// mcpRequestCtx is one inbound request, authenticated and parsed.
type mcpRequestCtx struct {
	e     *mcpEndpoint
	cfg   MCPConfig
	token string
	found cacheLookup
	msg   *inboundMCP
	era   string
	// The version the request speaks; for a legacy initialize, the one the proxy answers with.
	version    string
	acceptsSSE bool
	// Infisical refused the session's org or user (the free limit or a block), so every message is answered with
	// refusalErr's message.
	refused    bool
	refusalErr error
	// Gives back the request body's share of the buffer budget; safe to call more than once.
	releaseBody func()
	log         *mcpRequestLog

	mu               sync.Mutex
	upstreamRequests int
	upstreamRefused  int
}

func (rc *mcpRequestCtx) noteUpstream(v forwardVerdict) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.upstreamRequests++
	if v.decision == decisionBlocked || v.decision == decisionError {
		rc.upstreamRefused++
	}
}

func (rc *mcpRequestCtx) modern() bool { return rc.era == mcpEraModern }

func (e *mcpEndpoint) dispatch(w http.ResponseWriter, r *http.Request, rc *mcpRequestCtx) {
	msg := rc.msg
	entry := rc.log
	entry.decision, entry.status = decisionDiscovery, http.StatusOK
	if strings.HasPrefix(msg.method, "notifications/") || msg.isNotification() {
		// notifications/cancelled is ignored: ids aren't unique across the clients sharing a session, so a call is
		// cancelled only when its own client disconnects.
		if !msg.isNotification() {
			e.writeMethodNotFound(w, rc)
			return
		}
		entry.status = http.StatusAccepted
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch msg.method {
	case "initialize":
		e.writeResult(w, rc, map[string]any{
			"protocolVersion": rc.version,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]string{"name": mcpClientName, "version": util.CLI_VERSION},
			"instructions":    rc.instructions(),
		})
	case "server/discover":
		if !rc.modern() {
			e.writeMethodNotFound(w, rc)
			return
		}
		e.writeResult(w, rc, map[string]any{
			"resultType":        "complete",
			"supportedVersions": mcpSupportedVersions(),
			"capabilities":      map[string]any{"tools": map[string]any{}},
			"_meta":             map[string]any{mcpMetaServerInfo: map[string]string{"name": mcpClientName, "version": util.CLI_VERSION}},
			"instructions":      rc.instructions(),
			"ttlMs":             0,
			"cacheScope":        "private",
		})
	case "ping":
		if rc.modern() {
			e.writeMethodNotFound(w, rc)
			return
		}
		e.writeResult(w, rc, map[string]any{})
	case "tools/list":
		e.serveToolsList(w, r, rc)
	case mcpMethodToolsCall:
		e.serveToolsCall(w, r, rc)
	case "subscriptions/listen":
		if !rc.modern() {
			e.writeMethodNotFound(w, rc)
			return
		}
		e.serveListen(w, r, rc)
	default:
		e.writeMethodNotFound(w, rc)
	}
}

func (e *mcpEndpoint) writeResult(w http.ResponseWriter, rc *mcpRequestCtx, result any) {
	writeMCPJSON(w, http.StatusOK, jsonrpcResultBody(rc.msg.id, result))
}

// A modern server answers an unknown method with 404, which tells a client it isn't talking to an old server;
// a legacy one answers it inside a 200.
func (e *mcpEndpoint) writeMethodNotFound(w http.ResponseWriter, rc *mcpRequestCtx) {
	status := http.StatusOK
	if rc.modern() {
		status = http.StatusNotFound
	}
	rc.log.status = status
	writeMCPJSON(w, status, jsonrpcErrorBody(rc.msg.id, jsonrpcMethodNotFound, "Method not found: "+truncateLogged(rc.msg.method, mcpMaxLoggedTool), nil))
}

func (e *mcpEndpoint) logRequest(entry *mcpRequestLog, rc *mcpRequestCtx, r *http.Request, start time.Time) {
	var event *zerolog.Event
	switch {
	// Streamable HTTP clients open a GET for a server stream and send DELETE when they close, so every app connection
	// gets one by design.
	case entry.status == http.StatusMethodNotAllowed:
		event = log.Debug()
	case entry.decision == decisionBrokered:
		event = log.Info()
	case entry.decision == decisionError:
		event = log.Error()
	case entry.decision == decisionBlocked:
		event = log.Warn()
	default:
		event = log.Debug()
	}
	// A flood of refused requests or tokens would otherwise write a line per request. Refusals before the request
	// is tied to a session (rc nil) and refused tokens are what a scanner sends, and so are the plausible tokens
	// that spend the sign-in budget, whose refusal stays an error.
	refused := entry.decision == decisionBlocked && entry.status != http.StatusMethodNotAllowed && (rc == nil || entry.status == http.StatusUnauthorized)
	if refused || entry.reason == mcpSignInBudgetSpent {
		if emit, suppressed := e.ps.refusalLogs.admit("mcp "+entry.reason, time.Now()); !emit {
			event.Discard()
			event = log.Debug()
		} else if suppressed > 0 {
			event = event.Int("suppressedSinceLast", suppressed)
		}
	}
	event = event.Str("door", "mcp").
		Str("decision", entry.decision).
		Int("status", entry.status).
		Int64("durationMs", time.Since(start).Milliseconds())
	// The app picks these names, and one could carry a credential; the session log's rule applies here too.
	if entry.method != "" {
		event = event.Str("mcpMethod", loggedMCPName(entry.method))
	}
	if entry.tool != "" {
		event = event.Str("tool", loggedMCPName(entry.tool))
	}
	if entry.service != "" {
		event = event.Str("service", entry.service)
	}
	if entry.reason != "" {
		event = event.Str("reason", entry.reason)
	}
	if rc != nil {
		event = event.Str("tokenKey", tokenKey(rc.token))
		if rc.found.sessionID != "" {
			event = event.Str("sessionId", rc.found.sessionID)
		}
		if client := rc.found.sessionLogClient(); client != nil {
			event = event.Str("clientId", client.ID)
		}
		rc.mu.Lock()
		if rc.upstreamRequests > 0 {
			event = event.Int("upstreamRequests", rc.upstreamRequests).Int("upstreamRefused", rc.upstreamRefused)
		}
		rc.mu.Unlock()
	}
	event.Msg("agent-vault: MCP request")
}

func loggedMCPName(name string) string {
	if !mcpNamePattern.MatchString(name) {
		return mcpUnparsedName
	}
	return name
}

// sessionSlots caps what one Agent Vault session may have running at once.
type sessionSlots struct {
	limit int
	mu    sync.Mutex
	used  map[string]int
}

func newSessionSlots(limit int) *sessionSlots {
	return &sessionSlots{limit: limit, used: make(map[string]int)}
}

func (s *sessionSlots) acquire(session string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used[session] >= s.limit {
		return false
	}
	s.used[session]++
	return true
}

func (s *sessionSlots) release(session string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used[session] <= 1 {
		delete(s.used, session)
		return
	}
	s.used[session]--
}

// sessionQueues gives each session limit slots to wait for, where sessionSlots refuses at once. A session's slots
// are kept only while someone holds or waits for one.
type sessionQueues struct {
	limit  int
	mu     sync.Mutex
	queues map[string]*sessionQueue
}

type sessionQueue struct {
	slots chan struct{}
	users int
}

func newSessionQueues(limit int) *sessionQueues {
	return &sessionQueues{limit: limit, queues: make(map[string]*sessionQueue)}
}

// join returns the session's slots, to send on to take one and receive from to give it back, and a leave to call
// once done with them.
func (s *sessionQueues) join(session string) (chan struct{}, func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.queues[session]
	if q == nil {
		q = &sessionQueue{slots: make(chan struct{}, s.limit)}
		s.queues[session] = q
	}
	q.users++
	return q.slots, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if q.users--; q.users == 0 {
			delete(s.queues, session)
		}
	}
}

// sessionBytes counts the request body bytes each session holds, up to limit each.
type sessionBytes struct {
	limit int64
	mu    sync.Mutex
	used  map[string]int64
}

func newSessionBytes(limit int64) *sessionBytes {
	return &sessionBytes{limit: limit, used: make(map[string]int64)}
}

func (s *sessionBytes) take(session string, n int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used[session]+int64(n) > s.limit {
		return false
	}
	s.used[session] += int64(n)
	return true
}

func (s *sessionBytes) give(session string, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used[session] <= int64(n) {
		delete(s.used, session)
		return
	}
	s.used[session] -= int64(n)
}

// sessionShare takes from one session's share and the endpoint's shared budget together.
type sessionShare struct {
	shared  *byteBudget
	shares  *sessionBytes
	session string
}

func (b *sessionShare) take(n int) bool {
	if !b.shares.take(b.session, n) {
		return false
	}
	if !b.shared.take(n) {
		b.shares.give(b.session, n)
		return false
	}
	return true
}

func (b *sessionShare) give(n int) {
	if n > 0 {
		b.shared.give(n)
		b.shares.give(b.session, n)
	}
}

const (
	mcpMaxListens      = 4
	mcpGlobalListens   = 64
	mcpListenMaxLife   = 30 * time.Minute
	mcpGlobalListSlots = 32
	// A quarter of mcpGlobalListSlots, and as many as one request's mcpListFanOut.
	mcpListSlotsPerSession = 8
	mcpListingsPerSession  = 4
)

// serveListen holds a subscriptions/listen stream open with nothing on it but keep-alives: the proxy subscribes to
// no upstream notifications. It ends gracefully after a while, or when the proxy stops.
func (e *mcpEndpoint) serveListen(w http.ResponseWriter, r *http.Request, rc *mcpRequestCtx) {
	session := rc.found.sessionID
	if !e.listens.acquire(session) {
		rc.log.status = http.StatusTooManyRequests
		writeMCPJSON(w, http.StatusTooManyRequests, jsonrpcErrorBody(rc.msg.id, jsonrpcInternalError, "Too many subscriptions are open for this session.", nil))
		return
	}
	defer e.listens.release(session)
	// Every listen holds a connection, so the cap across sessions leaves room for sign-ins, listings and calls.
	select {
	case e.listenSlots <- struct{}{}:
		defer func() { <-e.listenSlots }()
	default:
		rc.log.status = http.StatusTooManyRequests
		writeMCPJSON(w, http.StatusTooManyRequests, jsonrpcErrorBody(rc.msg.id, jsonrpcInternalError, "Too many subscriptions are open on this MCP gateway. Try again later.", nil))
		return
	}
	// The stream can stay open for mcpListenMaxLife and needs only the request's id, so the body is let go first.
	rc.msg = &inboundMCP{id: append(json.RawMessage(nil), rc.msg.id...), method: rc.msg.method}
	if rc.releaseBody != nil {
		rc.releaseBody()
	}
	meta := map[string]json.RawMessage{mcpMetaSubscriptionID: rc.msg.id}
	stream := newMCPEventStream(w)
	stream.send(marshalJSONRPC(map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/subscriptions/acknowledged",
		"params":  map[string]any{"_meta": meta, "notifications": map[string]any{}},
	}))
	keepAlive := time.NewTicker(mcpKeepAliveEvery)
	defer keepAlive.Stop()
	life := time.NewTimer(mcpListenMaxLife)
	defer life.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepAlive.C:
			if !stream.comment() {
				return
			}
		case <-life.C:
			stream.send(jsonrpcResultBody(rc.msg.id, map[string]any{"resultType": "complete", "_meta": meta}))
			return
		case <-e.closing:
			stream.send(jsonrpcResultBody(rc.msg.id, map[string]any{"resultType": "complete", "_meta": meta}))
			return
		}
	}
}

// mcpEventStream writes an SSE response: JSON-RPC messages as events and comments as keep-alives, with no event
// ids since streams can't be resumed.
type mcpEventStream struct {
	w       http.ResponseWriter
	rc      *http.ResponseController
	started bool
	failed  bool
}

func newMCPEventStream(w http.ResponseWriter) *mcpEventStream {
	return &mcpEventStream{w: w, rc: http.NewResponseController(w)}
}

func (s *mcpEventStream) start() {
	if s.started {
		return
	}
	s.started = true
	h := s.w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")
	s.w.WriteHeader(http.StatusOK)
}

func (s *mcpEventStream) write(p []byte) bool {
	if s.failed {
		return false
	}
	s.start()
	_ = s.rc.SetWriteDeadline(time.Now().Add(streamIdleTimeout))
	if _, err := s.w.Write(p); err != nil {
		s.failed = true
		return false
	}
	if s.rc.Flush() != nil {
		s.failed = true
		return false
	}
	return true
}

func (s *mcpEventStream) send(message []byte) bool { return s.write(sseMessageEvent(message)) }

func (s *mcpEventStream) comment() bool { return s.write([]byte(":\n\n")) }
