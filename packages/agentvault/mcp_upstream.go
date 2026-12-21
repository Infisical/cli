package agentvault

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/rs/zerolog/log"
	"golang.org/x/sync/singleflight"
)

const (
	viaMCPEndpoint = "mcp-gateway"
	mcpClientName  = "infisical-agent-vault"

	mcpUpstreamIdleTTL  = 10 * time.Minute
	mcpMaxUpstreams     = 4096
	mcpProbeTimeout     = 5 * time.Second
	mcpInitTimeout      = 10 * time.Second
	mcpCancelTimeout    = 5 * time.Second
	mcpCallMaxDuration  = 10 * time.Minute
	mcpMaxListPageBytes = 8 << 20
	mcpMaxCallReply     = 32 << 20
	mcpMaxSessionIDLen  = 1024
	mcpCleanupWorkers   = 8
)

var (
	errMCPUpstreamReply = errors.New("the MCP server's reply can't be read")
	errMCPUpstreamEra   = errors.New("the MCP server speaks no protocol version the proxy supports")
)

type mcpUpstreamKey struct {
	// The Agent Vault session id Infisical resolved the token to, never anything the client sent.
	session string
	service string
}

// One user's connection state with one MCP server, era included: nothing is shared between users.
type mcpServerConn struct {
	key mcpUpstreamKey
	// The server URL this state was learned from, serverURL.
	url string

	mu            sync.Mutex
	era           string
	legacySession string
	legacyVersion string
	lastUsed      time.Time

	nextID atomic.Uint64
	init   singleflight.Group
}

func (u *mcpServerConn) newID() string {
	return "av-" + strconv.FormatUint(u.nextID.Add(1), 10)
}

func (u *mcpServerConn) state() (era, session, version string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.era, u.legacySession, u.legacyVersion
}

func (u *mcpServerConn) setModern() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.era, u.legacySession, u.legacyVersion = mcpEraModern, "", ""
}

func (u *mcpServerConn) setLegacy(session, version string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.era, u.legacySession, u.legacyVersion = mcpEraLegacy, session, version
}

// Forgets the legacy session the server no longer knows, keeping the era.
func (u *mcpServerConn) dropLegacySession(stale string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.legacySession == stale {
		u.legacySession, u.legacyVersion = "", ""
	}
}

type mcpUpstreamPool struct {
	mu    sync.Mutex
	conns map[mcpUpstreamKey]*mcpServerConn
}

func newMCPUpstreamPool() *mcpUpstreamPool {
	return &mcpUpstreamPool{conns: make(map[mcpUpstreamKey]*mcpServerConn)}
}

func (p *mcpUpstreamPool) get(key mcpUpstreamKey, serverURL string) *mcpServerConn {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	up, ok := p.conns[key]
	if ok && up.url != serverURL {
		// The service now points at another server, whose session and era this one's say nothing about.
		delete(p.conns, key)
		ok = false
	}
	if !ok {
		up = &mcpServerConn{key: key, url: serverURL}
		if len(p.conns) >= mcpMaxUpstreams {
			p.evictOldestLocked()
		}
		if len(p.conns) < mcpMaxUpstreams {
			p.conns[key] = up
		}
	}
	up.mu.Lock()
	up.lastUsed = now
	up.mu.Unlock()
	return up
}

func (p *mcpUpstreamPool) evictOldestLocked() {
	var victim *mcpServerConn
	var oldest time.Time
	for _, up := range p.conns {
		up.mu.Lock()
		last := up.lastUsed
		up.mu.Unlock()
		if victim == nil || last.Before(oldest) {
			victim, oldest = up, last
		}
	}
	if victim != nil {
		delete(p.conns, victim.key)
	}
}

// evict drops connections idle past the TTL, and those whose session no cache entry carries any more, which is
// how a revoked session or one whose token stopped being used lets go of its upstream state. It returns the
// legacy sessions dropped while their Agent Vault session is still live, which the caller ends upstream.
func (p *mcpUpstreamPool) evict(now time.Time, live func(session string) bool) []*mcpServerConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	var ended []*mcpServerConn
	for key, up := range p.conns {
		up.mu.Lock()
		idle := now.Sub(up.lastUsed) > mcpUpstreamIdleTTL
		legacy := up.era == mcpEraLegacy && up.legacySession != ""
		up.mu.Unlock()
		alive := live(key.session)
		if !idle && alive {
			continue
		}
		delete(p.conns, key)
		if legacy && alive {
			ended = append(ended, up)
		}
	}
	return ended
}

func (p *mcpUpstreamPool) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns)
}

// An outgoing message to an MCP server. Its id is the proxy's own, so no client's id ever reaches a server and no
// server's reply can be matched to another client's request.
type mcpOutbound struct {
	httpMethod string
	id         string
	method     string
	params     map[string]any
	era        string
	version    string
	session    string
	name       string
	paramHdrs  map[string]string
}

func (m mcpOutbound) body() []byte {
	msg := map[string]any{"jsonrpc": "2.0", "method": m.method}
	if m.id != "" {
		msg["id"] = m.id
	}
	if m.params != nil {
		msg["params"] = m.params
	}
	return marshalJSONRPC(msg)
}

// What came back for one upstream request, as forward judged it and as the server answered.
type mcpExchange struct {
	// The JSON-RPC method sent, so a caller handed back the proxy's own initialize can tell it from its request.
	method string
	// The JSON-RPC id sent, empty for a notification.
	id      string
	verdict forwardVerdict
	outcome forwardOutcome
	// forward's error, or the reply's when it couldn't be read.
	err        error
	forwardErr error
	status     int
	// The JSON-RPC response to the request's id, nil when none arrived.
	reply map[string]json.RawMessage
	// The body was a JSON-RPC error only a 2026-07-28 server sends.
	modernError bool
	session     string
	// Whether any of the reply came as an event stream.
	streamed bool
	// The allowlist of the service forward matched, with the rules current when the message was sent. Nil when the
	// service has none or forward matched none.
	allowedTools map[string]bool
}

// reachedServer is whether the server itself answered, rather than the proxy, a hook, or a refused credential. Only
// then does the answer say anything about the server's era.
func (x mcpExchange) reachedServer() bool {
	return x.forwardErr == nil && x.verdict.refusal == nil && x.outcome.upstreamAuth == nil && x.verdict.decision != decisionBlocked && x.verdict.decision != decisionError
}

func (x mcpExchange) eraShapedFailure() bool {
	switch x.status {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed:
		return x.reachedServer() && !x.modernError && !x.answeredRequest()
	}
	return false
}

// answeredRequest is whether the reply answers the request's own id: the server took the request, so its status is
// about the request, not the era or the session. A legacy server refuses a request it can't place with a null id.
func (x mcpExchange) answeredRequest() bool {
	return x.id != "" && x.reply != nil && replyFor(x.reply, x.id)
}

// A 2xx JSON-RPC error proves nothing: a legacy server can answer an uninitialized request that way too.
func (x mcpExchange) learnsModern() bool {
	if !x.reachedServer() {
		return false
	}
	_, hasResult := x.reply["result"]
	return (x.status >= 200 && x.status < 300 && hasResult) || x.modernError
}

func (x mcpExchange) replyError() (int, string, bool) {
	raw, ok := x.reply["error"]
	if !ok {
		return 0, "", false
	}
	var e struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &e) != nil {
		return 0, "", false
	}
	return e.Code, e.Message, true
}

// sessionLost is whether a legacy server refused the request's session rather than the request: a 404, or a 400
// whose JSON-RPC error has a null id, which is how the TypeScript and Python SDKs refuse a session at the transport.
// A 400 or 404 answering the request's own id is about the request, so it is never re-sent.
func (x mcpExchange) sessionLost() bool {
	if !x.reachedServer() {
		return false
	}
	switch x.status {
	case http.StatusNotFound:
		return !x.answeredRequest()
	case http.StatusBadRequest:
		return x.reply != nil && nullIDError(x.reply)
	}
	return false
}

func isModernJSONRPCError(status int, code int) bool {
	switch code {
	case mcpHeaderMismatch, -32021, mcpUnsupportedVersion:
		return status >= 400 && status < 500
	case jsonrpcMethodNotFound:
		return status == http.StatusNotFound
	}
	return false
}

// send puts one message on the wire through forward, the same pipeline every brokered request takes: the session's
// policy, its hook, the credential and its refresh. onProgress gets each notifications/progress the server streams.
// It counts no usage: only the tool calls an app asks for are billed (callTool), never the proxy's own handshakes,
// probes, listings and notifications.
func (rc *mcpRequestCtx) send(ctx context.Context, svc *resolvedService, msg mcpOutbound, limit int, onProgress func(json.RawMessage)) mcpExchange {
	e := rc.e
	target := svc.mcp.url
	req, err := http.NewRequestWithContext(ctx, msg.httpMethod, target.String(), nil)
	if err != nil {
		return mcpExchange{err: err, verdict: forwardVerdict{decision: decisionError, status: http.StatusBadGateway}}
	}
	if msg.httpMethod == http.MethodPost {
		body := msg.body()
		req.Body = &bufferedBody{Reader: bytes.NewReader(body), data: body}
		req.ContentLength = int64(len(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
	}
	req.Header.Set("User-Agent", mcpClientName+"/"+util.CLI_VERSION)
	if msg.era == mcpEraModern {
		req.Header.Set(mcpProtocolVersionHeader, mcpModernVersion)
		req.Header.Set(mcpMethodHeader, msg.method)
		if msg.name != "" {
			req.Header.Set(mcpNameHeader, encodeMCPHeaderValue(msg.name))
		}
		for name, value := range msg.paramHdrs {
			req.Header.Set(mcpParamHeaderPrefix+name, value)
		}
	} else {
		if msg.version != "" {
			req.Header.Set(mcpProtocolVersionHeader, msg.version)
		}
		if msg.session != "" {
			req.Header.Set(mcpSessionIDHeader, msg.session)
		}
	}

	port := target.Port()
	if port == "" {
		port = "443"
	}
	t := tunnel{
		scheme:          "https",
		hostname:        normalizeHostname(target.Hostname()),
		port:            port,
		sessionToken:    rc.token,
		sessions:        e.ps.mcpCache,
		pinnedServiceID: svc.id,
		via:             viaMCPEndpoint,
		mcpMethod:       msg.method,
		mcpTool:         msg.name,
	}
	record := forwardRecord{
		method:    msg.httpMethod,
		host:      t.hostname,
		port:      port,
		path:      truncatePath(requestPath(req)),
		startedAt: time.Now(),
	}
	resp, matched, outcome, err := e.ps.forward(req, t)
	// A 101 hands back the raw connection, which the request's deadline no longer covers, and MCP never upgrades.
	if err == nil && resp.StatusCode == http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		resp, err = nil, errMCPSwitchedProtocols
	}
	verdict := classifyForward(resp, outcome, err)
	stream := pendingReplyStream(outcome)
	if held := e.ps.recordForward(t, matched, outcome, verdict, record, nil, stream); held != nil {
		defer func() { e.ps.sessionLogs.releaseHeldWithheld(held, nil, stream.withheld) }()
	}
	rc.noteUpstream(verdict)

	x := mcpExchange{method: msg.method, id: msg.id, verdict: verdict, outcome: outcome, err: err, forwardErr: err, status: verdict.status}
	if matched != nil {
		x.allowedTools = matched.allowedTools
	}
	if err != nil {
		return x
	}
	defer resp.Body.Close()
	if outcome.upstreamAuth != nil {
		return x
	}
	x.session = resp.Header.Get(mcpSessionIDHeader)
	if msg.id == "" {
		return x
	}
	// The tool has already run, so its reply is read even past the budget: refusing it would make the app run it
	// again.
	mustDeliver := msg.method == mcpMethodToolsCall
	x.reply, x.streamed, x.err = readMCPReply(ctx, resp, msg.id, limit, rc.replyShare(), mustDeliver, onProgress)
	if x.err != nil {
		return x
	}
	if code, _, ok := x.replyError(); ok {
		x.modernError = isModernJSONRPCError(resp.StatusCode, code)
	}
	return x
}

// readMCPReply reads the JSON-RPC response to id from a JSON body or an event stream. Every byte held counts
// against budget, except that with mustDeliver the bytes the budget can't take are read uncounted rather than
// refused.
func readMCPReply(ctx context.Context, resp *http.Response, id string, limit int, budget bufferBudget, mustDeliver bool, onProgress func(json.RawMessage)) (map[string]json.RawMessage, bool, error) {
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch mediaType {
	case "application/json":
		body, release, err := readWithBudget(resp.Body, limit, budget, mustDeliver)
		defer release()
		if err != nil {
			return nil, false, err
		}
		if len(bytes.TrimSpace(body)) == 0 {
			return nil, false, nil
		}
		msg, err := strictObject(body)
		if err != nil {
			return nil, false, errMCPUpstreamReply
		}
		if !replyFor(msg, id) && !nullIDError(msg) {
			return nil, false, errMCPUpstreamReply
		}
		return msg, false, nil
	case "text/event-stream":
		reply, err := readMCPStream(ctx, resp.Body, id, limit, budget, mustDeliver, onProgress)
		return reply, true, err
	}
	return nil, false, nil
}

// An error a server couldn't tie to a request, such as one for a body it couldn't read. A POST carries one request,
// so it is that request's.
func nullIDError(msg map[string]json.RawMessage) bool {
	_, hasError := msg["error"]
	_, hasResult := msg["result"]
	return hasError && !hasResult && string(bytes.TrimSpace(msg["id"])) == "null"
}

func replyFor(msg map[string]json.RawMessage, id string) bool {
	got, ok := jsonString(msg["id"])
	if !ok || got != id {
		return false
	}
	_, hasResult := msg["result"]
	_, hasError := msg["error"]
	return hasResult != hasError
}

// readMCPStream reads events until the response to id. Requests the server sends are not relayed: the proxy
// declares no client capabilities, so a server has nothing to ask it.
func readMCPStream(ctx context.Context, body io.Reader, id string, limit int, budget bufferBudget, mustDeliver bool, onProgress func(json.RawMessage)) (map[string]json.RawMessage, error) {
	src := bufio.NewReader(body)
	if bom, err := src.Peek(3); err == nil && string(bom) == "\xef\xbb\xbf" {
		_, _ = src.Discard(3)
	}
	var data, line []byte
	// lineHeld is the part of held the current line was charged, given back once the line is handled except for
	// what it adds to data, so lines the proxy ignores never pile up in the budget.
	held, lineHeld := 0, 0
	// A CRLF a read split in two arrives as a line ending in CR and then a lone LF, which is not a blank line.
	afterCR := false
	defer func() { budget.give(held) }()
	take := func(n int) bool {
		if len(data)+len(line)+n > limit {
			return false
		}
		if !budget.take(n) {
			return mustDeliver
		}
		held += n
		lineHeld += n
		return true
	}
	dispatch := func() (map[string]json.RawMessage, bool) {
		defer func() {
			// Dropped rather than truncated, so a large event's array isn't kept for the rest of the stream uncounted.
			budget.give(held)
			held, lineHeld, data = 0, 0, nil
		}()
		if len(data) == 0 {
			return nil, false
		}
		return handleStreamEvent(data, id, onProgress)
	}
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		part, err := readSSELine(src)
		if err != nil && err != bufio.ErrBufferFull && err != io.EOF {
			return nil, err
		}
		if len(part) > 0 {
			if !take(len(part)) {
				return nil, errMCPUpstreamReply
			}
			line = append(line, part...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if len(line) > 0 {
			tailOfCRLF := afterCR && len(line) == 1 && line[0] == '\n'
			afterCR = err == nil && line[len(line)-1] == '\r'
			switch {
			case tailOfCRLF:
			case isBlankSSELine(line):
				if reply, done := dispatch(); done {
					return reply, nil
				}
			default:
				if value, ok := sseDataValue(line); ok {
					kept := len(data)
					if len(data) > 0 {
						data = append(data, '\n')
					}
					data = append(data, value...)
					lineHeld -= min(lineHeld, len(data)-kept)
				}
			}
			line = nil
			budget.give(lineHeld)
			held -= lineHeld
			lineHeld = 0
		}
		if err == io.EOF {
			if reply, done := dispatch(); done {
				return reply, nil
			}
			return nil, errMCPUpstreamReply
		}
	}
}

func handleStreamEvent(data []byte, id string, onProgress func(json.RawMessage)) (map[string]json.RawMessage, bool) {
	msg, err := strictObject(data)
	if err != nil {
		return nil, false
	}
	if replyFor(msg, id) {
		return msg, true
	}
	if method, ok := jsonString(msg["method"]); ok && method == "notifications/progress" && onProgress != nil {
		if _, hasID := msg["id"]; !hasID {
			onProgress(msg["params"])
		}
	}
	return nil, false
}

// request sends a message in whichever era the server speaks, learning it on the first exchange: a modern request
// first, and a legacy initialize after an answer only a legacy server gives. A server already known to be modern is
// never moved to legacy by one failed request, since a plain 400 or a gateway's 404 says nothing about its era. A
// legacy session the server has forgotten is opened again once.
func (rc *mcpRequestCtx) request(ctx context.Context, svc *resolvedService, up *mcpServerConn, msg mcpOutbound, limit int, onProgress func(json.RawMessage)) mcpExchange {
	era, _, _ := up.state()
	if era != mcpEraLegacy {
		modern := msg
		modern.era = mcpEraModern
		modern.params = withModernMeta(msg.params)
		probeCtx := ctx
		// A tool call is never cut short to probe: the call itself is the work.
		if era == "" && msg.method != mcpMethodToolsCall {
			var cancel context.CancelFunc
			probeCtx, cancel = context.WithTimeout(ctx, mcpProbeTimeout)
			defer cancel()
		}
		x := rc.send(probeCtx, svc, modern, limit, onProgress)
		if x.learnsModern() {
			if era == "" {
				up.setModern()
			}
			return x
		}
		if era == mcpEraModern || !x.eraShapedFailure() {
			return x
		}
		log.Debug().Str("service", svc.name).Int("status", x.status).Msg("agent-vault: the MCP server answered like a legacy server, falling back to initialize")
	}

	for attempt := 0; ; attempt++ {
		session, version, err := rc.ensureLegacySession(ctx, svc, up)
		if err != nil {
			return *err
		}
		legacy := msg
		legacy.era, legacy.session, legacy.version = mcpEraLegacy, session, version
		x := rc.send(ctx, svc, legacy, limit, onProgress)
		if attempt == 0 && session != "" && x.sessionLost() {
			up.dropLegacySession(session)
			continue
		}
		if ctx.Err() != nil && msg.id != "" && msg.method != "initialize" {
			rc.cancelLegacy(svc, up, msg.id)
		}
		return x
	}
}

func withModernMeta(params map[string]any) map[string]any {
	out := make(map[string]any, len(params)+1)
	for k, v := range params {
		out[k] = v
	}
	meta := map[string]any{}
	if existing, ok := params["_meta"].(map[string]any); ok {
		for k, v := range existing {
			meta[k] = v
		}
	}
	meta[mcpMetaProtocolVersion] = mcpModernVersion
	meta[mcpMetaClientInfo] = map[string]string{"name": mcpClientName, "version": util.CLI_VERSION}
	meta[mcpMetaClientCapabilities] = map[string]any{}
	out["_meta"] = meta
	return out
}

// ensureLegacySession runs the initialize handshake once per connection, shared by concurrent callers. A server
// that takes no session gets requests without one. The handshake runs to mcpInitTimeout for whoever waits on it,
// while each caller stops waiting at its own deadline.
func (rc *mcpRequestCtx) ensureLegacySession(ctx context.Context, svc *resolvedService, up *mcpServerConn) (string, string, *mcpExchange) {
	if _, session, version := up.state(); version != "" {
		return session, version, nil
	}
	type opened struct{ session, version string }
	// The handshake can outlive this caller, so it holds only what sending needs, never the caller's request.
	initRC := &mcpRequestCtx{e: rc.e, token: rc.token, found: rc.found}
	shared := up.init.DoChan("init", func() (any, error) {
		if _, session, version := up.state(); version != "" {
			return opened{session, version}, nil
		}
		initCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mcpInitTimeout)
		defer cancel()
		x := initRC.send(initCtx, svc, mcpOutbound{
			httpMethod: http.MethodPost,
			id:         up.newID(),
			method:     "initialize",
			era:        mcpEraLegacy,
			params: map[string]any{
				"protocolVersion": mcpLatestLegacyVersion,
				"capabilities":    map[string]any{},
				"clientInfo":      map[string]string{"name": mcpClientName, "version": util.CLI_VERSION},
			},
		}, mcpMaxListPageBytes, nil)
		if !x.reachedServer() || x.status < 200 || x.status >= 300 || x.reply == nil {
			return nil, &mcpExchangeError{x}
		}
		var result struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if json.Unmarshal(x.reply["result"], &result) != nil || !isLegacyMCPVersion(result.ProtocolVersion) {
			x.err = errMCPUpstreamEra
			return nil, &mcpExchangeError{x}
		}
		session := x.session
		if !validMCPSessionID(session) {
			session = ""
		}
		// The session is ready only once the server accepted initialized: until then a concurrent request must wait
		// here rather than reach a server that may refuse it, and a refused notification fails the handshake.
		note := initRC.send(initCtx, svc, mcpOutbound{
			httpMethod: http.MethodPost,
			method:     "notifications/initialized",
			era:        mcpEraLegacy,
			version:    result.ProtocolVersion,
			session:    session,
		}, 0, nil)
		if !note.reachedServer() || note.status < 200 || note.status >= 300 {
			return nil, &mcpExchangeError{note}
		}
		up.setLegacy(session, result.ProtocolVersion)
		return opened{session, result.ProtocolVersion}, nil
	})
	var result any
	var err error
	select {
	case done := <-shared:
		result, err = done.Val, done.Err
	case <-ctx.Done():
		x := mcpExchange{method: "initialize", err: ctx.Err(), forwardErr: ctx.Err(), verdict: classifyForward(nil, forwardOutcome{}, ctx.Err())}
		x.status = x.verdict.status
		return "", "", &x
	}
	if err != nil {
		var failed *mcpExchangeError
		if errors.As(err, &failed) {
			return "", "", &failed.x
		}
		return "", "", &mcpExchange{err: err}
	}
	o := result.(opened)
	return o.session, o.version, nil
}

type mcpExchangeError struct{ x mcpExchange }

func (e *mcpExchangeError) Error() string { return "the MCP server didn't complete initialize" }

// Visible ASCII only, as the legacy transport requires, and bounded, since it is held for the connection's life.
func validMCPSessionID(id string) bool {
	if id == "" || len(id) > mcpMaxSessionIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

// A legacy server can only be told to stop with a notification, since closing the request's stream doesn't cancel
// it there. Sent in the background, after the client has gone.
func (rc *mcpRequestCtx) cancelLegacy(svc *resolvedService, up *mcpServerConn, id string) {
	// A courtesy the server may ignore anyway, so past the caps the notification is skipped rather than queued.
	signIn := rc.signIn()
	if !rc.e.cancels.acquire(signIn) {
		return
	}
	select {
	case rc.e.cancelSlots <- struct{}{}:
	default:
		rc.e.cancels.release(signIn)
		return
	}
	_, session, version := up.state()
	// Only what send needs, so the call's arguments aren't kept alive after the request has given them back.
	cancelRC := &mcpRequestCtx{e: rc.e, token: rc.token, found: rc.found}
	go func() {
		defer func() {
			<-cancelRC.e.cancelSlots
			cancelRC.e.cancels.release(signIn)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), mcpCancelTimeout)
		defer cancel()
		cancelRC.send(ctx, svc, mcpOutbound{
			httpMethod: http.MethodPost,
			method:     "notifications/cancelled",
			era:        mcpEraLegacy,
			version:    version,
			session:    session,
			params:     map[string]any{"requestId": id, "reason": "The client disconnected."},
		}, 0, nil)
	}()
}

// endLegacySession tells a legacy server a session the proxy dropped is over. Best effort: a server that never
// hears it lets the session expire.
func (e *mcpEndpoint) endLegacySession(up *mcpServerConn) {
	token, ok := e.ps.mcpCache.tokenForSession(up.key.session)
	if !ok {
		return
	}
	found, err := e.ps.mcpCache.lookup(token, nil)
	if err != nil {
		return
	}
	svc := pinnedService(found.services, up.key.service)
	// A service that now points at another server must not be sent the old server's session id.
	if svc == nil || svc.mcp == nil || serverURL(svc) != up.url {
		return
	}
	_, session, version := up.state()
	rc := &mcpRequestCtx{e: e, token: token, found: found}
	ctx, cancel := context.WithTimeout(context.Background(), mcpCancelTimeout)
	defer cancel()
	rc.send(ctx, svc, mcpOutbound{httpMethod: http.MethodDelete, era: mcpEraLegacy, version: version, session: session}, 0, nil)
}

// byteBudget bounds the memory every buffered request and reply on the endpoint holds at once.
type byteBudget struct {
	limit int64
	used  atomic.Int64
}

func newByteBudget(limit int64) *byteBudget { return &byteBudget{limit: limit} }

func (b *byteBudget) take(n int) bool {
	if b == nil {
		return true
	}
	if b.used.Add(int64(n)) > b.limit {
		b.used.Add(-int64(n))
		return false
	}
	return true
}

func (b *byteBudget) give(n int) {
	if b != nil && n > 0 {
		b.used.Add(-int64(n))
	}
}

type bufferBudget interface {
	take(n int) bool
	give(n int)
}

var (
	errMCPBodyTooLarge      = errors.New("the body is larger than the endpoint accepts")
	errMCPBusy              = errors.New("the endpoint is holding as much as it can right now")
	errMCPSwitchedProtocols = errors.New("the MCP server switched protocols")
)

const budgetChunk = 32 << 10

// readWithBudget reads r up to limit bytes, taking from budget as it goes. With mustDeliver, bytes the budget can't
// take are read without it instead of refusing. release gives back only what was taken.
func readWithBudget(r io.Reader, limit int, budget bufferBudget, mustDeliver bool) ([]byte, func(), error) {
	var buf bytes.Buffer
	held := 0
	release := func() { budget.give(held); held = 0 }
	// The read buffer is held from the first read, before any byte arrives, so it counts like the bytes do.
	if budget.take(budgetChunk) {
		held = budgetChunk
	} else if !mustDeliver {
		return nil, release, errMCPBusy
	}
	chunk := make([]byte, budgetChunk)
	for {
		n, err := r.Read(chunk)
		if n > 0 {
			if buf.Len()+n > limit {
				return nil, release, errMCPBodyTooLarge
			}
			if budget.take(n) {
				held += n
			} else if !mustDeliver {
				return nil, release, errMCPBusy
			}
			buf.Write(chunk[:n])
		}
		if err == io.EOF {
			return buf.Bytes(), release, nil
		}
		if err != nil {
			return nil, release, err
		}
	}
}

// Kept for the eviction loop: the endpoint never starts one per request.
func (e *mcpEndpoint) evictUpstreams(now time.Time) {
	ended := e.upstreams.evict(now, e.ps.mcpCache.hasSession)
	if len(ended) == 0 {
		return
	}
	// Ending a legacy session is a courtesy its server's own idle timeout also covers, so while a slow pass still
	// runs the next one leaves its sessions to that timeout rather than piling up lookups and DELETEs.
	if !e.cleaning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer e.cleaning.Store(false)
		e.endLegacySessions(ended)
	}()
}

func (e *mcpEndpoint) endLegacySessions(ended []*mcpServerConn) {
	work := make(chan *mcpServerConn)
	var wg sync.WaitGroup
	for range min(mcpCleanupWorkers, len(ended)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for up := range work {
				e.endLegacySession(up)
			}
		}()
	}
	for _, up := range ended {
		work <- up
	}
	close(work)
	wg.Wait()
}
