package agentvault

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	stdlog "log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/rs/zerolog/log"
)

var errProxyTokenRequired = errors.New(
	"a proxy token is required: start the proxy with --proxy-token or INFISICAL_AGENT_VAULT_PROXY_TOKEN")

var errMCPGatewayTokenRequired = errors.New(
	"an MCP gateway token is required: start the MCP gateway with --mcp-gateway-token or INFISICAL_AGENT_VAULT_MCP_GATEWAY_TOKEN")

var errMCPGatewayTokenRejected = errors.New(
	"Infisical doesn't accept this MCP gateway token. Check that it's the latest token for this Infisical, or generate a new one in Infisical")

var (
	errTokenIsMCPGateway = errors.New("This token belongs to an MCP gateway. Run `infisical agent-vault mcp-gateway` with it.")
	errTokenIsProxy      = errors.New("This token belongs to a proxy. Run `infisical agent-vault proxy` with it.")
)

// Env files written for enrollment still set this. It is no longer read, so it only matters when a start fails
// for lack of a token. Remove after 2026-12-21.
func proxyTokenRequired() error {
	if os.Getenv("INFISICAL_AGENT_VAULT_ENROLLMENT_TOKEN") != "" {
		return fmt.Errorf("%w (INFISICAL_AGENT_VAULT_ENROLLMENT_TOKEN is no longer used)", errProxyTokenRequired)
	}
	return errProxyTokenRequired
}

// A file that can't be checked counts as saved state, so loading it reports the real error.
func (s *store) hasSavedState() bool {
	for _, name := range []string{proxyStateFile, caKeyFile, caCertFile} {
		if _, err := os.Lstat(s.path(name)); !os.IsNotExist(err) {
			return true
		}
	}
	return false
}

func loadSavedState(st *store, own *OwnCa) (persistedState, *caManager, error) {
	stored, confFound, stateErr := st.loadState()
	key, cert, caErr := st.loadCa()
	hasCa := caErr == nil && key != nil && cert != nil
	hasToken := stateErr == nil && stored.AccessToken != ""

	if stateErr != nil {
		return persistedState{}, nil, stateErr
	}
	if caErr != nil {
		return persistedState{}, nil, caErr
	}

	switch {
	case !confFound && !hasCa:
		return persistedState{}, nil, proxyTokenRequired()
	case !hasToken && !hasCa:
		// Settings alone: proxy.json is there but holds no token, and there is no certificate authority. Without
		// this arm the state fell through and the proxy came up with a nil CA and an empty fingerprint.
		return persistedState{}, nil, fmt.Errorf(
			"%s in %s has no access token and there is no certificate authority beside it, so this proxy's saved state is incomplete. Start the proxy with a proxy token from the Proxies page",
			proxyStateFile, st.dir)
	case hasCa && !hasToken:
		return persistedState{}, nil, fmt.Errorf(
			"the certificate authority in %s is intact but %s has no access token, so this proxy's saved state is incomplete. Restore %s from a backup to keep the certificate authority, or start the proxy with a proxy token from the Proxies page, which serves a different certificate authority that every agent then has to trust",
			st.dir, proxyStateFile, proxyStateFile)
	case hasToken && !hasCa:
		return persistedState{}, nil, fmt.Errorf(
			"%s in %s holds an access token but the certificate authority (%s, %s) is missing. Restore both files from a backup, or start the proxy with a proxy token from the Proxies page",
			proxyStateFile, st.dir, caKeyFile, caCertFile)
	}

	if err := checkStoredPolicy(st, stored); err != nil {
		return persistedState{}, nil, err
	}

	warnIfOwnCaIgnored(own, cert, st.dir)
	return stored, newCaManager(key, cert), nil
}

// The saved state carries the CA agents already trust, so a different one passed on a later run is not served.
func warnIfOwnCaIgnored(own *OwnCa, saved *x509.Certificate, dir string) {
	if own == nil || bytes.Equal(own.cert.Raw, saved.Raw) {
		return
	}
	log.Warn().Msgf("agent-vault: --ca-cert and --ca-key differ from the certificate authority saved in %s, so they are ignored. Start the proxy with a proxy token to serve them", dir)
}

// Every path that serves persisted state runs this. A file whose policy does not parse must never reach
// the proxy: blocksOffBundle compares against TrafficPolicyBundleHosts, so an empty value blocks nothing
// and a proxy the operator restricted would come up reaching everything.
func checkStoredPolicy(st *store, stored persistedState) error {
	if isTrafficPolicy(stored.Config.TrafficPolicy) {
		return nil
	}
	return fmt.Errorf(
		"%s in %s has an unrecognised trafficPolicy value %q; it must be %s or %s. If the file predates the trafficPolicy rename, start the proxy with a proxy token from the Proxies page",
		proxyStateFile, st.dir, stored.Config.TrafficPolicy, TrafficPolicyAnyHost, TrafficPolicyBundleHosts)
}

func isTrafficPolicy(v string) bool {
	return v == TrafficPolicyAnyHost || v == TrafficPolicyBundleHosts
}

// A 200 with no config in it, from a captive portal or a health page answering in Infisical's place,
// decodes to the zero value. Applying that turns the policy into "" and the poll interval into 0.
func usableProxyConfig(c ProxyConfig) bool {
	return isTrafficPolicy(c.TrafficPolicy) && c.PollInterval > 0
}

// An MCP gateway has no traffic policy, so whatever Infisical sends for one is dropped rather than applied to the
// services its apps reach.
func usableConfig(c ProxyConfig, gateway bool) (ProxyConfig, bool) {
	if !gateway {
		return c, usableProxyConfig(c)
	}
	c.TrafficPolicy, c.AllowedHosts = "", ""
	usable, _ := checkedMCPConfig(c.MCP)
	return c, c.PollInterval > 0 && usable
}

const mcpSiteURLHint = "Check that SITE_URL is set to an https:// address on the Infisical server"

// Why Infisical's settings can't start or update an MCP gateway. The hint is set only when Infisical sent no MCP
// settings at all, which is what an Infisical without an https SITE_URL does.
func mcpSettingsProblem(c ProxyConfig) (problem, hint string) {
	if _, invalid := checkedMCPConfig(c.MCP); invalid != "" {
		return "the MCP gateway can't use its settings in Infisical because " + invalid, ""
	}
	if c.MCP == (MCPConfig{}) {
		return "Infisical sent no MCP gateway settings", mcpSiteURLHint
	}
	return "Infisical sent MCP gateway settings without a poll interval", ""
}

type startup struct {
	state   persistedState
	ca      *caManager
	saver   stateSaver
	dataDir string
	legacy  bool
}

// Start loads the proxy's settings and CA, or an MCP gateway's settings, then serves until interrupted.
func Start(opts Options, proxyToken string) error {
	err := start(opts, proxyToken)
	if opts.isMCPGateway() {
		switch {
		case errors.Is(err, errProxyTokenRejected):
			return errMCPGatewayTokenRejected
		case errors.Is(err, errBootstrapUnreachable):
			return errMCPGatewayBootstrapUnreachable
		}
	}
	return err
}

// What a user reads the running process as, in the messages the proxy and the MCP gateway share.
func runningAs(gateway bool) string {
	if gateway {
		return "MCP gateway"
	}
	return "proxy"
}

func start(opts Options, proxyToken string) error {
	s, err := prepareStart(opts, proxyToken)
	if err != nil {
		return err
	}
	if opts.OnReady != nil {
		opts.OnReady()
	}
	return serve(opts, s)
}

func prepareStart(opts Options, proxyToken string) (startup, error) {
	gateway := opts.isMCPGateway()
	if gateway && proxyToken == "" {
		return startup{}, errMCPGatewayTokenRequired
	}
	defaultDataDir := DefaultDataDir
	if gateway {
		defaultDataDir = DefaultMCPGatewayDataDir
	}
	dataDir := opts.DataDir
	if dataDir == "" {
		dir, err := defaultDataDir()
		if err != nil && proxyToken == "" {
			return startup{}, err
		}
		if err != nil {
			log.Debug().Err(err).Msg("agent-vault: no data directory, so these settings are not saved")
		}
		dataDir = dir
	}

	if proxyToken != "" {
		return startFromProxyToken(proxyToken, opts.OwnCa, dataDir, opts.DataDir != "", gateway)
	}

	st := newStore(dataDir)
	if !st.hasSavedState() {
		return startup{}, proxyTokenRequired()
	}
	// Read-only support for proxies enrolled before enrollment tokens were removed. Remove after 2026-12-21.
	state, ca, err := loadSavedState(st, opts.OwnCa)
	if err != nil {
		return startup{}, err
	}
	return startup{state: state, ca: ca, saver: st, dataDir: dataDir, legacy: true}, nil
}

// The cache is a fallback for when Infisical can't be reached, never for when it refused the token, so a
// rotated or revoked token can't keep a proxy serving.
func startFromProxyToken(proxyToken string, own *OwnCa, dataDir string, dataDirChosen, gateway bool) (startup, error) {
	var cache *tokenCache
	if dataDir != "" {
		cache = newTokenCache(dataDir, proxyToken)
	}

	state, ca, err := loadFromProxyToken(proxyToken, own, gateway)
	if errors.Is(err, errBootstrapUnreachable) && cache != nil {
		cachedState, cachedCa, cacheErr := cache.load(proxyToken, own, gateway)
		if cacheErr != nil {
			if errors.Is(cacheErr, os.ErrNotExist) {
				log.Debug().Err(cacheErr).Msgf("agent-vault: no settings saved for this %s token", runningAs(gateway))
			} else {
				log.Warn().Err(cacheErr).Msgf("agent-vault: the settings saved for this %s token can't be used", runningAs(gateway))
			}
			return startup{}, err
		}
		served := "the settings and certificate authority saved on this proxy token's last start"
		switch {
		case gateway:
			served = "the settings saved on this MCP gateway token's last start"
		case own != nil:
			served = "the settings saved on this proxy token's last start, with your own certificate authority"
		}
		log.Warn().Str("dataDir", dataDir).Msgf("agent-vault: can't reach Infisical, so serving %s. Settings update once Infisical answers", served)
		return startup{state: cachedState, ca: cachedCa, saver: cache, dataDir: dataDir}, nil
	}
	if err != nil {
		if errors.Is(err, errProxyTokenRejected) && cache != nil {
			cache.remove()
		}
		return startup{}, err
	}

	if cache == nil {
		return startup{state: state, ca: ca}, nil
	}
	if saveErr := cache.save(state, ca, own != nil); saveErr != nil {
		// The default directory is often read-only in a container, which is no reason to warn on every start.
		event := log.Debug()
		if dataDirChosen {
			event = log.Warn()
		}
		event.Err(saveErr).Str("dataDir", dataDir).Msg("agent-vault: can't save these settings, so a start while Infisical can't be reached will fail")
		return startup{state: state, ca: ca}, nil
	}
	cache.pruneOtherTokens(state.ProxyID)
	return startup{state: state, ca: ca, saver: cache, dataDir: dataDir}, nil
}

// Tests shorten these so that running out of retries takes milliseconds.
var (
	bootstrapRetryWindow        = 60 * time.Second
	bootstrapUnauthorizedWindow = 10 * time.Second
	bootstrapFirstBackoff       = 1 * time.Second
	bootstrapSleep              = time.Sleep
)

const (
	bootstrapMaxBackoff = 10 * time.Second
	bootstrapMinTimeout = 1 * time.Second
)

var errBootstrapUnreachable = errors.New("can't reach Infisical to load this proxy's settings and CA; not serving")

var errMCPGatewayBootstrapUnreachable = errors.New("can't reach Infisical to load this MCP gateway's settings; not serving")

// A 4xx is Infisical's answer, such as a rotated token, so it ends the run at once. Anything else may be
// Infisical restarting.
func isBootstrapRetryable(err error) bool {
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) {
		return true
	}
	return apiErr.StatusCode >= http.StatusInternalServerError || apiErr.StatusCode == http.StatusTooManyRequests
}

// A zero timeout means no timeout at all to the HTTP client, so a nearly spent window still gets a floor.
func bootstrapAttemptTimeout(remaining time.Duration) time.Duration {
	return max(min(controlPlaneTimeout, remaining), bootstrapMinTimeout)
}

// Infisical's answer to a token of the other type, the same refusal the MCP endpoint's routes give.
func tokenTypeMismatch(gateway bool) error {
	if gateway {
		return errTokenIsProxy
	}
	return errTokenIsMCPGateway
}

func bootstrap(proxyToken string, own *OwnCa, gateway bool) (api.AgentVaultProxyBootstrapResponse, error) {
	// No client-side retries: this loop owns the retry window, and the client's would stretch it.
	httpClient, err := util.GetRestyClientWithPolicy(util.RetryPolicy{})
	if err != nil {
		return api.AgentVaultProxyBootstrapResponse{}, err
	}
	httpClient.SetAuthToken(proxyToken)

	req := api.AgentVaultProxyBootstrapRequest{Type: api.AgentVaultProxyTypeProxy}
	if gateway {
		req.Type = api.AgentVaultProxyTypeMCPGateway
	}
	if own != nil {
		req.ServedCaCertificate = string(caPEM(own.cert))
	}

	start := time.Now()
	deadline := start.Add(bootstrapRetryWindow)
	// A token minted moments ago may not have reached the replica that answers, so a 401 is retried briefly.
	unauthorizedDeadline := start.Add(bootstrapUnauthorizedWindow)
	backoff := bootstrapFirstBackoff
	// Once Infisical has rejected the token, running out of time is not "unreachable": the caller must not
	// fall back to anything saved for it.
	rejected := false
	giveUp := func(last error) (api.AgentVaultProxyBootstrapResponse, error) {
		log.Warn().Err(last).Msgf("agent-vault: failed to load this %s's settings from Infisical", runningAs(gateway))
		if rejected {
			return api.AgentVaultProxyBootstrapResponse{}, errProxyTokenRejected
		}
		return api.AgentVaultProxyBootstrapResponse{}, errBootstrapUnreachable
	}

	var last error
	for attempt := 1; ; attempt++ {
		remaining := time.Until(deadline)
		if attempt > 1 && remaining <= 0 {
			return giveUp(last)
		}
		httpClient.SetTimeout(bootstrapAttemptTimeout(remaining))
		res, err := api.CallAgentVaultProxyBootstrap(httpClient, req)
		if err == nil {
			return res, nil
		}
		last = err

		wait := backoff
		switch {
		case isProxyTypeMismatch(err):
			return api.AgentVaultProxyBootstrapResponse{}, tokenTypeMismatch(gateway)
		case isTokenRejected(err):
			untilFatal := time.Until(unauthorizedDeadline)
			if untilFatal <= 0 {
				log.Warn().Err(err).Msgf("agent-vault: failed to load this %s's settings from Infisical", runningAs(gateway))
				return api.AgentVaultProxyBootstrapResponse{}, errProxyTokenRejected
			}
			rejected = true
			wait = min(wait, untilFatal)
		case !isBootstrapRetryable(err):
			return api.AgentVaultProxyBootstrapResponse{}, err
		}

		if time.Until(deadline) < wait {
			return giveUp(err)
		}
		log.Warn().Err(err).Dur("retryIn", wait).Msgf("agent-vault: failed to load this %s's settings from Infisical, retrying", runningAs(gateway))
		bootstrapSleep(wait)
		backoff = min(backoff*2, bootstrapMaxBackoff)
	}
}

func loadFromProxyToken(proxyToken string, own *OwnCa, gateway bool) (persistedState, *caManager, error) {
	res, err := bootstrap(proxyToken, own, gateway)
	if err != nil {
		return persistedState{}, nil, err
	}
	if err := checkTokenType(res.Type, gateway); err != nil {
		return persistedState{}, nil, err
	}

	config, ok := usableConfig(proxyConfigFrom(res.Config), gateway)
	switch {
	case gateway && !ok:
		problem, hint := mcpSettingsProblem(config)
		if hint == "" {
			return persistedState{}, nil, errors.New(problem)
		}
		return persistedState{}, nil, fmt.Errorf("%s. %s, and that --domain points at that Infisical", problem, hint)
	case !ok:
		return persistedState{}, nil, fmt.Errorf(
			"Infisical's answer carried no usable proxy settings (trafficPolicy %q, pollInterval %d). Check that --domain points at Infisical and not at something answering in its place",
			config.TrafficPolicy, config.PollInterval)
	}

	var ca *caManager
	switch {
	case gateway:
	case own != nil:
		ca = newCaManager(own.key, own.cert)
	default:
		if res.RootCa == nil {
			return persistedState{}, nil, errors.New("Infisical returned no certificate authority for this proxy; not serving")
		}
		key, cert, err := parseCaPair([]byte(res.RootCa.Certificate), []byte(res.RootCa.PrivateKey))
		if err != nil {
			return persistedState{}, nil, fmt.Errorf("the certificate authority Infisical returned can't be used: %w", err)
		}
		ca = newCaManager(key, cert)
	}

	return persistedState{
		ProxyID:     res.ProxyID,
		ProxyName:   res.Name,
		AccessToken: proxyToken,
		Config:      config,
	}, ca, nil
}

// Infisical refuses a token used for the wrong kind of session anyway; stopping here says which command to run.
func checkTokenType(kind string, gateway bool) error {
	switch kind {
	case "", api.AgentVaultProxyTypeProxy:
		if gateway {
			return errTokenIsProxy
		}
	case api.AgentVaultProxyTypeMCPGateway:
		if !gateway {
			return errTokenIsMCPGateway
		}
	default:
		return fmt.Errorf("Infisical says this token belongs to a %q, which this CLI doesn't know. Update the Infisical CLI", kind)
	}
	return nil
}

// A settings change the heartbeat brings is saved through this, so a restart while Infisical is down keeps it.
type stateSaver interface {
	saveState(persistedState) error
}

// A nil saver applies settings changes in memory only.
func serve(opts Options, s startup) error {
	state, ca, st := s.state, s.ca, s.saver
	opts.ProxyID = state.ProxyID
	opts.ProxyName = state.ProxyName
	accessToken := state.AccessToken
	opts.ProxyToken = func() string { return accessToken }

	config := state.Config
	if config.PollInterval <= 0 {
		config.PollInterval = 60
	}

	ps := &proxyServer{
		opts:      opts,
		ca:        ca,
		transport: newUpstreamTransport(),
		config:    config,
		persisted: state,
		legacy:    s.legacy,
	}
	if opts.Socks5 != nil {
		ps.socks5AllowPrivate = opts.Socks5.AllowPrivateDestinations
		if !ps.socks5AllowPrivate {
			guarded, err := newGuardedUpstreamTransport()
			if err != nil {
				return err
			}
			ps.guardedTransport = guarded
		}
	}
	resolver, err := newInfisicalResolver(opts.ProxyToken)
	if err != nil {
		return err
	}
	ps.cache = newSessionCache(resolver, ps.pollInterval)

	shipper, err := newSessionLogShipper(opts.ProxyToken)
	if err != nil {
		return err
	}
	ps.sessionLogs = newSessionLogRecorder(state.ProxyID, shipper)
	ps.usage = newUsageReporter(sendUsageReports(opts.ProxyToken), sendFinalUsageReports(opts.ProxyToken))

	if opts.isMCPGateway() {
		mcpResolver, err := newMCPResolver(opts.ProxyToken)
		if err != nil {
			return err
		}
		ps.mcpCache = newSessionCache(mcpResolver, ps.pollInterval)
		for _, c := range []*sessionCache{ps.cache, ps.mcpCache} {
			c.runningAs = runningAs(true)
		}
		ps.sessionLogs.runningAs = runningAs(true)
		ps.mcp = newMCPEndpoint(ps)
		return serveMCPGateway(opts, s, ps)
	}

	// Port 0 is not "unset": it is the ordinary ask for any free port, so it is never substituted.
	listenAddr := net.JoinHostPort(opts.ListenHost, strconv.Itoa(opts.Port))
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", listenAddr, err)
	}

	// Opened before anything starts, so a SOCKS5 port that can't be used stops the start instead of leaving a
	// proxy that only half works. It binds every interface: it is the door meant to face the network.
	var socks *socks5Server
	var socksListener net.Listener
	if opts.Socks5 != nil {
		tlsConfig := socks5TLSConfig(ca, opts.Socks5)
		if opts.Socks5.Cert == nil {
			if _, err := ca.mintLeaf(opts.Socks5.TLSName); err != nil {
				_ = listener.Close()
				return fmt.Errorf("failed to make a certificate for %s: %w", opts.Socks5.TLSName, err)
			}
		}
		raw, err := net.Listen("tcp", fmt.Sprintf(":%d", opts.Socks5.Port))
		if err != nil {
			_ = listener.Close()
			return fmt.Errorf("failed to listen for SOCKS5 on port %d: %w", opts.Socks5.Port, err)
		}
		socksListener = newLimitListener(raw, maxConcurrentConns, func() {
			log.Warn().
				Int("limit", maxConcurrentConns).
				Str("door", "socks5").
				Msg("agent-vault: SOCKS5 connection limit reached, new connections are waiting for a slot")
		})
		socks = newSocks5Server(ps, tlsConfig)
	}
	closeSocks := func() {
		if socksListener != nil {
			_ = socksListener.Close()
		}
	}

	front := &http.Server{
		Handler:           http.HandlerFunc(ps.dispatch),
		ReadHeaderTimeout: frontReadHeaderTimeout,
		IdleTimeout:       frontIdleTimeout,
		MaxHeaderBytes:    maxRequestHeaderBytes,
		// Never HTTP/2 on the TLS door: a database tunnel is a hijacked HTTP/1.1 CONNECT.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		// net/http prints every failed TLS handshake on the door, which scanners and dropped clients cause all the
		// time, as plain text on stderr.
		ErrorLog: stdlog.New(debugLogWriter{}, "", 0),
	}

	// A database or SSH connection keeps its slot for as long as it stays open, like an HTTPS tunnel.
	limited := newDoorListener(newLimitListener(listener, maxConcurrentConns, func() {
		log.Warn().
			Int("limit", maxConcurrentConns).
			Msg("agent-vault: connection limit reached, new connections are waiting for a slot")
	}), proxyDoorTLSConfig(ca), doorPeekTimeout)

	stop := make(chan struct{})
	fatal := make(chan error, 1)
	go ps.pollLoop(st, stop, fatal)
	go ps.sessionLogs.run(stop)
	go ps.usage.run(stop)

	serveErr := make(chan error, 1)
	go func() { serveErr <- front.Serve(limited) }()

	// Stays nil without SOCKS5, so its select arm never fires.
	var socksErr chan error
	if socks != nil {
		socksErr = make(chan error, 1)
		go func() { socksErr <- socks.serve(socksListener) }()
	}

	// The bound port, not the requested one: they differ whenever port 0 was asked for.
	listening := log.Info().
		Int("port", listener.Addr().(*net.TCPAddr).Port)
	if opts.ListenHost != "" {
		listening = listening.Str("host", opts.ListenHost)
	}
	listening = listening.
		Str("proxyId", state.ProxyID).
		Str("name", state.ProxyName).
		Str("fingerprint", ca.Fingerprint())
	if st != nil {
		listening = listening.Str("dataDir", s.dataDir)
	}
	listening.Msg("agent-vault: proxy listening")

	if socks != nil {
		socksListening := log.Info().
			Str("door", "socks5").
			Int("port", socksListener.Addr().(*net.TCPAddr).Port).
			Bool("allowPrivateDestinations", opts.Socks5.AllowPrivateDestinations)
		if cert := opts.Socks5.Cert; cert != nil {
			socksListening = socksListening.
				Str("certificate", "own").
				Str("certificateFingerprint", cert.Fingerprint()).
				Time("certificateExpiresAt", cert.NotAfter())
		} else {
			socksListening = socksListening.
				Str("certificate", "minted from the proxy's certificate authority").
				Str("tlsName", opts.Socks5.TLSName)
		}
		socksListening.Msg("agent-vault: SOCKS5 listening")
		if cert := opts.Socks5.Cert; cert != nil {
			go cert.watch(stop)
		}
		if opts.Socks5.AllowPrivateDestinations {
			log.Warn().Str("door", "socks5").
				Msg("agent-vault: SOCKS5 traffic may reach private and internal addresses")
		}
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)

	shutdown := func() {
		close(stop)
		closeSocks()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = front.Shutdown(ctx)
		ps.cache.closeNative(nativeShutdownWait)
		ps.closeReporting(ps.closeSessionLogs)
		ps.cache.close()
	}

	select {
	case err := <-serveErr:
		shutdown()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-socksErr:
		// serve returns nil only for a closed listener, and nothing closes it before this select ends.
		if err == nil {
			err = net.ErrClosed
		}
		shutdown()
		return fmt.Errorf("the SOCKS5 listener stopped: %w", err)
	case <-signals:
		log.Info().Msg("agent-vault: shutting down")
		shutdown()
		return nil
	case err := <-fatal:
		shutdown()
		return err
	}
}

// An MCP gateway opens only the MCP listener: no certificate authority, forward proxy, SOCKS5, or database and SSH
// doors.
func serveMCPGateway(opts Options, s startup, ps *proxyServer) error {
	listener, err := listenMCP(opts.MCP)
	if err != nil {
		return err
	}
	server := newMCPServer(ps.mcp)

	stop := make(chan struct{})
	fatal := make(chan error, 1)
	go ps.pollLoop(s.saver, stop, fatal)
	go ps.sessionLogs.run(stop)
	go ps.usage.run(stop)
	go ps.mcp.evictLoop(stop)

	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()

	logMCPListening(opts.MCP, listener, s, stop)

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)

	shutdown := func() {
		close(stop)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ps.mcp.close()
		_ = server.Shutdown(ctx)
		// A database query's handler can outlive its call, so its last rows reach the session log only if shutdown
		// waits for it, as the proxy's does.
		ps.mcpCache.closeNative(nativeShutdownWait)
		ps.closeReporting(ps.closeSessionLogs)
		ps.cache.close()
		ps.mcpCache.close()
	}

	select {
	case err := <-serveErr:
		shutdown()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("the MCP gateway's listener stopped: %w", err)
	case <-signals:
		log.Info().Msg("agent-vault: shutting down")
		shutdown()
		return nil
	case err := <-fatal:
		shutdown()
		return err
	}
}

func logMCPListening(opts *MCPEndpointOptions, listener net.Listener, s startup, stop <-chan struct{}) {
	event := log.Info().Int("port", listener.Addr().(*net.TCPAddr).Port)
	if opts.ListenHost != "" {
		event = event.Str("host", opts.ListenHost)
	}
	event = event.
		Str("mcpGatewayId", s.state.ProxyID).
		Str("name", s.state.ProxyName).
		Str("publicUrl", s.state.Config.MCP.PublicURL)
	if s.saver != nil {
		event = event.Str("dataDir", s.dataDir)
	}
	if opts.Cert != nil {
		event = event.Str("certificate", "own").
			Str("certificateFingerprint", opts.Cert.Fingerprint()).
			Time("certificateExpiresAt", opts.Cert.NotAfter())
		go opts.Cert.watch(stop)
	}
	event.Msg("agent-vault: MCP gateway listening")
	if opts.Cert == nil && !isLoopbackHost(opts.ListenHost) {
		log.Info().
			Msg("agent-vault: the MCP gateway serves plain HTTP, so apps reach it through the TLS in front of it")
	}
}

// Its own budget: in-flight requests can spend all of the shutdown's, and this is the last minute of session logs.
func (ps *proxyServer) closeSessionLogs() {
	ps.flushLateNativeLogs()
	ctx, cancel := context.WithTimeout(context.Background(), sessionLogCloseTimeout)
	defer cancel()
	ps.sessionLogs.close(ctx)
}

// Session logs go first: they are the customer's record of what the agents did, and the usage report is small and
// has its own short budget, so it never eats theirs.
func (ps *proxyServer) closeReporting(closeSessionLogs func()) {
	closeSessionLogs()
	ps.usage.close()
}

// How long shutdown waits for open database and SSH connections to finish, so their last rows reach the session log.
const nativeShutdownWait = 2 * time.Second

// A 401 on the heartbeat is never transient. A timeout, a 5xx or a 429 rides out the grace window; a
// rejected token does not.
const heartbeatRejectionsBeforeExit = 2

var errProxyTokenRejected = errors.New(
	"Infisical doesn't accept this proxy token. Check that it's the latest token for this Infisical, or generate a new one in Infisical")

var errSavedStateTokenRejected = errors.New(
	"Infisical no longer accepts this proxy's saved access token: its access was revoked or the proxy was deleted. Start the proxy with a proxy token from the Proxies page")

func isTokenRejected(err error) bool {
	var apiErr *api.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized
}

func (ps *proxyServer) pollLoop(st stateSaver, stop <-chan struct{}, fatal chan<- error) {
	rejections := 0
	onTick := func() bool {
		if ps.tick(st) {
			rejections++
		} else {
			rejections = 0
		}
		if rejections >= heartbeatRejectionsBeforeExit {
			if ps.legacy {
				fatal <- errSavedStateTokenRejected
			} else {
				if cache, ok := st.(*tokenCache); ok {
					cache.remove()
				}
				fatal <- errProxyTokenRejected
			}
			return false
		}
		return true
	}

	if !onTick() {
		return
	}

	for {
		// Re-read the interval each tick rather than using a fixed ticker, so lowering it takes effect from the next tick.
		timer := time.NewTimer(ps.pollInterval())
		select {
		case <-stop:
			timer.Stop()
			return
		case <-timer.C:
			if !onTick() {
				return
			}
		}
	}
}

func (ps *proxyServer) tick(st stateSaver) (tokenRejected bool) {
	httpClient, err := util.GetRestyClientWithCustomHeaders()
	if err == nil {
		httpClient.SetAuthToken(ps.opts.ProxyToken()).SetTimeout(controlPlaneTimeout)
		res, hbErr := api.CallAgentVaultHeartbeat(httpClient)
		if hbErr != nil {
			tokenRejected = isTokenRejected(hbErr)
			log.Warn().Err(hbErr).Msg("agent-vault: heartbeat failed")
		} else {
			next, ok := usableConfig(proxyConfigFrom(res.Config), ps.opts.isMCPGateway())
			if ok {
				ps.lastMCPSettingsProblem = ""
			}
			switch {
			case !ok && ps.opts.isMCPGateway():
				// Infisical sends the same settings on every heartbeat until someone fixes them.
				if problem, hint := mcpSettingsProblem(next); problem != ps.lastMCPSettingsProblem {
					ps.lastMCPSettingsProblem = problem
					message := "agent-vault: " + problem + ", so the MCP gateway keeps its current ones."
					if hint != "" {
						message += " " + hint
					}
					log.Warn().Msg(message)
				}
			case !ok:
				log.Warn().
					Str("trafficPolicy", next.TrafficPolicy).
					Int("pollInterval", next.PollInterval).
					Msg("agent-vault: heartbeat returned no usable settings, keeping the current ones")
			case ps.setConfig(next):
				changed := log.Info().Int("pollInterval", next.PollInterval)
				if ps.opts.isMCPGateway() {
					changed = changed.Str("publicUrl", next.MCP.PublicURL)
				} else {
					changed = changed.Str("trafficPolicy", next.TrafficPolicy).Str("allowedHosts", next.AllowedHosts)
				}
				changed.Msg("agent-vault: settings changed")

				// Persisted so a restart during an Infisical outage keeps the operator's policy rather than coming back up allowing.
				ps.persisted.Config = next
				if st != nil {
					if saveErr := st.saveState(ps.persisted); saveErr != nil {
						log.Warn().Err(saveErr).Msg("agent-vault: failed to persist the new settings")
					}
				}
			}
		}
	}

	ps.cache.refreshInBackground()
	if ps.mcpCache != nil {
		ps.mcpCache.refreshInBackground()
	}
	return tokenRejected
}

// Only failed TLS handshakes go to debug. Anything else net/http reports, a recovered handler panic included, stays
// an error.
type debugLogWriter struct{}

func (debugLogWriter) Write(p []byte) (int, error) {
	line := strings.TrimRight(string(p), "\n")
	if strings.HasPrefix(line, "http: TLS handshake error") {
		log.Debug().Msg("agent-vault: " + line)
	} else {
		log.Error().Msg("agent-vault: " + line)
	}
	return len(p), nil
}
