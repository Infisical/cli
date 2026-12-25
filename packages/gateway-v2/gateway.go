package gatewayv2

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	infisicalconfig "github.com/Infisical/infisical-merge/packages/config"
	"github.com/Infisical/infisical-merge/packages/iac"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/Infisical/infisical-merge/packages/gateway-v2/diagnostics"
	"github.com/Infisical/infisical-merge/packages/pam"
	"github.com/Infisical/infisical-merge/packages/pam/handlers/mongodb"
	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker"
	"github.com/Infisical/infisical-merge/packages/systemd"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/go-resty/resty/v2"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sync/semaphore"
)

// ForwardMode represents the type of forwarding
type ForwardMode string

const (
	ForwardModeHTTP            ForwardMode = "HTTP"
	ForwardModeTCP             ForwardMode = "TCP"
	ForwardModePAM             ForwardMode = "PAM"
	ForwardModePAMRDPBrowser   ForwardMode = "PAM_RDP_BROWSER"
	ForwardModePAMWebAccess    ForwardMode = "PAM_WEB_ACCESS"
	ForwardModePAMCancellation ForwardMode = "PAM_CANCELLATION"
	ForwardModePAMCapabilities ForwardMode = "PAM_CAPABILITIES"
	ForwardModePing            ForwardMode = "PING"
	ForwardModeHealth          ForwardMode = "HEALTH"
	ForwardModePkcs11          ForwardMode = "PKCS11"
	ForwardModeADCS            ForwardMode = "ADCS"
	ForwardModeDiscovery       ForwardMode = "DISCOVERY"
	ForwardModeConnectionTest  ForwardMode = "CONNECTION_TEST"
	ForwardModeWinRM           ForwardMode = "WINRM"
	ForwardModeSQL             ForwardMode = "SQL"
)

type ActorType string

const (
	ActorTypePlatform ActorType = "platform"
	ActorTypeUser     ActorType = "user"
)

const heartbeatInterval = diagnostics.HeartbeatInterval

var errRelayConnectionClosed = errors.New("the relay closed the connection")

// Kept off the heartbeat because that handler probes back through the relay and writes to the
// platform's database, which is far too costly at this cadence.
const metricsReportInterval = 10 * time.Second

// Below the interval, so a stalled endpoint cannot hold the loop past the next tick or block shutdown.
const metricsReportTimeout = 5 * time.Second

const metricsReportFailuresBeforeBackoff = 5
const metricsReportBackoff = 5 * time.Minute

const GATEWAY_ROUTING_INFO_OID = "1.3.6.1.4.1.12345.100.1"
const GATEWAY_ACTOR_OID = "1.3.6.1.4.1.12345.100.2"
const PAM_INFO_OID = "1.3.6.1.4.1.12345.100.3"

// ForwardConfig contains the configuration for forwarding
type ForwardConfig struct {
	Mode          ForwardMode
	CACertificate []byte // Decoded CA certificate for HTTPS verification
	VerifyTLS     bool   // Whether to verify TLS certificates
	TargetHost    string
	TargetPort    int
	TargetPorts   []int
	ActorType     ActorType
	PAMConfig     pam.GatewayPAMConfig
}

// RoutingInfo represents the routing information embedded in client certificates
type RoutingInfo struct {
	TargetHost string `json:"targetHost"`
	TargetPort int    `json:"targetPort"`
	// Absent from a certificate minted by an older platform, which means TargetPort is the only one.
	TargetPorts []int `json:"targetPorts,omitempty"`
}

type PAMInfo struct {
	SessionId    string `json:"sessionId"`
	ResourceType string `json:"resourceType"`
}

type ActorDetails struct {
	Type string `json:"type"`
}

type GatewayConfig struct {
	Name             string
	RelayName        string
	IdentityToken    string
	SSHPort          int
	ReconnectDelay   time.Duration
	UseV3Connect     bool // Use V3 /connect endpoint instead of V2 /gateways for cert refresh
	Pkcs11ModulePath string
	ListenAddress    string
	BindAddress      string
	IacWorker        *IacWorkerConfig
	// RelaySelector, when non-nil, is called to re-select a relay during failover.
	// nil means relay was explicitly selected and failover is disabled.
	RelaySelector func(httpClient *resty.Client) (string, error)
}

type IacWorkerConfig struct {
	Runtime iac.Runtime
	// RunAPIURL is the address runs use to reach Infisical. Empty means the gateway's own.
	RunAPIURL    string
	DefaultImage string
	Concurrency  int
}

type pamSessionEntry struct {
	cancel       context.CancelFunc
	conn         *tls.Conn
	done         chan struct{} // closed when HandlePAMProxy has fully returned for this entry
	lastActivity atomic.Int64
}

type Gateway struct {
	GatewayID string

	httpClient *resty.Client
	config     *GatewayConfig
	sshClient  *ssh.Client
	relayName  string // active relay name, protected by mu

	// Replaced wholesale by cert renewal while other goroutines read it, so reads go through certs().
	certificates atomic.Pointer[api.RegisterGatewayResponse]

	// PAM credentials manager
	pamCredentialsManager *session.CredentialsManager

	// PAM session uploader
	pamSessionUploader *session.SessionUploader

	// Runs browser sessions to PAM resources in a sandboxed process
	pamWebAccessWorker *worker.Supervisor

	// mTLS server components
	tlsConfig atomic.Pointer[tls.Config]

	// Connection management
	mu               sync.RWMutex
	isConnected      bool
	ctx              context.Context
	cancel           context.CancelFunc
	heartbeatStarted bool
	heartbeatMu      sync.Mutex
	notifyOnce       sync.Once
	relayDownOnce    sync.Once
	// Set when the direct listener is actually bound, so log routing cannot claim a listener
	// the server never granted.
	directListening atomic.Bool

	// PAM session registry for active proxy connections (multiple connections per session)
	pamSessions   map[string][]*pamSessionEntry
	pamSessionsMu sync.Mutex

	// MongoDB proxy registry: one topology per session, shared across connections
	mongoProxies     map[string]*mongoProxyEntry
	mongoProxiesMu   sync.Mutex
	pkcs11Module     Pkcs11Module
	pkcs11BodyBudget *semaphore.Weighted

	diagnostics *diagnostics.Tracker

	activeChannels       atomic.Int64
	directActiveChannels atomic.Int64
	// Bumped per relay connection, so a handler cannot release a count it did not acquire.
	channelGeneration atomic.Int64
}

// mongoProxyEntry holds a session-level MongoDB proxy with a ready signal.
// The first connection creates the proxy; concurrent connections wait on the channel.
type mongoProxyEntry struct {
	proxy *mongodb.MongoDBProxy
	err   error
	ready chan struct{} // closed when proxy creation completes (success or failure)
	// Guarded by mongoProxiesMu
	refs       int
	closeTimer *time.Timer
}

// NewGateway creates a new gateway instance
func NewGateway(config *GatewayConfig) (*Gateway, error) {
	httpClient, err := util.GetRestyClientWithCustomHeaders()
	if err != nil {
		return nil, fmt.Errorf("unable to get client with custom headers [err=%v]", err)
	}

	httpClient.SetAuthToken(config.IdentityToken)

	ctx, cancel := context.WithCancel(context.Background())

	// Set default SSH port if not specified
	if config.SSHPort == 0 {
		config.SSHPort = 2222
	}

	pamCredentialsManager := session.NewCredentialsManager(httpClient)

	pkcs11Module, err := setupPkcs11ModuleForConfig(config.Pkcs11ModulePath)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to load PKCS#11 module: %w", err)
	}

	return &Gateway{
		diagnostics:           diagnostics.NewTracker(),
		httpClient:            httpClient,
		config:                config,
		relayName:             config.RelayName,
		ctx:                   ctx,
		cancel:                cancel,
		pamCredentialsManager: pamCredentialsManager,
		pamSessionUploader:    session.NewSessionUploader(httpClient, pamCredentialsManager),
		pamWebAccessWorker:    worker.NewSupervisor(worker.Options{}),
		pamSessions:           make(map[string][]*pamSessionEntry),
		mongoProxies:          make(map[string]*mongoProxyEntry),
		pkcs11Module:          pkcs11Module,
		pkcs11BodyBudget:      newPkcs11BodyBudget(),
	}, nil
}

// RegisterPAMSession registers an active PAM proxy connection for cancellation support
// Returns a function that handlers should call when data flows through the connection
func (g *Gateway) RegisterPAMSession(sessionID string, cancel context.CancelFunc, conn *tls.Conn) func() {
	entry := &pamSessionEntry{cancel: cancel, conn: conn, done: make(chan struct{})}
	entry.lastActivity.Store(time.Now().Unix())

	g.pamSessionsMu.Lock()
	defer g.pamSessionsMu.Unlock()
	g.pamSessions[sessionID] = append(g.pamSessions[sessionID], entry)

	return func() {
		entry.lastActivity.Store(time.Now().Unix())
	}
}

// DeregisterPAMSession removes a specific connection from the session registry.
// Returns true if this was the last connection for the session.
// The MongoDB proxy (if any) is NOT closed here; it closes mongoProxyIdleGrace after
// its last connection releases it, on session cancellation, or on gateway shutdown.
func (g *Gateway) DeregisterPAMSession(sessionID string, conn *tls.Conn) bool {
	g.pamSessionsMu.Lock()
	entries, exists := g.pamSessions[sessionID]
	if !exists {
		g.pamSessionsMu.Unlock()
		return false
	}
	var removed *pamSessionEntry
	for i, e := range entries {
		if e.conn == conn {
			removed = e
			g.pamSessions[sessionID] = append(entries[:i], entries[i+1:]...)
			break
		}
	}
	isLast := len(g.pamSessions[sessionID]) == 0
	if isLast {
		delete(g.pamSessions, sessionID)
	}
	g.pamSessionsMu.Unlock()
	if removed != nil {
		close(removed.done)
	}
	return isLast
}

// Cancels prior entries and waits for them to clean up. RDP needs serial
// bridges so drain writes don't interleave into the recording file.
func (g *Gateway) evictExistingPAMSessions(sessionID string, timeout time.Duration) {
	g.pamSessionsMu.Lock()
	prior := g.pamSessions[sessionID]
	g.pamSessionsMu.Unlock()
	if len(prior) == 0 {
		return
	}
	log.Info().Str("sessionId", sessionID).Int("priorCount", len(prior)).
		Msg("Evicting existing PAM connections before starting new RDP bridge")
	for _, e := range prior {
		_ = e.conn.Close()
		e.cancel()
	}
	deadline := time.After(timeout)
	for _, e := range prior {
		select {
		case <-e.done:
		case <-deadline:
			log.Warn().Str("sessionId", sessionID).
				Msg("Timed out waiting for prior PAM connection to clean up; proceeding anyway")
			return
		}
	}
}

// CancelPAMSession kills all active connections for a PAM session
func (g *Gateway) CancelPAMSession(sessionID string) bool {
	g.pamSessionsMu.Lock()
	entries, ok := g.pamSessions[sessionID]
	if ok {
		delete(g.pamSessions, sessionID)
	}
	g.pamSessionsMu.Unlock()
	for _, e := range entries {
		e.conn.Close()
		e.cancel()
		close(e.done)
	}
	g.closeMongoProxy(sessionID)
	return ok
}

// mongoProxyIdleGrace is how long a session's topology stays open after its last client
// connection ends, so a client that reconnects (e.g. mongosh retries) finds it warm.
const mongoProxyIdleGrace = 30 * time.Second

// GetOrCreateMongoProxy returns a session-level MongoDB proxy, creating it on first call.
// The topology is shared across all client connections in the same PAM session.
// Concurrent callers for the same session wait for the first creation to complete.
// The caller must call release when its connection ends.
func (g *Gateway) GetOrCreateMongoProxy(ctx context.Context, sessionID string, config mongodb.MongoDBProxyConfig) (*mongodb.MongoDBProxy, func(), error) {
	g.mongoProxiesMu.Lock()
	entry, ok := g.mongoProxies[sessionID]
	if ok {
		entry.refs++
		if entry.closeTimer != nil {
			entry.closeTimer.Stop()
			entry.closeTimer = nil
		}
		g.mongoProxiesMu.Unlock()
		// Wait for the creating goroutine to finish
		<-entry.ready
		if entry.err != nil {
			return nil, nil, entry.err
		}
		return entry.proxy, g.mongoProxyReleaser(sessionID, entry), nil
	}

	// First caller: create entry with pending signal, release lock, then create topology
	entry = &mongoProxyEntry{ready: make(chan struct{}), refs: 1}
	g.mongoProxies[sessionID] = entry
	g.mongoProxiesMu.Unlock()

	// Topology creation is slow (SRV, TLS, auth) — runs outside the lock.
	// Other goroutines for this session will wait on entry.ready.
	proxy, err := mongodb.NewMongoDBProxy(ctx, config)
	entry.proxy = proxy
	entry.err = err
	close(entry.ready) // Signal all waiters

	if err != nil {
		// Creation failed — remove from registry so next attempt retries
		g.mongoProxiesMu.Lock()
		if g.mongoProxies[sessionID] == entry {
			delete(g.mongoProxies, sessionID)
		}
		g.mongoProxiesMu.Unlock()
		return nil, nil, err
	}

	return proxy, g.mongoProxyReleaser(sessionID, entry), nil
}

// mongoProxyReleaser returns a func that drops one connection's hold on the entry and,
// when none remain, closes the topology after mongoProxyIdleGrace.
func (g *Gateway) mongoProxyReleaser(sessionID string, entry *mongoProxyEntry) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mongoProxiesMu.Lock()
			defer g.mongoProxiesMu.Unlock()
			entry.refs--
			if entry.refs > 0 || g.mongoProxies[sessionID] != entry {
				return
			}
			var t *time.Timer
			t = time.AfterFunc(mongoProxyIdleGrace, func() {
				g.mongoProxiesMu.Lock()
				// Stop does not wait for a callback that already started, so a reconnect
				// that came and went while this one waited for the lock has armed a newer timer.
				if entry.closeTimer != t || entry.refs > 0 || g.mongoProxies[sessionID] != entry {
					g.mongoProxiesMu.Unlock()
					return
				}
				delete(g.mongoProxies, sessionID)
				g.mongoProxiesMu.Unlock()
				log.Info().Str("sessionId", sessionID).Msg("Closing idle MongoDB topology for PAM session")
				entry.proxy.Close(context.Background()) //nolint:errcheck
			})
			entry.closeTimer = t
		})
	}
}

// closeMongoProxy closes and removes the MongoDB proxy for a session if one exists.
func (g *Gateway) closeMongoProxy(sessionID string) {
	g.mongoProxiesMu.Lock()
	entry, ok := g.mongoProxies[sessionID]
	if ok {
		delete(g.mongoProxies, sessionID)
		if entry.closeTimer != nil {
			entry.closeTimer.Stop()
		}
	}
	g.mongoProxiesMu.Unlock()

	if ok {
		// Wait for creation to finish before closing
		<-entry.ready
		if entry.proxy != nil {
			entry.proxy.Close(context.Background()) //nolint:errcheck
		}
	}
}

const pamIdleTimeout = 30 * time.Minute

// startIdleReaper periodically scans the PAM session registry and cancels
// sessions whose connections have had no data flow for pamIdleTimeout
func (g *Gateway) startIdleReaper(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.reapIdleSessions()
		}
	}
}

func (g *Gateway) reapIdleSessions() {
	cutoff := time.Now().Add(-pamIdleTimeout).Unix()

	g.pamSessionsMu.Lock()
	var stale []string
	for sessionID, entries := range g.pamSessions {
		allIdle := true
		for _, e := range entries {
			if e.lastActivity.Load() > cutoff {
				allIdle = false
				break
			}
		}
		if allIdle {
			stale = append(stale, sessionID)
		}
	}
	g.pamSessionsMu.Unlock()

	for _, sessionID := range stale {
		log.Info().Str("sessionId", sessionID).Dur("idleTimeout", pamIdleTimeout).Msg("Reaping idle PAM session")
		g.CancelPAMSession(sessionID)
		if err := g.pamSessionUploader.CleanupPAMSession(sessionID, "idle_timeout"); err != nil {
			log.Error().Err(err).Str("sessionId", sessionID).Msg("Failed to cleanup reaped PAM session")
		}
	}
}

func (g *Gateway) sendMetricsReport(ctx context.Context, count int64) error {
	reqCtx, cancel := context.WithTimeout(ctx, metricsReportTimeout)
	defer cancel()
	return api.CallGatewayMetricsReportV2(reqCtx, g.httpClient, api.GatewayMetricsReportRequest{ActiveChannels: count})
}

// A gateway that stops reporting takes its whole pool off load-aware selection.
func (g *Gateway) startMetricsReport(ctx context.Context) {
	go func() {
		// Report immediately: until one lands the pool has nothing to compare and selects at random.
		delay := time.Duration(0)
		failures := 0

		var last int64 = -1
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			delay = metricsReportInterval

			count := g.activeChannels.Load() + g.directActiveChannels.Load()
			// Republish unchanged, so a quiet gateway is distinguishable from a silent one.
			if err := g.sendMetricsReport(ctx, count); err != nil {
				failures++
				if failures == metricsReportFailuresBeforeBackoff {
					log.Warn().Err(err).Msgf("Metrics report failing; backing off to %s. Pools containing this gateway will select at random until it succeeds", metricsReportBackoff)
				}
				if failures >= metricsReportFailuresBeforeBackoff {
					delay = metricsReportBackoff
				}
				continue
			}

			if failures >= metricsReportFailuresBeforeBackoff {
				log.Info().Msg("Metrics report recovered")
			}
			failures = 0
			if count != last {
				log.Debug().Msgf("Reported %d active channels", count)
				last = count
			}
		}
	}()
}

func (g *Gateway) sendHeartbeat(ctx context.Context, errCh chan error) error {
	capabilities := map[string]any{
		// Absence is how the platform spots a gateway too old to honour the setting.
		CapabilitySessionLogMaskingBuiltInDetection: true,
	}
	if g.pkcs11Module != nil {
		capabilities[CapabilityPkcs11] = true
		capabilities[CapabilityPkcs11MlDsa] = g.pkcs11Module.SupportsMlDsa()
		capabilities[CapabilityPkcs11MlDsaContext] = g.pkcs11Module.SupportsMlDsa()
	}
	if g.config.IacWorker != nil {
		// Reported only while the runtime answers, so the platform never offers a gateway that cannot start a run.
		readyCtx, cancelReady := context.WithTimeout(ctx, 10*time.Second)
		if err := g.config.IacWorker.Runtime.Ready(readyCtx); err != nil {
			log.Warn().Err(err).Msg("IaC runs are enabled but the runtime is not ready")
		} else {
			capabilities[iac.CapabilityIacRuns] = true
		}
		cancelReady()
	}
	capabilities[CapabilitySupportedAccountTypes] = pam.GetSupportedResourceTypes()
	capabilities[CapabilityClickhouseNativeProtocol] = true
	capabilities[CapabilityAzureBlobRecording] = true
	capabilities[CapabilityOutputMasking] = true
	capabilities[CapabilityColumnMasking] = true
	capabilities[CapabilityMaxRowsReturned] = true
	// Only while the sandboxed worker starts and passes its checks; otherwise the platform runs them itself
	if g.pamWebAccessWorker != nil && g.pamWebAccessWorker.Available() {
		capabilities[CapabilityPamWebAccess] = true
	}
	capabilities[CapabilityCertificateScan] = true
	capabilities[CapabilityWindowsCertificateScan] = true
	capabilities[CapabilityAdcsKerberos] = true
	// Says this version serves the RPC, not that the gateway runs in a cluster.
	capabilities[CapabilityKubernetesCertificateScan] = true
	req := api.GatewayHeartbeatRequest{Capabilities: capabilities}
	if err := api.CallGatewayHeartBeatV2(g.httpClient, req); err != nil {
		g.recordAPIResult(err)
		var apiErr *api.APIError
		if errors.As(err, &apiErr) {
			g.diagnostics.RecordHeartbeat(apiErr.StatusCode, apiErr.ErrorMessage)
		} else {
			g.diagnostics.RecordHeartbeat(0, err.Error())
		}
		log.Warn().Msgf("Heartbeat failed: %v", err)
		select {
		case errCh <- err:
		default:
			log.Warn().Msg("Error channel full, skipping heartbeat error report")
		}
		return err
	}
	g.diagnostics.RecordConnected(diagnostics.TransportAPI)
	g.diagnostics.RecordHeartbeat(http.StatusOK, "")
	log.Info().Msg("Gateway is reachable by Infisical")
	return nil
}

func (g *Gateway) registerHeartBeat(ctx context.Context, errCh chan error) {
	sendHeartbeat := func() error { return g.sendHeartbeat(ctx, errCh) }

	go func() {
		defer func() {
			log.Debug().Msg("Heartbeat goroutine exiting")
		}()

		// Phase 1: Keep trying every 10 seconds until first success
		func() {
			retryTicker := time.NewTicker(10 * time.Second)
			defer retryTicker.Stop()

			for {
				if err := sendHeartbeat(); err == nil {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-retryTicker.C:
				}
			}
		}()

		// Phase 2: Regular heartbeat
		regularTicker := time.NewTicker(heartbeatInterval)
		defer regularTicker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-regularTicker.C:
				sendHeartbeat()
			}
		}
	}()
}

func (g *Gateway) Start(ctx context.Context) error {
	log.Info().Msgf("Starting gateway")

	errCh := make(chan error, 1)
	listenerFatal := make(chan error, 1)
	if err := g.registerGateway(); err != nil {
		if g.config.RelaySelector == nil {
			return fmt.Errorf("failed to register gateway: %v", err)
		}
		g.tryRelayFailover()
		if g.getRelayName() == "" {
			return fmt.Errorf("failed to register gateway: %v", err)
		}
		if retryErr := g.registerGateway(); retryErr != nil {
			return fmt.Errorf("failed to register gateway: %v", retryErr)
		}
	}

	if g.config.ListenAddress != "" && g.certs().DirectAddress == "" {
		return fmt.Errorf(
			"this Infisical instance did not accept --listen-address, so it does not support direct gateway connections. Upgrade the instance, or start the gateway with --target-relay-name instead")
	}

	if g.certs().DirectAddress != "" {
		if err := g.startDirectListener(ctx, listenerFatal); err != nil {
			return err
		}
		g.startHeartbeatOnce(ctx, errCh)
		g.notifyOnce.Do(func() {
			systemd.SdNotify(false, systemd.SdNotifyReady)
		})
	}

	// Start certificate renewal goroutine
	go g.startCertificateRenewal(ctx)

	// Start session uploader goroutine for PAM
	g.pamSessionUploader.Start()

	go g.startIdleReaper(ctx)

	if worker := g.config.IacWorker; worker != nil {
		log.Info().Msgf("IaC runs enabled with the %s runtime", worker.Runtime.Name())
		go iac.NewWorker(iac.WorkerConfig{
			APIURL:       infisicalconfig.INFISICAL_URL,
			RunAPIURL:    worker.RunAPIURL,
			DefaultImage: worker.DefaultImage,
			Concurrency:  worker.Concurrency,
		}, worker.Runtime, g.httpClient).Run(ctx)
	}

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case err := <-errCh:
				log.Warn().Msgf("Heartbeat error received: %v", err)
			}
		}
	}()

	if g.certs().SSH.ClientCertificate == "" {
		select {
		case <-ctx.Done():
			return nil
		case err := <-listenerFatal:
			return err
		}
	}

	// The relay loop blocks for the life of the connection, so it runs alongside the listener
	// rather than ahead of it, and whichever fails first returns.
	relayLoopErr := make(chan error, 1)
	go func() { relayLoopErr <- g.runRelayLoop(ctx, errCh) }()

	select {
	case <-ctx.Done():
		log.Info().Msgf("Gateway stopped by context cancellation")
		return nil
	case err := <-listenerFatal:
		return err
	case err := <-relayLoopErr:
		return err
	}
}

func (g *Gateway) runRelayLoop(ctx context.Context, errCh chan error) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
			if err := g.connectWithRetry(ctx, errCh); err != nil {
				// Direct listen is already serving traffic, so a dead relay is degraded, not broken.
				if g.hasDirectListener() {
					g.relayDownOnce.Do(func() {
						log.Warn().Msgf("Relay is unreachable (%v). Direct connections are unaffected; retrying the relay quietly.", err)
					})
					log.Debug().Msgf("Relay connection failed: %v, retrying in %v...", err, g.config.ReconnectDelay)
				} else {
					log.Error().Msgf("Connection failed: %v, retrying in %v...", err, g.config.ReconnectDelay)
				}
				g.tryRelayFailover()
				if registerErr := g.registerGateway(); registerErr != nil {
					log.Warn().Msgf("Failed to refresh gateway registration: %v", registerErr)
				}
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(g.config.ReconnectDelay):
					continue
				}
			}
			// If we get here, the connection was closed gracefully
			log.Info().Msgf("Connection closed, reconnecting in 10 seconds...")
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(10 * time.Second):
				continue
			}
		}
	}
}

func (g *Gateway) SetToken(token string) {
	g.httpClient.SetAuthToken(token)
}

func (g *Gateway) Stop() {
	g.cancel()

	g.mu.Lock()
	if g.sshClient != nil {
		g.sshClient.Close()
		g.sshClient = nil
	}
	g.isConnected = false
	g.mu.Unlock()

	// Close all MongoDB proxies
	g.mongoProxiesMu.Lock()
	for id, entry := range g.mongoProxies {
		<-entry.ready
		if entry.proxy != nil {
			entry.proxy.Close(context.Background()) //nolint:errcheck
		}
		delete(g.mongoProxies, id)
	}
	g.mongoProxiesMu.Unlock()

	if g.pamWebAccessWorker != nil {
		g.pamWebAccessWorker.Close()
	}

	// Shutdown PAM session uploader and credentials manager
	if g.pamSessionUploader != nil {
		g.pamSessionUploader.Stop()
	}
	if g.pamCredentialsManager != nil {
		g.pamCredentialsManager.Shutdown()
	}

	if g.pkcs11Module != nil {
		if err := g.pkcs11Module.Finalize(); err != nil {
			log.Warn().Err(err).Msg("PKCS#11 module Finalize returned an error")
		}
		g.pkcs11Module = nil
	}
}

func (g *Gateway) getRelayName() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.relayName
}

func (g *Gateway) setRelayName(name string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.relayName = name
}

func (g *Gateway) tryRelayFailover() {
	if g.config.RelaySelector == nil {
		return
	}
	oldRelay := g.getRelayName()
	newRelay, err := g.config.RelaySelector(g.httpClient)
	if err != nil {
		log.Warn().Err(err).Str("currentRelay", oldRelay).Msg("Relay re-selection failed, will retry current relay")
		return
	}
	if newRelay == oldRelay {
		log.Info().Str("relay", oldRelay).Msg("Re-selection returned same relay")
		return
	}
	log.Info().Str("oldRelay", oldRelay).Str("newRelay", newRelay).Msg("Failing over to new relay")
	g.setRelayName(newRelay)
}

// recordAPIResult counts any HTTP response as the API being reachable: only a failure to get one means it is down.
func (g *Gateway) recordAPIResult(err error) {
	var apiErr *api.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode > 0 {
		g.diagnostics.RecordConnected(diagnostics.TransportAPI)
		return
	}
	g.diagnostics.RecordDisconnected(diagnostics.TransportAPI, err)
}

func (g *Gateway) startHeartbeatOnce(ctx context.Context, errCh chan error) {
	g.heartbeatMu.Lock()
	defer g.heartbeatMu.Unlock()
	if !g.heartbeatStarted {
		g.registerHeartBeat(ctx, errCh)
		g.startMetricsReport(ctx)
		g.heartbeatStarted = true
	}
}

func (g *Gateway) startDirectListener(ctx context.Context, fatal chan<- error) error {
	directAddress := g.certs().DirectAddress
	_, advertisedPort, err := net.SplitHostPort(directAddress)
	if err != nil {
		return fmt.Errorf("invalid direct gateway address %q: %w", directAddress, err)
	}

	bindAddress := g.config.BindAddress
	if bindAddress == "" {
		bindAddress = net.JoinHostPort("", advertisedPort)
	} else if _, bindPort, splitErr := net.SplitHostPort(bindAddress); splitErr == nil && bindPort != advertisedPort {
		// Legitimate behind a load balancer that remaps the port, and a silent outage otherwise.
		log.Warn().Msgf(
			"Listening on port %s but registered with Infisical as port %s. Connections will fail unless something forwards %s to %s.",
			bindPort, advertisedPort, advertisedPort, bindPort)
	}

	listener, err := net.Listen("tcp", bindAddress)
	if err != nil {
		return fmt.Errorf("failed to listen for direct gateway connections on %s: %w", bindAddress, err)
	}

	g.directListening.Store(true)
	log.Info().Str("address", g.certs().DirectAddress).Str("bind", listener.Addr().String()).Msg("Direct gateway listener started")
	pending := make(chan struct{}, maxPendingDirectHandshakes)
	go func() {
		go func() {
			<-ctx.Done()
			_ = listener.Close()
		}()
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				if ctx.Err() == nil {
					log.Error().Err(acceptErr).Msg("Direct gateway listener stopped")
					// systemd was already told ready, so supervision has to hear about this.
					select {
					case fatal <- fmt.Errorf("direct gateway listener stopped accepting: %w", acceptErr):
					default:
					}
				}
				return
			}
			// Shed rather than queue: queueing would let a slow peer exhaust descriptors anyway.
			select {
			case pending <- struct{}{}:
			default:
				log.Warn().Str("peer", conn.RemoteAddr().String()).Msg("Too many direct gateway handshakes in flight, rejecting connection")
				_ = conn.Close()
				continue
			}
			g.directActiveChannels.Add(1)
			go func() {
				defer g.directActiveChannels.Add(-1)
				g.handleGatewayConnection(conn, func() { <-pending })
			}()
		}
	}()

	return nil
}

// A relay that is down while direct listen is serving traffic is a degraded state, not a failure,
// so its retry chatter drops to debug rather than repeating at info and error every cycle.
func relayLog(hasDirect bool) *zerolog.Event {
	if hasDirect {
		return log.Debug()
	}
	return log.Info()
}

func (g *Gateway) hasDirectListener() bool {
	return g.directListening.Load()
}

func (g *Gateway) connectWithRetry(ctx context.Context, errCh chan error) error {
	// With auto-failover enabled, try once then let Start() pick a new relay.
	// With an explicit relay, retry 6 times since there's no fallback.
	maxAttempts := 6
	if g.config.RelaySelector != nil {
		maxAttempts = 1
	}

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if attempt == maxAttempts && maxAttempts > 1 {
			relayLog(g.hasDirectListener()).Msg("Re-registering gateway to handle potential relay IP change...")
			if err := g.registerGateway(); err != nil {
				return fmt.Errorf("failed to re-register gateway: %v", err)
			}
		}

		// Create SSH client config
		sshConfig, err := g.createSSHConfig()
		if err != nil {
			return fmt.Errorf("failed to create SSH config: %v", err)
		}

		// Connect to Relay server
		relayHost := g.certs().RelayHost
		if relayHost == "" {
			// Dialing ":port" would reach this machine rather than a relay.
			err := fmt.Errorf("gateway has no relay host to connect to")
			g.diagnostics.RecordDisconnected(diagnostics.TransportRelay, err)
			return err
		}
		relayLog(g.hasDirectListener()).Msgf("Connecting to relay server %s on %s:%d... (attempt %d/%d)", g.getRelayName(), relayHost, g.config.SSHPort, attempt, maxAttempts)
		client, err := ssh.Dial("tcp", fmt.Sprintf("%s:%d", relayHost, g.config.SSHPort), sshConfig)
		if err != nil {
			g.diagnostics.RecordDisconnected(diagnostics.TransportRelay, err)
			relayLog(g.hasDirectListener()).Msgf("SSH connection attempt %d/%d failed: %v", attempt, maxAttempts, err)
			if attempt < maxAttempts {
				retryDelay := time.Duration(attempt) * 2 * time.Second
				relayLog(g.hasDirectListener()).Msgf("Retrying in %v...", retryDelay)
				time.Sleep(retryDelay)
				continue
			}
			return fmt.Errorf("failed to connect to SSH server after %d attempts: %v", maxAttempts, err)
		}

		g.diagnostics.RecordConnected(diagnostics.TransportRelay)
		g.startHeartbeatOnce(ctx, errCh)

		g.notifyOnce.Do(func() {
			systemd.SdNotify(false, systemd.SdNotifyReady)
		})

		log.Info().Msgf("Relay connection established for gateway")
		connErr := g.handleConnection(client)
		if g.diagnostics.IsConnected(diagnostics.TransportRelay) {
			recorded := connErr
			if recorded == nil && g.ctx.Err() == nil {
				recorded = errRelayConnectionClosed
			}
			g.diagnostics.RecordDisconnected(diagnostics.TransportRelay, recorded)
		}
		return connErr
	}

	return fmt.Errorf("unexpected end of retry loop")
}

func (g *Gateway) handleConnection(client *ssh.Client) error {
	g.mu.Lock()
	g.sshClient = client
	g.isConnected = true
	g.mu.Unlock()

	done := make(chan struct{})
	defer func() {
		close(done)
		g.mu.Lock()
		g.sshClient = nil
		g.isConnected = false
		g.mu.Unlock()
		client.Close()
	}()

	// Channels do not outlive their connection, so anything still counted is a handler that hung.
	generation := g.channelGeneration.Add(1)
	g.activeChannels.Store(0)

	// Handle incoming channels from the server
	channels := client.HandleChannelOpen("direct-tcpip")
	if channels == nil {
		return fmt.Errorf("failed to handle channel open")
	}

	// Monitor for context cancellation and close SSH client
	go func() {
		<-g.ctx.Done()
		log.Info().Msg("Context cancelled, closing relay connection...")
		client.Close()
	}()

	// Keepalive on the relay SSH connection. If the relay drops silently,
	// this closes the client so the reconnect loop in connectWithRetry kicks in
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := util.SSHKeepalive(client, 15*time.Second); err != nil {
					select {
					case <-done:
						return
					default:
					}
					g.diagnostics.RecordDisconnected(diagnostics.TransportRelay, fmt.Errorf("relay stopped answering keepalives: %w", err))
					log.Warn().Err(err).Msg("Relay SSH keepalive failed, closing connection")
					client.Close()
					return
				}
			case <-done:
				return
			case <-g.ctx.Done():
				return
			}
		}
	}()

	// Process incoming channels with context cancellation support
	for {
		select {
		case <-g.ctx.Done():
			log.Info().Msg("Context cancelled, stopping channel processing")
			return g.ctx.Err()
		case newChannel, ok := <-channels:
			if !ok {
				log.Info().Msg("SSH channels closed")
				return nil
			}
			// Counted here, not in the handler: its goroutine could load a later generation.
			g.activeChannels.Add(1)
			go g.handleIncomingChannel(newChannel, generation)
		}
	}
}

func (g *Gateway) registerGateway() error {
	var certResp api.RegisterGatewayResponse
	var err error

	relayName := g.getRelayName()
	if g.config.UseV3Connect {
		certResp, err = api.CallConnectGateway(g.httpClient, api.ConnectGatewayRequest{
			RelayName:     relayName,
			DirectAddress: g.config.ListenAddress,
		})
	} else {
		certResp, err = api.CallRegisterGateway(g.httpClient, api.RegisterGatewayRequest{
			RelayName:     relayName,
			DirectAddress: g.config.ListenAddress,
			Name:          g.config.Name,
		})
	}
	if err != nil {
		g.recordAPIResult(err)
		return fmt.Errorf("failed to register gateway: %w", err)
	}
	g.diagnostics.RecordConnected(diagnostics.TransportAPI)

	if util.IsDevelopmentMode() && certResp.RelayHost == "host.docker.internal" {
		certResp.RelayHost = "127.0.0.1"
	}

	g.GatewayID = certResp.GatewayID
	g.certificates.Store(&certResp)
	log.Info().Msgf("Successfully registered gateway and received certificates")

	// Setup mTLS config
	if err := g.setupTLSConfig(); err != nil {
		return fmt.Errorf("failed to setup TLS config: %v", err)
	}

	return nil
}

func (g *Gateway) certs() *api.RegisterGatewayResponse {
	return g.certificates.Load()
}

func (g *Gateway) setupTLSConfig() error {
	certs := g.certs()
	serverCertBlock, _ := pem.Decode([]byte(certs.PKI.ServerCertificate))
	if serverCertBlock == nil {
		return fmt.Errorf("failed to decode server certificate")
	}

	serverKeyBlock, _ := pem.Decode([]byte(certs.PKI.ServerPrivateKey))
	if serverKeyBlock == nil {
		return fmt.Errorf("failed to decode server private key")
	}

	serverKey, err := x509.ParsePKCS8PrivateKey(serverKeyBlock.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse server private key: %v", err)
	}

	clientCAPool := x509.NewCertPool()
	var chainCerts [][]byte
	chainData := []byte(certs.PKI.ClientCertificateChain)
	for {
		block, rest := pem.Decode(chainData)
		if block == nil {
			break
		}
		chainCerts = append(chainCerts, block.Bytes)
		chainData = rest
	}

	for i, certBytes := range chainCerts {
		cert, err := x509.ParseCertificate(certBytes)
		if err != nil {
			log.Info().Msgf("Failed to parse client chain certificate %d: %v", i+1, err)
			continue
		}
		clientCAPool.AddCert(cert)
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{serverCertBlock.Bytes},
				PrivateKey:  serverKey,
			},
		},
		ClientCAs:  clientCAPool,
		ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13,
		NextProtos: nextProtosForGateway(g.pkcs11Module != nil),
	}
	g.tlsConfig.Store(tlsConfig)

	return nil
}

func (g *Gateway) createSSHConfig() (*ssh.ClientConfig, error) {
	certs := g.certs()
	privateKey, err := ssh.ParsePrivateKey([]byte(certs.SSH.ClientPrivateKey))
	if err != nil {
		return nil, fmt.Errorf("failed to parse SSH private key: %v", err)
	}

	// Parse certificate
	cert, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certs.SSH.ClientCertificate))
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %v", err)
	}

	sshCert, ok := cert.(*ssh.Certificate)
	if !ok {
		return nil, fmt.Errorf("parsed key is not an SSH certificate, got type: %T", cert)
	}

	// Create certificate signer
	certSigner, err := ssh.NewCertSigner(sshCert, privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate signer: %v", err)
	}

	// Create SSH client config
	config := &ssh.ClientConfig{
		User: g.GatewayID,
		Auth: []ssh.AuthMethod{
			ssh.PublicKeys(certSigner),
		},
		HostKeyCallback: g.createHostKeyCallback(),
		Timeout:         30 * time.Second,
		Config: ssh.Config{
			KeyExchanges: []string{
				"mlkem768x25519-sha256",
				"curve25519-sha256",
				"ecdh-sha2-nistp256",
				"diffie-hellman-group14-sha256",
			},
			Ciphers: []string{
				"aes128-ctr",
				"aes192-ctr",
				"aes256-ctr",
			},
			MACs: []string{
				"hmac-sha2-256",
				"hmac-sha2-512",
			},
		},
	}

	return config, nil
}

func (g *Gateway) createHostKeyCallback() ssh.HostKeyCallback {
	caKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(g.certs().SSH.ServerCAPublicKey))
	if err != nil {
		return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			return fmt.Errorf("failed to parse CA public key: %v", err)
		}
	}

	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		cert, ok := key.(*ssh.Certificate)
		if !ok {
			return fmt.Errorf("host certificates required, raw host keys not allowed")
		}

		// no host cert check when in dev mode
		if util.IsDevelopmentMode() {
			util.PrintlnStderr("Gateway running in development mode, skipping host certificate validation")
			return nil
		}

		return g.validateHostCertificate(cert, hostname, caKey)
	}
}

func (g *Gateway) validateHostCertificate(cert *ssh.Certificate, hostname string, caKey ssh.PublicKey) error {
	checker := &ssh.CertChecker{
		IsHostAuthority: func(auth ssh.PublicKey, address string) bool {
			return bytes.Equal(auth.Marshal(), caKey.Marshal())
		},
	}

	if err := checker.CheckCert(hostname, cert); err != nil {
		return fmt.Errorf("host certificate check failed: %v", err)
	}

	return nil
}

func (g *Gateway) releaseChannel(generation int64) {
	// A handler outliving its connection would otherwise decrement a count it never contributed to.
	if g.channelGeneration.Load() != generation {
		return
	}
	for {
		current := g.activeChannels.Load()
		if current <= 0 {
			return
		}
		if g.activeChannels.CompareAndSwap(current, current-1) {
			return
		}
	}
}

func (g *Gateway) handleIncomingChannel(newChannel ssh.NewChannel, generation int64) {
	defer g.releaseChannel(generation)

	channel, requests, err := newChannel.Accept()
	if err != nil {
		log.Info().Msgf("Failed to accept channel: %v", err)
		return
	}

	go ssh.DiscardRequests(requests)

	// handleGatewayConnection closes the conn, which closes the channel, so no defer here.
	g.handleGatewayConnection(&virtualConnection{channel: channel}, nil)
}

// onHandshakeSettled fires once the handshake resolves either way. The direct listener releases its
// pre-auth slot there, since holding it for the session would cap sessions at the pre-auth limit.
func (g *Gateway) handleGatewayConnection(conn net.Conn, onHandshakeSettled func()) {
	settled := false
	settle := func() {
		if onHandshakeSettled == nil || settled {
			return
		}
		settled = true
		onHandshakeSettled()
	}
	// Covers every return before the handshake resolves.
	defer settle()

	tlsConfig := g.tlsConfig.Load()
	if tlsConfig == nil {
		log.Info().Msgf("TLS config not initialized, cannot create mTLS server")
		_ = conn.Close()
		return
	}
	defer conn.Close()
	tlsConn := tls.Server(conn, tlsConfig)

	// Perform TLS handshake
	log.Info().Msg("Received incoming connection, starting TLS handshake")
	// A peer that never completes the handshake would otherwise hold this goroutine forever.
	_ = tlsConn.SetDeadline(time.Now().Add(directHandshakeTimeout))
	if err := tlsConn.Handshake(); err != nil {
		log.Info().Msgf("TLS handshake failed: %v", err)
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	settle()
	log.Info().Msg("TLS handshake completed successfully")

	// Create reader for the TLS connection
	reader := bufio.NewReader(tlsConn)

	forwardConfig, err := g.parseForwardConfigFromALPN(tlsConn, reader)
	if err != nil {
		log.Info().Msgf("Failed to parse forward config from ALPN: %v", err)
		return
	}

	if forwardConfig.Mode == ForwardModeHTTP {
		log.Info().
			Str("mode", string(forwardConfig.Mode)).
			Str("target", fmt.Sprintf("%s:%d", forwardConfig.TargetHost, forwardConfig.TargetPort)).
			Str("actorType", string(forwardConfig.ActorType)).
			Bool("verifyTLS", forwardConfig.VerifyTLS).
			Msg("Starting HTTP proxy handler")
		if err := handleHTTPProxy(g.ctx, tlsConn, reader, forwardConfig); err != nil {
			log.Error().Err(err).Msg("HTTP proxy handler ended with error")
		} else {
			log.Info().Msg("HTTP proxy handler completed")
		}
		return
	} else if forwardConfig.Mode == ForwardModeTCP {
		log.Info().
			Str("mode", string(forwardConfig.Mode)).
			Str("target", fmt.Sprintf("%s:%d", forwardConfig.TargetHost, forwardConfig.TargetPort)).
			Str("actorType", string(forwardConfig.ActorType)).
			Msg("Starting TCP proxy handler")
		if err := handleTCPProxy(g.ctx, tlsConn, forwardConfig); err != nil {
			log.Error().Err(err).Msg("TCP proxy handler ended with error")
		} else {
			log.Info().Msg("TCP proxy handler completed")
		}
		return
	} else if forwardConfig.Mode == ForwardModePAM || forwardConfig.Mode == ForwardModePAMRDPBrowser || forwardConfig.Mode == ForwardModePAMWebAccess {
		// RDP only: prior bridge must fully tear down before the new one starts,
		// else overlapping drains write non-monotonic elapsedMs to the recording.
		if forwardConfig.PAMConfig.ResourceType == session.ResourceTypeWindows {
			g.evictExistingPAMSessions(forwardConfig.PAMConfig.SessionId, 5*time.Second)
		}
		sessionCtx, sessionCancel := context.WithCancel(g.ctx)
		touchSession := g.RegisterPAMSession(forwardConfig.PAMConfig.SessionId, sessionCancel, tlsConn)
		defer func() {
			sessionCancel()
			g.DeregisterPAMSession(forwardConfig.PAMConfig.SessionId, tlsConn)
		}()
		forwardConfig.PAMConfig.OnActivity = touchSession
		mode := pam.ProxyModeStandard
		switch forwardConfig.Mode {
		case ForwardModePAMRDPBrowser:
			mode = pam.ProxyModeRDPBrowser
		case ForwardModePAMWebAccess:
			mode = pam.ProxyModeWebAccess
		}
		if err := pam.HandlePAMProxy(sessionCtx, tlsConn, &forwardConfig.PAMConfig, g.httpClient, mode); err != nil {
			if err.Error() == "unexpected EOF" {
				log.Debug().Err(err).Msg("PAM proxy handler ended with unexpected connection termination")
			} else {
				log.Error().Err(err).Msg("PAM proxy handler ended with error")
			}
		}
		return
	} else if forwardConfig.Mode == ForwardModePAMCancellation {
		if err := pam.HandlePAMCancellation(g.ctx, tlsConn, &forwardConfig.PAMConfig, g.httpClient, g.CancelPAMSession); err != nil {
			log.Error().Err(err).Msg("PAM cancellation proxy handler ended with error")
		}
		return
	} else if forwardConfig.Mode == ForwardModePAMCapabilities {
		log.Info().Msg("Starting PAM capabilities handler")
		if err := pam.HandlePAMCapabilities(g.ctx, tlsConn, g.config.Name); err != nil {
			log.Error().Err(err).Msg("PAM capabilities handler ended with error")
		} else {
			log.Info().Msg("PAM capabilities handler completed")
		}
		return
	} else if forwardConfig.Mode == ForwardModePing {
		log.Info().Msg("Starting ping handler")
		if err := handlePing(g.ctx, tlsConn, reader); err != nil {
			log.Error().Err(err).Msg("Ping handler ended with error")
		} else {
			log.Info().Msg("Ping handler completed")
		}
		return
	} else if forwardConfig.Mode == ForwardModeHealth {
		log.Info().Msg("Starting health handler")
		if err := handleHealth(g.ctx, tlsConn, reader, int(heartbeatInterval.Seconds())); err != nil {
			log.Error().Err(err).Msg("Health handler ended with error")
		} else {
			log.Info().Msg("Health handler completed")
		}
		return
	} else if forwardConfig.Mode == ForwardModePkcs11 {
		log.Info().Msg("Starting PKCS#11 handler")
		if err := servePkcs11OverTLS(g.ctx, tlsConn, reader, g.pkcs11Module, g.pkcs11BodyBudget); err != nil {
			log.Error().Err(err).Msg("PKCS#11 handler ended with error")
		} else {
			log.Info().Msg("PKCS#11 handler completed")
		}
		return
	} else if forwardConfig.Mode == ForwardModeADCS {
		log.Info().Msg("Starting ADCS/MS-WCCE handler")
		if err := serveAdcsOverTLS(g.ctx, tlsConn, reader, forwardConfig.TargetHost); err != nil {
			log.Error().Err(err).Msg("ADCS handler ended with error")
		} else {
			log.Info().Msg("ADCS handler completed")
		}
		return
	} else if forwardConfig.Mode == ForwardModeDiscovery {
		// discovery (ssh-exec + port sweep) is platform-initiated only; reject user certs so they can't scan the network
		if forwardConfig.ActorType != ActorTypePlatform {
			log.Warn().Msg("Rejecting discovery request from non-platform actor")
			return
		}
		if err := serveDiscoveryOverTLS(g.ctx, tlsConn, reader, forwardConfig); err != nil {
			log.Debug().Err(err).Msg("Discovery handler ended with error")
		}
		return
	} else if forwardConfig.Mode == ForwardModeConnectionTest {
		if forwardConfig.ActorType != ActorTypePlatform {
			log.Warn().Msg("Rejecting connection-test request from non-platform actor")
			return
		}
		if err := serveConnectionTestOverTLS(g.ctx, tlsConn, reader, forwardConfig); err != nil {
			log.Debug().Err(err).Msg("Connection-test handler ended with error")
		}
		return
	} else if forwardConfig.Mode == ForwardModeSQL {
		if forwardConfig.ActorType != ActorTypePlatform {
			log.Warn().Msg("Rejecting SQL request from non-platform actor")
			return
		}
		if err := serveSQLOverTLS(g.ctx, tlsConn, reader, forwardConfig); err != nil {
			log.Debug().Err(err).Msg("SQL handler ended with error")
		}
		return
	} else if forwardConfig.Mode == ForwardModeWinRM {
		if forwardConfig.ActorType != ActorTypePlatform {
			log.Warn().Msg("Rejecting WinRM request from non-platform actor")
			return
		}
		log.Info().Msg("Starting WinRM handler")
		if err := serveWinrmOverTLS(g.ctx, tlsConn, reader, forwardConfig.TargetHost, forwardConfig.TargetPort); err != nil {
			log.Error().Err(err).Msg("WinRM handler ended with error")
		} else {
			log.Info().Msg("WinRM handler completed")
		}
		return
	}
}

func (g *Gateway) parseForwardConfigFromALPN(tlsConn *tls.Conn, reader *bufio.Reader) (*ForwardConfig, error) {
	config := &ForwardConfig{}

	// Parse routing information from the client certificate
	if err := g.parseDetailsFromCertificate(tlsConn, config); err != nil {
		return nil, fmt.Errorf("failed to parse routing info from certificate: %v", err)
	}

	state := tlsConn.ConnectionState()
	negotiatedProtocol := state.NegotiatedProtocol

	log.Info().Msgf("Negotiated ALPN protocol: %s", negotiatedProtocol)

	// Map ALPN protocol to ForwardMode
	switch negotiatedProtocol {
	case "infisical-http-proxy":
		config.Mode = ForwardModeHTTP
		// For HTTP proxy, read additional parameters from the connection
		if err := g.parseHTTPParametersFromConnection(reader, config); err != nil {
			return nil, fmt.Errorf("failed to parse HTTP parameters: %v", err)
		}
		return config, nil

	case "infisical-tcp-proxy":
		config.Mode = ForwardModeTCP
		return config, nil

	case "infisical-pam-proxy":
		config.Mode = ForwardModePAM
		return config, nil

	case "infisical-pam-rdp-browser":
		config.Mode = ForwardModePAMRDPBrowser
		return config, nil

	case "infisical-pam-web-access":
		config.Mode = ForwardModePAMWebAccess
		return config, nil

	case "infisical-pam-session-cancellation":
		config.Mode = ForwardModePAMCancellation
		return config, nil

	case "infisical-pam-capabilities":
		config.Mode = ForwardModePAMCapabilities
		return config, nil

	case "infisical-ping":
		config.Mode = ForwardModePing
		return config, nil

	case "infisical-health":
		config.Mode = ForwardModeHealth
		return config, nil

	case "infisical-pkcs11":
		config.Mode = ForwardModePkcs11
		return config, nil

	case "infisical-discovery":
		config.Mode = ForwardModeDiscovery
		return config, nil

	case "infisical-connection-test":
		config.Mode = ForwardModeConnectionTest
		return config, nil

	case "infisical-adcs":
		config.Mode = ForwardModeADCS
		return config, nil

	case "infisical-winrm":
		config.Mode = ForwardModeWinRM
		return config, nil

	case "infisical-sql":
		config.Mode = ForwardModeSQL
		return config, nil

	default:
		return nil, fmt.Errorf("unsupported ALPN protocol: %s", negotiatedProtocol)
	}
}

func (g *Gateway) parseHTTPParametersFromConnection(reader *bufio.Reader, config *ForwardConfig) error {
	// Read the first line which should contain HTTP parameters
	msg, err := reader.ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("failed to read HTTP parameters: %v", err)
	}

	params := strings.TrimSpace(string(msg))
	if params != "" {
		if err := g.parseForwardHTTPParams(params, config); err != nil {
			return fmt.Errorf("failed to parse HTTP parameters: %v", err)
		}
	}

	return nil
}

func (g *Gateway) parseForwardHTTPParams(params string, config *ForwardConfig) error {
	parts := strings.Fields(params)

	for _, part := range parts {
		if strings.HasPrefix(part, "ca=") {
			caB64 := strings.TrimPrefix(part, "ca=")
			caCert, err := base64.StdEncoding.DecodeString(caB64)
			if err != nil {
				return fmt.Errorf("invalid base64 CA certificate: %v", err)
			}
			config.CACertificate = caCert
		} else if strings.HasPrefix(part, "verify=") {
			verifyStr := strings.TrimPrefix(part, "verify=")
			verify, err := strconv.ParseBool(verifyStr)
			if err != nil {
				return fmt.Errorf("invalid verify parameter: %s", verifyStr)
			}
			config.VerifyTLS = verify
		}
	}

	return nil
}

func (g *Gateway) parseDetailsFromCertificate(tlsConn *tls.Conn, config *ForwardConfig) error {
	// Get the peer certificates
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("no peer certificates found")
	}

	clientCert := state.PeerCertificates[0]

	for _, ext := range clientCert.Extensions {
		// Extract target host and port from client certificate custom extension
		if ext.Id.String() == GATEWAY_ROUTING_INFO_OID {
			var routingInfo RoutingInfo
			if err := json.Unmarshal(ext.Value, &routingInfo); err != nil {
				return fmt.Errorf("failed to parse routing info JSON: %v", err)
			}

			config.TargetHost = routingInfo.TargetHost
			config.TargetPort = routingInfo.TargetPort
			config.TargetPorts = routingInfo.TargetPorts
		}
		// Extract actor type from client certificate custom extension
		if ext.Id.String() == GATEWAY_ACTOR_OID {
			var actorDetails ActorDetails
			if err := json.Unmarshal(ext.Value, &actorDetails); err != nil {
				return fmt.Errorf("failed to parse actor details JSON: %v", err)
			}
			config.ActorType = ActorType(actorDetails.Type)
		}
		// Extract PAM info from client certificate custom extension
		if ext.Id.String() == PAM_INFO_OID {
			var pamInfo PAMInfo
			if err := json.Unmarshal(ext.Value, &pamInfo); err != nil {
				return fmt.Errorf("failed to parse PAM info JSON: %v", err)
			}
			config.PAMConfig = pam.GatewayPAMConfig{
				SessionId:          pamInfo.SessionId,
				ResourceType:       pamInfo.ResourceType,
				ExpiryTime:         clientCert.NotAfter,
				CredentialsManager: g.pamCredentialsManager,
				SessionUploader:    g.pamSessionUploader,
				GetMongoProxy:      g.GetOrCreateMongoProxy,
				WebAccessWorker:    g.pamWebAccessWorker,
			}
		}
	}

	return nil
}

// virtualConnection implements net.Conn to bridge SSH channel and TLS
type virtualConnection struct {
	channel ssh.Channel
}

func (vc *virtualConnection) Read(b []byte) (n int, err error) {
	return vc.channel.Read(b)
}

func (vc *virtualConnection) Write(b []byte) (n int, err error) {
	return vc.channel.Write(b)
}

func (vc *virtualConnection) Close() error {
	return vc.channel.Close()
}

func (vc *virtualConnection) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}

func (vc *virtualConnection) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}

// SSH channels have no deadlines, so the handshake timeout is inert on relay connections.
// Implementing it here would impose that timeout on every relay channel.
func (vc *virtualConnection) SetDeadline(t time.Time) error {
	return nil
}

func (vc *virtualConnection) SetReadDeadline(t time.Time) error {
	return nil
}

func (vc *virtualConnection) SetWriteDeadline(t time.Time) error {
	return nil
}

// startCertificateRenewal runs a background process to renew certificates every 6 hours
func (g *Gateway) startCertificateRenewal(ctx context.Context) {
	log.Info().Msg("Starting gateway certificate renewal goroutine")
	ticker := time.NewTicker(6 * 60 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Info().Msg("Gateway certificate renewal goroutine stopping...")
			return
		case <-ticker.C:
			log.Info().Msg("Renewing gateway certificates...")
			if err := g.renewCertificates(); err != nil {
				log.Error().Msgf("Failed to renew gateway certificates: %v", err)
			} else {
				log.Info().Msg("Gateway certificates renewed successfully")
			}
		}
	}
}

// renewCertificates fetches new certificates and updates the gateway configurations
func (g *Gateway) renewCertificates() error {
	// Re-register gateway to get fresh certificates
	if err := g.registerGateway(); err != nil {
		return fmt.Errorf("failed to register gateway: %v", err)
	}

	return nil
}

func nextProtosForGateway(pkcs11Loaded bool) []string {
	base := []string{
		"infisical-http-proxy",
		"infisical-tcp-proxy",
		"infisical-health",
		"infisical-ping",
		"infisical-pam-proxy",
		"infisical-pam-rdp-browser",
		"infisical-pam-web-access",
		"infisical-pam-session-cancellation",
		"infisical-pam-capabilities",
		"infisical-adcs",
		"infisical-discovery",
		"infisical-connection-test",
		"infisical-winrm",
		"infisical-sql",
	}
	if pkcs11Loaded {
		base = append(base, "infisical-pkcs11")
	}
	return base
}

// DiagnosticsStatus is what the local diagnostics socket serves. It lists only non-secret configuration.
func (g *Gateway) DiagnosticsStatus() diagnostics.StatusResponse {
	info := diagnostics.GatewayInfo{
		Name:             g.config.Name,
		Domain:           config.INFISICAL_URL,
		RelayName:        g.getRelayName(),
		RelaySSHPort:     g.config.SSHPort,
		ListenAddress:    g.config.ListenAddress,
		BindAddress:      g.config.BindAddress,
		DirectListening:  g.directListening.Load(),
		Pkcs11ModulePath: g.config.Pkcs11ModulePath,
		CLIVersion:       util.CLI_VERSION,
	}
	if certs := g.certs(); certs != nil {
		info.ID = certs.GatewayID
		info.RelayHost = certs.RelayHost
		if block, _ := pem.Decode([]byte(certs.PKI.ServerCertificate)); block != nil {
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				notAfter := cert.NotAfter.UTC()
				info.ServerCertificateNotAfter = &notAfter
			}
		}
		if certs.SSH.ClientCertificate != "" {
			if key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certs.SSH.ClientCertificate)); err == nil {
				if cert, ok := key.(*ssh.Certificate); ok && cert.ValidBefore != ssh.CertTimeInfinity {
					validBefore := time.Unix(int64(cert.ValidBefore), 0).UTC()
					info.RelaySSHCertificateNotAfter = &validBefore
				}
			}
		}
	}
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	g.pamSessionsMu.Lock()
	pamSessions := len(g.pamSessions)
	g.pamSessionsMu.Unlock()
	resources := &diagnostics.Resources{
		MemoryBytes:       memory.Sys,
		HeapBytes:         memory.HeapAlloc,
		Goroutines:        runtime.NumGoroutine(),
		RelayConnections:  g.activeChannels.Load(),
		DirectConnections: g.directActiveChannels.Load(),
		PAMSessions:       pamSessions,
	}
	return diagnostics.StatusResponse{Gateway: info, Status: g.diagnostics.Snapshot(), HeartbeatAcceptedAt: g.diagnostics.HeartbeatAcceptedAt(), LastHeartbeat: g.diagnostics.LastHeartbeat(), Resources: resources}
}
