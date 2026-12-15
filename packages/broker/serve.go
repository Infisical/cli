package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"

	"github.com/Infisical/infisical-merge/packages/agentvault"
	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/Infisical/infisical-merge/packages/util"
	"golang.org/x/net/netutil"
)

// LogPath holds one JSON line per decision. It has hosts and paths, never a secret value.
const LogPath = "/var/log/infisical-ci-broker.log"

// Payload is what the daemon reads from stdin. It never travels in argv or the environment, which other
// processes can read.
type Payload struct {
	Config      []byte `json:"config"`
	JWT         string `json:"jwt"`
	DNSUpstream string `json:"dnsUpstream"`
}

// Ready is the one line the daemon writes when it listens, or when it can't start.
type Ready struct {
	CAPEM string `json:"caPEM,omitempty"`
	Error string `json:"error,omitempty"`
}

// Serve is the daemon. It has no runner-specific code, so it can also run away from the job it filters.
func Serve(ctx context.Context, payload Payload, ports Ports, ready io.WriteCloser, logWriter io.Writer) error {
	caPEM, run, err := prepare(ctx, payload, ports, logWriter)
	if err != nil {
		_ = json.NewEncoder(ready).Encode(Ready{Error: err.Error()})
		ready.Close()
		return err
	}
	_ = json.NewEncoder(ready).Encode(Ready{CAPEM: string(caPEM)})
	ready.Close()
	return run()
}

func prepare(ctx context.Context, payload Payload, ports Ports, logWriter io.Writer) ([]byte, func() error, error) {
	lockDown()
	cfg, err := ParseConfig(payload.Config)
	if err != nil {
		return nil, nil, err
	}
	// Without a secrets block the daemon is a firewall only: it never logs in and holds no secret.
	var secrets map[string]string
	if cfg.Secrets != nil {
		// The domain comes only from the broker config: a .infisical.yaml in the repository must not be able
		// to send the login to another server.
		config.INFISICAL_URL = util.AppendAPIEndpoint(cfg.Secrets.Infisical.Domain)
		token, err := login(ctx, cfg, payload.JWT)
		if err != nil {
			return nil, nil, err
		}
		if secrets, err = fetchSecrets(token, cfg); err != nil {
			return nil, nil, err
		}
	}

	return listen(cfg, secrets, payload.DNSUpstream, ports, logWriter)
}

// upstreamDialer is the only way out of the daemon. The firewall lets the daemon's user through, so this
// dialer is what keeps the daemon from becoming a route to this machine, to its private network or to a
// cloud metadata address.
func upstreamDialer(dnsUpstream string) (DialFunc, error) {
	dialer, err := agentvault.GuardedDialer()
	if err != nil {
		return nil, fmt.Errorf("can't read this machine's network addresses: %w", err)
	}
	dialer.Timeout = dialTimeout
	// The system resolver would send the broker's lookups through its own DNS filter.
	dialer.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: dnsTimeout}).DialContext(ctx, network, dnsUpstream)
	}}
	return func(ctx context.Context, _, address string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp4", address)
	}, nil
}

// A job can open connections and leave them idle. The limit keeps the daemon inside its descriptor and memory
// budget; past it, new connections wait, which only slows the job that caused it.
const maxConnections = 2048

func listen(cfg *Config, secrets map[string]string, dnsUpstream string, ports Ports, logWriter io.Writer) ([]byte, func() error, error) {
	dial, err := upstreamDialer(dnsUpstream)
	if err != nil {
		return nil, nil, err
	}
	server, err := NewServer(cfg, secrets, dial, nil, logWriter)
	if err != nil {
		return nil, nil, err
	}
	filter := &dnsFilter{open: server.Open, warn: cfg.AllowedHosts.Warn, never: server.infisicalHost, upstream: dnsUpstream, log: server.log}

	// All interfaces: a redirect from a container arrives on the bridge address. The firewall closes these
	// ports to anything outside the machine, and it does so before the daemon starts.
	listenTCP := func(port int) (net.Listener, error) {
		l, err := net.Listen("tcp4", fmt.Sprintf(":%d", port))
		if err != nil {
			return nil, err
		}
		return netutil.LimitListener(l, maxConnections), nil
	}
	tlsListener, err := listenTCP(ports.TLS)
	if err != nil {
		return nil, nil, err
	}
	httpListener, err := listenTCP(ports.HTTP)
	if err != nil {
		return nil, nil, err
	}
	dnsListener, err := listenTCP(ports.DNS)
	if err != nil {
		return nil, nil, err
	}
	dnsPackets, err := net.ListenPacket("udp4", fmt.Sprintf(":%d", ports.DNS))
	if err != nil {
		return nil, nil, err
	}

	run := func() error {
		failed := make(chan error, 4)
		go func() { failed <- server.ServeTLS(tlsListener) }()
		go func() { failed <- server.ServeHTTP(httpListener) }()
		go func() { failed <- filter.serveTCP(dnsListener) }()
		go func() { failed <- filter.serveUDP(dnsPackets) }()
		return <-failed
	}
	return server.RootPEM(), run, nil
}
