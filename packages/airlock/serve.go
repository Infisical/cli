package airlock

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"

	"github.com/Infisical/infisical-merge/packages/agentvault"
	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/Infisical/infisical-merge/packages/util"
	"golang.org/x/net/netutil"
)

// Start opens Airlock's ports and returns when it serves. The ports open only after the login and the
// secret fetch pass, so an open port means Airlock is ready. The returned function waits until ctx ends
// or a listener fails.
func Start(ctx context.Context, cfg *Config, addrs Addresses, logWriter io.Writer) (wait func() error, err error) {
	lockDown()
	// The system resolver, unless dns.upstream names a server. On a machine that uses Airlock as its
	// resolver, the system resolver would send Airlock's own lookups back to Airlock.
	resolver := net.DefaultResolver
	if upstream := cfg.DNS.Upstream; upstream != "" {
		resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: dnsTimeout}).DialContext(ctx, network, upstream)
		}}
		// The login and the secret fetch look names up with the default resolver.
		net.DefaultResolver = resolver
	}
	dial, err := upstreamDialer(resolver)
	if err != nil {
		return nil, err
	}
	return start(ctx, cfg, addrs, dial, nil, logWriter)
}

// upstreamDialer is the only way out for a request. The workload chooses the host name, so this dialer is
// what keeps Airlock from becoming a route to its own machine, to a private network or to a cloud
// metadata address.
func upstreamDialer(resolver *net.Resolver) (DialFunc, error) {
	dialer, err := agentvault.GuardedDialer()
	if err != nil {
		return nil, fmt.Errorf("can't read this machine's network addresses: %w", err)
	}
	dialer.Timeout = dialTimeout
	dialer.Resolver = resolver
	return func(ctx context.Context, _, address string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp4", address)
	}, nil
}

// A variable so that a test can see the order in which the ports open.
var listen = net.Listen

// A workload can open connections and leave them idle. The limit keeps Airlock inside its descriptor and
// memory budget; past it, new connections wait, which only slows the workload that caused it.
const maxConnections = 2048

// StartError names the step of the start that failed. Each step has another way to repair it, and the
// command tells the user which one.
type StartError struct {
	Step string
	Err  error
}

const (
	StepCA      = "ca"
	StepToken   = "token"
	StepLogin   = "login"
	StepSecrets = "secrets"
	StepListen  = "listen"
)

func (e *StartError) Error() string { return e.Err.Error() }
func (e *StartError) Unwrap() error { return e.Err }

func start(ctx context.Context, cfg *Config, addrs Addresses, dial DialFunc, upstreamTLS *tls.Config, logWriter io.Writer) (func() error, error) {
	var ca *certAuthority
	if cfg.intercepts() {
		var err error
		if ca, err = loadCA(cfg.TLS); err != nil {
			return nil, &StartError{StepCA, err}
		}
	}
	// Without a secrets block Airlock never logs in and holds no secret.
	var secrets map[string]string
	if cfg.Secrets != nil {
		// The domain comes only from Airlock config: a .infisical.yaml in the working directory must not
		// be able to send the login to another server.
		config.INFISICAL_URL = util.AppendAPIEndpoint(cfg.Secrets.Infisical.Domain)
		// An access token in INFISICAL_TOKEN is used as it is, and Airlock does not log in.
		token, err := os.Getenv(util.INFISICAL_TOKEN_NAME), error(nil)
		if token == "" {
			oidc := cfg.Secrets.Infisical.Auth.OIDC
			if oidc == nil {
				return nil, &StartError{StepToken, errors.New("INFISICAL_TOKEN is not set, and the config has no secrets.infisical.auth block to log in with")}
			}
			// Not the variable's name: it is config content.
			jwt := os.Getenv(oidc.JWT.Env)
			if jwt == "" {
				return nil, &StartError{StepToken, errors.New("the environment variable that secrets.infisical.auth.oidc.jwt.env names is empty or not set")}
			}
			if token, err = login(ctx, cfg, jwt); err != nil {
				return nil, &StartError{StepLogin, err}
			}
		}
		if secrets, err = fetchSecrets(token, cfg); err != nil {
			return nil, &StartError{StepSecrets, err}
		}
	}
	server, err := NewServer(cfg, secrets, ca, dial, upstreamTLS, logWriter)
	if err != nil {
		return nil, err
	}
	dns := &dnsServer{address: netip.MustParseAddr(cfg.DNS.ProxyIP).As4()}

	var open []io.Closer
	closeAll := func() {
		for _, listener := range open {
			listener.Close()
		}
		server.Close()
	}
	listenTCP := func(address string) (net.Listener, error) {
		l, err := listen("tcp4", address)
		if err != nil {
			closeAll()
			return nil, &StartError{StepListen, err}
		}
		open = append(open, l)
		return netutil.LimitListener(l, maxConnections), nil
	}
	dnsListener, err := listenTCP(addrs.DNS)
	if err != nil {
		return nil, err
	}
	dnsPackets, err := net.ListenPacket("udp4", addrs.DNS)
	if err != nil {
		closeAll()
		return nil, &StartError{StepListen, err}
	}
	open = append(open, dnsPackets)
	httpListener, err := listenTCP(addrs.HTTP)
	if err != nil {
		return nil, err
	}
	// Last: a caller takes an open port 443 as the sign that Airlock is ready, so no port may fail after it.
	tlsListener, err := listenTCP(addrs.HTTPS)
	if err != nil {
		return nil, err
	}

	failed := make(chan error, 4)
	go func() { failed <- server.ServeTLS(tlsListener) }()
	go func() { failed <- server.ServeHTTP(httpListener) }()
	go func() { failed <- dns.serveTCP(dnsListener) }()
	go func() { failed <- dns.serveUDP(dnsPackets) }()
	go func() {
		<-ctx.Done()
		closeAll()
	}()
	return func() error {
		var err error
		select {
		case <-ctx.Done():
		case err = <-failed:
		}
		// Here too, so that the ports are closed when this returns.
		closeAll()
		// A listener that was closed because ctx ended is not a failure.
		if ctx.Err() != nil {
			return nil
		}
		return err
	}, nil
}
