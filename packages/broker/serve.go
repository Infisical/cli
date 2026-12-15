package broker

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/Infisical/infisical-merge/packages/agentvault"
	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/Infisical/infisical-merge/packages/util"
	"golang.org/x/net/netutil"
)

// systemd-resolved keeps the machine's real DNS servers in the first file when the second only names its
// local stub.
var resolverFiles = []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"}

// Start opens the broker's ports and returns when it serves. The ports open only after the login and the
// secret fetch pass, so an open port means the broker is ready. The returned function waits until ctx ends
// or a listener fails.
func Start(ctx context.Context, cfg *Config, addrs Addresses, logWriter io.Writer) (wait func() error, err error) {
	lockDown()
	resolver := net.DefaultResolver
	server, err := lookupServer(cfg, addrs, resolverFiles)
	if err != nil {
		return nil, err
	}
	if server != "" {
		resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: dnsTimeout}).DialContext(ctx, network, server)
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

// lookupServer returns the DNS server for the broker's own lookups: dns.upstream, or else a server of this
// machine. The broker must never ask itself: every lookup it makes would come back with its own address.
func lookupServer(cfg *Config, addrs Addresses, files []string) (string, error) {
	isBroker := brokerListensOn(addrs.DNS)
	if cfg.DNS.Upstream == "" {
		return ownResolver(files, isBroker)
	}
	server, err := netip.ParseAddrPort(cfg.DNS.Upstream)
	if err != nil {
		return "", errors.New(upstreamFormat)
	}
	if isBroker(server) {
		return "", errors.New("dns.upstream is the broker's own DNS server, so the broker would ask itself")
	}
	return cfg.DNS.Upstream, nil
}

// ownResolver returns the first DNS server of this machine that is not the broker. The broker reads it one
// time and keeps it, because the machine's resolver is pointed at the broker after the start. It returns ""
// when the files name no server; then the system resolver is used as it is.
// shortcut: one server and no reload, so a machine whose DNS server changes needs a broker restart; read
// the files again on a timer when a deployment needs that.
func ownResolver(files []string, isBroker func(netip.AddrPort) bool) (string, error) {
	pointsAtBroker := false
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for line := range strings.SplitSeq(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 || fields[0] != "nameserver" {
				continue
			}
			server, err := netip.ParseAddr(fields[1])
			if err != nil {
				continue
			}
			// A resolver file can only name port 53.
			if isBroker(netip.AddrPortFrom(server, 53)) {
				pointsAtBroker = true
				continue
			}
			return net.JoinHostPort(server.String(), "53"), nil
		}
	}
	if pointsAtBroker {
		return "", errors.New("this machine's resolver already points at the broker, so the broker has no DNS server for its own lookups; set dns.upstream, or point the resolver at its usual server, start the broker, then point the resolver at the broker again")
	}
	return "", nil
}

// brokerListensOn reports whether the address of a DNS server is the broker's own DNS server.
func brokerListensOn(dnsAddress string) func(netip.AddrPort) bool {
	host, port, _ := net.SplitHostPort(dnsAddress)
	listen, _ := netip.ParseAddr(host)
	local := map[netip.Addr]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			if network, ok := addr.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(network.IP); ok {
					local[ip.Unmap()] = true
				}
			}
		}
	}
	return func(server netip.AddrPort) bool {
		ip := server.Addr().Unmap()
		switch {
		// The broker's DNS server has no IPv6 socket.
		case strconv.Itoa(int(server.Port())) != port || !ip.Is4():
			return false
		case listen.IsValid() && !listen.IsUnspecified():
			return ip == listen
		default:
			return ip.IsLoopback() || local[ip]
		}
	}
}

// upstreamDialer is the only way out for a request. The workload chooses the host name, so this dialer is
// what keeps the broker from becoming a route to its own machine, to a private network or to a cloud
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

// A workload can open connections and leave them idle. The limit keeps the broker inside its descriptor and
// memory budget; past it, new connections wait, which only slows the workload that caused it.
const maxConnections = 2048

func start(ctx context.Context, cfg *Config, addrs Addresses, dial DialFunc, upstreamTLS *tls.Config, logWriter io.Writer) (func() error, error) {
	var ca *certAuthority
	if cfg.intercepts() {
		var err error
		if ca, err = loadCA(cfg.TLS); err != nil {
			return nil, err
		}
	}
	// Without a secrets block the broker never logs in and holds no secret.
	var secrets map[string]string
	if cfg.Secrets != nil {
		// The domain comes only from the broker config: a .infisical.yaml in the working directory must not
		// be able to send the login to another server.
		config.INFISICAL_URL = util.AppendAPIEndpoint(cfg.Secrets.Infisical.Domain)
		// An access token in INFISICAL_TOKEN is used as it is, and the broker does not log in.
		token, err := os.Getenv(util.INFISICAL_TOKEN_NAME), error(nil)
		if token == "" {
			oidc := cfg.Secrets.Infisical.Auth.OIDC
			if oidc == nil {
				return nil, errors.New("INFISICAL_TOKEN is not set, and the config has no secrets.infisical.auth block to log in with")
			}
			// Not the variable's name: it is config content.
			jwt := os.Getenv(oidc.JWT.Env)
			if jwt == "" {
				return nil, errors.New("the environment variable that secrets.infisical.auth.oidc.jwt.env names is empty or not set")
			}
			if token, err = login(ctx, cfg, jwt); err != nil {
				return nil, err
			}
		}
		if secrets, err = fetchSecrets(token, cfg); err != nil {
			return nil, err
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
	}
	listenTCP := func(address string) (net.Listener, error) {
		l, err := net.Listen("tcp4", address)
		if err != nil {
			closeAll()
			return nil, err
		}
		open = append(open, l)
		return netutil.LimitListener(l, maxConnections), nil
	}
	tlsListener, err := listenTCP(addrs.HTTPS)
	if err != nil {
		return nil, err
	}
	httpListener, err := listenTCP(addrs.HTTP)
	if err != nil {
		return nil, err
	}
	dnsListener, err := listenTCP(addrs.DNS)
	if err != nil {
		return nil, err
	}
	dnsPackets, err := net.ListenPacket("udp4", addrs.DNS)
	if err != nil {
		closeAll()
		return nil, err
	}
	open = append(open, dnsPackets)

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
