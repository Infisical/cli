package broker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/config"
)

func resolverFile(t *testing.T, content string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return file
}

// The broker keeps the machine's DNS server from before the resolver was pointed at the broker. If it took
// its own address, every lookup it makes would come back with that address.
func TestOwnResolver(t *testing.T) {
	isBroker := func(server netip.AddrPort) bool { return server == netip.MustParseAddrPort("127.0.0.1:53") }
	missing := filepath.Join(t.TempDir(), "none")
	cases := map[string]struct {
		files []string
		want  string
	}{
		"the machine's server":               {[]string{resolverFile(t, "# made by the network\nsearch corp.example\nnameserver 10.0.0.2\nnameserver 10.0.0.3\n")}, "10.0.0.2:53"},
		"the broker, then another server":    {[]string{resolverFile(t, "nameserver 127.0.0.1\nnameserver 10.0.0.2\n")}, "10.0.0.2:53"},
		"the real servers in the first file": {[]string{resolverFile(t, "nameserver 10.0.0.2\n"), resolverFile(t, "nameserver 127.0.0.1\n")}, "10.0.0.2:53"},
		"a first file that does not exist":   {[]string{missing, resolverFile(t, "nameserver 10.0.0.2\n")}, "10.0.0.2:53"},
		"a local server that is not ours":    {[]string{resolverFile(t, "nameserver 127.0.0.11\noptions ndots:0\n")}, "127.0.0.11:53"},
		"an IPv6 server":                     {[]string{resolverFile(t, "nameserver fd00::2\n")}, "[fd00::2]:53"},
		"lines that are no server":           {[]string{resolverFile(t, "nameserver\nnameserver not-an-address\nnameserver 10.0.0.2\n")}, "10.0.0.2:53"},
		"no file at all":                     {[]string{missing}, ""},
		"a file with no server":              {[]string{resolverFile(t, "search corp.example\n")}, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got, err := ownResolver(tc.files, isBroker); err != nil || got != tc.want {
				t.Errorf("ownResolver = %q, %v, want %q", got, err, tc.want)
			}
		})
	}
	// Only the broker is left: the machine's resolver was pointed at it before this start.
	if got, err := ownResolver([]string{missing, resolverFile(t, "nameserver 127.0.0.1\n")}, isBroker); err == nil || !strings.Contains(err.Error(), "already points at the broker") {
		t.Errorf("ownResolver = %q, %v, want it to refuse", got, err)
	}
}

// With dns.upstream the broker does not read the machine's resolver, so it also starts when that resolver
// already points at the broker.
func TestLookupServer(t *testing.T) {
	onlyTheBroker := []string{resolverFile(t, "nameserver 127.0.0.1\n")}
	lookup := func(listen, upstream string, files []string) (string, error) {
		return lookupServer(&Config{DNS: DNS{ProxyIP: "127.0.0.1", Upstream: upstream}}, Addresses{DNS: listen}, files)
	}
	if got, err := lookup("127.0.0.1:53", "10.0.0.2:53", onlyTheBroker); err != nil || got != "10.0.0.2:53" {
		t.Errorf("with dns.upstream: %q, %v, want 10.0.0.2:53", got, err)
	}
	if got, err := lookup("127.0.0.1:53", "", onlyTheBroker); err == nil {
		t.Errorf("with no dns.upstream and a resolver that names only the broker: %q, want it to refuse", got)
	}
	if got, err := lookup("127.0.0.1:53", "", []string{resolverFile(t, "nameserver 10.0.0.9\n")}); err != nil || got != "10.0.0.9:53" {
		t.Errorf("with no dns.upstream: %q, %v, want the machine's server", got, err)
	}
	// The key must not name the broker itself, in any form of its address.
	for _, c := range [][2]string{{"127.0.0.1:53", "127.0.0.1:53"}, {":53", "127.0.0.1:53"}, {"0.0.0.0:5353", "127.0.0.53:5353"}, {"127.0.0.1:53", "[::ffff:127.0.0.1]:53"}} {
		if got, err := lookup(c[0], c[1], nil); err == nil || !strings.Contains(err.Error(), "dns.upstream is the broker's own DNS server") {
			t.Errorf("a DNS server on %s with dns.upstream %s: %q, %v, want it to refuse", c[0], c[1], got, err)
		}
	}
	// Another DNS server on the same machine is not the broker.
	for _, c := range [][2]string{{"127.0.0.1:53", "127.0.0.53:53"}, {":53", "127.0.0.1:5353"}, {"127.0.0.1:53", "[::1]:53"}} {
		if got, err := lookup(c[0], c[1], nil); err != nil || got != c[1] {
			t.Errorf("a DNS server on %s with dns.upstream %s: %q, %v", c[0], c[1], got, err)
		}
	}
}

func TestBrokerListensOn(t *testing.T) {
	addr := func(ip string) netip.AddrPort { return netip.AddrPortFrom(netip.MustParseAddr(ip), 53) }
	onOneAddress := brokerListensOn("127.0.0.1:53")
	if !onOneAddress(addr("127.0.0.1")) || onOneAddress(addr("127.0.0.53")) || onOneAddress(addr("10.0.0.2")) {
		t.Error("a DNS server on 127.0.0.1 is the server at 127.0.0.1 and no other")
	}
	// A resolver file can only name port 53, so a server there is never a broker on another port.
	if brokerListensOn("127.0.0.1:5353")(addr("127.0.0.1")) {
		t.Error("a DNS server on port 5353 was taken for the machine's server on port 53")
	}
	onEveryAddress := brokerListensOn(":53")
	if !onEveryAddress(addr("127.0.0.1")) || !onEveryAddress(addr("127.0.0.53")) || onEveryAddress(addr("8.8.8.8")) || onEveryAddress(addr("::1")) {
		t.Error("a DNS server on every address is the server at each IPv4 address of this machine, and no other")
	}
	interfaces, _ := net.InterfaceAddrs()
	for _, address := range interfaces {
		if network, ok := address.(*net.IPNet); ok && network.IP.To4() != nil && !network.IP.IsLoopback() {
			own, _ := netip.AddrFromSlice(network.IP.To4())
			at := func(ip netip.Addr) netip.AddrPort { return netip.AddrPortFrom(ip, 53) }
			// Its neighbor in the same network is another machine, such as the network's own DNS server.
			if !onEveryAddress(at(own)) || !brokerListensOn("0.0.0.0:53")(at(own)) || (onEveryAddress(at(own.Next())) && !isLocal(interfaces, own.Next())) {
				t.Errorf("a DNS server on every address, asked about %s and the address after it", own)
			}
			return
		}
	}
}

func isLocal(interfaces []net.Addr, ip netip.Addr) bool {
	for _, address := range interfaces {
		if network, ok := address.(*net.IPNet); ok && network.IP.Equal(net.IP(ip.AsSlice())) {
			return true
		}
	}
	return false
}

// infisicalMock stands in for the Infisical API. It refuses what the real one would refuse, so a pass shows
// that the broker sent the right token, project and environment.
type infisicalMock struct {
	url    string
	logins atomic.Int32
}

var mockSecrets = map[string]string{"KEY": "start-secret", "DOCKER_USER": "infisical-broker-test", "DOCKER_PASSWORD": "wrong-password"}

func startInfisicalMock(t *testing.T) *infisicalMock {
	m := &infisicalMock{}
	api := http.NewServeMux()
	api.HandleFunc("/api/v1/auth/oidc-auth/login", func(w http.ResponseWriter, r *http.Request) {
		var body struct{ IdentityID, JWT string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if body.IdentityID != "start-identity" || body.JWT != "start-jwt" {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"statusCode":401,"error":"UnauthorizedError","message":"Access denied"}`)
			return
		}
		m.logins.Add(1)
		fmt.Fprint(w, `{"accessToken":"start-access-token","expiresIn":7200,"accessTokenMaxTTL":7200,"tokenType":"Bearer"}`)
	})
	api.HandleFunc("/api/v4/secrets/", func(w http.ResponseWriter, r *http.Request) {
		name, query := strings.TrimPrefix(r.URL.Path, "/api/v4/secrets/"), r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		value, found := mockSecrets[name]
		if r.Header.Get("Authorization") != "Bearer start-access-token" || !found || query.Get("secretPath") != "/ci" ||
			query.Get("projectId") != "start-project" || query.Get("environment") != "start-env" {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"statusCode":404,"error":"NotFound","message":"Secret not found"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"secret": map[string]string{"secretKey": name, "secretValue": value, "secretPath": "/ci"}})
	})
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)
	m.url = server.URL
	return m
}

type started struct {
	addrs    Addresses
	files    TLS
	mock     *infisicalMock
	upstream *httptest.Server
	log      *syncBuffer
	cancel   context.CancelFunc
	wait     func() error
	err      error
}

const startJWTVariable = "BROKER_START_TEST_JWT"

// A token in the developer's environment would take the place of the login in these tests.
func init() { os.Unsetenv("INFISICAL_TOKEN") }

// startBroker runs the broker's own start flow: the config from YAML, the CA from files, the token from the
// environment, a login and a secret fetch against the mock, and listeners on real sockets. Only the ports and
// the upstream host are the test's own.
func startBroker(t *testing.T, edit func(yaml string) string) *started {
	t.Helper()
	s := &started{mock: startInfisicalMock(t), files: caFiles(t.TempDir()), log: &syncBuffer{}}
	s.upstream = httptest.NewTLSServer(http.HandlerFunc(echo))
	t.Cleanup(s.upstream.Close)
	free := func() string {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	s.addrs = Addresses{DNS: free(), HTTP: free(), HTTPS: free()}

	yaml := fmt.Sprintf(`
version: 1
dns:
  proxyIp: 127.0.0.1
tls:
  caCert: %s
  caKey: %s
secrets:
  infisical:
    domain: %s
    projectId: start-project
    environment: start-env
    auth:
      method: oidc
      oidc:
        identityId: start-identity
        jwt:
          env: %s
  mappings:
    - source:
        key: /ci/KEY
      replace:
        headers: [X-App-Key]
      rules:
        - domain: %s
          paths: [/headers]
`, s.files.CACert, s.files.CAKey, s.mock.url, startJWTVariable, testHost)
	if edit != nil {
		yaml = edit(yaml)
	}
	cfg, err := ParseConfig([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	previous := config.INFISICAL_URL
	t.Cleanup(func() { config.INFISICAL_URL = previous })

	roots := x509.NewCertPool()
	roots.AddCert(s.upstream.Certificate())
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, s.upstream.Listener.Addr().String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s.cancel = cancel
	s.wait, s.err = start(ctx, cfg, s.addrs, dial, &tls.Config{RootCAs: roots}, s.log)
	return s
}

// client does what a workload does: it asks the broker's DNS server where the host is, and connects to that
// address. The test's port stands in for 443.
func (s *started) client(t *testing.T, roots *x509.CertPool) *http.Client {
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(address)
			found, err := resolverAt("udp", s.addrs.DNS).LookupHost(ctx, host)
			if err != nil {
				return nil, err
			}
			_, port, _ := net.SplitHostPort(s.addrs.HTTPS)
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(found[0], port))
		},
	}}
}

func (s *started) listens() bool {
	conn, err := net.DialTimeout("tcp", s.addrs.HTTPS, time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// wantSecret sends a request as a workload that trusts the certificate file, as the config says, and checks
// that the broker set the secret on it.
func (s *started) wantSecret(t *testing.T) {
	t.Helper()
	certPEM, err := os.ReadFile(s.files.CACert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("tls.caCert holds no certificate")
	}
	resp, err := s.client(t, roots).Get("https://" + testHost + "/headers")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `app="start-secret"`) {
		t.Errorf("the request reached the host without the secret: %s", body)
	}
}

// With an access token in INFISICAL_TOKEN the broker does not log in, and the config needs no auth block.
func TestStartWithAnAccessToken(t *testing.T) {
	withoutAuth := func(yaml string) string {
		return yaml[:strings.Index(yaml, "    auth:\n")] + yaml[strings.Index(yaml, "  mappings:\n"):]
	}
	if s := startBroker(t, withoutAuth); s.err == nil || !strings.Contains(s.err.Error(), "INFISICAL_TOKEN is not set") || s.listens() {
		t.Fatalf("with no token and no auth block: error = %v", s.err)
	}
	t.Setenv("INFISICAL_TOKEN", "start-access-token")
	// The token also wins over a login that the config and the environment have all the parts for.
	t.Setenv(startJWTVariable, "start-jwt")
	for name, edit := range map[string]func(string) string{"no auth block": withoutAuth, "an auth block too": nil} {
		s := startBroker(t, edit)
		if s.err != nil {
			t.Fatalf("%s: %v", name, s.err)
		}
		if got := s.mock.logins.Load(); got != 0 {
			t.Errorf("%s: %d logins, want none", name, got)
		}
		s.wantSecret(t)
	}
}

func TestStartSetsTheSecret(t *testing.T) {
	t.Setenv(startJWTVariable, "start-jwt")
	s := startBroker(t, nil)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if got := s.mock.logins.Load(); got != 1 {
		t.Errorf("%d logins, want 1", got)
	}
	if info, err := os.Stat(s.files.CAKey); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("tls.caKey: %v", err)
	}

	s.wantSecret(t)
	if strings.Contains(s.log.String(), "start-secret") || !strings.Contains(s.log.String(), `"action":"replace"`) {
		t.Errorf("the log: %s", s.log.String())
	}

	s.cancel()
	done := make(chan error, 1)
	go func() { done <- s.wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("a stop that was asked for returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the broker did not stop")
	}
	if s.listens() {
		t.Error("the port is still open after the stop")
	}
}

// With no secrets block there is no login, and with no rule there is nothing to decrypt and no CA.
func TestStartWithTheAllowlistOnly(t *testing.T) {
	s := startBroker(t, func(yaml string) string {
		return strings.SplitAfter(yaml, "proxyIp: 127.0.0.1\n")[0] + "allowedHosts:\n  domains: [" + testHost + "]\n"
	})
	if s.err != nil {
		t.Fatal(s.err)
	}
	if s.mock.logins.Load() != 0 {
		t.Error("the broker logged in with no secrets block")
	}
	if _, err := os.Stat(s.files.CAKey); err == nil {
		t.Error("the broker made a CA that it does not use")
	}
	// The broker only copies bytes for this host, so the client sees the host's own certificate.
	roots := x509.NewCertPool()
	roots.AddCert(s.upstream.Certificate())
	resp, err := s.client(t, roots).Get("https://" + testHost + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if _, err := s.client(t, roots).Get("https://closed.example.org/"); err == nil {
		t.Error("a host that the allowlist does not name answered")
	}
}

// A start that fails must leave no open port: an open port tells a caller that the broker is ready.
func TestStartStopsOnAnError(t *testing.T) {
	cases := map[string]struct {
		jwt     string
		edit    func(yaml string) string
		prepare func(t *testing.T, s *started)
		want    string
		logins  int32
	}{
		"the token variable is not set": {"", nil, nil, "secrets.infisical.auth.oidc.jwt.env", 0},
		"Infisical refuses the token":   {"another-jwt", nil, nil, "the OIDC login to Infisical failed", 0},
		"a secret does not exist": {"start-jwt", func(yaml string) string { return strings.Replace(yaml, "/ci/KEY", "/ci/NONE", 1) }, nil,
			"can't read the secret that secrets.mappings[0].source (line 21) names: Infisical answered with status 404", 1},
		// Before the login: a broker that can't decrypt must not log in first.
		"the CA can't be used": {"start-jwt", func(yaml string) string { return strings.Replace(yaml, "ca.key", "none/ca.key", 1) }, nil, "tls.caKey can't be created", 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv(startJWTVariable, tc.jwt)
			s := startBroker(t, tc.edit)
			if s.err == nil || !strings.Contains(s.err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to mention %q", s.err, tc.want)
			}
			for _, content := range []string{startJWTVariable, "another-jwt", "/ci/NONE", filepath.Dir(s.files.CACert)} {
				if strings.Contains(s.err.Error(), content) {
					t.Errorf("the error repeats config content or the token: %v", s.err)
				}
			}
			if got := s.mock.logins.Load(); got != tc.logins {
				t.Errorf("%d logins, want %d", got, tc.logins)
			}
			if s.listens() {
				t.Error("a port is open after a start that failed")
			}
		})
	}
}

func TestStartClosesItsPortsWhenOneIsTaken(t *testing.T) {
	taken, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	free, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	https := free.Addr().String()
	free.Close()

	// The HTTPS port opens first. When a later port is taken, it must close again.
	cfg, err := ParseConfig([]byte("version: 1\ndns:\n  proxyIp: 127.0.0.1\nallowedHosts:\n  domains: [example.com]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := start(context.Background(), cfg, Addresses{DNS: "127.0.0.1:0", HTTP: taken.Addr().String(), HTTPS: https}, nil, nil, io.Discard); err == nil {
		t.Fatal("the broker started on a port that another program holds")
	}
	if conn, err := net.DialTimeout("tcp", https, time.Second); err == nil {
		conn.Close()
		t.Error("the HTTPS port stayed open after the start failed")
	}
}
