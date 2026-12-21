package airlock

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/config"
)

// With dns.upstream, every lookup that Airlock makes itself goes to that server, also the ones of the login
// and the secret fetch, which use the default resolver. The server here answers every name with one address.
func TestStartUsesTheUpstreamDNSServer(t *testing.T) {
	previous := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = previous })
	upstream := net.JoinHostPort("127.0.0.1", serveDNS(t, "127.0.0.1:0"))
	cfg, err := ParseConfig([]byte("version: 1\ndns:\n  proxyIp: 127.0.0.1\n  upstream: " + upstream + "\nallowedHosts:\n  passthrough: [example.com]\n"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := Start(ctx, cfg, Addresses{DNS: "127.0.0.1:0", HTTP: "127.0.0.1:0", HTTPS: "127.0.0.1:0"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	found, err := net.DefaultResolver.LookupHost(ctx, "app.infisical.example")
	if err != nil || len(found) != 1 || found[0] != "10.9.8.7" {
		t.Errorf("a lookup of Airlock went to %v, %v, want the answer of dns.upstream", found, err)
	}
}

// infisicalMock stands in for the Infisical API. It refuses what the real one would refuse, so a pass shows
// that Airlock sent the right token, project and environment.
type infisicalMock struct {
	url    string
	logins atomic.Int32
}

var mockSecrets = map[string]string{"KEY": "start-secret", "DOCKER_USER": "infisical-airlock-test", "DOCKER_PASSWORD": "wrong-password"}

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

const startJWTVariable = "AIRLOCK_START_TEST_JWT"

// A token in the developer's environment would take the place of the login in these tests.
func init() { os.Unsetenv("INFISICAL_TOKEN") }

// freeDNSAddress returns an address whose port is free for UDP and for TCP: the DNS server listens on both.
// Another program can hold the port for one of the two, so a check of TCP alone is not enough.
func freeDNSAddress(t *testing.T) string {
	t.Helper()
	for range 50 {
		packets, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		address := packets.LocalAddr().String()
		listener, err := net.Listen("tcp4", address)
		packets.Close()
		if err == nil {
			listener.Close()
			return address
		}
	}
	t.Fatal("found no port that is free for UDP and for TCP")
	return ""
}

// startAirlock runs Airlock's own start flow: the config from YAML, the CA from files, the token from the
// environment, a login and a secret fetch against the mock, and listeners on real sockets. Only the ports and
// the upstream host are the test's own.
func startAirlock(t *testing.T, edit func(yaml string) string) *started {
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
	s.addrs = Addresses{DNS: freeDNSAddress(t), HTTP: free(), HTTPS: free()}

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

// client does what a workload does: it asks Airlock's DNS server where the host is, and connects to that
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
// that Airlock set the secret on it.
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

// With an access token in INFISICAL_TOKEN Airlock does not log in, and the config needs no auth block.
func TestStartWithAnAccessToken(t *testing.T) {
	withoutAuth := func(yaml string) string {
		return yaml[:strings.Index(yaml, "    auth:\n")] + yaml[strings.Index(yaml, "  mappings:\n"):]
	}
	s := startAirlock(t, withoutAuth)
	if failed := new(StartError); !errors.As(s.err, &failed) || failed.Step != StepToken || !strings.Contains(s.err.Error(), "INFISICAL_TOKEN is not set") || s.listens() {
		t.Fatalf("with no token and no auth block: error = %v", s.err)
	}
	t.Setenv("INFISICAL_TOKEN", "start-access-token")
	// The token also wins over a login that the config and the environment have all the parts for.
	t.Setenv(startJWTVariable, "start-jwt")
	for name, edit := range map[string]func(string) string{"no auth block": withoutAuth, "an auth block too": nil} {
		s := startAirlock(t, edit)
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
	s := startAirlock(t, nil)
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
		t.Fatal("Airlock did not stop")
	}
	if s.listens() {
		t.Error("the port is still open after the stop")
	}
}

// A stop must end the connections that are open, not only the ports. With the ports closed and a connection
// from before still served, a client would go on through an Airlock that its caller stopped.
func TestStopEndsOpenConnections(t *testing.T) {
	t.Setenv(startJWTVariable, "start-jwt")
	s := startAirlock(t, func(yaml string) string {
		return strings.Replace(yaml, "secrets:\n", "allowedHosts:\n  passthrough: [passthrough.example]\nsecrets:\n", 1)
	})
	if s.err != nil {
		t.Fatal(s.err)
	}
	certPEM, err := os.ReadFile(s.files.CACert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	request := func(conn net.Conn, host string) (string, error) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := fmt.Fprintf(conn, "GET /headers HTTP/1.1\r\nHost: %s\r\n\r\n", host); err != nil {
			return "", err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		return string(buf[:n]), err
	}
	// One connection that Airlock decrypts, and one that it copies to the host.
	conns := map[string]*tls.Config{
		testHost:              {RootCAs: roots, ServerName: testHost},
		"passthrough.example": {InsecureSkipVerify: true, ServerName: "passthrough.example"},
	}
	open := map[string]net.Conn{}
	for host, config := range conns {
		conn, err := tls.Dial("tcp", s.addrs.HTTPS, config)
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		defer conn.Close()
		if answer, err := request(conn, host); err != nil || !strings.HasPrefix(answer, "HTTP/1.1 200") {
			t.Fatalf("%s before the stop: %q, %v", host, answer, err)
		}
		open[host] = conn
	}

	s.cancel()
	if err := s.wait(); err != nil {
		t.Fatal(err)
	}
	for host, conn := range open {
		answer, err := request(conn, host)
		var timeout net.Error
		if err == nil || (errors.As(err, &timeout) && timeout.Timeout()) || strings.HasPrefix(answer, "HTTP/1.1") {
			t.Errorf("%s after the stop: the connection is still open (answer %q, err %v)", host, answer, err)
		}
	}
}

// With no secrets block there is no login, and with only passthrough hosts there is nothing to decrypt and
// no CA.
func TestStartWithTheAllowlistOnly(t *testing.T) {
	s := startAirlock(t, func(yaml string) string {
		return strings.SplitAfter(yaml, "proxyIp: 127.0.0.1\n")[0] + "allowedHosts:\n  passthrough: [" + testHost + "]\n"
	})
	if s.err != nil {
		t.Fatal(s.err)
	}
	if s.mock.logins.Load() != 0 {
		t.Error("Airlock logged in with no secrets block")
	}
	if _, err := os.Stat(s.files.CAKey); err == nil {
		t.Error("Airlock made a CA that it does not use")
	}
	// Airlock only copies bytes for this host, so the client sees the host's own certificate.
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

// A start that fails must leave no open port: an open port tells a caller that Airlock is ready. The error
// names the step that failed, because the command gives each step its own repair advice.
func TestStartStopsOnAnError(t *testing.T) {
	cases := map[string]struct {
		jwt     string
		edit    func(yaml string) string
		prepare func(t *testing.T, s *started)
		want    string
		step    string
		logins  int32
	}{
		"the token variable is not set": {"", nil, nil, "secrets.infisical.auth.oidc.jwt.env", StepToken, 0},
		"Infisical refuses the token":   {"another-jwt", nil, nil, "the OIDC login to Infisical failed", StepLogin, 0},
		"a secret does not exist": {"start-jwt", func(yaml string) string { return strings.Replace(yaml, "/ci/KEY", "/ci/NONE", 1) }, nil,
			"can't read the secret that secrets.mappings[0].source (line 21) names: Infisical answered with status 404", StepSecrets, 1},
		// Before the login: an Airlock that can't decrypt must not log in first.
		"the CA can't be used": {"start-jwt", func(yaml string) string { return strings.Replace(yaml, "ca.key", "none/ca.key", 1) }, nil, "tls.caKey can't be created", StepCA, 0},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv(startJWTVariable, tc.jwt)
			s := startAirlock(t, tc.edit)
			if s.err == nil || !strings.Contains(s.err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to mention %q", s.err, tc.want)
			}
			if failed := new(StartError); !errors.As(s.err, &failed) || failed.Step != tc.step {
				t.Errorf("the failed step is %+v, want %q", failed, tc.step)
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

// A caller takes an open port 443 as the sign that Airlock is ready. So it opens last, and a start that fails
// on it leaves no other port open.
func TestPort443OpensLast(t *testing.T) {
	var order []string
	previous := listen
	listen = func(network, address string) (net.Listener, error) {
		order = append(order, address)
		return previous(network, address)
	}
	defer func() { listen = previous }()

	cfg, err := ParseConfig([]byte("version: 1\ndns:\n  proxyIp: 127.0.0.1\nallowedHosts:\n  passthrough: [example.com]\n"))
	if err != nil {
		t.Fatal(err)
	}
	free := func() string {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	taken, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	addrs := Addresses{DNS: freeDNSAddress(t), HTTP: free(), HTTPS: taken.Addr().String()}
	_, err = start(context.Background(), cfg, addrs, nil, nil, io.Discard)
	if failed := new(StartError); !errors.As(err, &failed) || failed.Step != StepListen {
		t.Fatalf("on a port that another program holds: error = %v, want the listen step", err)
	}
	if len(order) != 3 || order[2] != addrs.HTTPS {
		t.Errorf("the ports opened in the order %v, want port 443 (%s) last", order, addrs.HTTPS)
	}
	for name, address := range map[string]string{"DNS": addrs.DNS, "HTTP": addrs.HTTP} {
		if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
			conn.Close()
			t.Errorf("the %s port stayed open after the start failed", name)
		}
	}
}
