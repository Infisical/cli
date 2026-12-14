package broker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The httptest certificate is valid for example.com, so that is the open host in these tests.
const testHost = "example.com"

type harness struct {
	t        *testing.T
	server   *Server
	upstream *httptest.Server
	plain    *httptest.Server
	tlsAddr  string
	httpAddr string
	log      *syncBuffer
	dialed   chan string
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func echo(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "path=%s auth=%q app=%q upgrade=%q connection=%q settings=%q original=%q rewrite=%q", r.URL.Path, r.Header.Get("Authorization"),
		r.Header.Get("X-App-Key"), r.Header.Get("Upgrade"), r.Header.Get("Connection"), r.Header.Get("HTTP2-Settings"),
		r.Header.Get("X-Original-URL"), r.Header.Get("X-Rewrite-URL"))
}

func newHarness(t *testing.T, cfg *Config, secrets map[string]string) *harness {
	t.Helper()
	h := &harness{t: t, log: &syncBuffer{}, dialed: make(chan string, 16)}
	h.upstream = httptest.NewTLSServer(http.HandlerFunc(echo))
	h.plain = httptest.NewServer(http.HandlerFunc(echo))
	t.Cleanup(h.upstream.Close)
	t.Cleanup(h.plain.Close)

	roots := x509.NewCertPool()
	roots.AddCert(h.upstream.Certificate())
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		h.dialed <- address
		target := h.upstream.Listener.Addr().String()
		if strings.HasSuffix(address, ":80") {
			target = h.plain.Listener.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", target)
	}
	server, err := NewServer(cfg, secrets, dial, &tls.Config{RootCAs: roots}, h.log)
	if err != nil {
		t.Fatal(err)
	}
	h.server = server

	tlsListener, _ := net.Listen("tcp", "127.0.0.1:0")
	httpListener, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { tlsListener.Close(); httpListener.Close() })
	go server.ServeTLS(tlsListener)
	go server.ServeHTTP(httpListener)
	h.tlsAddr, h.httpAddr = tlsListener.Addr().String(), httpListener.Addr().String()
	return h
}

// client sends every connection to the broker, as the firewall redirect does. brokerCA selects which CA the
// client trusts: the broker's (an intercepted host) or the upstream's own (a host the broker only copies).
func (h *harness) client(brokerCA bool) *http.Client {
	roots := x509.NewCertPool()
	if brokerCA {
		roots.AppendCertsFromPEM(h.server.RootPEM())
	} else {
		roots.AddCert(h.upstream.Certificate())
	}
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			target := h.tlsAddr
			if strings.HasSuffix(address, ":80") {
				target = h.httpAddr
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", target)
		},
	}}
}

func (h *harness) get(client *http.Client, url string, headers ...string) (int, string, error) {
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), nil
}

// raw sends a request line the Go client would normalize, over TLS to an intercepted host.
func (h *harness) raw(request string) int {
	h.t.Helper()
	status, _ := h.rawBody(request)
	return status
}

func (h *harness) rawBody(request string) (int, string) {
	h.t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(h.server.RootPEM())
	conn, err := tls.Dial("tcp", h.tlsAddr, &tls.Config{RootCAs: roots, ServerName: testHost})
	if err != nil {
		h.t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, request)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// rawPlain sends a request to the port 80 side.
func (h *harness) rawPlain(request string) (int, string) {
	h.t.Helper()
	conn, err := net.Dial("tcp", h.httpAddr)
	if err != nil {
		h.t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, request)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func (h *harness) noDial(what string) {
	h.t.Helper()
	select {
	case address := <-h.dialed:
		h.t.Errorf("%s: the broker dialed %s", what, address)
	default:
	}
}

func baseConfig() *Config {
	return &Config{Version: 1}
}

func TestOpenHostIsCopiedNotIntercepted(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts = []string{testHost}
	h := newHarness(t, cfg, nil)

	// The client trusts only the upstream's certificate, so success proves the broker did not terminate TLS.
	status, body, err := h.get(h.client(false), "https://"+testHost+"/a")
	if err != nil || status != 200 || !strings.Contains(body, "path=/a") {
		t.Fatalf("status %d, body %q, err %v", status, body, err)
	}
	if dialed := <-h.dialed; dialed != testHost+":443" {
		t.Errorf("the broker dialed %q, want the host by name", dialed)
	}
	if !strings.Contains(h.log.String(), `"action":"allow"`) {
		t.Errorf("no allow line in the log: %s", h.log.String())
	}
}

func TestClosedHostIsRefused(t *testing.T) {
	h := newHarness(t, baseConfig(), nil)
	if _, _, err := h.get(h.client(false), "https://"+testHost+"/"); err == nil {
		t.Fatal("a request to a closed host succeeded")
	}
	if !strings.Contains(h.log.String(), `"action":"deny"`) {
		t.Errorf("no deny line in the log: %s", h.log.String())
	}
	select {
	case address := <-h.dialed:
		t.Errorf("the broker dialed %s for a closed host", address)
	default:
	}
}

func TestWarnLetsAClosedHostThrough(t *testing.T) {
	cfg := baseConfig()
	cfg.Warn = true
	h := newHarness(t, cfg, nil)
	status, _, err := h.get(h.client(false), "https://"+testHost+"/")
	if err != nil || status != 200 {
		t.Fatalf("status %d, err %v", status, err)
	}
	if !strings.Contains(h.log.String(), `"action":"warn"`) {
		t.Errorf("no warn line in the log: %s", h.log.String())
	}
}

func secretConfig() (*Config, map[string]string) {
	cfg := baseConfig()
	cfg.SecretMap = []SecretRule{{Host: testHost + "/token*", Header: &HeaderAction{Name: "Authorization", Bearer: "/ci/TOKEN"}}}
	return cfg, map[string]string{"/ci/TOKEN": "s3cret"}
}

func TestSecretIsSetOnAMatchingRequest(t *testing.T) {
	cfg, secrets := secretConfig()
	h := newHarness(t, cfg, secrets)
	// The client's own value is replaced, and it can't strip the header by naming it hop-by-hop.
	status, body, err := h.get(h.client(true), "https://"+testHost+"/token?scope=push", "Authorization", "Bearer dummy", "Connection", "Authorization")
	if err != nil || status != 200 || !strings.Contains(body, `auth="Bearer s3cret"`) {
		t.Fatalf("status %d, body %q, err %v", status, body, err)
	}
	if strings.Contains(h.log.String(), "s3cret") {
		t.Errorf("the log holds the secret: %s", h.log.String())
	}
	if !strings.Contains(h.log.String(), `"action":"inject"`) {
		t.Errorf("no inject line in the log: %s", h.log.String())
	}

	// The rule has a path, so another path on the same host is closed.
	if status, _, _ := h.get(h.client(true), "https://"+testHost+"/other"); status != 403 {
		t.Errorf("a path outside the rule returned %d, want 403", status)
	}
}

// A service can need two credentials, such as an API key and an application key.
func TestEveryMatchingSecretRuleApplies(t *testing.T) {
	cfg := baseConfig()
	cfg.SecretMap = []SecretRule{
		{Host: testHost + "/token*", Header: &HeaderAction{Name: "Authorization", Bearer: "/ci/TOKEN"}},
		{Host: testHost, Header: &HeaderAction{Name: "X-App-Key", Value: "/ci/APP"}},
		// The host pattern overlaps the first rule's and names the same header: the first rule wins.
		{Host: testHost, Header: &HeaderAction{Name: "authorization", Value: "/ci/LATER"}},
	}
	h := newHarness(t, cfg, map[string]string{"/ci/TOKEN": "s3cret", "/ci/APP": "app-key", "/ci/LATER": "later"})

	status, body, err := h.get(h.client(true), "https://"+testHost+"/token")
	if err != nil || status != 200 || !strings.Contains(body, `auth="Bearer s3cret" app="app-key"`) {
		t.Fatalf("status %d, body %q, err %v: want both headers, with the first rule's Authorization", status, body, err)
	}
	if !strings.Contains(h.log.String(), `"header":"Authorization,X-App-Key"`) {
		t.Errorf("the log does not name both headers: %s", h.log.String())
	}
	for _, value := range []string{"s3cret", "app-key", "later"} {
		if strings.Contains(h.log.String(), value) {
			t.Errorf("the log holds the secret %q", value)
		}
	}

	// Outside the first rule's path, only the rules without a path apply.
	if _, body, _ := h.get(h.client(true), "https://"+testHost+"/other"); !strings.Contains(body, `auth="later" app="app-key"`) {
		t.Errorf("body %q: want the rules that match this path", body)
	}
}

func TestNoSecretOnPlainHTTP(t *testing.T) {
	cfg, secrets := secretConfig()
	h := newHarness(t, cfg, secrets)
	if status, _, _ := h.get(h.client(true), "http://"+testHost+"/token"); status != 403 {
		t.Errorf("a secretMap rule opened port 80: status %d", status)
	}

	cfg.AllowedHosts = []string{testHost}
	h = newHarness(t, cfg, secrets)
	status, body, err := h.get(h.client(true), "http://"+testHost+"/token")
	if err != nil || status != 200 || !strings.Contains(body, `auth=""`) {
		t.Errorf("status %d, body %q, err %v: want the request forwarded with no secret", status, body, err)
	}
}

func TestPathRule(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts = []string{testHost + "/Infisical/*"}
	h := newHarness(t, cfg, nil)
	client := h.client(true)

	if status, body, _ := h.get(client, "https://"+testHost+"/Infisical/cli"); status != 200 || !strings.Contains(body, "path=/Infisical/cli") {
		t.Errorf("an open path returned %d %q", status, body)
	}
	if status, _, _ := h.get(client, "https://"+testHost+"/attacker/repo"); status != 403 {
		t.Errorf("a closed path returned %d, want 403", status)
	}
	for _, path := range []string{
		"/Infisical/../attacker/repo", "/Infisical/%2e%2e/attacker", "/Infisical/..%2Fattacker", `/Infisical/..\attacker`,
		// Tomcat and Spring drop the ;part and then resolve the dots.
		"/Infisical/..;/attacker", "/Infisical/..;x=1/attacker", "/Infisical/%2e%2e%3b/attacker",
		// An upstream that decodes twice, one that reads an overlong dot, and one that merges slashes.
		"/Infisical/%252e%252e/attacker", "/Infisical/%c0%ae%c0%ae/attacker", "/Infisical//attacker", "/Infisical/..%20/attacker",
		// The overlong dot as raw bytes. The request line has no escape to refuse, but Go sends these bytes
		// upstream as %C0%AE, so the check must judge the form that is sent.
		"/Infisical/\xc0\xae\xc0\xae/attacker",
	} {
		if status := h.raw("GET " + path + " HTTP/1.1\r\nHost: " + testHost + "\r\n\r\n"); status != 400 {
			t.Errorf("%s returned %d, want 400", path, status)
		}
	}
}

func TestInterceptedRequestIsChecked(t *testing.T) {
	cfg, secrets := secretConfig()
	h := newHarness(t, cfg, secrets)
	if status := h.raw("GET /token HTTP/1.1\r\nHost: other.test\r\n\r\n"); status != http.StatusMisdirectedRequest {
		t.Errorf("a Host that differs from the server name returned %d, want 421", status)
	}
	// The upstream in this test echoes the Authorization header, as a server does for TRACE. Some servers
	// match the method without case, so every spelling must stop at the broker.
	for _, method := range []string{"TRACE", "trace", "Trace", "tRaCe", "TRACK", "track"} {
		status, body := h.rawBody(method + " /token HTTP/1.1\r\nHost: " + testHost + "\r\n\r\n")
		if status != 400 || strings.Contains(body, "s3cret") {
			t.Errorf("%s returned %d, body %q, want 400 and no secret", method, status, body)
		}
	}
	if status := h.raw("GET http://" + testHost + "/token HTTP/1.1\r\nHost: " + testHost + "\r\n\r\n"); status != 400 {
		t.Errorf("an absolute-form target returned %d, want 400", status)
	}
}

// A path rule covers whole segments. A plain prefix would open /InfisicalEvil for the rule /Infisical, and
// would send a secret meant for /v1/users to /v1/users-export.
func TestPathRuleEndsOnASegment(t *testing.T) {
	for _, pattern := range []string{"/Infisical", "/Infisical/", "/Infisical*", "/Infisical/*"} {
		cfg := baseConfig()
		cfg.AllowedHosts = []string{testHost + pattern}
		h := newHarness(t, cfg, nil)
		client := h.client(true)
		for path, want := range map[string]int{"/Infisical": 200, "/Infisical/cli": 200, "/InfisicalEvil/repo": 403, "/Infisical-x": 403, "/infisical/cli": 403} {
			if status, _, _ := h.get(client, "https://"+testHost+path); status != want {
				t.Errorf("rule %s, path %s: status %d, want %d", pattern, path, status, want)
			}
		}
	}

	cfg := baseConfig()
	cfg.SecretMap = []SecretRule{{Host: testHost + "/v1/users", Header: &HeaderAction{Name: "Authorization", Bearer: "/ci/TOKEN"}}}
	h := newHarness(t, cfg, map[string]string{"/ci/TOKEN": "s3cret"})
	if status, body, _ := h.get(h.client(true), "https://"+testHost+"/v1/users/7"); status != 200 || !strings.Contains(body, `auth="Bearer s3cret"`) {
		t.Errorf("a path below the rule: status %d, body %q", status, body)
	}
	if status, body, _ := h.get(h.client(true), "https://"+testHost+"/v1/users-export/all"); status != 403 || strings.Contains(body, "s3cret") {
		t.Errorf("/v1/users-export/all: status %d, body %q, want 403 and no secret", status, body)
	}
}

// Some servers route on these headers and not on the request path.
func TestPathOverrideHeadersAreRemoved(t *testing.T) {
	cfg, secrets := secretConfig()
	h := newHarness(t, cfg, secrets)
	status, body := h.rawBody("GET /token HTTP/1.1\r\nHost: " + testHost + "\r\nX-Original-URL: /admin\r\nX-Rewrite-URL: /admin\r\n\r\n")
	if status != 200 || !strings.Contains(body, `original="" rewrite=""`) {
		t.Errorf("status %d, body %q, want both headers removed", status, body)
	}
}

// Warn mode lets closed hosts through so that a team can build its host list. The Infisical host is the
// exception: a step can get an OIDC token of its own, and with that host open it could log in.
func TestWarnModeKeepsTheInfisicalHostClosed(t *testing.T) {
	cfg := baseConfig()
	cfg.Warn = true
	cfg.Infisical.Domain = "https://" + strings.ToUpper(testHost) + "."
	h := newHarness(t, cfg, nil)
	if _, _, err := h.get(h.client(false), "https://"+testHost+"/api/v1/auth/oidc-auth/login"); err == nil {
		t.Error("warn mode opened the Infisical host on port 443")
	}
	if status, _ := h.rawPlain("GET /api HTTP/1.1\r\nHost: " + testHost + "\r\n\r\n"); status != 403 {
		t.Errorf("warn mode on port 80: status %d, want 403", status)
	}
	h.noDial("the Infisical host in warn mode")
	if !strings.Contains(h.log.String(), `"action":"deny"`) || strings.Contains(h.log.String(), `"action":"warn"`) {
		t.Errorf("log: %s", h.log.String())
	}
}

// "::ffff:101:101%a.example.com" matches *.example.com as text, and a dialer reads it as the address 1.1.1.1.
func TestAServerNameThatIsNotAHostNameIsRefused(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts = []string{"*.example.com"}
	h := newHarness(t, cfg, nil)
	for _, host := range []string{"::ffff:101:101%a.example.com", "[::ffff:101:101%25a.example.com]", "a/b.example.com"} {
		if status, _ := h.rawPlain("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n"); status != 400 {
			t.Errorf("Host %q: status %d, want 400", host, status)
		}
	}
	h.noDial("a server name that is not a host name")
	if status, _ := h.rawPlain("GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n"); status != 200 {
		t.Errorf("a real name under the wildcard: status %d, want 200", status)
	}
}

type flakyListener struct {
	net.Listener
	failures int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failures > 0 {
		l.failures--
		return nil, syscall.EMFILE
	}
	return l.Listener.Accept()
}

// A job can make accept fail with "too many open files". If the loop returned, the daemon would exit.
func TestAcceptLoopSurvivesErrors(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		done <- acceptLoop(&flakyListener{Listener: inner, failures: 3}, func(conn net.Conn) { conn.Close(); got <- struct{}{} })
	}()
	conn, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	select {
	case <-got:
	case err := <-done:
		t.Fatalf("the loop returned after an accept error: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no connection was accepted after the errors")
	}
	inner.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Errorf("after close: %v", err)
	}
}

// After a 101 the reverse proxy copies bytes that the handler never sees. An h2c upgrade would carry new
// requests past the path rules, so only a WebSocket upgrade reaches the upstream.
func TestOnlyWebSocketUpgradesReachTheUpstream(t *testing.T) {
	cfg, secrets := secretConfig()
	h := newHarness(t, cfg, secrets)

	status, body := h.rawBody("GET /token HTTP/1.1\r\nHost: " + testHost + "\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n")
	if status != 200 || !strings.Contains(body, `upgrade="" connection="" settings=""`) || !strings.Contains(body, `auth="Bearer s3cret"`) {
		t.Errorf("an h2c upgrade: status %d, body %q, want a plain request with no upgrade headers", status, body)
	}
	// The settings header alone, outside the Connection list, must not get through either.
	if _, body := h.rawBody("GET /token HTTP/1.1\r\nHost: " + testHost + "\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n"); !strings.Contains(body, `upgrade="" connection="" settings=""`) {
		t.Errorf("an h2c upgrade with a loose settings header: body %q", body)
	}
	if _, body := h.rawBody("GET /token HTTP/1.1\r\nHost: " + testHost + "\r\nConnection: Upgrade\r\nUpgrade: websocket, h2c\r\n\r\n"); !strings.Contains(body, `upgrade=""`) {
		t.Errorf("a list of upgrades: body %q", body)
	}
	if _, body := h.rawBody("GET /token HTTP/1.1\r\nHost: " + testHost + "\r\nConnection: Upgrade\r\nUpgrade: WebSocket\r\n\r\n"); !strings.Contains(body, `upgrade="WebSocket" connection="Upgrade"`) {
		t.Errorf("a WebSocket upgrade was not passed on: body %q", body)
	}
}

func TestNoServerNameIsRefused(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts = []string{testHost}
	h := newHarness(t, cfg, nil)
	conn, err := tls.Dial("tcp", h.tlsAddr, &tls.Config{InsecureSkipVerify: true})
	if err == nil {
		conn.Close()
		t.Fatal("a handshake with no server name succeeded")
	}
}

func TestSecretWithALineBreakIsRefused(t *testing.T) {
	cfg, _ := secretConfig()
	if _, err := NewServer(cfg, map[string]string{"/ci/TOKEN": "a\r\nX-Evil: 1"}, nil, nil, io.Discard); err == nil {
		t.Fatal("a secret with a line break was accepted as a header value")
	}
}

func TestBasicHeaderValue(t *testing.T) {
	value, err := headerValue(&HeaderAction{Name: "Authorization", Basic: &BasicAuth{Username: "/u", Password: "/p"}}, map[string]string{"/u": "user", "/p": "pass"})
	if err != nil || value != "Basic dXNlcjpwYXNz" {
		t.Errorf("value %q, err %v", value, err)
	}
}

// The broker is the one user the firewall exempts, so it must not become a route to internal addresses. This
// tests the dialer that the daemon really uses, with a listener that would answer: with a plain dialer in
// its place, the first case connects.
func TestUpstreamDialRefusesInternalAddresses(t *testing.T) {
	local, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	dial, err := upstreamDialer("127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{local.Addr().String(), "169.254.169.254:443", "10.0.0.1:443", "168.63.129.16:80", "[::ffff:127.0.0.1]:" + strings.TrimPrefix(local.Addr().String(), "127.0.0.1:")} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := dial(ctx, "tcp", address)
		cancel()
		if err == nil {
			conn.Close()
			t.Errorf("the daemon's dialer connected to %s", address)
		}
	}
}
