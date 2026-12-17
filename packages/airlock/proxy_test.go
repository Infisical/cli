package airlock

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
	ca       *certAuthority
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
	fmt.Fprintf(w, "path=%s auth=%q app=%q upgrade=%q connection=%q settings=%q original=%q rewrite=%q method=%s query=%s", r.URL.Path, r.Header.Get("Authorization"),
		r.Header.Get("X-App-Key"), r.Header.Get("Upgrade"), r.Header.Get("Connection"), r.Header.Get("HTTP2-Settings"),
		r.Header.Get("X-Original-URL")+r.Header.Get("X_Original_URL"), r.Header.Get("X-Rewrite-URL")+r.Header.Get("X_Rewrite_URL"), r.Method, r.URL.RawQuery)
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
	h.ca = testCA(t)
	server, err := NewServer(cfg, secrets, h.ca, dial, &tls.Config{RootCAs: roots}, h.log)
	if err != nil {
		t.Fatal(err)
	}
	h.server = server
	t.Cleanup(server.Close)

	tlsListener, _ := net.Listen("tcp", "127.0.0.1:0")
	httpListener, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { tlsListener.Close(); httpListener.Close() })
	go server.ServeTLS(tlsListener)
	go server.ServeHTTP(httpListener)
	h.tlsAddr, h.httpAddr = tlsListener.Addr().String(), httpListener.Addr().String()
	return h
}

// client sends every connection to Airlock, as a client does after Airlock's DNS answer. airlockCA selects which CA the
// client trusts: Airlock's (an intercepted host) or the upstream's own (a host Airlock only copies).
func (h *harness) client(airlockCA bool) *http.Client {
	roots := x509.NewCertPool()
	if airlockCA {
		roots.AddCert(h.ca.cert)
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
	return h.do(client, http.MethodGet, url, headers...)
}

func (h *harness) do(client *http.Client, method, url string, headers ...string) (int, string, error) {
	req, _ := http.NewRequest(method, url, nil)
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
	roots.AddCert(h.ca.cert)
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
		h.t.Errorf("%s: Airlock dialed %s", what, address)
	default:
	}
}

func baseConfig() *Config {
	return &Config{Version: 1}
}

func on(domain string, paths ...string) RequestRule {
	return RequestRule{Domain: domain, Paths: paths}
}

// bearer is a mapping that sets the headers to "Bearer <secret>".
func bearer(ref string, headers []string, rules ...RequestRule) Mapping {
	return Mapping{Source: Sources{{Name: "token", Ref: ref}}, Replace: &Replace{Headers: headers, Format: "Bearer {{ .token }}"}, Rules: rules}
}

// asIs is a mapping with no format: the header gets the secret as it is.
func asIs(ref string, headers []string, rules ...RequestRule) Mapping {
	return Mapping{Source: Sources{{Name: "value", Ref: ref}}, Replace: &Replace{Headers: headers}, Rules: rules}
}

func TestPassthroughHostIsCopiedNotDecrypted(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts.Passthrough = []string{testHost}
	h := newHarness(t, cfg, nil)

	// The client trusts only the upstream's certificate, so success proves Airlock did not terminate TLS.
	status, body, err := h.get(h.client(false), "https://"+testHost+"/a")
	if err != nil || status != 200 || !strings.Contains(body, "path=/a") {
		t.Fatalf("status %d, body %q, err %v", status, body, err)
	}
	if dialed := <-h.dialed; dialed != testHost+":443" {
		t.Errorf("Airlock dialed %q, want the host by name", dialed)
	}
	if !strings.Contains(h.log.String(), `"action":"allow"`) || !strings.Contains(h.log.String(), `"rule":"allowedHosts.passthrough[0]"`) {
		t.Errorf("no allow line for the passthrough line in the log: %s", h.log.String())
	}
}

// An open domain is decrypted. Inside a connection that Airlock only copies, a client can name another site
// in the Host header, and a server that holds many sites would serve it.
func TestOpenDomainIsDecrypted(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts.Domains = []string{testHost}
	h := newHarness(t, cfg, nil)

	if _, _, err := h.get(h.client(false), "https://"+testHost+"/a"); err == nil {
		t.Fatal("a client that trusts only the host's own certificate connected: the domain was not decrypted")
	}
	if status, body, err := h.get(h.client(true), "https://"+testHost+"/a"); err != nil || status != 200 || !strings.Contains(body, "path=/a") {
		t.Fatalf("status %d, body %q, err %v", status, body, err)
	}
	if !strings.Contains(h.log.String(), `"rule":"allowedHosts.domains[0]"`) {
		t.Errorf("no allow line for the domain in the log: %s", h.log.String())
	}
	if status := h.raw("GET /private HTTP/1.1\r\nHost: restricted.example\r\n\r\n"); status != http.StatusMisdirectedRequest {
		t.Errorf("a request for another site in a connection for %s returned %d, want 421", testHost, status)
	}
}

// A passthrough line is the stated exception to a wider domain line. But a rule and a mapping decide by the
// request, so their hosts are decrypted also when a passthrough line covers them.
func TestPassthroughAndTheOtherLines(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts.Domains = []string{"*.com"}
	cfg.AllowedHosts.Passthrough = []string{testHost}
	h := newHarness(t, cfg, nil)
	if status, _, err := h.get(h.client(false), "https://"+testHost+"/a"); err != nil || status != 200 {
		t.Errorf("a passthrough host under a domain wildcard was decrypted: status %d, err %v", status, err)
	}

	cfg, secrets := secretConfig()
	cfg.AllowedHosts.Passthrough = []string{"*.com"}
	h = newHarness(t, cfg, secrets)
	if _, _, err := h.get(h.client(false), "https://"+testHost+"/token"); err == nil {
		t.Error("the host of a mapping was copied and not decrypted, because a passthrough wildcard covers it")
	}
	if status, body, _ := h.get(h.client(true), "https://"+testHost+"/token"); status != 200 || !strings.Contains(body, `auth="Bearer s3cret"`) {
		t.Errorf("the mapping did not set its secret: status %d, body %q", status, body)
	}

	cfg = baseConfig()
	cfg.AllowedHosts.Passthrough = []string{"*.com"}
	cfg.AllowedHosts.Rules = []RequestRule{on(testHost, "/open")}
	h = newHarness(t, cfg, nil)
	if _, _, err := h.get(h.client(false), "https://"+testHost+"/closed"); err == nil {
		t.Error("the host of a rule was copied and not decrypted, because a passthrough wildcard covers it")
	}
	if status, _, _ := h.get(h.client(true), "https://"+testHost+"/closed"); status != 403 {
		t.Errorf("a path outside the rule returned %d, want 403", status)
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
		t.Errorf("Airlock dialed %s for a closed host", address)
	default:
	}
}

func TestWarnLetsAClosedHostThrough(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts.Warn = true
	h := newHarness(t, cfg, nil)
	status, _, err := h.get(h.client(false), "https://"+testHost+"/")
	if err != nil || status != 200 {
		t.Fatalf("status %d, err %v", status, err)
	}
	if !strings.Contains(h.log.String(), `"action":"warn"`) {
		t.Errorf("no warn line in the log: %s", h.log.String())
	}
}

// Secrets with no allowlist: warn mode lets every host through, and a mapping still sets its secret,
// because a mapping opens its own requests.
func TestWarnModeStillSetsSecrets(t *testing.T) {
	cfg, secrets := secretConfig()
	cfg.AllowedHosts.Warn = true
	h := newHarness(t, cfg, secrets)
	if status, body, _ := h.get(h.client(true), "https://"+testHost+"/token"); status != 200 || !strings.Contains(body, `auth="Bearer s3cret"`) {
		t.Errorf("a request the mapping names: status %d, body %q, want the secret", status, body)
	}
	// A request the mapping does not name passes as any other request does in warn mode, with no secret.
	if status, body, _ := h.get(h.client(true), "https://"+testHost+"/other"); status != 200 || !strings.Contains(body, `auth=""`) {
		t.Errorf("a request outside the mapping: status %d, body %q, want it through with no secret", status, body)
	}
	if log := h.log.String(); !strings.Contains(log, `"action":"replace"`) || !strings.Contains(log, `"action":"warn"`) {
		t.Errorf("the log needs one replace line and one warn line: %s", log)
	}
}

func secretConfig() (*Config, map[string]string) {
	cfg := baseConfig()
	cfg.Secrets = &Secrets{Mappings: []Mapping{bearer("/ci/TOKEN", []string{"Authorization"}, on(testHost, "/token*"))}}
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
	if !strings.Contains(h.log.String(), `"action":"replace"`) || !strings.Contains(h.log.String(), `"rule":"secrets.mappings[0].rules[0]"`) {
		t.Errorf("no replace line that names the mapping in the log: %s", h.log.String())
	}

	// The rule has a path, so another path on the same host is closed.
	if status, _, _ := h.get(h.client(true), "https://"+testHost+"/other"); status != 403 {
		t.Errorf("a path outside the rule returned %d, want 403", status)
	}
}

// A service can need two credentials, such as an API key and an application key.
func TestEveryMatchingMappingApplies(t *testing.T) {
	cfg := baseConfig()
	cfg.Secrets = &Secrets{Mappings: []Mapping{
		bearer("/ci/TOKEN", []string{"Authorization"}, on(testHost, "/token*")),
		asIs("/ci/APP", []string{"X-App-Key"}, on(testHost)),
		// The rule overlaps the first mapping's and names the same header: the first mapping wins.
		asIs("/ci/LATER", []string{"authorization"}, on(testHost)),
	}}
	h := newHarness(t, cfg, map[string]string{"/ci/TOKEN": "s3cret", "/ci/APP": "app-key", "/ci/LATER": "later"})

	status, body, err := h.get(h.client(true), "https://"+testHost+"/token")
	if err != nil || status != 200 || !strings.Contains(body, `auth="Bearer s3cret" app="app-key"`) {
		t.Fatalf("status %d, body %q, err %v: want both headers, with the first mapping's Authorization", status, body, err)
	}
	if !strings.Contains(h.log.String(), `"header":"Authorization,X-App-Key"`) {
		t.Errorf("the log does not name both headers: %s", h.log.String())
	}
	for _, value := range []string{"s3cret", "app-key", "later"} {
		if strings.Contains(h.log.String(), value) {
			t.Errorf("the log holds the secret %q", value)
		}
	}

	// Outside the first mapping's path, only the mappings without a path apply.
	if _, body, _ := h.get(h.client(true), "https://"+testHost+"/other"); !strings.Contains(body, `auth="later" app="app-key"`) {
		t.Errorf("body %q: want the mappings that match this path", body)
	}
}

func TestNoSecretOnPlainHTTP(t *testing.T) {
	cfg, secrets := secretConfig()
	h := newHarness(t, cfg, secrets)
	if status, _, _ := h.get(h.client(true), "http://"+testHost+"/token"); status != 403 {
		t.Errorf("a mapping opened port 80: status %d", status)
	}

	cfg.AllowedHosts.Domains = []string{testHost}
	h = newHarness(t, cfg, secrets)
	status, body, err := h.get(h.client(true), "http://"+testHost+"/token")
	if err != nil || status != 200 || !strings.Contains(body, `auth=""`) {
		t.Errorf("status %d, body %q, err %v: want the request forwarded with no secret", status, body, err)
	}
}

func TestPathRule(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts.Rules = []RequestRule{on(testHost, "/Infisical/*")}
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
	// match the method without case, so every spelling must stop at Airlock.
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
		cfg.AllowedHosts.Rules = []RequestRule{on(testHost, pattern)}
		h := newHarness(t, cfg, nil)
		client := h.client(true)
		for path, want := range map[string]int{"/Infisical": 200, "/Infisical/cli": 200, "/InfisicalEvil/repo": 403, "/Infisical-x": 403, "/infisical/cli": 403} {
			if status, _, _ := h.get(client, "https://"+testHost+path); status != want {
				t.Errorf("rule %s, path %s: status %d, want %d", pattern, path, status, want)
			}
		}
	}

	cfg := baseConfig()
	cfg.Secrets = &Secrets{Mappings: []Mapping{bearer("/ci/TOKEN", []string{"Authorization"}, on(testHost, "/v1/users"))}}
	h := newHarness(t, cfg, map[string]string{"/ci/TOKEN": "s3cret"})
	if status, body, _ := h.get(h.client(true), "https://"+testHost+"/v1/users/7"); status != 200 || !strings.Contains(body, `auth="Bearer s3cret"`) {
		t.Errorf("a path below the rule: status %d, body %q", status, body)
	}
	if status, body, _ := h.get(h.client(true), "https://"+testHost+"/v1/users-export/all"); status != 403 || strings.Contains(body, "s3cret") {
		t.Errorf("/v1/users-export/all: status %d, body %q, want 403 and no secret", status, body)
	}
}

// A method rule opens only the methods it names, on both ports.
func TestMethodRule(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts.Rules = []RequestRule{{Domain: testHost, Methods: []string{"get", "POST"}, Paths: []string{"/repos"}}}
	h := newHarness(t, cfg, nil)
	client := h.client(true)
	for request, want := range map[[2]string]int{
		{"GET", "/repos/x"}: 200, {"POST", "/repos/x"}: 200, {"DELETE", "/repos/x"}: 403, {"HEAD", "/repos/x"}: 403, {"PUT", "/repos/x"}: 403,
		{"GET", "/user"}: 403, {"POST", "/user"}: 403,
	} {
		if status, _, _ := h.do(client, request[0], "https://"+testHost+request[1]); status != want {
			t.Errorf("%s %s: status %d, want %d", request[0], request[1], status, want)
		}
	}
	// The method is compared in upper case, as for TRACE: a server can match it without case.
	if status := h.raw("delete /repos/x HTTP/1.1\r\nHost: " + testHost + "\r\n\r\n"); status != 403 {
		t.Errorf("a lower-case method outside the rule returned %d, want 403", status)
	}
	if status, body := h.rawBody("get /repos/x HTTP/1.1\r\nHost: " + testHost + "\r\n\r\n"); status != 200 || !strings.Contains(body, "method=get") {
		t.Errorf("a lower-case method inside the rule: status %d, body %q", status, body)
	}
	if status, _ := h.rawPlain("DELETE /repos/x HTTP/1.1\r\nHost: " + testHost + "\r\n\r\n"); status != 403 {
		t.Errorf("port 80, a method outside the rule: status %d, want 403", status)
	}
	if status, _ := h.rawPlain("GET /repos/x HTTP/1.1\r\nHost: " + testHost + "\r\n\r\n"); status != 200 {
		t.Errorf("port 80, a method inside the rule: status %d, want 200", status)
	}
}

// Rails, Laravel and Symfony perform the method that a header or the query names. A rule that judged the
// method on the wire would open a DELETE to a host that allows only POST.
func TestMethodOverrideIsRefused(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts.Rules = []RequestRule{{Domain: testHost, Methods: []string{"GET", "POST"}}}
	h := newHarness(t, cfg, nil)
	post := func(target, header string) string {
		return "POST " + target + " HTTP/1.1\r\nHost: " + testHost + "\r\n" + header + "Content-Length: 0\r\n\r\n"
	}
	for name, request := range map[string]string{
		"X-HTTP-Method-Override":   post("/x", "X-HTTP-Method-Override: DELETE\r\n"),
		"X-Method-Override":        post("/x", "x-method-override: DELETE\r\n"),
		"X-HTTP-Method":            post("/x", "X-HTTP-Method: DELETE\r\n"),
		"an override with no name": post("/x", "X-HTTP-Method-Override:\r\n"),
		// Some servers read a name with "_" as the name with "-".
		"a name with underscores": post("/x", "X_HTTP_Method_Override: DELETE\r\n"),
		"in lower case too":       post("/x", "x_method_override: DELETE\r\n"),
		"the query":               post("/x?a=1&_method=DELETE", ""),
		// A framework may still read a query that Go can't.
		"a query Go can't parse": post("/x?a=1;_method=DELETE", ""),
		// PHP hands each of these names to the framework as _method.
		"a dot for the underscore":   post("/x?.method=DELETE", ""),
		"an escaped dot":             post("/x?%2Emethod=DELETE", ""),
		"a NUL byte after the name":  post("/x?_method%00x=DELETE", ""),
		"a space before the name":    post("/x?+_method=DELETE", ""),
		"a space, a dot and a NUL":   post("/x?%20.method%00=DELETE", ""),
		"the name with an array key": post("/x?_method[]=DELETE", ""),
	} {
		if status := h.raw(request); status != 400 {
			t.Errorf("%s: status %d, want 400", name, status)
		}
		if status, _ := h.rawPlain(request); status != 400 {
			t.Errorf("%s on port 80: status %d, want 400", name, status)
		}
	}
	h.noDial("a request with a method override")
	// PHP reads the second name as "method": it drops a space at the start, and only then makes "_".
	for _, query := range []string{"method=DELETE", "+method=DELETE", "_METHOD=DELETE", "x_method=DELETE"} {
		if status := h.raw(post("/x?"+query, "")); status != 200 {
			t.Errorf("a request with no override (%s) returned %d, want 200", query, status)
		}
	}

	// On a host with no method rule the header is the application's own business.
	cfg = baseConfig()
	cfg.AllowedHosts.Rules = []RequestRule{on(testHost, "/x")}
	h = newHarness(t, cfg, nil)
	if status := h.raw(post("/x?_method=DELETE", "X-HTTP-Method-Override: DELETE\r\n")); status != 200 {
		t.Errorf("a host with no method rule returned %d, want 200", status)
	}
}

// When two lines of the config name a host, the one that opens less decides.
func TestTheStricterLineWins(t *testing.T) {
	// A wildcard in domains covers the host of a rule. The rule decides, and the host is decrypted for it.
	cfg := baseConfig()
	cfg.AllowedHosts.Domains = []string{"*.com"}
	cfg.AllowedHosts.Rules = []RequestRule{on(testHost, "/Infisical")}
	h := newHarness(t, cfg, nil)
	if status, _, _ := h.get(h.client(true), "https://"+testHost+"/Infisical/cli"); status != 200 {
		t.Errorf("a request the rule opens: status %d, want 200", status)
	}
	if status, _, _ := h.get(h.client(true), "https://"+testHost+"/other"); status != 403 {
		t.Errorf("a request that only the wildcard in domains opens: status %d, want 403", status)
	}
	if status, _ := h.rawPlain("GET /other HTTP/1.1\r\nHost: " + testHost + "\r\n\r\n"); status != 403 {
		t.Errorf("the same on port 80: status %d, want 403", status)
	}
	if !strings.Contains(h.log.String(), `"rule":"allowedHosts.rules[0]"`) || strings.Contains(h.log.String(), "allowedHosts.domains[0]") {
		t.Errorf("the log does not name the rule as the line that decided: %s", h.log.String())
	}

	// A rule limits the host of a mapping. The mapping sets its secret only on a request the rule opens, and
	// opens nothing more.
	cfg = baseConfig()
	cfg.AllowedHosts.Rules = []RequestRule{{Domain: testHost, Methods: []string{"GET"}, Paths: []string{"/v1"}}}
	cfg.Secrets = &Secrets{Mappings: []Mapping{bearer("/ci/TOKEN", []string{"Authorization"}, on(testHost))}}
	secrets := map[string]string{"/ci/TOKEN": "s3cret"}
	h = newHarness(t, cfg, secrets)
	if status, body, _ := h.get(h.client(true), "https://"+testHost+"/v1/x"); status != 200 || !strings.Contains(body, `auth="Bearer s3cret"`) {
		t.Errorf("a request that the rule opens and the mapping names: status %d, body %q", status, body)
	}
	for _, request := range [][2]string{{"POST", "/v1/x"}, {"GET", "/other"}} {
		if status, body, _ := h.do(h.client(true), request[0], "https://"+testHost+request[1]); status != 403 || strings.Contains(body, "s3cret") {
			t.Errorf("%s %s, which only the mapping names: status %d, body %q, want 403", request[0], request[1], status, body)
		}
	}

	// Warn mode lets that request through. It must not also give it the secret: then warn mode would hand
	// out more than the config does.
	cfg.AllowedHosts.Warn = true
	h = newHarness(t, cfg, secrets)
	if status, body, _ := h.do(h.client(true), "POST", "https://"+testHost+"/v1/x"); status != 200 || !strings.Contains(body, `auth=""`) {
		t.Errorf("warn mode, a request the rule does not open: status %d, body %q, want it through with no secret", status, body)
	}
	if !strings.Contains(h.log.String(), `"action":"warn"`) {
		t.Errorf("no warn line in the log: %s", h.log.String())
	}
}

func TestOneMappingSetsSeveralHeaders(t *testing.T) {
	cfg := baseConfig()
	cfg.Secrets = &Secrets{Mappings: []Mapping{bearer("/ci/TOKEN", []string{"authorization", "X-App-Key"}, on(testHost, "/a"), on(testHost, "/b"))}}
	h := newHarness(t, cfg, map[string]string{"/ci/TOKEN": "s3cret"})
	for _, path := range []string{"/a", "/b/c"} {
		if status, body, _ := h.get(h.client(true), "https://"+testHost+path); status != 200 || !strings.Contains(body, `auth="Bearer s3cret" app="Bearer s3cret"`) {
			t.Errorf("%s: status %d, body %q, want both headers", path, status, body)
		}
	}
	if !strings.Contains(h.log.String(), `"rule":"secrets.mappings[0].rules[1]","header":"Authorization,X-App-Key"`) {
		t.Errorf("the log does not name the rule and both headers: %s", h.log.String())
	}
	if status, body, _ := h.get(h.client(true), "https://"+testHost+"/c"); status != 403 || strings.Contains(body, "s3cret") {
		t.Errorf("a path outside both rules: status %d, body %q", status, body)
	}
}

func TestMappingWithAMethod(t *testing.T) {
	cfg := baseConfig()
	cfg.Secrets = &Secrets{Mappings: []Mapping{bearer("/ci/TOKEN", []string{"Authorization"}, RequestRule{Domain: testHost, Methods: []string{"POST"}, Paths: []string{"/hook"}})}}
	secrets := map[string]string{"/ci/TOKEN": "s3cret"}
	h := newHarness(t, cfg, secrets)
	if status, body, _ := h.do(h.client(true), "POST", "https://"+testHost+"/hook"); status != 200 || !strings.Contains(body, `auth="Bearer s3cret"`) {
		t.Errorf("the method of the mapping: status %d, body %q", status, body)
	}
	if status, body, _ := h.get(h.client(true), "https://"+testHost+"/hook"); status != 403 || strings.Contains(body, "s3cret") {
		t.Errorf("another method: status %d, body %q, want 403", status, body)
	}

	// With the host in domains, the other method is open, and still gets no secret.
	cfg.AllowedHosts.Domains = []string{testHost}
	h = newHarness(t, cfg, secrets)
	if status, body, _ := h.get(h.client(true), "https://"+testHost+"/hook"); status != 200 || !strings.Contains(body, `auth=""`) {
		t.Errorf("another method on an open host: status %d, body %q, want it through with no secret", status, body)
	}
	if status, body, _ := h.do(h.client(true), "POST", "https://"+testHost+"/hook"); status != 200 || !strings.Contains(body, `auth="Bearer s3cret"`) {
		t.Errorf("the method of the mapping on an open host: status %d, body %q", status, body)
	}
}

// With no secrets block there is no Infisical host to keep closed, so warn mode treats the cloud host as
// any other host.
func TestFirewallOnlyHasNoInfisicalHost(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts.Warn = true
	h := newHarness(t, cfg, nil)
	if len(h.server.infisicalHosts) != 0 {
		t.Errorf("infisicalHosts = %q, want none", h.server.infisicalHosts)
	}
	if status, _ := h.rawPlain("GET / HTTP/1.1\r\nHost: app.infisical.com\r\n\r\n"); status != 200 {
		t.Errorf("warn mode with no secrets block: status %d, want 200", status)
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
	// Some servers read a name with "_" as the name with "-".
	status, body = h.rawBody("GET /token HTTP/1.1\r\nHost: " + testHost + "\r\nX_Original_URL: /admin\r\nx_rewrite_url: /admin\r\n\r\n")
	if status != 200 || !strings.Contains(body, `original="" rewrite=""`) {
		t.Errorf("status %d, body %q, want both headers removed in the form with \"_\"", status, body)
	}
}

// The query goes to the host as the workload sent it. The standard proxy drops every parameter that it
// can't parse, which changes the request of a workload that did nothing wrong.
func TestQueryIsNotChanged(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts.Domains = []string{testHost}
	h := newHarness(t, cfg, nil)
	const query = "a=1;b=2&c=3&d=%zz"
	if status, body := h.rawBody("GET /a?" + query + " HTTP/1.1\r\nHost: " + testHost + "\r\n\r\n"); status != 200 || !strings.HasSuffix(body, "query="+query) {
		t.Errorf("status %d, body %q, want the query %q", status, body, query)
	}
}

// The workload chooses the host, the method and the path, so it must not choose the size of a log line.
func TestLoggedFieldsHaveALimit(t *testing.T) {
	h := newHarness(t, baseConfig(), nil)
	long := strings.Repeat("a", 20000)
	if status, _ := h.rawPlain(long + " /" + long + " HTTP/1.1\r\nHost: " + long + "\r\n\r\n"); status != 400 {
		t.Fatalf("status %d, want 400", status)
	}
	if line := h.log.String(); len(line) > 3*maxLoggedField+500 || strings.Count(line, `aaa..."`) != 3 {
		t.Errorf("the log line has %d bytes, want the host, the method and the path cut at %d", len(line), maxLoggedField)
	}
}

// Port 80 must go on after an accept error that the standard server loop returns on.
func TestPort80SurvivesAcceptErrors(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts.Passthrough = []string{testHost}
	h := newHarness(t, cfg, nil)
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inner.Close()
	done := make(chan error, 1)
	go func() {
		done <- h.server.ServeHTTP(&flakyListener{Listener: inner, failures: 3, failure: syscall.ENOBUFS})
	}()
	answered := make(chan error, 1)
	go func() {
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + inner.Addr().String() + "/a")
		if err == nil {
			resp.Body.Close()
		}
		answered <- err
	}()
	select {
	case err := <-answered:
		if err != nil {
			t.Errorf("no answer after the accept errors: %v", err)
		}
	case err := <-done:
		t.Fatalf("the server loop returned after an accept error: %v", err)
	}
}

// Warn mode lets closed hosts through so that a team can build its host list. The Infisical host is the
// exception: a step can get an OIDC token of its own, and with that host open it could log in.
func TestWarnModeKeepsTheInfisicalHostClosed(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts.Warn = true
	cfg.Secrets = &Secrets{Infisical: InfisicalConfig{Domain: "https://" + strings.ToUpper(testHost) + "."}}
	h := newHarness(t, cfg, nil)
	if _, _, err := h.get(h.client(false), "https://"+testHost+"/api/v1/auth/oidc-auth/login"); err == nil {
		t.Error("warn mode opened the Infisical host on port 443")
	}
	if status, _ := h.rawPlain("GET /api HTTP/1.1\r\nHost: " + testHost + "\r\n\r\n"); status != 403 {
		t.Errorf("warn mode on port 80: status %d, want 403", status)
	}
	h.noDial("the Infisical host in warn mode")

	// The cloud instance has two names. Warn mode keeps both closed.
	cfg.Secrets.Infisical.Domain = "https://app.infisical.com"
	h = newHarness(t, cfg, nil)
	for _, name := range []string{"app.infisical.com", "us.infisical.com"} {
		if status, _ := h.rawPlain("GET /api HTTP/1.1\r\nHost: " + name + "\r\n\r\n"); status != 403 {
			t.Errorf("warn mode, %s on port 80: status %d, want 403", name, status)
		}
	}
	if !strings.Contains(h.log.String(), `"action":"deny"`) || strings.Contains(h.log.String(), `"action":"warn"`) {
		t.Errorf("log: %s", h.log.String())
	}
}

// "::ffff:101:101%a.example.com" matches *.example.com as text, and a dialer reads it as the address 1.1.1.1.
func TestAServerNameThatIsNotAHostNameIsRefused(t *testing.T) {
	cfg := baseConfig()
	cfg.AllowedHosts.Domains = []string{"*.example.com"}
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
	failure  syscall.Errno // EMFILE when it is not set
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failures > 0 {
		l.failures--
		if l.failure != 0 {
			return nil, l.failure
		}
		return nil, syscall.EMFILE
	}
	return l.Listener.Accept()
}

// A workload can make accept fail with "too many open files". If the loop returned, Airlock would stop.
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
	cfg.AllowedHosts.Domains = []string{testHost}
	h := newHarness(t, cfg, nil)
	conn, err := tls.Dial("tcp", h.tlsAddr, &tls.Config{InsecureSkipVerify: true})
	if err == nil {
		conn.Close()
		t.Fatal("a handshake with no server name succeeded")
	}
}

// After Close, the listener for decrypted connections must give no connection to the server, also when one
// arrives in the same moment.
func TestClosedListenerGivesNoConnection(t *testing.T) {
	for round := 0; round < 100; round++ {
		l := &chanListener{conns: make(chan net.Conn), done: make(chan struct{})}
		client, server := net.Pipe()
		offered := make(chan struct{})
		go func() {
			close(offered)
			select {
			case l.conns <- server:
			case <-time.After(5 * time.Second):
			}
		}()
		// With the connection on offer and the listener closed, Accept has both to choose from.
		<-offered
		time.Sleep(time.Millisecond)
		l.Close()
		if conn, err := l.Accept(); err == nil {
			conn.Close()
			t.Fatalf("round %d: a closed listener gave a connection", round)
		}
		client.Close()
	}
}

// Without a CA Airlock would fail at the first handshake of a host it must decrypt, not at start.
func TestAConfigThatDecryptsNeedsACA(t *testing.T) {
	cfg, secrets := secretConfig()
	if _, err := NewServer(cfg, secrets, nil, nil, nil, io.Discard); err == nil {
		t.Fatal("a server that decrypts a host was built with no CA")
	}
}

func TestSecretWithALineBreakIsRefused(t *testing.T) {
	cfg, _ := secretConfig()
	if _, err := NewServer(cfg, map[string]string{"/ci/TOKEN": "a\r\nX-Evil: 1"}, testCA(t), nil, nil, io.Discard); err == nil {
		t.Fatal("a secret with a line break was accepted as a header value")
	}
}

func TestFormat(t *testing.T) {
	basic := Mapping{Source: Sources{{Name: "username", Ref: "/u"}, {Name: "password", Ref: "/p"}}, Replace: &Replace{Format: `Basic {{ base64 .username ":" .password }}`}}
	if value, err := basic.render(map[string]string{"username": "user", "password": "pass"}); err != nil || value != "Basic dXNlcjpwYXNz" {
		t.Errorf("value %q, err %v", value, err)
	}
	// With no format, the header gets the one secret as it is.
	if value, err := asIs("/k", nil).render(map[string]string{"value": "k3y"}); err != nil || value != "k3y" {
		t.Errorf("value %q, err %v", value, err)
	}
	// The engine's default for a name it does not know is the text "<no value>", which would go out as
	// the credential.
	typo := Mapping{Source: Sources{{Name: "token", Ref: "/t"}}, Replace: &Replace{Format: "Bearer {{ .tokn }}"}}
	if value, err := typo.render(map[string]string{"token": "s3cret"}); err == nil {
		t.Errorf("a name that is not a source gave %q", value)
	}
}

// The workload chooses the host name, so Airlock must not become a route to internal addresses. This
// tests the dialer that Airlock really uses, with a listener that would answer: with a plain dialer in
// its place, the first case connects.
func TestUpstreamDialRefusesInternalAddresses(t *testing.T) {
	local, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	dial, err := upstreamDialer(net.DefaultResolver)
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{local.Addr().String(), "169.254.169.254:443", "10.0.0.1:443", "168.63.129.16:80", "[::ffff:127.0.0.1]:" + strings.TrimPrefix(local.Addr().String(), "127.0.0.1:")} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := dial(ctx, "tcp", address)
		cancel()
		if err == nil {
			conn.Close()
			t.Errorf("Airlock's dialer connected to %s", address)
		}
	}
}
