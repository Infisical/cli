package broker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Infisical/infisical-merge/packages/agentvault"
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
	fmt.Fprintf(w, "path=%s auth=%q", r.URL.Path, r.Header.Get("Authorization"))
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
	return resp.StatusCode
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
	for _, path := range []string{"/Infisical/../attacker/repo", "/Infisical/%2e%2e/attacker", "/Infisical/..%2Fattacker", `/Infisical/..\attacker`} {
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
	if status := h.raw("TRACE /token HTTP/1.1\r\nHost: " + testHost + "\r\n\r\n"); status != 400 {
		t.Errorf("TRACE returned %d, want 400", status)
	}
	if status := h.raw("GET http://" + testHost + "/token HTTP/1.1\r\nHost: " + testHost + "\r\n\r\n"); status != 400 {
		t.Errorf("an absolute-form target returned %d, want 400", status)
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

// The broker is the one user the firewall exempts, so it must not become a route to internal addresses.
func TestUpstreamDialRefusesInternalAddresses(t *testing.T) {
	dialer, err := agentvault.GuardedDialer()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"169.254.169.254:443", "10.0.0.1:443", "127.0.0.1:443", "168.63.129.16:80"} {
		if conn, err := dialer.DialContext(context.Background(), "tcp4", address); err == nil {
			conn.Close()
			t.Errorf("the dialer connected to %s", address)
		}
	}
}
