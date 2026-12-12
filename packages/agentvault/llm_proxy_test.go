package agentvault

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type llmProxy struct {
	front  *httptest.Server
	log    *sessionLogRecorder
	caCert *x509.Certificate
}

// Every upstream dial lands on the test server, so the proxy can be asked for api.anthropic.com or api.openai.com.
func newLLMProxy(t *testing.T, upstream *httptest.Server, resolver sessionResolver) llmProxy {
	t.Helper()
	target := upstream.Listener.Addr().String()
	transport := newUpstreamTransport()
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}
	if upstream.TLS != nil {
		pool := x509.NewCertPool()
		pool.AddCert(upstream.Certificate())
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, ServerName: "example.com"}
	}

	key, cert, err := generateRootCa()
	if err != nil {
		t.Fatal(err)
	}
	ps := &proxyServer{transport: transport, ca: newCaManager(key, cert)}
	ps.setConfig(ProxyConfig{TrafficPolicy: TrafficPolicyAnyHost})
	ps.cache = newSessionCache(resolver, ps.pollInterval)
	ps.sessionLogs = newSessionLogRecorder("proxy-1", &fakeShipper{})

	front := httptest.NewServer(http.HandlerFunc(ps.dispatch))
	t.Cleanup(front.Close)
	return llmProxy{front: front, log: ps.sessionLogs, caCert: cert}
}

// The record of an LLM request is written after its body, which can be just after the agent has read the last byte.
func waitForRecords(t *testing.T, log *sessionLogRecorder, n int) []sessionLogRecord {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		log.mu.Lock()
		if spool := log.spools["s1"]; spool != nil && spool.ring.len() >= n {
			records := spool.ring.drain(n + 10)
			log.mu.Unlock()
			if len(records) != n {
				t.Fatalf("expected %d records, got %d", n, len(records))
			}
			return records
		}
		log.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatalf("no %d records within 5s", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (p llmProxy) connectPost(t *testing.T, host, path, body string) (*http.Response, []byte) {
	t.Helper()
	fu, _ := url.Parse(p.front.URL)
	conn, err := net.Dial("tcp", fu.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	target := host + ":443"
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, testProxyAuth)
	reader := bufio.NewReader(conn)
	if established, err := http.ReadResponse(reader, nil); err != nil || established.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(p.caCert)
	tlsConn := tls.Client(conn, &tls.Config{RootCAs: pool, ServerName: host})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(tlsConn, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		path, host, len(body), body)
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, payload
}

func (p llmProxy) plainPost(t *testing.T, target, acceptEncoding string) (*http.Response, []byte) {
	t.Helper()
	proxyURL, _ := url.Parse(p.front.URL)
	proxyURL.User = url.UserPassword("infisical", "agv_test-token")
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(`{"model":"m"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if acceptEncoding != "" {
		req.Header.Set("Accept-Encoding", acceptEncoding)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request through the proxy failed: %v", err)
	}
	payload, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, payload
}

func TestAStreamedLLMResponseIsRecordedWithItsUsageAndItsStartTime(t *testing.T) {
	const pause = 300 * time.Millisecond
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "api.anthropic.com" || r.URL.Path != "/v1/messages" {
			http.Error(w, "unexpected "+r.Host+r.URL.Path, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		split := strings.Index(anthropicStream, "event: message_delta")
		_, _ = io.WriteString(w, anthropicStream[:split])
		w.(http.Flusher).Flush()
		time.Sleep(pause)
		_, _ = io.WriteString(w, anthropicStream[split:])
	}))
	defer upstream.Close()
	p := newLLMProxy(t, upstream, grantingResolver{})

	before := time.Now()
	resp, payload := p.connectPost(t, "api.anthropic.com", "/v1/messages?beta=true", `{"stream":true}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, payload)
	}
	if !bytes.Equal(payload, []byte(anthropicStream)) {
		t.Fatalf("the agent received different bytes:\n%q", payload)
	}

	rec := waitForRecords(t, p.log, 1)[0]
	if rec.LLM == nil || rec.LLM.UnknownReason != "" || len(rec.LLM.Calls) != 1 {
		t.Fatalf("record llm %+v", rec.LLM)
	}
	if call := rec.LLM.Calls[0]; call.Model != "claude-opus-5-5" || call.OutputTokens != 321 || call.InputTokens != 2000 {
		t.Fatalf("call %+v", call)
	}
	if !rec.LLM.Streamed || rec.Path != "/v1/messages" || rec.Status != http.StatusOK {
		t.Fatalf("record %+v", rec)
	}
	if rec.at.Before(before) || rec.at.Sub(before) > pause/2 {
		t.Fatalf("the record is dated %v after the request started, want the request's start", rec.at.Sub(before))
	}
}

func TestAnLLMResponseCutPartWayIsRecordedAsIncomplete(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, anthropicStream[:strings.Index(anthropicStream, "event: message_delta")])
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}))
	defer upstream.Close()
	p := newLLMProxy(t, upstream, grantingResolver{})

	p.connectPost(t, "api.anthropic.com", "/v1/messages", `{}`)

	rec := waitForRecords(t, p.log, 1)[0]
	if rec.LLM == nil || rec.LLM.UnknownReason != llmUnknownIncomplete || rec.LLM.Model != "claude-opus-5-5" {
		t.Fatalf("record llm %+v", rec.LLM)
	}
}

func TestOnlyAnLLMRequestLosesTheAgentsAcceptEncoding(t *testing.T) {
	seen := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"gpt-5","usage":{"prompt_tokens":3,"completion_tokens":4}}`)
	}))
	defer upstream.Close()

	logged := newLLMProxy(t, upstream, grantingResolver{})
	logged.plainPost(t, "http://api.openai.com/v1/chat/completions", "br")
	if got := <-seen; got != "gzip" {
		t.Fatalf("an LLM request reached the upstream asking for %q, want Go's own gzip", got)
	}
	if rec := waitForRecords(t, logged.log, 1)[0]; rec.LLM == nil || len(rec.LLM.Calls) != 1 || rec.LLM.Calls[0].InputTokens != 3 {
		t.Fatalf("record llm %+v", rec.LLM)
	}

	logged.plainPost(t, "http://api.openai.com/v1/embeddings", "br")
	if got := <-seen; got != "br" {
		t.Fatalf("a request that is not an LLM call reached the upstream asking for %q, want the agent's br", got)
	}
	if rec := waitForRecords(t, logged.log, 1)[0]; rec.LLM != nil {
		t.Fatalf("a request that is not an LLM call carries llm %+v", rec.LLM)
	}

	unlogged := newLLMProxy(t, upstream, fixedResolver{})
	unlogged.plainPost(t, "http://api.openai.com/v1/chat/completions", "br")
	if got := <-seen; got != "br" {
		t.Fatalf("with session logs off an LLM request reached the upstream asking for %q, want the agent's br", got)
	}
}

func TestAGzippedLLMResponseIsReadAfterGoDecompressesIt(t *testing.T) {
	const body = `{"id":"resp_1","model":"gpt-5.1","usage":{"input_tokens":30,"output_tokens":7},"service_tier":"default"}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			_, _ = io.WriteString(w, body)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, body)
		_ = zw.Close()
	}))
	defer upstream.Close()
	p := newLLMProxy(t, upstream, grantingResolver{})

	resp, payload := p.plainPost(t, "http://api.openai.com/v1/responses", "gzip, br")
	if resp.Header.Get("Content-Encoding") != "" || string(payload) != body {
		t.Fatalf("the agent got encoding %q and %q", resp.Header.Get("Content-Encoding"), payload)
	}
	rec := waitForRecords(t, p.log, 1)[0]
	if rec.LLM == nil || len(rec.LLM.Calls) != 1 || rec.LLM.Calls[0].OutputTokens != 7 || rec.LLM.Calls[0].ServiceTier != "default" {
		t.Fatalf("record llm %+v", rec.LLM)
	}
}

func TestAnLLMResponseCompressedAnywayReachesTheAgentUntouched(t *testing.T) {
	compressed := []byte("\x1b\x07\x00\xf8\xa5\x40\x02not-really-brotli")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "br")
		_, _ = w.Write(compressed)
	}))
	defer upstream.Close()
	p := newLLMProxy(t, upstream, grantingResolver{})

	resp, payload := p.plainPost(t, "http://api.anthropic.com/v1/messages", "br")
	if resp.Header.Get("Content-Encoding") != "br" || !bytes.Equal(payload, compressed) {
		t.Fatalf("the agent got encoding %q and %q", resp.Header.Get("Content-Encoding"), payload)
	}
	rec := waitForRecords(t, p.log, 1)[0]
	if rec.LLM == nil || rec.LLM.UnknownReason != llmUnknownCompressed {
		t.Fatalf("record llm %+v", rec.LLM)
	}
}

func TestAnLLMErrorResponseCarriesNoUsage(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}`)
	}))
	defer upstream.Close()
	p := newLLMProxy(t, upstream, grantingResolver{})

	resp, _ := p.plainPost(t, "http://api.anthropic.com/v1/messages", "")
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status %d", resp.StatusCode)
	}
	rec := waitForRecords(t, p.log, 1)[0]
	if rec.LLM != nil || rec.Status != http.StatusTooManyRequests {
		t.Fatalf("record %+v llm %+v", rec, rec.LLM)
	}
}
