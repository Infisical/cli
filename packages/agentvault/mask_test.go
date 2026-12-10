package agentvault

import (
	"bufio"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Infisical/infisical-merge/packages/api"
)

const testIPv4Pattern = `\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`

func testMasker(t *testing.T, patterns []string, keys []string) *responseMasker {
	t.Helper()
	m, err := newResponseMasker(&api.AgentVaultResponseMasking{Patterns: patterns, JSONKeys: keys})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func maskedBody(t *testing.T, m *responseMasker, contentType, body string) (string, error) {
	t.Helper()
	resp := &http.Response{
		Header: http.Header{"Content-Type": {contentType}},
		Body:   io.NopCloser(strings.NewReader(body)),
	}
	if err := m.mask(resp); err != nil {
		return "", err
	}
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func TestMaskingText(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern, `SN-\d+`}, nil)
	got, err := maskedBody(t, m, "text/plain", "host 10.0.0.12 serial SN-4471 ok")
	if err != nil {
		t.Fatal(err)
	}
	if want := "host [MASKED] serial [MASKED] ok"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMaskingSkipsEmptyMatches(t *testing.T) {
	m := testMasker(t, []string{`\d*`}, nil)
	got, _ := maskedBody(t, m, "text/plain", "ab 12 cd")
	if want := "ab [MASKED] cd"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMaskingJSONKeepsKeyOrderAndMasksKeysAnyCase(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern}, []string{"serialNumber"})
	body := `{"name":"laptop","SerialNumber":{"vendor":"x","value":"C02X"},"ip":"192.168.1.4","port":22,"tags":["a","10.1.1.1"]}`
	got, err := maskedBody(t, m, "application/json", body)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"name":"laptop","SerialNumber":"[MASKED]","ip":"[MASKED]","port":22,"tags":["a","[MASKED]"]}`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestMaskingLeavesUnchangedJSONByteForByte(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern}, []string{"serial"})
	body := "{\n  \"name\": \"laptop\",\n  \"count\": 3\n}\n"
	got, _ := maskedBody(t, m, "application/json", body)
	if got != body {
		t.Fatalf("got %q, want the body unchanged", got)
	}
}

func TestMaskingOpensJSONInsideAStringValue(t *testing.T) {
	m := testMasker(t, nil, []string{"serialNumber"})
	// An MCP tool result carries the tool's JSON output as text.
	body := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"device\":\"mac\",\"serialNumber\":\"C02X\"}"}]}}`
	got, err := maskedBody(t, m, "application/json", body)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{\"device\":\"mac\",\"serialNumber\":\"[MASKED]\"}"}]}}`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestMaskingANumberThatMatches(t *testing.T) {
	m := testMasker(t, []string{`^4\d{15}$`}, nil)
	got, _ := maskedBody(t, m, "application/json", `{"card":4111111111111111,"n":7}`)
	if want := `{"card":"[MASKED]","n":7}`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestMaskingNewlineDelimitedJSON(t *testing.T) {
	m := testMasker(t, nil, []string{"ip"})
	got, _ := maskedBody(t, m, "application/x-ndjson", "{\"ip\":\"1.2.3.4\"}\n{\"ip\":\"5.6.7.8\"}\n")
	if want := "{\"ip\":\"[MASKED]\"}\n{\"ip\":\"[MASKED]\"}"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMaskingJSONThatDoesNotParseAsText(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern}, []string{"ip"})
	got, _ := maskedBody(t, m, "application/json", `{"ip": "10.0.0.1",`)
	if want := `{"ip": "[MASKED]",`; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMaskingPassesBinaryThrough(t *testing.T) {
	m := testMasker(t, []string{`\d+`}, nil)
	for _, contentType := range []string{"image/png", "application/octet-stream", "application/pdf"} {
		got, err := maskedBody(t, m, contentType, "123")
		if err != nil || got != "123" {
			t.Fatalf("%s: got %q, %v, want it unchanged", contentType, got, err)
		}
	}
	got, _ := maskedBody(t, m, "image/svg+xml", "<svg>123</svg>")
	if got != "<svg>[MASKED]</svg>" {
		t.Fatalf("an svg is text, got %q", got)
	}
	got, _ = maskedBody(t, m, "", "\xff\xfe123")
	if got != "\xff\xfe[MASKED]" {
		t.Fatalf("text with bytes that aren't UTF-8 is masked, got %q", got)
	}
}

func TestMaskingATopLevelJSONString(t *testing.T) {
	m := testMasker(t, []string{`^4\d{15}$`}, nil)
	got, err := maskedBody(t, m, "application/json", `"4111111111111111"`)
	if err != nil {
		t.Fatal(err)
	}
	if want := `"[MASKED]"`; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMaskingRefusesAPartialResponse(t *testing.T) {
	m := testMasker(t, []string{`SN-\d+`}, nil)
	resp := &http.Response{
		StatusCode: http.StatusPartialContent,
		Header:     http.Header{"Content-Type": {"text/plain"}},
		Body:       io.NopCloser(strings.NewReader("SN-4")),
	}
	if err := m.mask(resp); !errors.Is(err, errResponseUnmaskable) {
		t.Fatalf("got %v, want errResponseUnmaskable", err)
	}
}

func TestMaskingRefusesWhatItCannotMask(t *testing.T) {
	m := testMasker(t, []string{`x`}, nil)
	encoded := &http.Response{
		Header: http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {"br"}},
		Body:   io.NopCloser(strings.NewReader("x")),
	}
	if err := m.mask(encoded); !errors.Is(err, errResponseUnmaskable) {
		t.Fatalf("an encoded body: got %v, want errResponseUnmaskable", err)
	}
	if _, err := maskedBody(t, m, "text/plain", strings.Repeat("a", maxMaskedBody+1)); !errors.Is(err, errResponseUnmaskable) {
		t.Fatalf("an oversized body: got %v, want errResponseUnmaskable", err)
	}
}

func TestMaskingLeavesTheUpstreamEncodingOutOfTheError(t *testing.T) {
	m := testMasker(t, []string{`x`}, nil)
	resp := &http.Response{
		Header: http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {"injected-text"}},
		Body:   io.NopCloser(strings.NewReader("x")),
	}
	if err := m.mask(resp); err == nil || strings.Contains(err.Error(), "injected-text") {
		t.Fatalf("got %v, want an error without the encoding", err)
	}
}

func TestMaskingOverlappingPatternsHidesTheWholeMatch(t *testing.T) {
	m := testMasker(t, []string{`SN-\d+`, `SN-\d+-[A-Z]+`}, nil)
	got, err := maskedBody(t, m, "text/plain", "serial SN-4471-PRIVATE ok")
	if err != nil {
		t.Fatal(err)
	}
	if want := "serial [MASKED] ok"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMaskingRefusesJSONTooDeepToWalk(t *testing.T) {
	m := testMasker(t, nil, []string{"password"})
	deep := strings.Repeat("[", maxMaskedJSONDepth+1) + `{"password":"hunter2"}` + strings.Repeat("]", maxMaskedJSONDepth+1)
	if _, err := maskedBody(t, m, "application/json", deep); !errors.Is(err, errResponseUnmaskable) {
		t.Fatalf("got %v, want errResponseUnmaskable", err)
	}
}

func TestMaskingRefusesJSONNestedInTooManyStrings(t *testing.T) {
	m := testMasker(t, nil, []string{"password"})
	doc := `{"password":"hunter2"}`
	for range maxNestedJSONStrings + 1 {
		encoded, _ := encodeJSON(doc)
		doc = `{"text":` + string(encoded) + `}`
	}
	if _, err := maskedBody(t, m, "application/json", doc); !errors.Is(err, errResponseUnmaskable) {
		t.Fatalf("got %v, want errResponseUnmaskable", err)
	}
}

func TestMaskingRefusesNewlineDelimitedJSONNestedInTooManyStrings(t *testing.T) {
	m := testMasker(t, nil, []string{"serialNumber"})
	doc := "{\"serialNumber\":\"C02X\"}\n{\"ok\":true}"
	for range maxNestedJSONStrings + 1 {
		encoded, _ := encodeJSON(doc)
		doc = `{"text":` + string(encoded) + `}`
	}
	if _, err := maskedBody(t, m, "application/json", doc); !errors.Is(err, errResponseUnmaskable) {
		t.Fatalf("got %v, want errResponseUnmaskable", err)
	}
}

func TestMaskingNewlineDelimitedJSONThatOpensWithAPrimitive(t *testing.T) {
	m := testMasker(t, nil, []string{"serialNumber"})
	for _, first := range []string{"null", "42", "true", `"x"`} {
		got, err := maskedBody(t, m, "application/x-ndjson", first+"\n{\"serialNumber\":\"C02X\"}\n")
		if err != nil {
			t.Fatal(err)
		}
		if want := first + "\n{\"serialNumber\":\"[MASKED]\"}"; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

func TestMaskingNewlineDelimitedJSONThatOpensWithAPrimitiveInAString(t *testing.T) {
	m := testMasker(t, nil, []string{"serialNumber"})
	inner, _ := encodeJSON("null\n{\"serialNumber\":\"C02X\"}")
	got, err := maskedBody(t, m, "application/json", `{"text":`+string(inner)+`}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "C02X") {
		t.Fatalf("got %q, want the serial masked", got)
	}
}

func TestMaskingTextOfNumbersAsText(t *testing.T) {
	m := testMasker(t, []string{`\b\d{3} \d{3} \d{4}\b`}, nil)
	got, err := maskedBody(t, m, "text/plain", "202 555 0123")
	if err != nil {
		t.Fatal(err)
	}
	if want := "[MASKED]"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMaskingAnEventStreamThatOpensWithAByteOrderMark(t *testing.T) {
	m := testMasker(t, nil, []string{"serialNumber"})
	got, err := maskedBody(t, m, "text/event-stream", "\xef\xbb\xbfdata: {\"serialNumber\":\"C02X\"}\n\n")
	if err != nil {
		t.Fatal(err)
	}
	if want := "data: {\"serialNumber\":\"[MASKED]\"}\n\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMaskingEveryEventStreamField(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern}, nil)
	got, err := maskedBody(t, m, "text/event-stream", "id: 10.0.0.1\nevent: from 10.0.0.2\ndata: ok\n\n")
	if err != nil {
		t.Fatal(err)
	}
	if want := "id: [MASKED]\nevent: from [MASKED]\ndata: ok\n\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMaskingEndsAStreamWhoseEventCannotBeMasked(t *testing.T) {
	m := testMasker(t, nil, []string{"password"})
	deep := strings.Repeat("[", maxMaskedJSONDepth+1) + `{"password":"hunter2"}` + strings.Repeat("]", maxMaskedJSONDepth+1)
	_, err := maskedBody(t, m, "text/event-stream", "data: ok\n\ndata: "+deep+"\n\n")
	if !errors.Is(err, errResponseUnmaskable) {
		t.Fatalf("got %v, want errResponseUnmaskable", err)
	}
}

func TestMaskingAnEventStreamEventByEvent(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern}, []string{"serial"})
	stream := ": keepalive from 10.0.0.1\n\n" +
		"event: message\ndata: {\"serial\":\"C02X\",\n" + "data: \"ip\":\"10.0.0.2\"}\nid: 7\n\n" +
		"data: plain 10.0.0.3\r\n\r\n"
	got, err := maskedBody(t, m, "text/event-stream", stream)
	if err != nil {
		t.Fatal(err)
	}
	want := ": keepalive from [MASKED]\n\n" +
		"event: message\ndata: {\"serial\":\"[MASKED]\",\"ip\":\"[MASKED]\"}\nid: 7\n\n" +
		"data: plain [MASKED]\n\r\n"
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestMaskingHandsOnEachEventBeforeTheStreamEnds(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern}, nil)
	pr, pw := io.Pipe()
	resp := &http.Response{Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: pr}
	if err := m.mask(resp); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = pw.Write([]byte("data: 10.0.0.1\n\n")) }()
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || line != "data: [MASKED]\n" {
		t.Fatalf("got %q, %v", line, err)
	}
	_ = pw.Close()
}

func TestMaskingEndsAStreamWhoseEventIsTooLarge(t *testing.T) {
	m := testMasker(t, []string{`x`}, nil)
	_, err := maskedBody(t, m, "text/event-stream", "data: "+strings.Repeat("a", maxMaskedSSEEvent+1))
	if !errors.Is(err, errResponseUnmaskable) {
		t.Fatalf("got %v, want errResponseUnmaskable", err)
	}
}

func TestAServiceWhoseMaskingCannotBeAppliedIsRefused(t *testing.T) {
	cases := map[string]api.AgentVaultService{
		"unreadable on the server":   {ResponseMaskingUnavailable: true},
		"pattern that won't compile": {ResponseMasking: &api.AgentVaultResponseMasking{Patterns: []string{"(?<=x)"}}},
		"database service":           {Type: serviceKindPostgres, ResponseMasking: &api.AgentVaultResponseMasking{JSONKeys: []string{"a"}}},
	}
	for name, wire := range cases {
		masker, unavailable := toResponseMasker(wire, toServiceKind(wire.Type))
		if masker != nil || !unavailable {
			t.Fatalf("%s: got masker %v, unavailable %v", name, masker, unavailable)
		}
	}
	svc := &resolvedService{name: "assets", maskingUnavailable: true}
	if err := checkServicePolicy(svc, httptest.NewRequest(http.MethodGet, "/", nil)); !errors.Is(err, errPolicyBlocked) {
		t.Fatalf("got %v, want errPolicyBlocked", err)
	}
}

// Through the proxy, against an upstream that gzips what it sends when asked: the proxy has Go decode it and the
// agent gets it masked, whatever encodings it said it accepts. The agent's Range is dropped, so it gets the whole body.
func TestMaskingThroughTheTunnel(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		payload := `{"hostname":"edge","ip":"10.20.30.40","serialNumber":"C02X"}`
		if r.Header.Get("Range") != "" {
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte(payload[:8]))
			return
		}
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte(payload))
			_ = gz.Close()
			return
		}
		_, _ = w.Write([]byte(payload))
	}))
	t.Cleanup(upstream.Close)
	upstreamURL, _ := url.Parse(upstream.URL)
	host := "127.0.0.1:" + upstreamURL.Port()

	svc := policyService(host, nil, nil, nil, nil)
	svc.masking = testMasker(t, []string{testIPv4Pattern}, []string{"serialnumber"})
	_, client := newTLSProxy(t, upstream, fixedResolver{services: []*resolvedService{svc}})

	req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/devices/1", nil)
	req.Header.Set("Accept-Encoding", "br, gzip")
	req.Header.Set("Range", "bytes=0-7")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	want := `{"hostname":"edge","ip":"[MASKED]","serialNumber":"[MASKED]"}`
	if resp.StatusCode != http.StatusOK || string(body) != want {
		t.Fatalf("got %d %s, want 200 %s", resp.StatusCode, body, want)
	}
}

func TestAnUnmaskableResponseNeverReachesTheAgent(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Encoding", "br")
		_, _ = w.Write([]byte("10.0.0.1"))
	}))
	t.Cleanup(upstream.Close)
	upstreamURL, _ := url.Parse(upstream.URL)
	host := "127.0.0.1:" + upstreamURL.Port()

	svc := policyService(host, nil, nil, nil, nil)
	svc.masking = testMasker(t, []string{testIPv4Pattern}, nil)
	_, client := newTLSProxy(t, upstream, fixedResolver{services: []*resolvedService{svc}})

	status, body := do(t, client, http.MethodGet, "https://"+host+"/", "")
	if status != http.StatusBadGateway || strings.Contains(body, "10.0.0.1") {
		t.Fatalf("got %d %s, want a 502 without the address", status, body)
	}
	if got := decodeProxyError(t, body); got.Error != errorCodeResponseUnmaskable {
		t.Fatalf("got code %q, want %q", got.Error, errorCodeResponseUnmaskable)
	}
}
