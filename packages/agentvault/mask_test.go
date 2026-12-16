package agentvault

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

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
	if _, err := m.mask(resp, nil); err != nil {
		return "", err
	}
	defer resp.Body.Close()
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
	if want := "{\"ip\":\"[MASKED]\"}\n{\"ip\":\"[MASKED]\"}\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMaskingJSONThatDoesNotParseAsText(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern}, nil)
	got, _ := maskedBody(t, m, "application/json", `{"ip": "10.0.0.1",`)
	if want := `{"ip": "[MASKED]",`; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// Text holding a ruled key written as a JSON key has the value after it masked, such as JSON with NaN, which Python
// writes and reads but Go refuses, or an issue body quoting a config.
func TestMaskingTheValueAfterARuledKeyInText(t *testing.T) {
	m := testMasker(t, nil, []string{"serial"})
	cases := map[string]string{
		`{"ip": "10.0.0.1", "Serial" : "C02X",`:              `{"ip": "10.0.0.1", "Serial" : "[MASKED]",`,
		`{"serial":"C02X","score":NaN}`:                      `{"serial":"[MASKED]","score":NaN}`,
		`{"serial":NaN,"score":1}`:                           `{"serial":"[MASKED]","score":1}`,
		"{\"serial\":\"C02X\",}":                             "{\"serial\":\"[MASKED]\",}",
		`{"serial":"C0\"2X","n":NaN}`:                        `{"serial":"[MASKED]","n":NaN}`,
		`{"text":"{\"serial\":\"C02X\",\"score\":NaN}"}`:     `{"text":"{\"serial\":\"[MASKED]\",\"score\":NaN}"}`,
		`{"text":"I set \"serial\": \"C02X\" in my config"}`: `{"text":"I set \"serial\": \"[MASKED]\" in my config"}`,
		// Cut off before its closing quote, so everything after the key is hidden.
		`{"serial":"C02X, and more`: `{"serial":"[MASKED]"`,
	}
	for body, want := range cases {
		got, err := maskedBody(t, m, "application/json", body)
		if err != nil || got != want {
			t.Fatalf("%q: got %q, %v, want %q", body, got, err, want)
		}
	}
	got, err := maskedBody(t, m, "text/plain", "the serial is on the box")
	if err != nil || got != "the serial is on the box" {
		t.Fatalf("text naming the key without JSON: got %q, %v", got, err)
	}
}

// Text gives no safe way to find where an object or an array ends.
func TestMaskingRefusesTextWithAnObjectAfterARuledKey(t *testing.T) {
	m := testMasker(t, nil, []string{"serial"})
	for _, body := range []string{`{"serial":{"vendor":"x"},"n":NaN}`, `{"serial": ["C02X"],"n":NaN}`} {
		if _, err := maskedBody(t, m, "application/json", body); !errors.Is(err, errResponseUnmaskable) {
			t.Fatalf("%q: got %v, want errResponseUnmaskable", body, err)
		}
	}
}

func TestMaskingPassesBinaryThrough(t *testing.T) {
	m := testMasker(t, []string{`\d+`}, nil)
	// The label decides, even when the bytes are text.
	for _, contentType := range []string{
		"image/png", "application/pdf", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		"application/octet-stream", "binary/octet-stream", "application/vnd.custom",
	} {
		got, err := maskedBody(t, m, contentType, `{"n":123}`)
		if err != nil || got != `{"n":123}` {
			t.Fatalf("%s: got %q, %v, want it unchanged", contentType, got, err)
		}
	}
	for _, contentType := range []string{
		"", "nonsense", "application/json", "text/csv", "application/csv", "application/vnd.api+json",
		"application/x-amz-json-1.1", "application/json-patch+json",
	} {
		got, err := maskedBody(t, m, contentType, `{"n":123}`)
		if err != nil || got != `{"n":"[MASKED]"}` {
			t.Fatalf("%q holding JSON: got %q, %v, want it masked", contentType, got, err)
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
	if _, err := m.mask(resp, nil); !errors.Is(err, errResponseUnmaskable) {
		t.Fatalf("got %v, want errResponseUnmaskable", err)
	}
}

// A file passes through as sent, so ranged and compressed downloads keep working.
func TestMaskingPassesARangedOrCompressedBinaryThrough(t *testing.T) {
	m := testMasker(t, []string{`\d+`}, nil)
	for _, resp := range []*http.Response{
		{StatusCode: http.StatusPartialContent, Header: http.Header{"Content-Type": {"image/png"}}},
		{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/zip"}, "Content-Encoding": {"zstd"}}},
	} {
		resp.Body = io.NopCloser(strings.NewReader("123"))
		if applied, err := m.mask(resp, nil); applied || err != nil {
			t.Fatalf("%v: got %v, %v, want it passed through", resp.Header, applied, err)
		}
	}
}

func TestMaskingRefusesWhatItCannotMask(t *testing.T) {
	m := testMasker(t, []string{`x`}, nil)
	encoded := &http.Response{
		Header: http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {"br"}},
		Body:   io.NopCloser(strings.NewReader("x")),
	}
	if _, err := m.mask(encoded, nil); !errors.Is(err, errResponseUnmaskable) {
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
	if _, err := m.mask(resp, nil); err == nil || strings.Contains(err.Error(), "injected-text") {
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
		if want := first + "\n{\"serialNumber\":\"[MASKED]\"}\n"; got != want {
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

func TestMaskingNewlineDelimitedJSONOfStringsDecodesEscapes(t *testing.T) {
	m := testMasker(t, []string{`SN-\d+`}, nil)
	got, err := maskedBody(t, m, "application/x-ndjson", "\"SN-\\u0034\"\n\"ok\"")
	if err != nil {
		t.Fatal(err)
	}
	if want := "\"[MASKED]\"\n\"ok\""; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestMaskingJSONInAStringInEveryShape(t *testing.T) {
	m := testMasker(t, []string{`^4\d{15}$`}, nil)
	cases := map[string]string{
		"4111111111111111":     `[MASKED]`,
		"[4111111111111111]":   `["[MASKED]"]`,
		`"4111111111111111"`:   `"[MASKED]"`,
		"\"4\\u0031\"\n\"ok\"": "\"4\\u0031\"\n\"ok\"",
	}
	for inner, wantInner := range cases {
		encoded, _ := encodeJSON(inner)
		got, err := maskedBody(t, m, "application/json", `{"text":`+string(encoded)+`}`)
		if err != nil {
			t.Fatal(err)
		}
		wantEncoded, _ := encodeJSON(wantInner)
		if want := `{"text":` + string(wantEncoded) + `}`; got != want {
			t.Fatalf("%q: got %q, want %q", inner, got, want)
		}
	}
}

func TestMaskingTrueFalseAndNull(t *testing.T) {
	m := testMasker(t, []string{`^(?:true|false|null)$`}, nil)
	for _, literal := range []string{"true", "false", "null"} {
		got, err := maskedBody(t, m, "text/plain", literal)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(got, literal) {
			t.Fatalf("a body of %s: got %q, want it masked", literal, got)
		}
		got, err = maskedBody(t, m, "application/json", `{"a":`+literal+`}`)
		if err != nil {
			t.Fatal(err)
		}
		if want := `{"a":"[MASKED]"}`; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

// Several JSON values on one line are text, so a pattern still matches across them.
func TestMaskingTextOfNumbersAsText(t *testing.T) {
	m := testMasker(t, []string{`\b\d{3} \d{3} \d{4}\b`}, []string{"serial"})
	cases := map[string]string{
		"202 555 0123":               "[MASKED]",
		"202 555 0123 {}":            "[MASKED] {}",
		"{} 202 555 0123":            "{} [MASKED]",
		"202 555 0123\n{\"ok\":1}\n": "[MASKED]\n{\"ok\":1}\n",
	}
	for body, want := range cases {
		got, err := maskedBody(t, m, "text/plain", body)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("%q: got %q, want %q", body, got, want)
		}
	}
	// Text, with a ruled key whose value is masked as text.
	got, err := maskedBody(t, m, "text/plain", "202 555 0123 {\"serial\":\"C02X\"}")
	if want := "[MASKED] {\"serial\":\"[MASKED]\"}"; err != nil || got != want {
		t.Fatalf("got %q, %v, want %q", got, err, want)
	}
}

func TestMaskingPrettyPrintedJSON(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern}, []string{"email"})
	body := "{\n  \"userId\": 1042,\n  \"profile\": {\n    \"email\": \"alex@example.com\",\n    \"ip\": \"10.0.0.1\"\n  },\n  \"lastLogin\": null\n}\n"
	got, err := maskedBody(t, m, "application/json", body)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"userId":1042,"profile":{"email":"[MASKED]","ip":"[MASKED]"},"lastLogin":null}` + "\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// Several pretty-printed values aren't one to a line, so they are text, and the ruled key's value is masked as text.
	got, err = maskedBody(t, m, "application/json", body+body)
	if err != nil || strings.Contains(got, "alex@example.com") || strings.Contains(got, "10.0.0.1") {
		t.Fatalf("got %q, %v, want every email and address masked", got, err)
	}
}

func TestMaskingLeavesTheJSONRPCEnvelopeAlone(t *testing.T) {
	m := testMasker(t, []string{`\d+`, `\d\.\d`}, []string{"id"})
	m.jsonRPC = true
	body := `{"jsonrpc":"2.0","id":7,"result":{"id":42,"count":3}}`
	got, err := maskedBody(t, m, "application/json", body)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"jsonrpc":"2.0","id":7,"result":{"id":"[MASKED]","count":"[MASKED]"}}`; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	batch := `[{"jsonrpc":"2.0","id":"a1","method":"notify","params":{"n":5}}]`
	got, err = maskedBody(t, m, "application/json", batch)
	if err != nil {
		t.Fatal(err)
	}
	if want := `[{"jsonrpc":"2.0","id":"a1","method":"notify","params":{"n":"[MASKED]"}}]`; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// Outside an MCP service, id is a field like any other.
	m.jsonRPC = false
	got, _ = maskedBody(t, m, "application/json", body)
	if want := `{"jsonrpc":"[MASKED]","id":"[MASKED]","result":{"id":"[MASKED]","count":"[MASKED]"}}`; got != want {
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
	if _, err := m.mask(resp, nil); err != nil {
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
// agent gets it masked, whatever encodings it said it accepts. A range of text is refused, since part of a value matches
// no rule.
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

	get := func(rangeHeader string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/devices/1", nil)
		req.Header.Set("Accept-Encoding", "br, gzip")
		if rangeHeader != "" {
			req.Header.Set("Range", rangeHeader)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	want := `{"hostname":"edge","ip":"[MASKED]","serialNumber":"[MASKED]"}`
	if status, body := get(""); status != http.StatusOK || body != want {
		t.Fatalf("got %d %s, want 200 %s", status, body, want)
	}
	if status, body := get("bytes=0-7"); status != http.StatusBadGateway || strings.Contains(body, `{"hostna`) {
		t.Fatalf("a range of text: got %d %s, want a 502", status, body)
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

const testEmailPattern = `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`

func TestMaskingCardNumbersNeedAValidChecksum(t *testing.T) {
	m, err := newResponseMasker(&api.AgentVaultResponseMasking{CardNumbers: true})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"card 4111 1111 1111 1111 ok":          "card [MASKED] ok",
		"amex 3782 822463 10005":               "amex [MASKED]",
		"visa 4222222222222":                   "visa [MASKED]",
		`{"user_id":"4111111111111112"}`:       `{"user_id":"4111111111111112"}`,
		`{"snowflake":"452378920031027210"}`:   `{"snowflake":"452378920031027210"}`,
		`{"card":"5555-5555-5555-4444","n":1}`: `{"card":"[MASKED]","n":1}`,
		// A group of digits next to a card makes the pattern's match fail the checksum, but not hide the card.
		"card 4111 1111 1111 1111 123 ok":  "card [MASKED] 123 ok",
		"ref 4111-1111-1111-1111-99":       "ref [MASKED]-99",
		"order 5555 4111 1111 1111 1111":   "order 5555 [MASKED]",
		"ids 5555 5555 5555 4444 and 4111": "ids [MASKED] and 4111",
		// Without separators, digits are never dropped to make a checksum pass.
		"id 4111111111111111123": "id 4111111111111111123",
	}
	for body, want := range cases {
		got, err := maskedBody(t, m, "application/json", body)
		if err != nil || got != want {
			t.Fatalf("%q: got %q, %v, want %q", body, got, err, want)
		}
	}
}

func TestMaskingLeavesWhatAnMCPClientSendsBackAsSent(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern, `\d{6}`}, []string{"email", "name"})
	m.jsonRPC = true
	cases := map[string]string{
		// A tool's name and schema are what the client calls and validates against; its description is masked.
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"find_user","description":"Looks up 10.0.0.1","inputSchema":{"type":"object","properties":{"email":{"type":"string"}}}}],"nextCursor":"c-123456"}}`: `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"find_user","description":"Looks up [MASKED]","inputSchema":{"type":"object","properties":{"email":{"type":"string"}}}}],"nextCursor":"c-123456"}}`,
		`{"jsonrpc":"2.0","id":2,"result":{"resources":[{"uri":"postgres://10.0.0.1/db","name":"db on 10.0.0.1"}]}}`:                                                                                            `{"jsonrpc":"2.0","id":2,"result":{"resources":[{"uri":"postgres://10.0.0.1/db","name":"[MASKED]"}]}}`,
		`{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"{\"email\":\"a@b.co\",\"ip\":\"10.0.0.1\"}"}],"isError":false}}`:                                                                   `{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"{\"email\":\"[MASKED]\",\"ip\":\"[MASKED]\"}"}],"isError":false}}`,
		`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"t-123456","progress":123456,"message":"at 10.0.0.1"}}`:                                                                   `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"t-123456","progress":123456,"message":"at [MASKED]"}}`,
		`{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"srv","version":"1.123456"},"instructions":"Pass limit=123456 at most."}}`:           `{"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"srv","version":"1.123456"},"instructions":"Pass limit=123456 at most."}}`,
		`[{"jsonrpc":"2.0","id":4,"result":{"prompts":[{"name":"greet","arguments":[{"name":"email","description":"for 10.0.0.1"}]}]}}]`:                                                                        `[{"jsonrpc":"2.0","id":4,"result":{"prompts":[{"name":"greet","arguments":[{"name":"email","description":"for [MASKED]"}]}]}}]`,
		`{"jsonrpc":"2.0","id":5,"error":{"code":-123456,"message":"no route to 10.0.0.1"}}`:                                                                                                                    `{"jsonrpc":"2.0","id":5,"error":{"code":-123456,"message":"no route to [MASKED]"}}`,
	}
	for body, want := range cases {
		got, err := maskedBody(t, m, "application/json", body)
		if err != nil || got != want {
			t.Fatalf("%s:\ngot  %s, %v\nwant %s", body, got, err, want)
		}
	}
	// An HTTP service's JSON has no protocol fields.
	m.jsonRPC = false
	got, _ := maskedBody(t, m, "application/json", `{"tools":[{"name":"find_user"}]}`)
	if want := `{"tools":[{"name":"[MASKED]"}]}`; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestMaskingLeavesAnMCPStreamsResumeFieldsAsSent(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern, `\d{6}`}, nil)
	m.jsonRPC = true
	endpoint := "event: endpoint\ndata: http://10.0.0.1:8080/messages?session=123456\n\n"
	stream := endpoint + "id: 1765432100000_10.0.0.1\nevent: message\nretry: 300000\n" +
		`data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"10.0.0.2"}]}}` + "\n\n"
	want := endpoint + "id: 1765432100000_10.0.0.1\nevent: message\nretry: 300000\n" +
		`data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"[MASKED]"}]}}` + "\n\n"
	got, err := maskedBody(t, m, "text/event-stream", stream)
	if err != nil || got != want {
		t.Fatalf("got  %q, %v\nwant %q", got, err, want)
	}
}

func TestMaskingAnswersAnMCPRequestWhoseStreamedReplyCannotBeMasked(t *testing.T) {
	m := testMasker(t, nil, []string{"password"})
	m.jsonRPC = true
	deep := strings.Repeat("[", maxMaskedJSONDepth+1) + `{"password":"hunter2"}` + strings.Repeat("]", maxMaskedJSONDepth+1)
	requests := []jsonrpcMessage{
		{mcpCall: mcpCall{Method: "tools/call", Tool: "fetch"}, id: json.RawMessage(`7`)},
		{mcpCall: mcpCall{Method: "resources/read"}, id: json.RawMessage(`"r"`)},
		{mcpCall: mcpCall{Method: "tools/call", Tool: "ping"}, id: json.RawMessage(`8`)},
	}
	stream := `data: {"jsonrpc":"2.0","id":8,"result":{}}` + "\n\n" + "data: " + deep + "\n\n" + "data: never\n\n"
	resp := &http.Response{Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream))}
	if _, err := m.mask(resp, requests); err != nil {
		t.Fatal(err)
	}
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("the stream should end cleanly once the requests are answered, got %v", err)
	}
	got := string(payload)
	for _, want := range []string{`"id":7,"result":{"isError":true`, `"id":"r","error":{"code":-31001`, "may have acted on it"} {
		if !strings.Contains(got, want) {
			t.Fatalf("got %q, want it to hold %q", got, want)
		}
	}
	if strings.Contains(got, "hunter2") || strings.Contains(got, "never") || strings.Count(got, `"id":8`) != 1 {
		t.Fatalf("got %q", got)
	}
	if !resp.Body.(*sseMasker).withheld {
		t.Fatal("the stream wasn't marked withheld")
	}
}

func TestMaskingDoesNotHoldAStreamThatOpensWithAShortKeepalive(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern}, nil)
	pr, pw := io.Pipe()
	defer pw.Close()
	resp := &http.Response{Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: pr}
	if _, err := m.mask(resp, nil); err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = pw.Write([]byte(":\n")) }()
	lines := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(resp.Body).ReadString('\n')
		lines <- line
	}()
	select {
	case line := <-lines:
		if line != ":\n" {
			t.Fatalf("got %q", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the keepalive was held back waiting for a third byte")
	}
}

func TestMaskingTheLastEventOfAStreamWithoutABlankLine(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern}, nil)
	got, err := maskedBody(t, m, "text/event-stream", "data: ok\n\ndata: 10.0.0.1")
	if want := "data: ok\n\ndata: [MASKED]\n"; err != nil || got != want {
		t.Fatalf("got %q, %v, want %q", got, err, want)
	}
}

func TestMaskingSetsTheContentLengthOfWhatItRewrote(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern}, nil)
	body := `{"ip":"10.0.0.1","n":1}`
	resp := &http.Response{
		Header:        http.Header{"Content-Type": {"application/json"}, "Content-Length": {strconv.Itoa(len(body))}},
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(strings.NewReader(body)),
	}
	if _, err := m.mask(resp, nil); err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(out) != `{"ip":"[MASKED]","n":1}` || resp.ContentLength != int64(len(out)) || resp.Header.Get("Content-Length") != strconv.Itoa(len(out)) {
		t.Fatalf("got %q, length %d, header %q", out, resp.ContentLength, resp.Header.Get("Content-Length"))
	}
}

// A pattern, unlike a key rule, can't be applied to JSON text still escaped inside a string, so the depth refusal is
// what keeps it from passing.
func TestMaskingRefusesAnEmailInJSONNestedInTooManyStrings(t *testing.T) {
	m := testMasker(t, []string{testEmailPattern}, nil)
	doc := `{"email":"bob@acme.com"}`
	for range maxNestedJSONStrings + 1 {
		encoded, _ := encodeJSON(doc)
		doc = `{"text":` + string(encoded) + `}`
	}
	if _, err := maskedBody(t, m, "application/json", doc); !errors.Is(err, errResponseUnmaskable) {
		t.Fatalf("got %v, want errResponseUnmaskable", err)
	}
}

func TestMaskingSaysWhetherItRan(t *testing.T) {
	m := testMasker(t, []string{`\d+`}, nil)
	for contentType, want := range map[string]bool{"image/png": false, "text/plain": true, "text/event-stream": true} {
		resp := &http.Response{Header: http.Header{"Content-Type": {contentType}}, Body: io.NopCloser(strings.NewReader("123"))}
		applied, err := m.mask(resp, nil)
		_ = resp.Body.Close()
		if err != nil || applied != want {
			t.Fatalf("%s: got %v, %v, want %v", contentType, applied, err, want)
		}
	}
}

func TestMaskingWaitsForMemoryAndGivesItBack(t *testing.T) {
	m := testMasker(t, []string{testIPv4Pattern}, nil)
	if !maskBodyBudget.TryAcquire(maskBodyBudgetBytes) {
		t.Fatal("the masking budget isn't free at the start")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	busy := &http.Response{
		Request:       httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx),
		Header:        http.Header{"Content-Type": {"text/plain"}},
		ContentLength: -1,
		Body:          io.NopCloser(strings.NewReader("10.0.0.1")),
	}
	_, err := m.mask(busy, nil)
	maskBodyBudget.Release(maskBodyBudgetBytes)
	if !errors.Is(err, errResponseUnmaskable) || !strings.Contains(err.Error(), "busy") {
		t.Fatalf("got %v, want a busy refusal", err)
	}

	for _, length := range []int64{-1, 1 << 20} {
		resp := &http.Response{
			Header:        http.Header{"Content-Type": {"text/plain"}},
			ContentLength: length,
			Body:          io.NopCloser(strings.NewReader(strings.Repeat("a", 1<<20))),
		}
		if _, err := m.mask(resp, nil); err != nil {
			t.Fatal(err)
		}
		if maskBodyBudget.TryAcquire(maskBodyBudgetBytes) {
			t.Fatalf("length %d: a masked body gave its budget back before it was closed", length)
		}
		_ = resp.Body.Close()
		if !maskBodyBudget.TryAcquire(maskBodyBudgetBytes) {
			t.Fatalf("length %d: closing a masked body didn't give its budget back", length)
		}
		maskBodyBudget.Release(maskBodyBudgetBytes)
	}
}

// The upstream ran the request, so a withheld answer is counted, and its session log record says it was withheld
// rather than never sent.
func TestAWithheldResponseIsCountedAndRecorded(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Encoding", "br")
		_, _ = w.Write([]byte("10.0.0.1"))
	}))
	t.Cleanup(upstream.Close)
	upstreamURL, _ := url.Parse(upstream.URL)
	host := "127.0.0.1:" + upstreamURL.Port()

	svc := policyService(host, nil, nil, nil, nil)
	svc.credential = credential{kind: credentialBearer, headerPrefix: "Bearer", value: []byte("real-token")}
	svc.masking = testMasker(t, []string{testIPv4Pattern}, nil)
	ps, client := newTLSProxy(t, upstream, grantingResolver{services: []*resolvedService{svc}})
	ps.sessionLogs = newSessionLogRecorder("proxy-1", &fakeShipper{})
	ps.usage = newUsageReporter((&recordingSender{}).send, (&recordingSender{}).send)

	status, body := do(t, client, http.MethodPost, "https://"+host+"/issues", "{}")
	if status != http.StatusBadGateway || !strings.Contains(decodeProxyError(t, body).Hint, "may have acted on it") {
		t.Fatalf("got %d %s", status, body)
	}
	if rec := drainOneRecord(t, ps.sessionLogs); !rec.Withheld || rec.Decision != decisionBlocked {
		t.Fatalf("record = %s", recordJSON(t, rec))
	}
	if got := ps.usage.brokered.Load(); got != 1 {
		t.Fatalf("a withheld response counted %d times, want 1", got)
	}
}

// The meter reads the upstream's body before masking, so a rule that hides the model or a token count doesn't stop
// the session log recording the call.
func TestAnLLMCallIsMeteredBeforeItIsMasked(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, anthropicStream)
	}))
	defer upstream.Close()
	svc := policyService("api.anthropic.com", nil, nil, nil, nil)
	svc.masking = testMasker(t, []string{`\b\d{3,4}\b`}, []string{"model"})
	p := newLLMProxy(t, upstream, grantingResolver{services: []*resolvedService{svc}})

	resp, payload := p.connectPost(t, "api.anthropic.com", "/v1/messages", `{"stream":true}`)
	if resp.StatusCode != http.StatusOK || bytes.Contains(payload, []byte("claude-opus-5-5")) {
		t.Fatalf("status %d: %s", resp.StatusCode, payload)
	}
	rec := waitForRecords(t, p.log, 1)[0]
	if rec.LLM == nil || len(rec.LLM.Calls) != 1 || rec.LLM.Calls[0].Model != "claude-opus-5-5" || rec.LLM.Calls[0].InputTokens != 2000 {
		t.Fatalf("record llm %+v", rec.LLM)
	}
}

func TestAStreamedReplyAnswersItsRequestHoweverItsIDIsEscaped(t *testing.T) {
	s := &sseMasker{pending: []jsonrpcMessage{{id: json.RawMessage(`"call/1"`)}, {id: json.RawMessage(`2`)}}}
	s.noteAnswered([]byte("data: {\"jsonrpc\":\"2.0\",\"id\":\"call\\/1\",\"result\":{}}\n\n"))
	if len(s.pending) != 1 || string(s.pending[0].id) != `2` {
		t.Fatalf("pending after the reply: %v, want only id 2", s.pending)
	}
	for _, ids := range [][2]string{{`"a"`, `"a"`}, {`7`, ` 7 `}} {
		if !sameJSONRPCID(json.RawMessage(ids[0]), json.RawMessage(ids[1])) {
			t.Fatalf("%s and %s are the same id", ids[0], ids[1])
		}
	}
	if sameJSONRPCID(json.RawMessage(`"1"`), json.RawMessage(`1`)) {
		t.Fatal(`"1" and 1 are different ids`)
	}
}

func TestMaskingRefusesATextWithTooManyMatches(t *testing.T) {
	m := testMasker(t, []string{`[0-9]`}, nil)
	if got, err := maskedBody(t, m, "text/plain", "1 2 3"); err != nil || got != "[MASKED] [MASKED] [MASKED]" {
		t.Fatalf("got %q, %v", got, err)
	}
	// A large plain-text export fits while there is room.
	if got, err := maskedBody(t, m, "text/plain", strings.Repeat("1 ", 300_000)); err != nil || got != strings.Repeat("[MASKED] ", 300_000) {
		t.Fatalf("300,000 matches: %v", err)
	}
	if maskBodyBudget.TryAcquire(maskBodyBudgetBytes) {
		maskBodyBudget.Release(maskBodyBudgetBytes)
	} else {
		t.Fatal("masking a text kept part of the budget")
	}
	tooMany := maskBodyBudgetBytes/maskMatchBytes + 1
	if _, err := maskedBody(t, m, "text/plain", strings.Repeat("1 ", tooMany)); !errors.Is(err, errResponseUnmaskable) {
		t.Fatalf("a text with more matches than the budget holds: %v, want it withheld", err)
	}
	keyed := testMasker(t, nil, []string{"email"})
	if _, err := maskedBody(t, keyed, "text/plain", strings.Repeat(`"email":1 `, tooMany)); !errors.Is(err, errResponseUnmaskable) {
		t.Fatalf("a text with more masked keys than the budget holds: %v, want it withheld", err)
	}
}

// The response was never whole, so the session log mustn't say it was withheld for its masking.
func TestAResponseCutOffWhileMaskedIsNotWithheld(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("10.0.0.1"))
	}))
	t.Cleanup(upstream.Close)
	upstreamURL, _ := url.Parse(upstream.URL)
	host := "127.0.0.1:" + upstreamURL.Port()

	svc := policyService(host, nil, nil, nil, nil)
	svc.masking = testMasker(t, []string{testIPv4Pattern}, nil)
	ps, client := newTLSProxy(t, upstream, grantingResolver{services: []*resolvedService{svc}})
	ps.sessionLogs = newSessionLogRecorder("proxy-1", &fakeShipper{})

	if status, body := do(t, client, http.MethodGet, "https://"+host+"/", ""); status != http.StatusBadGateway || strings.Contains(body, "10.0.0.1") {
		t.Fatalf("got %d %s, want a 502 without the address", status, body)
	}
	if rec := drainOneRecord(t, ps.sessionLogs); rec.Withheld {
		t.Fatalf("record = %s", recordJSON(t, rec))
	}
}

// The model ran and was paid for, so a response withheld for its masking still records the call's usage.
func TestAWithheldLLMResponseKeepsItsUsage(t *testing.T) {
	nested := `{"a":"x"}`
	for range maxNestedJSONStrings + 1 {
		nested = `{"a":` + strconv.Quote(nested) + `}`
	}
	body := `{"model":"claude-opus-5-5","content":[{"type":"text","text":` + strconv.Quote(nested) + `}],"usage":{"input_tokens":2000,"output_tokens":5}}`
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	defer upstream.Close()
	svc := policyService("api.anthropic.com", nil, nil, nil, nil)
	svc.masking = testMasker(t, []string{`\d{3}-\d{4}`}, nil)
	p := newLLMProxy(t, upstream, grantingResolver{services: []*resolvedService{svc}})

	resp, payload := p.connectPost(t, "api.anthropic.com", "/v1/messages", `{}`)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d: %s", resp.StatusCode, payload)
	}
	rec := waitForRecords(t, p.log, 1)[0]
	if !rec.Withheld || rec.LLM == nil || len(rec.LLM.Calls) != 1 || rec.LLM.Calls[0].Model != "claude-opus-5-5" || rec.LLM.Calls[0].InputTokens != 2000 {
		t.Fatalf("record = %s", recordJSON(t, rec))
	}
}
