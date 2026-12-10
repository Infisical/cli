package agentvault

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/rs/zerolog/log"
)

// Sent in resolve's capabilities. Infisical refuses a masked service to a proxy that doesn't send it, so a proxy
// that can't mask never forwards a masked service's responses.
const capabilityResponseMasking = "response-masking"

const (
	maskedValue = "[MASKED]"
	// A masked response is held whole before the agent gets any of it, so this bounds what one request can hold.
	maxMaskedBody = 32 << 20
	// An event stream is masked one event at a time, so it keeps streaming.
	maxMaskedSSEEvent  = 8 << 20
	maxMaskedJSONDepth = 512
	// How deep JSON held in a string value is opened, as an MCP tool result holds its output.
	maxNestedJSONStrings = 4
)

var errResponseUnmaskable = errors.New("so the proxy can't mask it")

type responseMasker struct {
	patterns []*regexp.Regexp
	// Lowercased, since keys are matched without case.
	jsonKeys map[string]bool
}

// Nil when the service masks nothing. A pattern that doesn't compile is an error rather than a rule left out, so the
// service is refused instead of passing through what that rule was meant to hide.
func newResponseMasker(wire *api.AgentVaultResponseMasking) (*responseMasker, error) {
	if wire == nil {
		return nil, nil
	}
	m := &responseMasker{jsonKeys: make(map[string]bool, len(wire.JSONKeys))}
	for i, pattern := range wire.Patterns {
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("masking pattern %d doesn't compile: %w", i+1, err)
		}
		m.patterns = append(m.patterns, re)
	}
	for _, key := range wire.JSONKeys {
		m.jsonKeys[strings.ToLower(key)] = true
	}
	return m, nil
}

// The service's masker, or that it must be refused: rules the server couldn't read, patterns that don't compile here,
// or rules on a database or SSH service, whose traffic this proxy doesn't mask.
func toResponseMasker(wire api.AgentVaultService, kind string) (*responseMasker, bool) {
	if wire.ResponseMaskingUnavailable {
		return nil, true
	}
	if wire.ResponseMasking != nil && isNativeKind(kind) {
		log.Warn().Str("service", wire.Name).Msg("agent-vault: the service has response masking, which database and SSH services can't use, refusing it")
		return nil, true
	}
	masker, err := newResponseMasker(wire.ResponseMasking)
	if err != nil {
		log.Warn().Err(err).Str("service", wire.Name).Msg("agent-vault: the service's response masking can't be applied, refusing it")
		return nil, true
	}
	return masker, false
}

func errResponseMaskingUnavailable(svc *resolvedService) error {
	return fmt.Errorf("service %q: %w. Its response masking rules can't be applied, so its requests are refused until an admin saves them again in Infisical Agent Vault.", svc.name, errPolicyBlocked)
}

// Rewrites the response so its body reaches the agent masked, or returns an error wrapping errResponseUnmaskable when
// it can't. Declared binary content passes through. The caller closes the body on an error.
func (m *responseMasker) mask(resp *http.Response) error {
	if resp.Body == nil || resp.Body == http.NoBody {
		return nil
	}
	// The proxy drops the agent's Accept-Encoding for a masked service, so Go asks for gzip and decodes it. Anything
	// still encoded is one the server sent unasked.
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return fmt.Errorf("the response is encoded with %s, %w", truncateLogged(encoding, 32), errResponseUnmaskable)
	}
	// A Content-Type that doesn't parse is masked like one that's missing.
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaType == "text/event-stream" {
		resp.Body = &sseMasker{upstream: resp.Body, src: bufio.NewReader(resp.Body), masker: m}
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
		return nil
	}
	if isBinaryMediaType(mediaType) {
		return nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMaskedBody+1))
	if err != nil {
		return err
	}
	if len(body) > maxMaskedBody {
		return fmt.Errorf("the response is larger than %d MiB, %w", maxMaskedBody>>20, errResponseUnmaskable)
	}
	_ = resp.Body.Close()
	// Bytes that aren't text can't hold anything a pattern matches, whatever the Content-Type said.
	if utf8.Valid(body) {
		if masked, changed := m.maskDocument(body, 0); changed {
			body = masked
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.ContentLength = int64(len(body))
	return nil
}

// Types whose bytes are not text. A +json or +xml suffix is text whatever comes before it, such as image/svg+xml.
func isBinaryMediaType(mediaType string) bool {
	if strings.HasSuffix(mediaType, "+json") || strings.HasSuffix(mediaType, "+xml") {
		return false
	}
	for _, prefix := range []string{"image/", "audio/", "video/", "font/", "application/grpc"} {
		if strings.HasPrefix(mediaType, prefix) {
			return true
		}
	}
	switch mediaType {
	case "application/octet-stream", "application/pdf", "application/zip", "application/gzip", "application/x-gzip",
		"application/x-tar", "application/x-bzip2", "application/x-7z-compressed", "application/wasm",
		"application/protobuf", "application/x-protobuf":
		return true
	}
	return false
}

// JSON is masked value by value, so a pattern can't break its syntax, and is written back only when something
// changed. Anything else is masked as text.
func (m *responseMasker) maskDocument(text []byte, nesting int) ([]byte, bool) {
	trimmed := bytes.TrimLeft(text, " \t\r\n\xef\xbb\xbf")
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		if masked, changed, ok := m.maskJSON(text, nesting); ok {
			return masked, changed
		}
	}
	return m.maskText(text)
}

// Zero-length matches are skipped, since replacing one would insert the marker rather than hide anything.
func (m *responseMasker) maskText(text []byte) ([]byte, bool) {
	changed := false
	for _, re := range m.patterns {
		var out []byte
		last, replaced := 0, false
		for _, loc := range re.FindAllIndex(text, -1) {
			if loc[0] == loc[1] {
				continue
			}
			out = append(out, text[last:loc[0]]...)
			out = append(out, maskedValue...)
			last, replaced = loc[1], true
		}
		if replaced {
			text = append(out, text[last:]...)
			changed = true
		}
	}
	return text, changed
}

func (m *responseMasker) matchesAny(text string) bool {
	for _, re := range m.patterns {
		for _, loc := range re.FindAllStringIndex(text, -1) {
			if loc[0] != loc[1] {
				return true
			}
		}
	}
	return false
}

// One JSON value, or several separated by whitespace as in newline-delimited JSON. ok is false when data is neither,
// and it is then masked as text. Keys keep their order.
func (m *responseMasker) maskJSON(data []byte, nesting int) (masked []byte, changed bool, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	dec.UseNumber()
	var out bytes.Buffer
	for values := 0; values == 0 || dec.More(); values++ {
		valueChanged, err := m.copyJSONValue(dec, &out, nesting, 0)
		if err != nil {
			return nil, false, false
		}
		changed = changed || valueChanged
		out.WriteByte('\n')
	}
	// More stops at a stray closing bracket as well as at the end, and only the end makes this JSON.
	if _, err := dec.Token(); err != io.EOF {
		return nil, false, false
	}
	if !changed {
		return data, false, true
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), true, true
}

func (m *responseMasker) copyJSONValue(dec *json.Decoder, out *bytes.Buffer, nesting, depth int) (bool, error) {
	if depth > maxMaskedJSONDepth {
		return false, errors.New("JSON nested too deeply to mask")
	}
	tok, err := dec.Token()
	if err != nil {
		return false, err
	}
	switch v := tok.(type) {
	case json.Delim:
		switch v {
		case '{':
			return m.copyJSONObject(dec, out, nesting, depth)
		case '[':
			return m.copyJSONArray(dec, out, nesting, depth)
		}
		return false, errors.New("unexpected JSON delimiter")
	case string:
		masked, changed := m.maskJSONString(v, nesting)
		writeJSONString(out, masked)
		return changed, nil
	case json.Number:
		if m.matchesAny(v.String()) {
			writeJSONString(out, maskedValue)
			return true, nil
		}
		out.WriteString(v.String())
		return false, nil
	case bool:
		out.WriteString(strconv.FormatBool(v))
		return false, nil
	case nil:
		out.WriteString("null")
		return false, nil
	}
	return false, errors.New("unexpected JSON token")
}

func (m *responseMasker) copyJSONObject(dec *json.Decoder, out *bytes.Buffer, nesting, depth int) (bool, error) {
	changed := false
	out.WriteByte('{')
	for first := true; dec.More(); first = false {
		tok, err := dec.Token()
		if err != nil {
			return false, err
		}
		key, ok := tok.(string)
		if !ok {
			return false, errors.New("JSON object key is not a string")
		}
		if !first {
			out.WriteByte(',')
		}
		// A key can itself be the value to hide, as in an object keyed by email address.
		maskedKey, keyChanged := m.maskText([]byte(key))
		writeJSONString(out, string(maskedKey))
		out.WriteByte(':')
		changed = changed || keyChanged
		if m.jsonKeys[strings.ToLower(key)] {
			var skipped json.RawMessage
			if err := dec.Decode(&skipped); err != nil {
				return false, err
			}
			writeJSONString(out, maskedValue)
			changed = true
			continue
		}
		valueChanged, err := m.copyJSONValue(dec, out, nesting, depth+1)
		if err != nil {
			return false, err
		}
		changed = changed || valueChanged
	}
	if _, err := dec.Token(); err != nil {
		return false, err
	}
	out.WriteByte('}')
	return changed, nil
}

func (m *responseMasker) copyJSONArray(dec *json.Decoder, out *bytes.Buffer, nesting, depth int) (bool, error) {
	changed := false
	out.WriteByte('[')
	for first := true; dec.More(); first = false {
		if !first {
			out.WriteByte(',')
		}
		valueChanged, err := m.copyJSONValue(dec, out, nesting, depth+1)
		if err != nil {
			return false, err
		}
		changed = changed || valueChanged
	}
	if _, err := dec.Token(); err != nil {
		return false, err
	}
	out.WriteByte(']')
	return changed, nil
}

// A string holding JSON is opened, so keys inside an MCP tool result's text are found too.
func (m *responseMasker) maskJSONString(value string, nesting int) (string, bool) {
	if nesting < maxNestedJSONStrings {
		trimmed := strings.TrimLeft(value, " \t\r\n")
		if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
			if masked, changed, ok := m.maskJSON([]byte(value), nesting+1); ok {
				return string(masked), changed
			}
		}
	}
	masked, changed := m.maskText([]byte(value))
	return string(masked), changed
}

func writeJSONString(out *bytes.Buffer, value string) {
	encoded, _ := encodeJSON(value)
	out.Write(encoded)
}

// Masks a text/event-stream one event at a time, handing each on as soon as it is complete. An event that outgrows
// the cap ends the stream with an error rather than reaching the agent unmasked.
type sseMasker struct {
	upstream io.ReadCloser
	src      *bufio.Reader
	masker   *responseMasker

	event []byte
	out   []byte
	// The previous read stopped part way through a line longer than the reader's buffer.
	midLine bool
	// The previous line ended in a CR that was the last byte read, so an LF read next belongs to that line.
	afterCR bool
	err     error
}

func (s *sseMasker) Read(p []byte) (int, error) {
	for len(s.out) == 0 {
		if s.err != nil {
			return 0, s.err
		}
		s.fill()
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	return n, nil
}

func (s *sseMasker) Close() error {
	return s.upstream.Close()
}

func (s *sseMasker) fill() {
	read, err := readSSELine(s.src)
	line := append([]byte(nil), read...)
	tailOfCRLF := s.afterCR && len(line) == 1 && line[0] == '\n'
	startsLine := !s.midLine && !tailOfCRLF
	endsEvent := startsLine && isBlankSSELine(line)
	s.midLine = err == bufio.ErrBufferFull
	s.afterCR = err == nil && len(line) > 0 && line[len(line)-1] == '\r'

	switch {
	case tailOfCRLF && len(s.event) == 0:
		s.out = line
	case tailOfCRLF:
		s.event = append(s.event, line...)
	case endsEvent:
		s.out = append(s.masker.maskSSEEvent(s.event), line...)
		s.event = nil
	// A comment between events, usually a keepalive, is handed on at once, so an idle stream doesn't look dead.
	case len(s.event) == 0 && startsLine && err == nil && bytes.HasPrefix(line, []byte(":")):
		s.out = s.masker.maskSSEEvent(line)
	default:
		s.event = append(s.event, line...)
		if len(s.event) > maxMaskedSSEEvent {
			s.event = nil
			s.err = fmt.Errorf("an event in the stream is larger than %d MiB, %w", maxMaskedSSEEvent>>20, errResponseUnmaskable)
			return
		}
	}

	if err != nil && err != bufio.ErrBufferFull {
		if len(s.event) > 0 {
			s.out = append(s.out, s.masker.maskSSEEvent(s.event)...)
			s.event = nil
		}
		s.err = err
	}
}

// The event's data is masked as one document, as a client joins it, and written back where its first data line was,
// one data line per line of the result. Comments are masked as text; every other field keeps its place.
func (m *responseMasker) maskSSEEvent(event []byte) []byte {
	lines := splitSSELines(event)
	var data [][]byte
	for _, line := range lines {
		if value, ok := sseDataValue(line); ok {
			data = append(data, value)
		}
	}
	var maskedData []byte
	dataChanged := false
	if len(data) > 0 {
		maskedData, dataChanged = m.maskDocument(bytes.Join(data, []byte("\n")), 0)
	}

	out := make([]byte, 0, len(event))
	wroteData := false
	for _, line := range lines {
		content := bytes.TrimRight(line, "\r\n")
		ending := line[len(content):]
		_, isData := sseDataValue(line)
		switch {
		case bytes.HasPrefix(content, []byte(":")):
			masked, _ := m.maskText(content)
			out = append(append(out, masked...), ending...)
		case isData:
			if !dataChanged {
				out = append(out, line...)
				continue
			}
			if wroteData {
				continue
			}
			for _, part := range bytes.Split(maskedData, []byte("\n")) {
				out = append(out, "data: "...)
				out = append(out, part...)
				out = append(out, '\n')
			}
			wroteData = true
		default:
			out = append(out, line...)
		}
	}
	return out
}
