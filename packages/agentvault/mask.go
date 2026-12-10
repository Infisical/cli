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
	"sort"
	"strconv"
	"strings"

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
	// The proxy drops the agent's Range, so a partial response is one the server sent unasked, and part of a value
	// matches no rule.
	if resp.StatusCode == http.StatusPartialContent {
		return fmt.Errorf("the response holds only part of the content, %w", errResponseUnmaskable)
	}
	// The proxy drops the agent's Accept-Encoding for a masked service, so Go asks for gzip and decodes it. Anything
	// still encoded is one the server sent unasked. The encoding is left out of the message, since the upstream wrote it.
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return fmt.Errorf("the response is compressed in a format the proxy can't decode, %w", errResponseUnmaskable)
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
	// A body that isn't valid UTF-8 is masked too: one stray byte can sit in a listing of ASCII values the rules hide,
	// and Go reads an invalid sequence as U+FFFD, so the rules still find the text around it.
	masked, changed, err := m.maskDocument(body, 0)
	if err != nil {
		return err
	}
	if changed {
		body = masked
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
// changed. Anything else is masked as text. JSON too deep to walk is refused rather than masked as text, where key
// rules don't apply and escaped characters hide values from the patterns.
func (m *responseMasker) maskDocument(text []byte, nesting int) ([]byte, bool, error) {
	// A top-level string is decoded too, so an anchored pattern sees the value without its quotes.
	if startsLikeJSON(bytes.TrimLeft(text, " \t\r\n\xef\xbb\xbf")) {
		masked, changed, err := m.maskJSON(text, nesting)
		if err == nil {
			return masked, changed, nil
		}
		if errors.Is(err, errResponseUnmaskable) {
			return nil, false, err
		}
	}
	masked, changed := m.maskText(text)
	return masked, changed, nil
}

// Every pattern is matched against the original text and overlapping matches are replaced as one, so an earlier
// replacement can't split a value a later pattern would have matched. Zero-length matches are skipped, since
// replacing one would insert the marker rather than hide anything.
func (m *responseMasker) maskText(text []byte) ([]byte, bool) {
	var matches [][]int
	for _, re := range m.patterns {
		for _, loc := range re.FindAllIndex(text, -1) {
			if loc[0] != loc[1] {
				matches = append(matches, loc)
			}
		}
	}
	if len(matches) == 0 {
		return text, false
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i][0] < matches[j][0] })
	out := make([]byte, 0, len(text))
	last := 0
	for i := 0; i < len(matches); {
		start, end := matches[i][0], matches[i][1]
		for i++; i < len(matches) && matches[i][0] <= end; i++ {
			end = max(end, matches[i][1])
		}
		out = append(out, text[last:start]...)
		out = append(out, maskedValue...)
		last = end
	}
	return append(out, text[last:]...), true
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

// Any JSON value can open newline-delimited JSON, so a document starting with a number, true, false or null is tried
// too. isJSONDocument decides whether it really is JSON.
func startsLikeJSON(trimmed []byte) bool {
	return len(trimmed) > 0 && bytes.IndexByte([]byte(`{["-0123456789tfn`), trimmed[0]) >= 0
}

// Plain text such as "202 555 0123" also parses as several JSON values, and masked value by value a pattern can no
// longer match across them. So several values count as JSON only when one is an object or an array, and JSON held in
// a string only when one is. A single top-level value always counts.
func isJSONDocument(values int, hasContainer bool, nesting int) bool {
	return hasContainer || (values == 1 && nesting == 0)
}

// One JSON value, or several separated by whitespace as in newline-delimited JSON. An error wrapping
// errResponseUnmaskable means the data can't be masked; any other error means it isn't JSON and is masked as text.
// Keys keep their order.
func (m *responseMasker) maskJSON(data []byte, nesting int) (masked []byte, changed bool, err error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	dec.UseNumber()
	var out bytes.Buffer
	values, hasContainer := 0, false
	for ; values == 0 || dec.More(); values++ {
		start := out.Len()
		valueChanged, err := m.copyJSONValue(dec, &out, nesting, 0)
		if err != nil {
			return nil, false, err
		}
		if first := out.Bytes()[start]; first == '{' || first == '[' {
			hasContainer = true
		}
		changed = changed || valueChanged
		out.WriteByte('\n')
	}
	// More stops at a stray closing bracket as well as at the end, and only the end makes this JSON.
	if _, err := dec.Token(); err != io.EOF {
		return nil, false, errors.New("not JSON")
	}
	if !isJSONDocument(values, hasContainer, nesting) {
		return nil, false, errors.New("not a JSON document")
	}
	if !changed {
		return data, false, nil
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), true, nil
}

func (m *responseMasker) copyJSONValue(dec *json.Decoder, out *bytes.Buffer, nesting, depth int) (bool, error) {
	if depth > maxMaskedJSONDepth {
		return false, fmt.Errorf("the JSON is nested more than %d levels deep, %w", maxMaskedJSONDepth, errResponseUnmaskable)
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
		masked, changed, err := m.maskJSONString(v, nesting)
		if err != nil {
			return false, err
		}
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

// A string holding JSON is opened, so keys inside an MCP tool result's text are found too. JSON nested in strings
// deeper than the proxy opens is refused rather than masked as text.
func (m *responseMasker) maskJSONString(value string, nesting int) (string, bool, error) {
	if startsLikeJSON([]byte(strings.TrimLeft(value, " \t\r\n"))) {
		if nesting >= maxNestedJSONStrings {
			if isJSONValues([]byte(value), nesting+1) {
				return "", false, fmt.Errorf("the JSON is nested inside strings more than %d times, %w", maxNestedJSONStrings, errResponseUnmaskable)
			}
		} else {
			masked, changed, err := m.maskJSON([]byte(value), nesting+1)
			if err == nil {
				return string(masked), changed, nil
			}
			if errors.Is(err, errResponseUnmaskable) {
				return "", false, err
			}
		}
	}
	masked, changed := m.maskText([]byte(value))
	return string(masked), changed, nil
}

// Whether maskJSON would take data as JSON, newline-delimited JSON included.
func isJSONValues(data []byte, nesting int) bool {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	values, hasContainer := 0, false
	for ; values == 0 || dec.More(); values++ {
		var skipped json.RawMessage
		if err := dec.Decode(&skipped); err != nil {
			return false
		}
		if first := bytes.TrimLeft(skipped, " \t\r\n"); len(first) > 0 && (first[0] == '{' || first[0] == '[') {
			hasContainer = true
		}
	}
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	return isJSONDocument(values, hasContainer, nesting)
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
	// A stream may open with a byte order mark, which clients skip, so it would hide the first field's name.
	skippedBOM bool
	err        error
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
	if !s.skippedBOM {
		s.skippedBOM = true
		if bom, _ := s.src.Peek(3); bytes.Equal(bom, []byte("\xef\xbb\xbf")) {
			_, _ = s.src.Discard(3)
		}
	}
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
		masked, maskErr := s.masker.maskSSEEvent(s.event)
		s.event = nil
		if maskErr != nil {
			s.err = maskErr
			return
		}
		s.out = append(masked, line...)
	// A comment between events, usually a keepalive, is handed on at once, so an idle stream doesn't look dead.
	case len(s.event) == 0 && startsLine && err == nil && bytes.HasPrefix(line, []byte(":")):
		s.out, _ = s.masker.maskSSEEvent(line)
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
			masked, maskErr := s.masker.maskSSEEvent(s.event)
			s.event = nil
			if maskErr != nil {
				s.err = maskErr
				return
			}
			s.out = append(s.out, masked...)
		}
		s.err = err
	}
}

// The event's data is masked as one document, as a client joins it, and written back where its first data line was,
// one data line per line of the result. Comments are masked as text, and every other field's value too, keeping its
// field name, since an id or event name can hold a value the rules hide.
func (m *responseMasker) maskSSEEvent(event []byte) ([]byte, error) {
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
		var err error
		maskedData, dataChanged, err = m.maskDocument(bytes.Join(data, []byte("\n")), 0)
		if err != nil {
			return nil, err
		}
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
			colon := bytes.IndexByte(content, ':')
			if colon < 0 {
				out = append(out, line...)
				continue
			}
			masked, _ := m.maskText(content[colon+1:])
			out = append(out, content[:colon+1]...)
			out = append(append(out, masked...), ending...)
		}
	}
	return out, nil
}
