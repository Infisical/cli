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

// What masking promises: values as an API normally sends them are hidden, whether in raw text or in JSON values after
// decoding, and a response the proxy can't read (too large, compressed in a way Go doesn't decode, JSON too deep, or
// a JSON key rule it can't apply) is refused rather than passed on. It doesn't decode other encodings (HTML entities,
// URL encoding, base64), join a value split across fields or lines, or stop an upstream or an agent working to get
// around it, such as by asking the API for another format. It is a guardrail, not a security boundary.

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
	// Any of jsonKeys written as a JSON key, in any case. Nil without key rules.
	ruledKey *regexp.Regexp
	// The service is an MCP server, so its JSON is JSON-RPC, whose envelope is left as sent.
	jsonRPC bool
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
	quoted := make([]string, 0, len(wire.JSONKeys))
	for _, key := range wire.JSONKeys {
		m.jsonKeys[strings.ToLower(key)] = true
		quoted = append(quoted, regexp.QuoteMeta(key))
	}
	if len(quoted) > 0 {
		m.ruledKey = regexp.MustCompile(`(?i)"(?:` + strings.Join(quoted, "|") + `)"\s*:`)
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
	if masker != nil {
		masker.jsonRPC = kind == serviceKindMCP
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

// JSON (see maskJSON for what counts) is masked value by value, so a pattern can't break its syntax, and is written
// back only when something changed. Anything else is masked as text.
func (m *responseMasker) maskDocument(text []byte, nesting int) ([]byte, bool, error) {
	if startsLikeJSON(bytes.TrimLeft(text, " \t\r\n\xef\xbb\xbf")) {
		masked, changed, err := m.maskJSON(text, nesting)
		if err == nil {
			return masked, changed, nil
		}
		if errors.Is(err, errResponseUnmaskable) {
			return nil, false, err
		}
	}
	return m.maskAsText(text)
}

// Key rules don't apply to text, so text holding a ruled key written as a JSON key is refused: it is most likely JSON
// that wasn't taken as JSON, such as JSON with NaN, which Go refuses and Python writes and reads.
func (m *responseMasker) maskAsText(text []byte) ([]byte, bool, error) {
	if m.ruledKey != nil && m.ruledKey.Match(text) {
		return nil, false, fmt.Errorf("it holds a masked JSON key but isn't JSON the proxy can read, %w", errResponseUnmaskable)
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
// too.
func startsLikeJSON(trimmed []byte) bool {
	return len(trimmed) > 0 && bytes.IndexByte([]byte(`{["-0123456789tfn`), trimmed[0]) >= 0
}

// The data is JSON only when it is one JSON value, or several with one on each line as in newline-delimited JSON,
// whatever the Content-Type says, since streaming APIs send that as application/json. Plain text such as
// "202 555 0123" or "202 555 0123 {}" also parses as several values, and masked one value at a time a pattern can't
// match across them, so several values on one line make it text. JSON held in a string counts only with an object or
// an array in it, or as a single string, which a server writes when it encodes a string result as JSON. A lone number,
// true, false or null in a string is masked exactly as text.
//
// An error wrapping errResponseUnmaskable means the data can't be masked; any other error means it isn't JSON and is
// masked as text. Keys keep their order, and the whitespace between values is kept as sent.
func (m *responseMasker) maskJSON(data []byte, nesting int) ([]byte, bool, error) {
	body := bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	// Everything goes into one output buffer, through one buffer reused for each value, so a body of many short lines
	// holds no more than about twice its size.
	var out, value bytes.Buffer
	out.Grow(len(data))
	out.Write(data[:len(data)-len(body)])
	values, firstIsString := 0, false
	changed, hasContainer, spansLines, prevEnd := false, false, false, 0
	for values == 0 || dec.More() {
		value.Reset()
		valueChanged, err := m.copyJSONValue(dec, &value, nesting, 0, m.jsonRPC && nesting == 0)
		if err != nil {
			return nil, false, err
		}
		// The offset is the end of the value just read, so what lies between the previous end and it is the gap and
		// then the value as sent.
		end := int(dec.InputOffset())
		sent := body[prevEnd:end]
		gap := sent[:len(sent)-len(bytes.TrimLeft(sent, " \t\r\n"))]
		if values > 0 && !bytes.ContainsRune(gap, '\n') {
			return nil, false, errors.New("several JSON values on one line")
		}
		// A JSON string can't hold a line break, so one inside a value is pretty-printing.
		spansLines = spansLines || bytes.ContainsRune(sent[len(gap):], '\n')
		first := value.Bytes()[0]
		hasContainer = hasContainer || first == '{' || first == '['
		if values == 0 {
			firstIsString = first == '"'
		}
		out.Write(gap)
		out.Write(value.Bytes())
		changed = changed || valueChanged
		values++
		prevEnd = end
	}
	// More stops at a stray closing bracket as well as at the end, and only the end makes this JSON.
	if _, err := dec.Token(); err != io.EOF {
		return nil, false, errors.New("not JSON")
	}
	if values > 1 && spansLines {
		return nil, false, errors.New("several JSON values, not one to a line")
	}
	if nesting > 0 && !hasContainer && !(values == 1 && firstIsString) {
		return nil, false, errors.New("JSON in a string that is neither an object, an array nor a string")
	}
	if !changed {
		return data, false, nil
	}
	out.Write(body[prevEnd:])
	return out.Bytes(), true, nil
}

// envelope means an object here is a JSON-RPC message: the top-level value of an MCP service's response, or an entry
// of a batch.
func (m *responseMasker) copyJSONValue(dec *json.Decoder, out *bytes.Buffer, nesting, depth int, envelope bool) (bool, error) {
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
			return m.copyJSONObject(dec, out, nesting, depth, envelope)
		case '[':
			return m.copyJSONArray(dec, out, nesting, depth, envelope && depth == 0)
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
		return m.writeJSONLiteral(out, v.String()), nil
	case bool:
		return m.writeJSONLiteral(out, strconv.FormatBool(v)), nil
	case nil:
		return m.writeJSONLiteral(out, "null"), nil
	}
	return false, errors.New("unexpected JSON token")
}

func (m *responseMasker) copyJSONObject(dec *json.Decoder, out *bytes.Buffer, nesting, depth int, envelope bool) (bool, error) {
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
		if envelope && jsonRPCEnvelopeKeys[key] {
			envelopeChanged, err := m.copyJSONRPCEnvelopeValue(dec, out, key, nesting, depth)
			if err != nil {
				return false, err
			}
			changed = changed || envelopeChanged
			continue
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
		valueChanged, err := m.copyJSONValue(dec, out, nesting, depth+1, false)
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

// The fields a JSON-RPC client matches a reply by. A pattern that changed them would leave the client waiting for a
// reply it can no longer recognize.
var jsonRPCEnvelopeKeys = map[string]bool{"jsonrpc": true, "id": true, "method": true}

// Writes the field as sent when it holds what JSON-RPC allows there, a string, a number or null, and masks it like any
// other field otherwise.
func (m *responseMasker) copyJSONRPCEnvelopeValue(dec *json.Decoder, out *bytes.Buffer, key string, nesting, depth int) (bool, error) {
	writeJSONString(out, key)
	out.WriteByte(':')
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return false, err
	}
	if first := raw[0]; first == '"' || first == '-' || first == 'n' || (first >= '0' && first <= '9') {
		out.Write(raw)
		return false, nil
	}
	if m.jsonKeys[strings.ToLower(key)] {
		writeJSONString(out, maskedValue)
		return true, nil
	}
	sub := json.NewDecoder(bytes.NewReader(raw))
	sub.UseNumber()
	return m.copyJSONValue(sub, out, nesting, depth+1, false)
}

func (m *responseMasker) copyJSONArray(dec *json.Decoder, out *bytes.Buffer, nesting, depth int, batch bool) (bool, error) {
	changed := false
	out.WriteByte('[')
	for first := true; dec.More(); first = false {
		if !first {
			out.WriteByte(',')
		}
		valueChanged, err := m.copyJSONValue(dec, out, nesting, depth+1, batch)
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

// A string holding JSON is opened, so keys inside an MCP tool result's text are found too (see maskJSON for what is
// opened). JSON nested in strings deeper than the proxy opens is refused rather than masked as text.
func (m *responseMasker) maskJSONString(value string, nesting int) (string, bool, error) {
	if strings.ContainsAny(value, `{["`) && startsLikeJSON([]byte(strings.TrimLeft(value, " \t\r\n"))) {
		if nesting >= maxNestedJSONStrings {
			if holdsJSONContainer([]byte(value)) {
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
	masked, changed, err := m.maskAsText([]byte(value))
	return string(masked), changed, err
}

// A number, true, false or null, replaced by the marker when a pattern matches it.
func (m *responseMasker) writeJSONLiteral(out *bytes.Buffer, literal string) bool {
	if m.matchesAny(literal) {
		writeJSONString(out, maskedValue)
		return true
	}
	out.WriteString(literal)
	return false
}

// Whether data is JSON, newline-delimited JSON included, with an object or an array in it.
func holdsJSONContainer(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	hasContainer := false
	for values := 0; values == 0 || dec.More(); values++ {
		var skipped json.RawMessage
		if err := dec.Decode(&skipped); err != nil {
			return false
		}
		if first := bytes.TrimLeft(skipped, " \t\r\n"); len(first) > 0 && (first[0] == '{' || first[0] == '[') {
			hasContainer = true
		}
	}
	_, err := dec.Token()
	return err == io.EOF && hasContainer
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
