package agentvault

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/rs/zerolog/log"
	"golang.org/x/sync/semaphore"
)

// What masking promises: values as an API normally sends them in a text response are hidden, whether in raw text or
// in JSON values after decoding, and a text response the proxy can't read (too large, compressed in a way Go doesn't
// decode, JSON too deep, or a JSON key rule it can't apply) is refused rather than passed on. It doesn't mask a
// response labelled as a type that isn't text (even when its bytes are), decode other encodings (HTML entities, URL
// encoding, base64, UTF-16), join a value split across fields or lines, touch what an MCP client sends back or checks
// (see mcpBodyShape), or stop an upstream or an agent working to get around it, such as by asking the API for another
// format. It is a guardrail, not a security boundary.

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
	// Every match in a text is held before any is replaced, so a pattern such as [0-9] can hold many times a body's
	// size. Matches are charged to maskBodyBudget at this much each while their text is masked.
	maskMatchBytes = 64
	// Found before any is charged, so a text with few matches, as most are, never waits on the budget.
	uncountedMatchesPerSearch = 1024

	// What every masked response held at once may add up to, so parallel large responses wait their turn rather than
	// run the proxy out of memory: masking a body takes several times its size.
	maskBodyBudgetBytes = 64 << 20
	maskBodyBudgetWait  = 10 * time.Second
	// A body without a Content-Length takes the budget in steps as it is read, and gives back what it didn't use.
	maskBodyBudgetStep = 256 << 10
)

var maskBodyBudget = semaphore.NewWeighted(maskBodyBudgetBytes)

var errResponseUnmaskable = errors.New("so the proxy can't mask it")

// Finds the spans to replace. *regexp.Regexp is one.
type maskMatcher interface {
	FindAllIndex(b []byte, n int) [][]int
}

type responseMasker struct {
	matchers []maskMatcher
	// Lowercased, since keys are matched without case.
	jsonKeys map[string]bool
	// Any of jsonKeys written as a JSON key, with the space after its colon, in any case. Nil without key rules.
	ruledKey *regexp.Regexp
	// The service is an MCP server, so its JSON is JSON-RPC, and what a client sends back or checks is left as sent.
	jsonRPC bool
}

// Nil when the service masks nothing. A pattern that doesn't compile is an error rather than a rule left out, so the
// service is refused instead of passing through what that rule was meant to hide.
func newResponseMasker(wire *api.AgentVaultResponseMasking) (*responseMasker, error) {
	if wire == nil {
		return nil, nil
	}
	m := &responseMasker{jsonKeys: make(map[string]bool, len(wire.JSONKeys))}
	for _, pattern := range wire.Patterns {
		re, err := regexp.Compile(pattern)
		if err != nil {
			// The pattern rather than its position, since presets arrive expanded ahead of the admin's own patterns.
			return nil, fmt.Errorf("masking pattern %q doesn't compile: %w", pattern, err)
		}
		m.matchers = append(m.matchers, re)
	}
	if wire.CardNumbers {
		m.matchers = append(m.matchers, cardNumbers{})
	}
	quoted := make([]string, 0, len(wire.JSONKeys))
	for _, key := range wire.JSONKeys {
		m.jsonKeys[strings.ToLower(key)] = true
		quoted = append(quoted, regexp.QuoteMeta(key))
	}
	if len(quoted) > 0 {
		m.ruledKey = regexp.MustCompile(`(?i)"(?:` + strings.Join(quoted, "|") + `)"\s*:\s*`)
	}
	return m, nil
}

// Card brands' prefixes, 13 to 19 digits in groups of four, and American Express's 4-6-5. Only a number that passes
// the Luhn checksum is masked, so most other long digit runs, such as Discord or Twitter ids, stay visible.
var cardNumberPatterns = []string{
	`\b(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|3(?:0[0-5]\d|[4-9]\d{2})|6(?:011|2\d{2}|4[4-9]\d|5\d{2}))(?:[ -]?\d{4}){2}[ -]?\d{1,4}(?:[ -]?\d{1,3})?\b`,
	`\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b`,
}

var cardNumberMatchers = func() (matchers []struct{ find, whole *regexp.Regexp }) {
	for _, pattern := range cardNumberPatterns {
		matchers = append(matchers, struct{ find, whole *regexp.Regexp }{
			find:  regexp.MustCompile(pattern),
			whole: regexp.MustCompile(`^(?:` + pattern + `)$`),
		})
	}
	return matchers
}()

type cardNumbers struct{}

func (cardNumbers) FindAllIndex(b []byte, n int) [][]int {
	var valid [][]int
	for _, matcher := range cardNumberMatchers {
		for pos := 0; pos < len(b) && (n < 0 || len(valid) < n); {
			loc := matcher.find.FindIndex(b[pos:])
			if loc == nil {
				break
			}
			start, end := pos+loc[0], pos+loc[1]
			if span := cardNumberIn(b, start, end, matcher.whole); span != nil {
				valid = append(valid, span)
				pos = span[1]
				continue
			}
			// A group of digits before a card, as in "5555 4111 1111 1111 1111", makes the match stop short of the
			// card's end, so the search starts again at the next group rather than after the match.
			if next := bytes.IndexAny(b[start:end], " -"); next >= 0 {
				pos = start + next + 1
			} else {
				pos = end
			}
		}
	}
	return valid
}

// The pattern is greedy, so a card followed or preceded by another group of digits, as in "4111 1111 1111 1111 123",
// matches as one longer number that fails the checksum. The spans between separators inside it are tried too, longest
// first, each of which must still look like a card on its own. A run of digits with no separator is never cut, so a
// long id doesn't turn into a card by dropping digits until the checksum passes.
func cardNumberIn(b []byte, start, end int, whole *regexp.Regexp) []int {
	if luhnValid(b[start:end]) {
		return []int{start, end}
	}
	starts, ends := []int{start}, []int{}
	for i := start; i < end; i++ {
		if b[i] == ' ' || b[i] == '-' {
			ends = append(ends, i)
			starts = append(starts, i+1)
		}
	}
	ends = append(ends, end)
	var best []int
	for _, from := range starts {
		for _, to := range ends {
			if to <= from || (from == start && to == end) || (best != nil && to-from <= best[1]-best[0]) {
				continue
			}
			if whole.Match(b[from:to]) && luhnValid(b[from:to]) {
				best = []int{from, to}
			}
		}
	}
	return best
}

func luhnValid(number []byte) bool {
	sum, digits := 0, 0
	for _, c := range slices.Backward(number) {
		if c < '0' || c > '9' {
			continue
		}
		digit := int(c - '0')
		if digits%2 == 1 {
			if digit *= 2; digit > 9 {
				digit -= 9
			}
		}
		sum += digit
		digits++
	}
	return sum%10 == 0
}

// The service's masker, or that it must be refused: rules the server couldn't read, patterns that don't compile here,
// or rules on a database or SSH service, whose traffic this proxy doesn't mask. The reason goes to the log, since the
// agent can't act on it.
func toResponseMasker(wire api.AgentVaultService, kind string) (*responseMasker, bool) {
	if wire.ResponseMaskingUnavailable {
		log.Warn().Str("service", wire.Name).Msg("agent-vault: Infisical couldn't read the service's response masking rules, refusing it")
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

// The agent can't fix the rules, so it is only told to involve an admin. toResponseMasker logs why.
func errResponseMaskingUnavailable(svc *resolvedService) error {
	return fmt.Errorf("service %q can't be used right now: %w. Ask your user to have an admin check this service in Infisical Agent Vault.", svc.name, errPolicyBlocked)
}

// Rewrites the response so its body reaches the agent masked, or returns an error wrapping errResponseUnmaskable when
// it can't. applied is false when the body passed through untouched because it isn't text. requests are the calls of
// the POST this answers that carry an id, so an event stream whose reply can't be masked can answer them with an error
// instead. The caller closes the body on an error.
func (m *responseMasker) mask(resp *http.Response, requests []jsonrpcMessage) (applied bool, err error) {
	if resp.Body == nil || resp.Body == http.NoBody {
		return false, nil
	}
	// Only text types are masked, and the label decides: anything else, such as a spreadsheet or S3's
	// binary/octet-stream, passes through as sent, ranged or compressed, since running a file's bytes through the
	// patterns corrupts it. A Content-Type that doesn't parse is masked like one that's missing.
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if !strings.Contains(mediaType, "/") {
		mediaType = ""
	}
	if mediaType != "" && mediaType != "text/event-stream" && !isTextMediaType(mediaType) {
		return false, nil
	}
	// A range holds part of a value, which no rule matches, so ranges would let the agent read a masked value a few
	// bytes at a time.
	if resp.StatusCode == http.StatusPartialContent {
		return false, fmt.Errorf("the response holds only part of the content, %w", errResponseUnmaskable)
	}
	// The proxy drops the agent's Accept-Encoding for a masked service, so Go asks for gzip and decodes it. Anything
	// still encoded is one the server sent unasked. The encoding is left out of the message, since the upstream wrote it.
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return false, fmt.Errorf("the response is compressed in a format the proxy can't decode, %w", errResponseUnmaskable)
	}
	if mediaType == "text/event-stream" {
		resp.Body = &sseMasker{upstream: resp.Body, src: bufio.NewReader(resp.Body), masker: m, pending: requests}
		resp.Header.Del("Content-Length")
		resp.ContentLength = -1
		return true, nil
	}

	body, held, err := readMaskedBody(resp.Request, resp.Body, resp.ContentLength)
	if err != nil {
		return false, err
	}
	_ = resp.Body.Close()
	// A body that isn't valid UTF-8 is masked too: one stray byte can sit in a listing of ASCII values the rules hide,
	// and Go reads an invalid sequence as U+FFFD, so the rules still find the text around it.
	masked, changed, err := m.maskDocument(body, 0)
	if err != nil {
		maskBodyBudget.Release(held)
		return false, err
	}
	if changed {
		body = masked
	}
	resp.Body = &budgetedBody{Reader: bytes.NewReader(body), held: held}
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.ContentLength = int64(len(body))
	return true, nil
}

// Reads a body to mask, taking its size from maskBodyBudget first, and returns how much it holds of it. The budget is
// given back on an error, and otherwise when the body handed on is closed.
func readMaskedBody(req *http.Request, body io.Reader, contentLength int64) ([]byte, int64, error) {
	ctx := context.Background()
	if req != nil {
		ctx = req.Context()
	}
	var held int64
	take := func(n int64) error {
		wait, cancel := context.WithTimeout(ctx, maskBodyBudgetWait)
		defer cancel()
		if err := maskBodyBudget.Acquire(wait, n); err != nil {
			maskBodyBudget.Release(held)
			return fmt.Errorf("the proxy is busy masking other responses, %w", errResponseUnmaskable)
		}
		held += n
		return nil
	}
	tooLarge := func() error {
		maskBodyBudget.Release(held)
		return fmt.Errorf("the response is larger than %d MiB, %w", maxMaskedBody>>20, errResponseUnmaskable)
	}
	if contentLength > maxMaskedBody {
		return nil, 0, tooLarge()
	}
	// A Content-Length is taken whole up front, so two large bodies can't each hold half the budget waiting for the
	// rest. It is only a reservation: the body is read to its end whatever it says, since a step before masking may
	// have replaced the body.
	if contentLength > 0 {
		if err := take(contentLength); err != nil {
			return nil, 0, err
		}
	}
	var buf bytes.Buffer
	for {
		if room := held - int64(buf.Len()); room > 0 {
			_, err := io.CopyN(&buf, body, room)
			if buf.Len() > maxMaskedBody {
				return nil, 0, tooLarge()
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				maskBodyBudget.Release(held)
				return nil, 0, err
			}
			continue
		}
		// The budget taken so far is used up. More is taken only if there is more to read, so a body that filled its
		// Content-Length exactly never waits on the budget again.
		var next [1]byte
		if n, err := io.ReadFull(body, next[:]); n == 0 {
			if err == io.EOF {
				break
			}
			maskBodyBudget.Release(held)
			return nil, 0, err
		}
		if buf.Len() >= maxMaskedBody {
			return nil, 0, tooLarge()
		}
		if err := take(maskBodyBudgetStep); err != nil {
			return nil, 0, err
		}
		buf.WriteByte(next[0])
	}
	unused := held - int64(buf.Len())
	maskBodyBudget.Release(unused)
	return buf.Bytes(), held - unused, nil
}

// A masked body, which gives its share of maskBodyBudget back once the agent has it.
type budgetedBody struct {
	*bytes.Reader
	held int64
	once sync.Once
}

func (b *budgetedBody) Close() error {
	b.once.Do(func() { maskBodyBudget.Release(b.held) })
	return nil
}

// Types that are text, and so are masked. Any type naming JSON counts, such as AWS's application/x-amz-json-1.1, since
// maskDocument masks a body that isn't JSON as text anyway.
func isTextMediaType(mediaType string) bool {
	if strings.HasPrefix(mediaType, "text/") || strings.Contains(mediaType, "json") {
		return true
	}
	for _, suffix := range []string{"+xml", "+yaml"} {
		if strings.HasSuffix(mediaType, suffix) {
			return true
		}
	}
	switch mediaType {
	case "application/xml", "application/yaml", "application/x-yaml", "application/javascript",
		"application/x-javascript", "application/ecmascript", "application/x-www-form-urlencoded",
		"application/graphql", "application/sql", "application/toml", "application/jwt", "application/csv":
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

func (m *responseMasker) maskAsText(text []byte) ([]byte, bool, error) {
	keyed, keyChanged, err := m.maskRuledKeyValues(text)
	if err != nil {
		return nil, false, err
	}
	masked, changed, err := m.maskText(keyed)
	if err != nil {
		return nil, false, err
	}
	return masked, keyChanged || changed, nil
}

// A ruled key written as a JSON key in text, as in JSON the proxy couldn't read (such as JSON with NaN, which Go
// refuses and Python writes and reads) or a message quoting a config, has the value after it masked: a string, or a
// single token such as a number or NaN. An object or an array refuses the text, since text gives no safe way to find
// where it ends. A string cut off before its closing quote is masked to the end of the text.
func (m *responseMasker) maskRuledKeyValues(text []byte) ([]byte, bool, error) {
	if m.ruledKey == nil {
		return text, false, nil
	}
	var budget matchBudget
	defer budget.release()
	keys, err := budget.find(m.ruledKey, text)
	if err != nil {
		return nil, false, err
	}
	var out []byte
	last := 0
	for _, loc := range keys {
		// A key inside a value already masked.
		if loc[0] < last {
			continue
		}
		start := loc[1]
		end, err := ruledValueEnd(text, start)
		if err != nil {
			return nil, false, err
		}
		if end == start {
			continue
		}
		out = append(out, text[last:start]...)
		out = append(out, `"`+maskedValue+`"`...)
		last = end
	}
	if out == nil {
		return text, false, nil
	}
	return append(out, text[last:]...), true, nil
}

func ruledValueEnd(text []byte, start int) (int, error) {
	if start >= len(text) {
		return start, nil
	}
	switch text[start] {
	case '{', '[':
		return 0, fmt.Errorf("it holds a masked JSON key whose value is an object or an array in text that isn't JSON the proxy can read, %w", errResponseUnmaskable)
	case '"':
		for i := start + 1; i < len(text); i++ {
			switch text[i] {
			case '\\':
				i++
			case '"':
				return i + 1, nil
			}
		}
		return len(text), nil
	}
	end := start
	for end < len(text) && !bytes.ContainsRune([]byte(",}] \t\r\n"), rune(text[end])) {
		end++
	}
	return end, nil
}

// Every pattern is matched against the original text and overlapping matches are replaced as one, so an earlier
// replacement can't split a value a later pattern would have matched. Zero-length matches are skipped, since
// replacing one would insert the marker rather than hide anything.
func (m *responseMasker) maskText(text []byte) ([]byte, bool, error) {
	var budget matchBudget
	defer budget.release()
	var matches [][]int
	for _, matcher := range m.matchers {
		found, err := budget.find(matcher, text)
		if err != nil {
			return nil, false, err
		}
		for _, loc := range found {
			if loc[0] != loc[1] {
				matches = append(matches, loc)
			}
		}
	}
	if len(matches) == 0 {
		return text, false, nil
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
	return append(out, text[last:]...), true, nil
}

var errTooManyMatches = fmt.Errorf("it holds more values to mask than the proxy has room for, %w", errResponseUnmaskable)

// The matches one text holds while it is masked, and what they hold of maskBodyBudget.
type matchBudget struct {
	found int
	held  int64
}

// A matcher's matches in text. A search past the first is charged before it runs, for as many as it may find, so what
// isn't charged is bounded by uncountedMatchesPerSearch. A text needing more than the whole budget is refused at once,
// and one whose share isn't free within maskBodyBudgetWait is refused then.
func (b *matchBudget) find(matcher maskMatcher, text []byte) ([][]int, error) {
	limit := uncountedMatchesPerSearch
	found := matcher.FindAllIndex(text, limit+1)
	for len(found) > limit {
		limit *= 2
		if err := b.cover(b.found + limit + 1); err != nil {
			return nil, err
		}
		found = matcher.FindAllIndex(text, limit+1)
	}
	b.found += len(found)
	if err := b.cover(b.found); err != nil {
		return nil, err
	}
	return found, nil
}

func (b *matchBudget) cover(matches int) error {
	need := int64(matches) * maskMatchBytes
	if need <= b.held {
		return nil
	}
	if need > maskBodyBudgetBytes {
		return errTooManyMatches
	}
	// Masking has no request context, so the wait is bounded by time alone.
	wait, cancel := context.WithTimeout(context.Background(), maskBodyBudgetWait)
	defer cancel()
	if err := maskBodyBudget.Acquire(wait, need-b.held); err != nil {
		return errTooManyMatches
	}
	b.held = need
	return nil
}

func (b *matchBudget) release() {
	maskBodyBudget.Release(b.held)
	b.held = 0
}

func (m *responseMasker) matchesAny(text string) bool {
	for _, matcher := range m.matchers {
		for _, loc := range matcher.FindAllIndex([]byte(text), -1) {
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
	var shape *jsonShape
	if m.jsonRPC && nesting == 0 {
		shape = mcpBodyShape
	}
	for values == 0 || dec.More() {
		value.Reset()
		valueChanged, err := m.copyJSONValue(dec, &value, nesting, 0, shape)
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

// What an MCP client sends back or checks, which masking leaves as sent: a masked tool name, schema, URI, cursor or
// progress token makes the client reject a whole list or ask for something that doesn't exist. Matched on the
// message's shape, as filterToolsListMessage is, since a reply doesn't say which method it answers. Tool results,
// resource contents and other messages are masked as usual, and a field left as sent keeps a JSON key rule's value too.
type jsonShape struct {
	// Fields written as sent.
	kept map[string]bool
	// Fields whose value has a shape of its own.
	fields map[string]*jsonShape
	// The shape of each entry, when the value is an array.
	items *jsonShape
	// A JSON-RPC message, whose jsonrpc, id and method are written as sent when they hold what JSON-RPC allows there.
	envelope bool
}

func (s *jsonShape) field(key string) *jsonShape {
	if s == nil {
		return nil
	}
	return s.fields[key]
}

func (s *jsonShape) keeps(key string) bool {
	return s != nil && s.kept[key]
}

func (s *jsonShape) item() *jsonShape {
	if s == nil {
		return nil
	}
	return s.items
}

func keepFields(names ...string) map[string]bool {
	kept := make(map[string]bool, len(names))
	for _, name := range names {
		kept[name] = true
	}
	return kept
}

// The top-level value of an MCP service's response: one message, or a batch of them.
var mcpBodyShape *jsonShape

func init() {
	// A content block, alone as in a prompt's message or in a list as in a tool result. A resource link's URI is one
	// the client may read next.
	content := &jsonShape{
		kept:   keepFields("type", "uri", "mimeType", "_meta"),
		fields: map[string]*jsonShape{"resource": {kept: keepFields("uri", "mimeType", "_meta")}},
	}
	content.items = content
	result := &jsonShape{
		// The initialize result, and the paging and state fields a client sends back. The result's instructions are
		// written by the server's author, the same for every user, so a broad pattern would only garble guidance the
		// model relies on.
		kept: keepFields("protocolVersion", "capabilities", "serverInfo", "instructions", "nextCursor", "requestState",
			"isError", "_meta"),
		fields: map[string]*jsonShape{
			"tools": {items: &jsonShape{kept: keepFields("name", "inputSchema", "outputSchema", "_meta")}},
			"prompts": {items: &jsonShape{
				kept:   keepFields("name", "_meta"),
				fields: map[string]*jsonShape{"arguments": {items: &jsonShape{kept: keepFields("name", "required")}}},
			}},
			"resources":         {items: &jsonShape{kept: keepFields("uri", "mimeType", "_meta")}},
			"resourceTemplates": {items: &jsonShape{kept: keepFields("uriTemplate", "mimeType", "_meta")}},
			"contents":          {items: &jsonShape{kept: keepFields("uri", "mimeType", "_meta")}},
			"content":           content,
			"messages":          {items: &jsonShape{kept: keepFields("role"), fields: map[string]*jsonShape{"content": content}}},
			"completion":        {kept: keepFields("total", "hasMore")},
		},
	}
	// A request or notification from the server, such as progress, a cancellation, or an elicitation's schema.
	params := &jsonShape{
		kept: keepFields("progressToken", "progress", "total", "requestId", "requestedSchema", "cursor", "requestState",
			"uri", "level", "_meta"),
	}
	fields := map[string]*jsonShape{
		"result": result,
		"params": params,
		"error":  {kept: keepFields("code")},
	}
	message := &jsonShape{envelope: true, fields: fields}
	mcpBodyShape = &jsonShape{envelope: true, fields: fields, items: message}
}

func (m *responseMasker) copyJSONValue(dec *json.Decoder, out *bytes.Buffer, nesting, depth int, shape *jsonShape) (bool, error) {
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
			return m.copyJSONObject(dec, out, nesting, depth, shape)
		case '[':
			return m.copyJSONArray(dec, out, nesting, depth, shape.item())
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

func (m *responseMasker) copyJSONObject(dec *json.Decoder, out *bytes.Buffer, nesting, depth int, shape *jsonShape) (bool, error) {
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
		if shape != nil && shape.envelope && jsonRPCEnvelopeKeys[key] {
			envelopeChanged, err := m.copyJSONRPCEnvelopeValue(dec, out, key, nesting, depth)
			if err != nil {
				return false, err
			}
			changed = changed || envelopeChanged
			continue
		}
		if shape.keeps(key) {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return false, err
			}
			writeJSONString(out, key)
			out.WriteByte(':')
			out.Write(raw)
			continue
		}
		// A key can itself be the value to hide, as in an object keyed by email address.
		maskedKey, keyChanged, err := m.maskText([]byte(key))
		if err != nil {
			return false, err
		}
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
		valueChanged, err := m.copyJSONValue(dec, out, nesting, depth+1, shape.field(key))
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
	return m.copyJSONValue(sub, out, nesting, depth+1, nil)
}

func (m *responseMasker) copyJSONArray(dec *json.Decoder, out *bytes.Buffer, nesting, depth int, item *jsonShape) (bool, error) {
	changed := false
	out.WriteByte('[')
	for first := true; dec.More(); first = false {
		if !first {
			out.WriteByte(',')
		}
		valueChanged, err := m.copyJSONValue(dec, out, nesting, depth+1, item)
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

	// The calls of the MCP POST this stream answers that no event has answered yet. An event that can't be masked is
	// replaced by an error answering each of them, and the stream then ends cleanly, so the client isn't left waiting.
	pending []jsonrpcMessage
	// An event couldn't be masked, so the rest of the stream was withheld. Read once the body is through.
	withheld bool
}

var mcpSSEKeptFields = map[string]bool{"id": true, "event": true, "retry": true}

// A JSON-RPC error code outside the ranges JSON-RPC and MCP reserve.
const jsonrpcResponseWithheld = -31001

func (s *sseMasker) withhold(err error) {
	s.withheld = true
	s.event = nil
	if len(s.pending) == 0 {
		log.Warn().Err(err).Msg("agent-vault: withheld the rest of a masked event stream, since an event couldn't be masked")
		s.err = err
		return
	}
	log.Warn().Err(err).Msg("agent-vault: withheld an event of a masked event stream that couldn't be masked, and answered its MCP request with an error")
	text := withheldReplyText(err.Error())
	for _, request := range s.pending {
		var reply any = newJSONRPCError(request.id, jsonrpcResponseWithheld, text)
		if request.Method == mcpMethodToolsCall {
			reply = jsonrpcToolErrorResponse{
				JSONRPC: "2.0",
				ID:      request.id,
				Result:  mcpToolResult{IsError: true, Content: []mcpTextContent{{Type: "text", Text: text}}},
			}
		}
		s.out = append(s.out, sseMessageEvent(marshalJSONRPC(reply))...)
	}
	s.pending = nil
	s.err = io.EOF
}

func withheldReplyText(reason string) string {
	return fmt.Sprintf("Agent Vault withheld the response to this request: %s. The server received the request and may have acted on it, so check before repeating a write.", reason)
}

// Drops from pending the calls an event's data answers, so a later refusal doesn't answer them twice.
func (s *sseMasker) noteAnswered(event []byte) {
	if len(s.pending) == 0 {
		return
	}
	var data [][]byte
	for _, line := range splitSSELines(event) {
		if value, ok := sseDataValue(line); ok {
			data = append(data, value)
		}
	}
	type reply struct {
		ID     json.RawMessage `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	joined := bytes.TrimSpace(bytes.Join(data, []byte("\n")))
	var replies []reply
	if bytes.HasPrefix(joined, []byte("[")) {
		if json.Unmarshal(joined, &replies) != nil {
			return
		}
	} else {
		var one reply
		if json.Unmarshal(joined, &one) != nil {
			return
		}
		replies = []reply{one}
	}
	for _, r := range replies {
		if r.ID == nil || (r.Result == nil && r.Error == nil) {
			continue
		}
		s.pending = slices.DeleteFunc(s.pending, func(request jsonrpcMessage) bool { return sameJSONRPCID(request.id, r.ID) })
	}
}

// A server can escape a string id differently from the request, as "call\/1" for "call/1", so strings are compared
// decoded. Numbers are compared as written.
func sameJSONRPCID(a, b json.RawMessage) bool {
	var as, bs string
	if json.Unmarshal(a, &as) == nil && json.Unmarshal(b, &bs) == nil {
		return as == bs
	}
	return bytes.Equal(bytes.TrimSpace(a), bytes.TrimSpace(b))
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
		// One byte first, so a stream that opens with a two-byte keepalive isn't held until a third byte arrives.
		if first, _ := s.src.Peek(1); len(first) == 1 && first[0] == 0xef {
			if bom, _ := s.src.Peek(3); bytes.Equal(bom, []byte("\xef\xbb\xbf")) {
				_, _ = s.src.Discard(3)
			}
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
		if maskErr != nil {
			s.withhold(maskErr)
			return
		}
		s.noteAnswered(s.event)
		s.event = nil
		s.out = append(masked, line...)
	// A comment between events, usually a keepalive, is handed on at once, so an idle stream doesn't look dead.
	case len(s.event) == 0 && startsLine && err == nil && bytes.HasPrefix(line, []byte(":")):
		s.out, _ = s.masker.maskSSEEvent(line)
	default:
		s.event = append(s.event, line...)
		if len(s.event) > maxMaskedSSEEvent {
			s.withhold(fmt.Errorf("an event in the stream is larger than %d MiB, %w", maxMaskedSSEEvent>>20, errResponseUnmaskable))
			return
		}
	}

	if err != nil && err != bufio.ErrBufferFull {
		if len(s.event) > 0 {
			masked, maskErr := s.masker.maskSSEEvent(s.event)
			if maskErr != nil {
				s.withhold(maskErr)
				return
			}
			s.event = nil
			s.out = append(s.out, masked...)
		}
		s.err = err
	}
}

// The event's data is masked as one document, as a client joins it, and written back where its first data line was,
// one data line per line of the result. Comments are masked as text, and every other field's value too, keeping its
// field name, since an id or event name can hold a value the rules hide. On an MCP service the client sends an event's
// id back to resume, and posts to the URL a legacy endpoint event names, so those fields and that event are left as sent.
func (m *responseMasker) maskSSEEvent(event []byte) ([]byte, error) {
	if _, isEndpoint := sseEndpointData(event); m.jsonRPC && isEndpoint {
		return event, nil
	}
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
			masked, _, err := m.maskText(content)
			if err != nil {
				return nil, err
			}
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
			if colon < 0 || (m.jsonRPC && mcpSSEKeptFields[string(content[:colon])]) {
				out = append(out, line...)
				continue
			}
			masked, _, err := m.maskText(content[colon+1:])
			if err != nil {
				return nil, err
			}
			out = append(out, content[:colon+1]...)
			out = append(append(out, masked...), ending...)
		}
	}
	return out, nil
}
