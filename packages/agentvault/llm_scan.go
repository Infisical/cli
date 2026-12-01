package agentvault

import "strings"

// A response body can be many megabytes of generated text, and json.Decoder buffers each string token whole. These
// scanners walk the bytes once and keep only the few small values usage accounting reads, so the memory a request
// costs stays fixed whatever the model writes.

const (
	llmScanMaxDepth    = 256
	llmScanMaxKey      = 64
	llmScanMaxCapture  = 64 << 10
	llmScanPathSep     = "\x1f"
	llmScanArrayMarker = "\x00[]"
	llmScanLongKey     = "\x00long"
)

type jsonScanState uint8

const (
	jsValue jsonScanState = iota
	jsObjectFirst
	jsObjectKey
	jsKey
	jsColon
	jsArrayFirst
	jsString
	jsLiteral
	jsAfter
	jsEnd
)

// jsonScanner captures the raw JSON of values found at the wanted object-key paths (keys joined by
// llmScanPathSep). A value above llmScanMaxCapture is dropped rather than kept.
type jsonScanner struct {
	wanted   map[string]bool
	maxDepth int
	captures map[string][]byte

	state  jsonScanState
	stack  []byte
	keys   []string
	keyBuf []byte
	keyBig bool
	escape bool

	capturing bool
	capPath   string
	capDepth  int
	capBuf    []byte
	capBig    bool

	failed   bool
	complete bool
}

func newJSONScanner(paths ...string) *jsonScanner {
	s := &jsonScanner{wanted: make(map[string]bool, len(paths))}
	for _, p := range paths {
		s.wanted[p] = true
		if depth := strings.Count(p, llmScanPathSep) + 1; depth > s.maxDepth {
			s.maxDepth = depth
		}
	}
	s.reset()
	return s
}

func (s *jsonScanner) reset() {
	s.captures = make(map[string][]byte, len(s.wanted))
	s.state = jsValue
	s.stack = s.stack[:0]
	s.keys = s.keys[:0]
	s.keyBuf = s.keyBuf[:0]
	s.keyBig, s.escape = false, false
	s.capturing, s.capPath, s.capDepth, s.capBig = false, "", 0, false
	s.capBuf = s.capBuf[:0]
	s.failed, s.complete = false, false
}

func (s *jsonScanner) feed(p []byte) {
	for _, b := range p {
		if s.failed {
			return
		}
		s.step(b)
	}
}

func (s *jsonScanner) step(b byte) {
	if s.failed {
		return
	}
	switch s.state {
	case jsValue:
		if isJSONSpace(b) {
			s.emit(b)
			return
		}
		s.beginValue(b)
	case jsArrayFirst:
		if isJSONSpace(b) {
			s.emit(b)
			return
		}
		if b == ']' {
			s.emit(b)
			s.pop()
			s.endValue()
			return
		}
		s.beginValue(b)
	case jsObjectFirst, jsObjectKey:
		if isJSONSpace(b) {
			s.emit(b)
			return
		}
		if b == '}' && s.state == jsObjectFirst {
			s.emit(b)
			s.pop()
			s.endValue()
			return
		}
		if b != '"' {
			s.failed = true
			return
		}
		s.emit(b)
		s.keyBuf, s.keyBig, s.escape = s.keyBuf[:0], false, false
		s.state = jsKey
	case jsKey:
		s.emit(b)
		switch {
		case s.escape:
			s.escape = false
			s.addKeyByte(b)
		case b == '\\':
			s.escape = true
			s.addKeyByte(b)
		case b == '"':
			key := string(s.keyBuf)
			if s.keyBig {
				key = llmScanLongKey
			}
			s.keys[len(s.keys)-1] = key
			s.state = jsColon
		default:
			s.addKeyByte(b)
		}
	case jsColon:
		s.emit(b)
		if isJSONSpace(b) {
			return
		}
		if b != ':' {
			s.failed = true
			return
		}
		s.state = jsValue
	case jsString:
		s.emit(b)
		switch {
		case s.escape:
			s.escape = false
		case b == '\\':
			s.escape = true
		case b == '"':
			s.endValue()
		}
	case jsLiteral:
		if isJSONSpace(b) || b == ',' || b == '}' || b == ']' {
			s.endValue()
			s.step(b)
			return
		}
		if !isJSONLiteralByte(b) {
			s.failed = true
			return
		}
		s.emit(b)
	case jsAfter:
		if isJSONSpace(b) {
			s.emit(b)
			return
		}
		top := s.stack[len(s.stack)-1]
		switch {
		case b == ',' && top == '{':
			s.emit(b)
			s.state = jsObjectKey
		case b == ',' && top == '[':
			s.emit(b)
			s.state = jsValue
		case b == '}' && top == '{', b == ']' && top == '[':
			s.emit(b)
			s.pop()
			s.endValue()
		default:
			s.failed = true
		}
	case jsEnd:
		if !isJSONSpace(b) {
			s.failed = true
		}
	}
}

func (s *jsonScanner) beginValue(b byte) {
	if !s.capturing && len(s.stack) <= s.maxDepth {
		if path, ok := s.currentPath(); ok && s.wanted[path] {
			s.capturing, s.capPath, s.capDepth, s.capBig = true, path, len(s.stack), false
			s.capBuf = s.capBuf[:0]
		}
	}
	s.emit(b)
	switch {
	case b == '{':
		s.push('{')
		s.state = jsObjectFirst
	case b == '[':
		s.push('[')
		s.state = jsArrayFirst
	case b == '"':
		s.escape = false
		s.state = jsString
	case b == '-' || (b >= '0' && b <= '9') || b == 't' || b == 'f' || b == 'n':
		s.state = jsLiteral
	default:
		s.failed = true
	}
}

func (s *jsonScanner) endValue() {
	if s.capturing && len(s.stack) == s.capDepth {
		if !s.capBig {
			s.captures[s.capPath] = append([]byte(nil), s.capBuf...)
		}
		s.capturing = false
	}
	if len(s.stack) == 0 {
		s.state = jsEnd
		s.complete = true
		return
	}
	s.state = jsAfter
}

func (s *jsonScanner) currentPath() (string, bool) {
	if len(s.stack) == 0 {
		return "", false
	}
	parts := make([]string, len(s.stack))
	for i, frame := range s.stack {
		if frame == '[' {
			parts[i] = llmScanArrayMarker
		} else {
			parts[i] = s.keys[i]
		}
	}
	return strings.Join(parts, llmScanPathSep), true
}

func (s *jsonScanner) push(frame byte) {
	if len(s.stack) >= llmScanMaxDepth {
		s.failed = true
		return
	}
	s.stack = append(s.stack, frame)
	s.keys = append(s.keys, "")
}

func (s *jsonScanner) pop() {
	s.stack = s.stack[:len(s.stack)-1]
	s.keys = s.keys[:len(s.keys)-1]
}

func (s *jsonScanner) emit(b byte) {
	if !s.capturing || s.capBig {
		return
	}
	if len(s.capBuf) >= llmScanMaxCapture {
		s.capBig = true
		s.capBuf = s.capBuf[:0]
		return
	}
	s.capBuf = append(s.capBuf, b)
}

func (s *jsonScanner) addKeyByte(b byte) {
	if len(s.keyBuf) >= llmScanMaxKey {
		s.keyBig = true
		return
	}
	s.keyBuf = append(s.keyBuf, b)
}

func isJSONSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func isJSONLiteralByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || b == '-' || b == '+' || b == '.' || b == 'E'
}

const (
	sseMaxField     = 16
	sseMaxEventName = 64
	sseDataPrefix   = 16
)

type sseLineState uint8

const (
	sseLineStart sseLineState = iota
	sseField
	sseValueStart
	sseValue
	sseComment
)

// sseScanner splits a text/event-stream into events and feeds each event's data into a jsonScanner, calling
// onEvent at every blank line. dataPrefix holds the data's first bytes so a non-JSON sentinel such as OpenAI's
// [DONE] can be recognised without keeping the data.
type sseScanner struct {
	data    *jsonScanner
	onEvent func(name string, data *jsonScanner, dataPrefix string, hasData bool)

	state      sseLineState
	afterCR    bool
	field      []byte
	fieldBig   bool
	eventName  []byte
	dataPrefix []byte
	dataLines  int
}

func newSSEScanner(data *jsonScanner, onEvent func(string, *jsonScanner, string, bool)) *sseScanner {
	return &sseScanner{data: data, onEvent: onEvent}
}

func (s *sseScanner) feed(p []byte) {
	for _, b := range p {
		s.step(b)
	}
}

func (s *sseScanner) step(b byte) {
	if b == '\n' && s.afterCR {
		s.afterCR = false
		return
	}
	s.afterCR = b == '\r'
	if b == '\n' || b == '\r' {
		s.endLine()
		return
	}
	switch s.state {
	case sseLineStart:
		if b == ':' {
			s.state = sseComment
			return
		}
		s.field, s.fieldBig = s.field[:0], false
		s.state = sseField
		s.addFieldByte(b)
	case sseField:
		if b == ':' {
			s.state = sseValueStart
			s.startValue()
			return
		}
		s.addFieldByte(b)
	case sseValueStart:
		s.state = sseValue
		if b == ' ' {
			return
		}
		s.valueByte(b)
	case sseValue:
		s.valueByte(b)
	case sseComment:
	}
}

func (s *sseScanner) startValue() {
	if s.isField("data") {
		if s.dataLines > 0 {
			s.data.feed([]byte{'\n'})
			s.addPrefix('\n')
		}
		s.dataLines++
	} else if s.isField("event") {
		s.eventName = s.eventName[:0]
	}
}

func (s *sseScanner) valueByte(b byte) {
	switch {
	case s.isField("data"):
		s.data.step(b)
		s.addPrefix(b)
	case s.isField("event"):
		if len(s.eventName) < sseMaxEventName {
			s.eventName = append(s.eventName, b)
		}
	}
}

func (s *sseScanner) endLine() {
	switch s.state {
	case sseLineStart:
		s.dispatch()
	case sseField:
		// A field with no colon has an empty value; for data that is an empty line of data.
		s.startValue()
	}
	s.state = sseLineStart
}

func (s *sseScanner) dispatch() {
	if s.dataLines == 0 && len(s.eventName) == 0 {
		return
	}
	s.onEvent(string(s.eventName), s.data, string(s.dataPrefix), s.dataLines > 0)
	s.data.reset()
	s.eventName = s.eventName[:0]
	s.dataPrefix = s.dataPrefix[:0]
	s.dataLines = 0
}

// The spec drops an event the stream ends before finishing. One whose data is already whole is still delivered, so a
// final usage event whose blank line was lost counts; one cut part way is dropped, so it reads as a cut stream
// rather than as data that could not be parsed.
func (s *sseScanner) finish() {
	s.endLine()
	if s.dataLines > 0 && !s.data.complete && strings.TrimSpace(string(s.dataPrefix)) != "[DONE]" {
		return
	}
	s.dispatch()
}

func (s *sseScanner) isField(name string) bool {
	return !s.fieldBig && string(s.field) == name
}

func (s *sseScanner) addFieldByte(b byte) {
	if len(s.field) >= sseMaxField {
		s.fieldBig = true
		return
	}
	s.field = append(s.field, b)
}

func (s *sseScanner) addPrefix(b byte) {
	if len(s.dataPrefix) < sseDataPrefix {
		s.dataPrefix = append(s.dataPrefix, b)
	}
}
