package clickhouse

import (
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// The platform read ClickHouse's output with JSON.parse and sent it on with JSON.stringify, so this package
// reproduces what that round trip does to a value: numbers become doubles, objects take JavaScript's key order,
// and bytes that are not UTF-8 become U+FFFD the way Node decodes them.

// jsObject is a parsed JSON object with the key order a JavaScript object gives it.
type jsObject struct {
	keys   []string
	values map[string]any
}

func newJSObject() *jsObject {
	return &jsObject{values: map[string]any{}}
}

// set reports whether key is new to the object.
func (o *jsObject) set(key string, value any) bool {
	_, exists := o.values[key]
	if !exists {
		o.keys = append(o.keys, key)
	}
	o.values[key] = value
	return !exists
}

// orderedKeys puts array index keys first in ascending order, then the rest in insertion order.
func (o *jsObject) orderedKeys() []string {
	return jsKeyOrder(o.keys)
}

func jsKeyOrder(keys []string) []string {
	var indexes []string
	var others []string
	for _, key := range keys {
		if _, ok := arrayIndex(key); ok {
			indexes = append(indexes, key)
		} else {
			others = append(others, key)
		}
	}
	if len(indexes) == 0 {
		return keys
	}
	sort.Slice(indexes, func(i, j int) bool {
		a, _ := arrayIndex(indexes[i])
		b, _ := arrayIndex(indexes[j])
		return a < b
	})
	return append(indexes, others...)
}

func arrayIndex(key string) (uint64, bool) {
	if key == "" || len(key) > 10 || (len(key) > 1 && key[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < '0' || key[i] > '9' {
			return 0, false
		}
	}
	value, err := strconv.ParseUint(key, 10, 64)
	if err != nil || value > math.MaxUint32-1 {
		return 0, false
	}
	return value, true
}

var (
	errJSONSyntax   = errors.New("invalid JSON")
	errJSONTooLarge = errors.New("JSON too large once parsed")
)

const maxJSONDepth = 10000

// About what the Go runtime allocates for each parsed value, measured, so a parse can be held to a budget. A string
// value's bytes count even when it shares the text.
const (
	parsedSlotBytes       = 16
	parsedBoxBytes        = 8
	parsedStringBytes     = 16
	parsedArrayBytes      = 24
	parsedObjectBytes     = 80
	parsedKeyBytes        = 48
	parsedKeysPerMapGroup = 7
	parsedMapGroupBytes   = 264
)

type jsonParser struct {
	s     string
	pos   int
	depth int
	held  int
	limit int
}

// parseJS parses text as JSON.parse does. Numbers become float64, with -0 and out of range values already in the
// form JSON.stringify writes them (0 and null).
func parseJS(text string) (any, error) {
	return parseJSWithin(text, math.MaxInt)
}

// parseJSWithin is parseJS that stops with errJSONTooLarge once the parsed values would hold more than limit bytes.
func parseJSWithin(text string, limit int) (any, error) {
	p := &jsonParser{s: text, limit: limit}
	p.skipSpace()
	value, err := p.value()
	if err != nil {
		return nil, err
	}
	p.skipSpace()
	if p.pos != len(p.s) {
		return nil, errJSONSyntax
	}
	return value, nil
}

func (p *jsonParser) skipSpace() {
	for p.pos < len(p.s) {
		switch p.s[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) value() (any, error) {
	if p.pos >= len(p.s) {
		return nil, errJSONSyntax
	}
	switch c := p.s[p.pos]; {
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case c == '"':
		s, err := p.str()
		if err != nil {
			return nil, err
		}
		return s, p.hold(parsedSlotBytes + parsedStringBytes + len(s))
	case c == 't':
		return p.literal("true", true)
	case c == 'f':
		return p.literal("false", false)
	case c == 'n':
		return p.literal("null", nil)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		return nil, errJSONSyntax
	}
}

func (p *jsonParser) literal(word string, value any) (any, error) {
	if !strings.HasPrefix(p.s[p.pos:], word) {
		return nil, errJSONSyntax
	}
	p.pos += len(word)
	return value, p.hold(parsedSlotBytes)
}

func (p *jsonParser) hold(bytes int) error {
	p.held += bytes
	if p.held > p.limit {
		return errJSONTooLarge
	}
	return nil
}

func (p *jsonParser) enter() error {
	p.depth++
	if p.depth > maxJSONDepth {
		return errJSONSyntax
	}
	return nil
}

func (p *jsonParser) object() (any, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	if err := p.hold(parsedSlotBytes + parsedObjectBytes); err != nil {
		return nil, err
	}
	p.pos++
	obj := newJSObject()
	p.skipSpace()
	if p.pos < len(p.s) && p.s[p.pos] == '}' {
		p.pos++
		return obj, nil
	}
	for {
		p.skipSpace()
		if p.pos >= len(p.s) || p.s[p.pos] != '"' {
			return nil, errJSONSyntax
		}
		key, err := p.str()
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if p.pos >= len(p.s) || p.s[p.pos] != ':' {
			return nil, errJSONSyntax
		}
		p.pos++
		p.skipSpace()
		value, err := p.value()
		if err != nil {
			return nil, err
		}
		if obj.set(key, value) {
			added := parsedKeyBytes
			if len(obj.keys)%parsedKeysPerMapGroup == 1 {
				added += parsedMapGroupBytes
			}
			if err := p.hold(added); err != nil {
				return nil, err
			}
		}
		p.skipSpace()
		if p.pos >= len(p.s) {
			return nil, errJSONSyntax
		}
		switch p.s[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return obj, nil
		default:
			return nil, errJSONSyntax
		}
	}
}

func (p *jsonParser) array() (any, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	if err := p.hold(parsedSlotBytes + parsedArrayBytes); err != nil {
		return nil, err
	}
	p.pos++
	out := []any{}
	p.skipSpace()
	if p.pos < len(p.s) && p.s[p.pos] == ']' {
		p.pos++
		return out, nil
	}
	for {
		p.skipSpace()
		value, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, value)
		p.skipSpace()
		if p.pos >= len(p.s) {
			return nil, errJSONSyntax
		}
		switch p.s[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return out, nil
		default:
			return nil, errJSONSyntax
		}
	}
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func (p *jsonParser) number() (any, error) {
	start := p.pos
	if p.s[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.s) {
		return nil, errJSONSyntax
	}
	if p.s[p.pos] == '0' {
		p.pos++
	} else if isDigit(p.s[p.pos]) {
		for p.pos < len(p.s) && isDigit(p.s[p.pos]) {
			p.pos++
		}
	} else {
		return nil, errJSONSyntax
	}
	if p.pos < len(p.s) && p.s[p.pos] == '.' {
		p.pos++
		digits := p.pos
		for p.pos < len(p.s) && isDigit(p.s[p.pos]) {
			p.pos++
		}
		if p.pos == digits {
			return nil, errJSONSyntax
		}
	}
	if p.pos < len(p.s) && (p.s[p.pos] == 'e' || p.s[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.s) && (p.s[p.pos] == '+' || p.s[p.pos] == '-') {
			p.pos++
		}
		digits := p.pos
		for p.pos < len(p.s) && isDigit(p.s[p.pos]) {
			p.pos++
		}
		if p.pos == digits {
			return nil, errJSONSyntax
		}
	}
	return jsNumber(p.s[start:p.pos]), p.hold(parsedSlotBytes + parsedBoxBytes)
}

// jsNumber converts a JSON number as JSON.parse does, then into what JSON.stringify would write for it.
func jsNumber(literal string) any {
	value, err := strconv.ParseFloat(literal, 64)
	if err != nil && !math.IsInf(value, 0) {
		return nil
	}
	if math.IsInf(value, 0) || math.IsNaN(value) {
		return nil
	}
	if value == 0 {
		return float64(0)
	}
	return value
}

func hexValue(c byte) (rune, bool) {
	switch {
	case c >= '0' && c <= '9':
		return rune(c - '0'), true
	case c >= 'a' && c <= 'f':
		return rune(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return rune(c-'A') + 10, true
	}
	return 0, false
}

func (p *jsonParser) hex4() (rune, bool) {
	if p.pos+4 > len(p.s) {
		return 0, false
	}
	var r rune
	for i := 0; i < 4; i++ {
		v, ok := hexValue(p.s[p.pos+i])
		if !ok {
			return 0, false
		}
		r = r<<4 | v
	}
	p.pos += 4
	return r, true
}

func (p *jsonParser) str() (string, error) {
	p.pos++
	start := p.pos
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if c == '"' {
			out := p.s[start:p.pos]
			p.pos++
			return out, nil
		}
		if c == '\\' || c < 0x20 {
			break
		}
		p.pos++
	}

	var b strings.Builder
	b.WriteString(p.s[start:p.pos])
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		switch {
		case c == '"':
			p.pos++
			return b.String(), nil
		case c < 0x20:
			return "", errJSONSyntax
		case c == '\\':
			p.pos++
			if p.pos >= len(p.s) {
				return "", errJSONSyntax
			}
			escape := p.s[p.pos]
			p.pos++
			switch escape {
			case '"', '\\', '/':
				b.WriteByte(escape)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, ok := p.hex4()
				if !ok {
					return "", errJSONSyntax
				}
				if utf16.IsSurrogate(r) {
					if r < 0xDC00 && strings.HasPrefix(p.s[p.pos:], "\\u") {
						save := p.pos
						p.pos += 2
						low, ok := p.hex4()
						if ok && low >= 0xDC00 && low <= 0xDFFF {
							b.WriteRune(utf16.DecodeRune(r, low))
							continue
						}
						p.pos = save
					}
					b.WriteRune(utf8.RuneError)
					continue
				}
				b.WriteRune(r)
			default:
				return "", errJSONSyntax
			}
		default:
			b.WriteByte(c)
			p.pos++
		}
	}
	return "", errJSONSyntax
}

// stringifyJS writes a parsed value as JSON.stringify does.
func stringifyJS(value any) string {
	var b strings.Builder
	writeJS(&b, value)
	return b.String()
}

func writeJS(b *strings.Builder, value any) {
	switch v := value.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if v {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case float64:
		b.WriteString(formatJSNumber(v))
	case string:
		writeJSString(b, v)
	case []any:
		b.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJS(b, item)
		}
		b.WriteByte(']')
	case *jsObject:
		b.WriteByte('{')
		for i, key := range v.orderedKeys() {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJSString(b, key)
			b.WriteByte(':')
			writeJS(b, v.values[key])
		}
		b.WriteByte('}')
	}
}

// formatJSNumber is ECMAScript's Number::toString, which encoding/json also follows.
func formatJSNumber(f float64) string {
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return "null"
	}
	if f == 0 {
		return "0"
	}
	abs := math.Abs(f)
	format := byte('f')
	if abs < 1e-6 || abs >= 1e21 {
		format = 'e'
	}
	out := strconv.FormatFloat(f, format, -1, 64)
	if format == 'e' {
		n := len(out)
		if n >= 4 && out[n-4] == 'e' && out[n-3] == '-' && out[n-2] == '0' {
			out = out[:n-2] + out[n-1:]
		} else if n >= 4 && out[n-4] == 'e' && out[n-3] == '+' && out[n-2] == '0' {
			out = out[:n-2] + out[n-1:]
		}
	}
	return out
}

func writeJSString(b *strings.Builder, s string) {
	const hex = "0123456789abcdef"
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte(hex[c>>4])
				b.WriteByte(hex[c&0xF])
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
}

// decodeUTF8 is Buffer.toString("utf8"): each maximal invalid subsequence becomes one U+FFFD, per the WHATWG
// Encoding Standard, where Go's own conversion replaces byte by byte.
func decodeUTF8(data []byte) string {
	if utf8.Valid(data) {
		return string(data)
	}
	var b strings.Builder
	b.Grow(len(data) + 16)
	var codePoint rune
	needed, seen := 0, 0
	lower, upper := byte(0x80), byte(0xBF)
	for i := 0; i < len(data); {
		c := data[i]
		if needed == 0 {
			i++
			switch {
			case c <= 0x7F:
				b.WriteByte(c)
			case c >= 0xC2 && c <= 0xDF:
				needed, codePoint = 1, rune(c&0x1F)
			case c >= 0xE0 && c <= 0xEF:
				if c == 0xE0 {
					lower = 0xA0
				} else if c == 0xED {
					upper = 0x9F
				}
				needed, codePoint = 2, rune(c&0x0F)
			case c >= 0xF0 && c <= 0xF4:
				if c == 0xF0 {
					lower = 0x90
				} else if c == 0xF4 {
					upper = 0x8F
				}
				needed, codePoint = 3, rune(c&0x07)
			default:
				b.WriteRune(utf8.RuneError)
			}
			continue
		}
		if c < lower || c > upper {
			codePoint, needed, seen = 0, 0, 0
			lower, upper = 0x80, 0xBF
			b.WriteRune(utf8.RuneError)
			continue
		}
		i++
		lower, upper = 0x80, 0xBF
		codePoint = codePoint<<6 | rune(c&0x3F)
		seen++
		if seen == needed {
			b.WriteRune(codePoint)
			codePoint, needed, seen = 0, 0, 0
		}
	}
	if needed != 0 {
		b.WriteRune(utf8.RuneError)
	}
	return b.String()
}

func isJSSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF:
		return true
	}
	return r >= 0x2000 && r <= 0x200A
}

// jsTrim is String.prototype.trim, whose whitespace differs from unicode.IsSpace.
func jsTrim(s string) string {
	return strings.TrimFunc(s, isJSSpace)
}
