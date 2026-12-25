package webaccess

import (
	"bytes"
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"unicode/utf8"
)

// The browser's message formats. They are the ones the platform used when it ran these sessions itself,
// so the web app needs no change.

type SessionEndReason string

const (
	SessionEndCompleted      SessionEndReason = "Session duration complete"
	SessionEndUserQuit       SessionEndReason = "Goodbye"
	SessionEndConnectionLost SessionEndReason = "Connection lost"
	SessionEndReplyTooLarge  SessionEndReason = "The reply was too large to read safely. Use the Infisical CLI for data this size"
)

const (
	TerminalReady      = "ready"
	TerminalOutput     = "output"
	TerminalSessionEnd = "session_end"
)

type TerminalMessage struct {
	Type   string `json:"type"`
	Data   string `json:"data"`
	Prompt string `json:"prompt"`
}

type SessionEndMessage struct {
	Type   string           `json:"type"`
	Reason SessionEndReason `json:"reason"`
}

// Terminal sessions (SSH, Redis) and the data explorer's quit both use these.
type TerminalClientMessage struct {
	Type string `json:"type"`
	Data string `json:"data"`
}

const (
	TerminalClientInput   = "input"
	TerminalClientControl = "control"
	TerminalClientResize  = "resize"
	ControlQuit           = "quit"
)

// Row is a result row whose keys keep the column order, as a JavaScript object does. A repeated column name keeps
// its first position and takes the later value, which is also what the platform's drivers produced.
type Row struct {
	keys   []string
	values []any
}

func NewRow(capacity int) *Row {
	return &Row{keys: make([]string, 0, capacity), values: make([]any, 0, capacity)}
}

func (r *Row) Set(key string, value any) {
	for i, existing := range r.keys {
		if existing == key {
			r.values[i] = value
			return
		}
	}
	r.keys = append(r.keys, key)
	r.values = append(r.values, value)
}

// RowShape is the keys every row of one result shares: its column names, with a repeated name kept at its first
// position and given the later column's value, as Row.Set would. Rows built from it neither look a key up nor hold
// their own copy of the keys, which matters for wide results.
type RowShape struct {
	keys  []string
	slots []int
}

func NewRowShape(columns []string) *RowShape {
	s := &RowShape{slots: make([]int, len(columns))}
	index := make(map[string]int, len(columns))
	for i, name := range columns {
		slot, seen := index[name]
		if !seen {
			slot = len(s.keys)
			index[name] = slot
			s.keys = append(s.keys, name)
		}
		s.slots[i] = slot
	}
	// Rows share keys, so a key Set adds to one row must not land in the others
	s.keys = slices.Clip(s.keys)
	return s
}

// Row builds a row from one value per column, in column order, and may keep values as the row's own.
func (s *RowShape) Row(values []any) *Row {
	if len(values) == len(s.keys) && len(s.keys) == len(s.slots) {
		return &Row{keys: s.keys, values: values}
	}
	folded := make([]any, len(s.keys))
	for i, value := range values {
		if i < len(s.slots) {
			folded[s.slots[i]] = value
		}
	}
	return &Row{keys: s.keys, values: folded}
}

func (r *Row) Get(key string) (any, bool) {
	for i, existing := range r.keys {
		if existing == key {
			return r.values[i], true
		}
	}
	return nil, false
}

func (r *Row) Keys() []string {
	return r.keys
}

func (r *Row) MarshalJSON() ([]byte, error) {
	buf := make([]byte, 0, 64)
	buf = append(buf, '{')
	for i, key := range r.keys {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendJSONString(buf, key)
		buf = append(buf, ':')
		var err error
		if buf, err = appendJSONValue(buf, r.values[i]); err != nil {
			return nil, err
		}
	}
	return append(buf, '}'), nil
}

// appendJSONValue writes value as marshalNoEscape would. The types rows mostly hold are written here, since a wide
// result is encoded cell by cell, once to size it and once to send it, and reflection made that slow.
func appendJSONValue(dst []byte, value any) ([]byte, error) {
	switch v := value.(type) {
	case nil:
		return append(dst, "null"...), nil
	case string:
		return appendJSONString(dst, v), nil
	case bool:
		return strconv.AppendBool(dst, v), nil
	case float64:
		if !math.IsInf(v, 0) && !math.IsNaN(v) {
			return appendJSONFloat(dst, v), nil
		}
	case int64:
		return strconv.AppendInt(dst, v, 10), nil
	case int:
		return strconv.AppendInt(dst, int64(v), 10), nil
	}
	encoded, err := marshalNoEscape(value)
	if err != nil {
		return nil, err
	}
	return append(dst, encoded...), nil
}

// appendJSONFloat formats a float64 as encoding/json does.
func appendJSONFloat(dst []byte, f float64) []byte {
	format := byte('f')
	if abs := math.Abs(f); abs != 0 && (abs < 1e-6 || abs >= 1e21) {
		format = 'e'
	}
	dst = strconv.AppendFloat(dst, f, format, -1, 64)
	if format == 'e' {
		if n := len(dst); n >= 4 && dst[n-4] == 'e' && dst[n-3] == '-' && dst[n-2] == '0' {
			dst[n-2] = dst[n-1]
			dst = dst[:n-1]
		}
	}
	return dst
}

const hexDigits = "0123456789abcdef"

// appendJSONString quotes s as encoding/json does with HTML escaping off: invalid UTF-8 becomes U+FFFD, and U+2028
// and U+2029 are escaped.
func appendJSONString(dst []byte, s string) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(s); {
		if b := s[i]; b < utf8.RuneSelf {
			if b >= ' ' && b != '"' && b != '\\' {
				i++
				continue
			}
			dst = append(dst, s[start:i]...)
			switch b {
			case '\\', '"':
				dst = append(dst, '\\', b)
			case '\b':
				dst = append(dst, '\\', 'b')
			case '\f':
				dst = append(dst, '\\', 'f')
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[b>>4], hexDigits[b&0xF])
			}
			i++
			start = i
			continue
		}
		c, size := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && size == 1 {
			dst = append(dst, s[start:i]...)
			dst = append(dst, `\ufffd`...)
			i += size
			start = i
			continue
		}
		if c == '\u2028' || c == '\u2029' {
			dst = append(dst, s[start:i]...)
			dst = append(dst, '\\', 'u', '2', '0', '2', hexDigits[c&0xF])
			i += size
			start = i
			continue
		}
		i += size
	}
	dst = append(dst, s[start:]...)
	return append(dst, '"')
}

// JSON.stringify leaves <, > and & alone, and the size cap is measured against what the browser receives.
func marshalNoEscape(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// RowBytes is the size of a row as the browser receives it, which is what the result cap counts.
func RowBytes(r *Row) int {
	encoded, err := r.MarshalJSON()
	if err != nil {
		return 0
	}
	return len(encoded)
}
