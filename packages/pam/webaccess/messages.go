package webaccess

import (
	"bytes"
	"encoding/json"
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
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, key := range r.keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		encodedKey, err := marshalNoEscape(key)
		if err != nil {
			return nil, err
		}
		buf.Write(encodedKey)
		buf.WriteByte(':')
		encodedValue, err := marshalNoEscape(r.values[i])
		if err != nil {
			return nil, err
		}
		buf.Write(encodedValue)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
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
