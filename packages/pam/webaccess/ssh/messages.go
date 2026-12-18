package ssh

import (
	"encoding/json"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
)

// parseClientMessage accepts what the platform's schema did: an object whose type is input, control or resize and
// whose data is a string. Anything else is dropped.
func parseClientMessage(raw []byte) (webaccess.TerminalClientMessage, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return webaccess.TerminalClientMessage{}, false
	}
	var msg webaccess.TerminalClientMessage
	if !decodeJSONString(fields["type"], &msg.Type) || !decodeJSONString(fields["data"], &msg.Data) {
		return webaccess.TerminalClientMessage{}, false
	}
	switch msg.Type {
	case webaccess.TerminalClientInput, webaccess.TerminalClientControl, webaccess.TerminalClientResize:
		return msg, true
	}
	return webaccess.TerminalClientMessage{}, false
}

func decodeJSONString(raw json.RawMessage, out *string) bool {
	if len(raw) == 0 || raw[0] != '"' {
		return false
	}
	return json.Unmarshal(raw, out) == nil
}

// parseResize reads {rows, cols} the way the platform did: it destructured JSON.parse(data) and ssh2 wrote each
// value as a uint32 with JavaScript's coercion, so only unparseable data or null was ignored and any other value
// became a number (a missing or non-numeric one 0).
func parseResize(data string) (rows, cols uint32, ok bool) {
	// UseNumber keeps a number too large for a float64, which JSON.parse reads as Infinity, from failing the parse
	decoder := json.NewDecoder(strings.NewReader(data))
	decoder.UseNumber()
	var parsed any
	if err := decoder.Decode(&parsed); err != nil || parsed == nil {
		return 0, 0, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return 0, 0, false
	}
	object, _ := parsed.(map[string]any)
	return toUint32(object["rows"]), toUint32(object["cols"]), true
}

func toUint32(value any) uint32 {
	n := toNumber(value)
	if math.IsNaN(n) || math.IsInf(n, 0) {
		return 0
	}
	n = math.Mod(math.Trunc(n), 4294967296)
	if n < 0 {
		n += 4294967296
	}
	return uint32(n)
}

// toNumber is JavaScript's Number() for the values JSON can hold. A missing key is undefined, which is NaN.
func toNumber(value any) float64 {
	switch v := value.(type) {
	case json.Number:
		n, _ := strconv.ParseFloat(string(v), 64)
		return n
	case string:
		return stringToNumber(v)
	case bool:
		if v {
			return 1
		}
		return 0
	case []any:
		// An array becomes the string of its elements joined by commas
		switch len(v) {
		case 0:
			return 0
		case 1:
			switch element := v[0].(type) {
			case nil:
				return 0
			case json.Number, string, []any:
				return toNumber(element)
			}
		}
		return math.NaN()
	}
	return math.NaN()
}

var decimalLiteral = regexp.MustCompile(`^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$`)

func stringToNumber(s string) float64 {
	s = strings.TrimFunc(s, isJSWhitespace)
	if s == "" {
		return 0
	}
	switch s {
	case "Infinity", "+Infinity":
		return math.Inf(1)
	case "-Infinity":
		return math.Inf(-1)
	}
	if len(s) > 2 && s[0] == '0' {
		base := 0
		switch s[1] {
		case 'x', 'X':
			base = 16
		case 'o', 'O':
			base = 8
		case 'b', 'B':
			base = 2
		}
		if base != 0 {
			n := 0.0
			for _, r := range s[2:] {
				digit, err := strconv.ParseUint(string(r), base, 8)
				if err != nil {
					return math.NaN()
				}
				n = n*float64(base) + float64(digit)
			}
			return n
		}
	}
	if !decimalLiteral.MatchString(s) {
		return math.NaN()
	}
	n, _ := strconv.ParseFloat(s, 64)
	return n
}

func isJSWhitespace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF:
		return true
	}
	return r >= 0x2000 && r <= 0x200A
}

// utf8Decoder decodes a byte stream as the platform's Buffer.toString("utf-8") did, replacing each maximal invalid
// subsequence with U+FFFD, except that a character split across chunks is carried over and decoded whole instead of
// becoming replacement characters. It is the WHATWG UTF-8 decoder in streaming mode.
type utf8Decoder struct {
	codePoint   rune
	bytesSeen   int
	bytesNeeded int
	lower       byte
	upper       byte
}

func (d *utf8Decoder) reset() {
	d.codePoint, d.bytesSeen, d.bytesNeeded = 0, 0, 0
	d.lower, d.upper = 0x80, 0xBF
}

func (d *utf8Decoder) Decode(chunk []byte) string {
	var out strings.Builder
	out.Grow(len(chunk) + 3)
	for i := 0; i < len(chunk); i++ {
		b := chunk[i]
		if d.bytesNeeded == 0 {
			d.lower, d.upper = 0x80, 0xBF
			switch {
			case b <= 0x7F:
				out.WriteByte(b)
			case b >= 0xC2 && b <= 0xDF:
				d.bytesNeeded, d.codePoint = 1, rune(b&0x1F)
			case b >= 0xE0 && b <= 0xEF:
				if b == 0xE0 {
					d.lower = 0xA0
				} else if b == 0xED {
					d.upper = 0x9F
				}
				d.bytesNeeded, d.codePoint = 2, rune(b&0x0F)
			case b >= 0xF0 && b <= 0xF4:
				if b == 0xF0 {
					d.lower = 0x90
				} else if b == 0xF4 {
					d.upper = 0x8F
				}
				d.bytesNeeded, d.codePoint = 3, rune(b&0x07)
			default:
				out.WriteRune(utf8.RuneError)
			}
			continue
		}
		if b < d.lower || b > d.upper {
			d.reset()
			out.WriteRune(utf8.RuneError)
			i--
			continue
		}
		d.lower, d.upper = 0x80, 0xBF
		d.codePoint = d.codePoint<<6 | rune(b&0x3F)
		d.bytesSeen++
		if d.bytesSeen == d.bytesNeeded {
			out.WriteRune(d.codePoint)
			d.reset()
		}
	}
	return out.String()
}

// Flush ends the stream: an incomplete character left over becomes U+FFFD, as it would have in its own chunk.
func (d *utf8Decoder) Flush() string {
	if d.bytesNeeded == 0 {
		return ""
	}
	d.reset()
	return string(utf8.RuneError)
}
