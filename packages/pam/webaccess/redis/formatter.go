package redis

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// replyError is an error reply nested inside an array, which redis-cli prints in place rather than failing the
// whole command.
type replyError struct {
	message string
}

func (e replyError) Error() string { return e.message }

var shortEscapes = map[rune]string{
	'\n': `\n`,
	'\r': `\r`,
	'\t': `\t`,
	'\b': `\b`,
	'\f': `\f`,
}

// Tab and newline are left alone so multi-line replies stay readable; every other C0 and C1 control would let a
// stored value drive the browser's terminal.
func isControl(r rune) bool {
	return (r >= 0x00 && r <= 0x08) || (r >= 0x0b && r <= 0x1f) || (r >= 0x7f && r <= 0x9f)
}

func escapeTerminalControlBytes(str string) string {
	str = strings.ReplaceAll(str, "\r\n", "\n")
	var b strings.Builder
	b.Grow(len(str))
	for _, r := range str {
		if !isControl(r) {
			b.WriteRune(r)
			continue
		}
		if short, ok := shortEscapes[r]; ok {
			b.WriteString(short)
			continue
		}
		fmt.Fprintf(&b, `\x%02x`, r)
	}
	return b.String()
}

func escapeRedisString(str string) string {
	str = strings.ReplaceAll(str, `\`, `\\`)
	str = strings.ReplaceAll(str, `"`, `\"`)
	return escapeTerminalControlBytes(str)
}

var inputEscapes = map[rune]rune{
	'n': '\n',
	'r': '\r',
	't': '\t',
	'b': '\b',
	'f': '\f',
	'a': '\a',
}

func isHexDigit(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func tokenizeRedisInput(input string) []string {
	runes := []rune(input)
	tokens := []string{}
	var current strings.Builder
	var inQuote rune
	escaped := false

	for i := 0; i < len(runes); i++ {
		ch := runes[i]

		switch {
		case inQuote != 0:
			switch {
			case escaped:
				switch {
				case inQuote == '\'':
					if ch == '\'' {
						current.WriteRune(ch)
					} else {
						current.WriteRune('\\')
						current.WriteRune(ch)
					}
				case ch == 'x' && i+2 < len(runes) && isHexDigit(runes[i+1]) && isHexDigit(runes[i+2]):
					value, _ := strconv.ParseUint(string(runes[i+1:i+3]), 16, 8)
					// A code point, not a raw byte: the value is sent as UTF-8, so \xff arrives as two bytes
					current.WriteRune(rune(value))
					i += 2
				default:
					if mapped, ok := inputEscapes[ch]; ok {
						current.WriteRune(mapped)
					} else {
						current.WriteRune(ch)
					}
				}
				escaped = false
			case ch == '\\':
				escaped = true
			case ch == inQuote:
				tokens = append(tokens, current.String())
				current.Reset()
				inQuote = 0
			default:
				current.WriteRune(ch)
			}
		case ch == '"' || ch == '\'':
			inQuote = ch
		case ch == ' ' || ch == '\t':
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}
		default:
			current.WriteRune(ch)
		}
	}

	if current.Len() > 0 {
		tokens = append(tokens, current.String())
	}

	return tokens
}

// formatRedisReply prints a reply the way redis-cli does, and stops once it has written more than limit bytes:
// each line of a nested reply repeats the indent of every level above it, so a deeply nested reply can print to
// many times its size.
func formatRedisReply(reply any, limit int) string {
	f := replyFormatter{limit: limit}
	f.write(reply, 0)
	return f.b.String()
}

type replyFormatter struct {
	b     strings.Builder
	limit int
}

// write prints reply with the lines after its first indented by indent; the caller has written the first line's.
func (f *replyFormatter) write(reply any, indent int) {
	switch v := reply.(type) {
	case nil:
		f.b.WriteString("(nil)")
	case float64:
		f.b.WriteString("(integer) " + jsNumberString(v))
	case int:
		f.b.WriteString("(integer) " + strconv.Itoa(v))
	case int64:
		f.b.WriteString("(integer) " + strconv.FormatInt(v, 10))
	case string:
		f.b.WriteString(`"` + escapeRedisString(v) + `"`)
	case []byte:
		f.b.WriteString(`"` + escapeRedisString(decodeUTF8(v)) + `"`)
	case replyError:
		f.b.WriteString("(error) " + escapeTerminalControlBytes(v.message))
	case []any:
		if len(v) == 0 {
			f.b.WriteString("(empty array)")
			return
		}
		for i, item := range v {
			if f.b.Len() > f.limit {
				return
			}
			if i > 0 {
				f.b.WriteByte('\n')
				for range indent {
					f.b.WriteByte(' ')
				}
			}
			f.b.WriteString(strconv.Itoa(i+1) + ") ")
			f.write(item, indent+3)
		}
	default:
		f.b.WriteString(`"` + fmt.Sprint(reply) + `"`)
	}
}

// jsNumberString prints a float the way JavaScript's String(number) does for the integers a reply can hold.
func jsNumberString(f float64) string {
	if f == 0 {
		return "0"
	}
	if math.Abs(f) < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// decodeUTF8 decodes bytes the way Node's Buffer.toString does: each maximal invalid subsequence becomes one
// U+FFFD, so a value prints exactly as it did when the platform read it.
func decodeUTF8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var out strings.Builder
	out.Grow(len(b) + 8)
	for i := 0; i < len(b); {
		c := b[i]
		if c < 0x80 {
			out.WriteByte(c)
			i++
			continue
		}

		var need int
		lower, upper := byte(0x80), byte(0xbf)
		switch {
		case c >= 0xc2 && c <= 0xdf:
			need = 1
		case c == 0xe0:
			need, lower = 2, 0xa0
		case c == 0xed:
			need, upper = 2, 0x9f
		case c >= 0xe1 && c <= 0xef:
			need = 2
		case c == 0xf0:
			need, lower = 3, 0x90
		case c == 0xf4:
			need, upper = 3, 0x8f
		case c >= 0xf1 && c <= 0xf3:
			need = 3
		default:
			out.WriteRune(utf8.RuneError)
			i++
			continue
		}

		j := i + 1
		valid := true
		for k := 0; k < need; k++ {
			if j >= len(b) {
				valid = false
				break
			}
			lo, hi := byte(0x80), byte(0xbf)
			if k == 0 {
				lo, hi = lower, upper
			}
			if b[j] < lo || b[j] > hi {
				valid = false
				break
			}
			j++
		}
		if valid {
			out.Write(b[i:j])
		} else {
			out.WriteRune(utf8.RuneError)
		}
		i = j
	}
	return out.String()
}

func utf16Len(r rune) int {
	if r >= 0x10000 {
		return 2
	}
	return 1
}

// truncateUTF16 cuts s after max UTF-16 code units, the unit JavaScript's length and slice count in. A cut through
// a surrogate pair leaves a lone half there, which Go strings cannot hold, so it becomes U+FFFD.
func truncateUTF16(s string, max int) (string, bool) {
	units := 0
	for i, r := range s {
		width := utf16Len(r)
		if units+width > max {
			if units < max {
				return s[:i] + string(utf8.RuneError), true
			}
			return s[:i], true
		}
		units += width
	}
	return s, false
}

// isJSWhitespace matches what String.prototype.trim removes.
func isJSWhitespace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

func jsTrim(s string) string {
	return strings.TrimFunc(s, isJSWhitespace)
}
