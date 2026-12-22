package redis

import (
	"math"
	"math/rand"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTokenizeRedisInput(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []string
	}{
		{"splits simple command", "SET key value", []string{"SET", "key", "value"}},
		{"handles double-quoted strings", `SET key "hello world"`, []string{"SET", "key", "hello world"}},
		{"handles single-quoted strings", "SET key 'hello world'", []string{"SET", "key", "hello world"}},
		{"handles multiple quoted arguments", `MSET "key one" "value one" "key two" "value two"`, []string{"MSET", "key one", "value one", "key two", "value two"}},
		{"handles single word command", "PING", []string{"PING"}},
		{"handles extra whitespace", "  SET   key   value  ", []string{"SET", "key", "value"}},
		{"handles tabs", "SET\tkey\tvalue", []string{"SET", "key", "value"}},
		{"returns empty array for empty input", "", []string{}},
		{"returns empty array for blank input", "   ", []string{}},
		{"handles empty quoted string", `SET key ""`, []string{"SET", "key", ""}},
		{"handles mixed quoted and unquoted", `MSET key1 "value 1" key2 value2`, []string{"MSET", "key1", "value 1", "key2", "value2"}},
		{"keeps an escaped double quote inside the argument", `SET key "hello\"world"`, []string{"SET", "key", `hello"world`}},
		{"keeps multiple escaped quotes inside one argument", `LPUSH logs "a \"quoted\" value"`, []string{"LPUSH", "logs", `a "quoted" value`}},
		{"keeps an escaped single quote inside a single-quoted argument", `SET key 'it\'s here'`, []string{"SET", "key", "it's here"}},
		{"keeps an escaped backslash inside the argument", `SET path "C:\\temp"`, []string{"SET", "path", `C:\temp`}},
		{"does not treat a backslash outside quotes as an escape", `SET key back\slash`, []string{"SET", "key", `back\slash`}},

		{"keeps an unterminated quote's text", `SET k "abc`, []string{"SET", "k", "abc"}},
		{"drops an unterminated empty quote", `SET k "`, []string{"SET", "k"}},
		{"joins a quote that starts mid-token", `SET a"b c"d`, []string{"SET", "ab c", "d"}},
		{"keeps an unknown escape's character", `SET k "a\qb"`, []string{"SET", "k", "aqb"}},
		{"translates the bell escape", `SET k "a\ab"`, []string{"SET", "k", "a\ab"}},
		{"leaves a short hex escape alone", `SET k "a\x4"`, []string{"SET", "k", "ax4"}},
		{"leaves a non-hex escape alone", `SET k "\xzz"`, []string{"SET", "k", "xzz"}},
		{"sends a hex escape above 0x7f as its code point", `SET k "\xff"`, []string{"SET", "k", "\u00ff"}},
		{"keeps non-ASCII text", `SET k "héllo 世界"`, []string{"SET", "k", "héllo 世界"}},
		{"does not split on a newline", "SET k a\nb", []string{"SET", "k", "a\nb"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, tokenizeRedisInput(tc.input))
		})
	}
}

func TestFormatRedisReply(t *testing.T) {
	cases := []struct {
		name  string
		reply any
		want  string
	}{
		{"formats null as (nil)", nil, "(nil)"},
		{"formats integer", float64(42), "(integer) 42"},
		{"formats zero", float64(0), "(integer) 0"},
		{"formats negative zero as zero", -float64(0) * 1, "(integer) 0"},
		{"formats negative integer", float64(-1), "(integer) -1"},
		{"formats string with quotes", "hello world", `"hello world"`},
		{"formats OK with quotes", "OK", `"OK"`},
		{"escapes embedded double quotes", `He said "hello"`, `"He said \"hello\""`},
		{"escapes embedded backslashes", `path\to\file`, `"path\\to\\file"`},
		{"formats empty array", []any{}, "(empty array)"},
		{"formats simple array", []any{"foo", "bar", "baz"}, "1) \"foo\"\n2) \"bar\"\n3) \"baz\""},
		{"formats array with mixed types", []any{"key", float64(42), nil}, "1) \"key\"\n2) (integer) 42\n3) (nil)"},
		{"formats Buffer as quoted string", []byte("hello"), `"hello"`},
		{"formats an error inside an array the way redis-cli does", []any{"OK", replyError{"WRONGTYPE wrong kind of value"}, "v"}, "1) \"OK\"\n2) (error) WRONGTYPE wrong kind of value\n3) \"v\""},
		{"escapes control bytes in a nested error message", []any{replyError{"bad\u001b[2Jvalue"}}, `1) (error) bad\x1b[2Jvalue`},
		{"formats bigint", int64(999), "(integer) 999"},
		{"escapes terminal control bytes so xterm cannot act on them", "safe\u001b[2J\u001b[Hspoofed", `"safe\x1b[2J\x1b[Hspoofed"`},
		{"escapes carriage return, bell and null", "a\rb\u0007c\u0000d", `"a\rb\x07c\x00d"`},
		{"escapes C1 control bytes", "a\u009bb", `"a\x9bb"`},
		{"leaves normal printable text alone", "hello world 123", `"hello world 123"`},
		{"lets newline through so multi-line replies stay readable", "line1\nline2", "\"line1\nline2\""},
		{"lets tab through so multi-line replies stay readable", "a\tb", "\"a\tb\""},
		{"normalizes CRLF to a single newline", "a\r\nb", "\"a\nb\""},
		{"escapes a lone CR, which could otherwise overwrite the line above", "a\rb", `"a\rb"`},
		{"still escapes ESC", "a\u001b[2Jb", `"a\x1b[2Jb"`},
		{"still escapes BEL", "a\u0007b", `"a\x07b"`},
		{"still escapes NUL", "a\u0000b", `"a\x00b"`},
		{"escapes DEL, backspace and form feed", "a\u007fb\bc\fd", `"a\x7fb\bc\fd"`},

		{"decodes invalid UTF-8 as Node does", []byte("a\xffb\xe2\x82c\xf0\x9f\x98"), "\"a\uFFFDb\uFFFDc\uFFFD\""},
		{"decodes a surrogate encoding as one replacement per byte", []byte("\xed\xa0\x80"), "\"\uFFFD\uFFFD\uFFFD\""},
		{"keeps valid multi-byte text", []byte("héllo 😀"), `"héllo 😀"`},
		{"accumulates integers past 2^53 in a float as the platform parser did", parseRESPNumber([]byte("9223372036854775807")), "(integer) 9223372036854778000"},
		{"parses negative integers", parseRESPNumber([]byte("-12")), "(integer) -12"},
		{"formats an empty nested array", []any{[]any{}, "x"}, "1) (empty array)\n2) \"x\""},
		{"formats nil inside a nested array", []any{[]any{nil}}, "1) 1) (nil)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, formatRedisReply(tc.reply, math.MaxInt))
		})
	}
}

func TestFormatRedisReplyNestedArrays(t *testing.T) {
	result := formatRedisReply([]any{[]any{"a", "b"}, []any{"c"}}, math.MaxInt)
	assert.Contains(t, result, `1) 1) "a"`)
	assert.Contains(t, result, `   2) "b"`)
	assert.Contains(t, result, `2) 1) "c"`)
	assert.Equal(t, "1) 1) \"a\"\n   2) \"b\"\n2) 1) \"c\"", result)
}

func TestFormatRedisReplyDeeplyNested(t *testing.T) {
	result := formatRedisReply([]any{[]any{"id", []any{"f", "v"}}}, math.MaxInt)
	assert.Equal(t, "1) 1) \"id\"\n   2) 1) \"f\"\n      2) \"v\"", result)
}

func TestFormatRedisReplyIndentDoesNotFollowWideIndexes(t *testing.T) {
	items := make([]any, 10)
	for i := range items {
		items[i] = []any{"a", "b"}
	}
	lines := strings.Split(formatRedisReply(items, math.MaxInt), "\n")
	assert.Equal(t, `10) 1) "a"`, lines[18])
	assert.Equal(t, `   2) "b"`, lines[19])
}

func TestRoundTrip(t *testing.T) {
	t.Run("translates \\n on input and keeps it as a real newline coming back", func(t *testing.T) {
		tokens := tokenizeRedisInput(`SET k "a\nb"`)
		require.Len(t, tokens, 3)
		assert.Equal(t, "a\nb", tokens[2])
		assert.Equal(t, "\"a\nb\"", formatRedisReply(tokens[2], math.MaxInt))
	})

	t.Run("translates \\t and \\xHH on input", func(t *testing.T) {
		assert.Equal(t, "a\tb", tokenizeRedisInput(`SET k "a\tb"`)[2])
		assert.Equal(t, "aAb", tokenizeRedisInput(`SET k "a\x41b"`)[2])
	})

	t.Run("still keeps an escaped quote literal", func(t *testing.T) {
		assert.Equal(t, `he said "hi"`, tokenizeRedisInput(`SET k "he said \"hi\""`)[2])
	})

	t.Run("single quotes only treat the quote itself as escapable", func(t *testing.T) {
		assert.Equal(t, `a\nb`, tokenizeRedisInput(`SET k 'a\nb'`)[2])
	})
}

func TestEscapeTerminalControlBytes(t *testing.T) {
	assert.Equal(t, `ERR bad\x1b[31m`, escapeTerminalControlBytes("ERR bad\u001b[31m"))
	assert.Equal(t, "a\nb", escapeTerminalControlBytes("a\r\nb"))
	assert.Equal(t, `a\rb\x0b`, escapeTerminalControlBytes("a\rb\v"))
	assert.Equal(t, `"quotes" and \ stay`, escapeTerminalControlBytes(`"quotes" and \ stay`))
}

func TestTruncateUTF16(t *testing.T) {
	out, cut := truncateUTF16("abcdef", 4)
	assert.True(t, cut)
	assert.Equal(t, "abcd", out)

	out, cut = truncateUTF16("abcd", 4)
	assert.False(t, cut)
	assert.Equal(t, "abcd", out)

	// An astral character counts as two units, as it does in JavaScript
	out, cut = truncateUTF16("ab😀cd", 4)
	assert.True(t, cut)
	assert.Equal(t, "ab😀", out)

	out, cut = truncateUTF16("abc😀d", 4)
	assert.True(t, cut)
	assert.Equal(t, "abc\uFFFD", out)
}

func TestJSTrim(t *testing.T) {
	assert.Equal(t, "PING", jsTrim(" \t\n\r\v\f\u00a0\ufeff\u2003PING\u3000\u2028 "))
	// NEL is whitespace to Go but not to JavaScript
	assert.Equal(t, "\u0085PING", jsTrim("\u0085PING"))
}

// printedInFull is how a reply printed before formatRedisReply took a limit: every line of every level built,
// then joined.
func printedInFull(reply any, indent int) string {
	items, ok := reply.([]any)
	if !ok || len(items) == 0 {
		return strings.Repeat(" ", indent) + formatRedisReply(reply, math.MaxInt)
	}
	lines := make([]string, len(items))
	for i, item := range items {
		lines[i] = strings.Repeat(" ", indent) + strconv.Itoa(i+1) + ") " + strings.TrimLeft(printedInFull(item, indent+3), " ")
	}
	return strings.Join(lines, "\n")
}

func randomReply(r *rand.Rand, depth int) any {
	if depth > 0 && r.Intn(3) == 0 {
		items := make([]any, r.Intn(12))
		for i := range items {
			items[i] = randomReply(r, depth-1)
		}
		return items
	}
	switch r.Intn(5) {
	case 0:
		return nil
	case 1:
		return float64(r.Intn(100000))
	case 2:
		return replyError{message: "ERR wrong"}
	default:
		words := []string{"a", "héllo", "日本", "😀", "\x01", `"`, "\n"}
		var b strings.Builder
		for range r.Intn(8) {
			b.WriteString(words[r.Intn(len(words))])
		}
		return []byte(b.String())
	}
}

func TestFormatRedisReplyStopsPastItsLimit(t *testing.T) {
	t.Run("what the browser is shown doesn't change", func(t *testing.T) {
		r := rand.New(rand.NewSource(1))
		for range 2000 {
			reply := randomReply(r, 6)
			full := printedInFull(reply, 0)
			for _, shown := range []int{1, 7, 40, 300} {
				want, wantCut := truncateUTF16(full, shown)
				got, gotCut := truncateUTF16(formatRedisReply(reply, 3*shown), shown)
				require.Equal(t, want, got)
				require.Equal(t, wantCut, gotCut)
			}
		}
	})

	t.Run("a deeply nested reply prints only what can be shown", func(t *testing.T) {
		leaves := make([]any, 1_000_000)
		for i := range leaves {
			leaves[i] = float64(1)
		}
		var reply any = leaves
		for range 600 {
			reply = []any{reply}
		}
		formatted := formatRedisReply(reply, 3*maxReplyBytes)
		require.Less(t, len(formatted), 4*maxReplyBytes)
		require.True(t, strings.HasPrefix(formatted, strings.Repeat("1) ", 601)+"(integer) 1\n"+strings.Repeat(" ", 1800)+"2) (integer) 1"))
	})
}
