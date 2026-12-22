package redis

import (
	"bufio"
	"fmt"
	"math"
	"math/rand"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/emirpasic/gods/maps/linkedhashmap"
	"github.com/smallnest/resp3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadValueReadsWhatTheLibraryReads(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	for i := range 5000 {
		var stream strings.Builder
		for range 5 {
			stream.WriteString(randomRESP(random, 0))
		}
		library := resp3.NewReader(strings.NewReader(stream.String()))
		bounded := bufio.NewReader(strings.NewReader(stream.String()))
		for range 5 {
			want, _, err := library.ReadValue()
			require.NoError(t, err, "case %d: %q", i, stream.String())
			got, err := readValue(bounded)
			require.NoError(t, err, "case %d: %q", i, stream.String())
			require.Equal(t, describe(want), describe(got), "case %d: %q", i, stream.String())
		}
	}
}

func TestReadValueRefusesWhatWouldStopTheGateway(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		err   error
	}{
		{"a length that overflows", "$9223372036854775807\r\n", errValueTooLarge},
		{"a length past what fits in memory", "$1099511627776\r\nab\r\n", errValueTooLarge},
		{"a nested length past what fits in memory", "*1\r\n!1099511627776\r\n", errValueTooLarge},
		{"a streamed string, which the library reads as no value at all", "$EOF:" + strings.Repeat("a", 40) + "\r\n", errStreamedString},
		{"nesting deep enough to overflow the stack", strings.Repeat("*1\r\n", 1_000_000) + ":1\r\n", errValueTooDeep},
		{"a line too short to hold a value after an attribute", "|0\r\n\r\n", resp3.ErrInvalidSyntax},
		{"a blob that doesn't end its line", "$2\r\nabcd", resp3.ErrInvalidSyntax},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			_, err := readValue(bufio.NewReader(strings.NewReader(tc.input)))
			require.ErrorIs(t, err, tc.err)
			assert.Less(t, time.Since(start), time.Second)
		})
	}
}

func TestReadValueNeverPanics(t *testing.T) {
	random := rand.New(rand.NewSource(2))
	tokens := []string{"$", "*", "%", "|", "~", ">", "=", "!", ":", ",", "#", "(", "_", "+", "-", "\r\n", "\r", "\n",
		"-1", "0", "1", "2", "9223372036854775807", "EOF:", "t", "f", "inf", "txt:", "a"}
	for range 20000 {
		var input strings.Builder
		for range random.Intn(20) {
			input.WriteString(tokens[random.Intn(len(tokens))])
		}
		_, _ = readValue(bufio.NewReader(strings.NewReader(input.String())))
	}
}

func TestReadValueReadsInfinityAsInfinity(t *testing.T) {
	v, err := readValue(bufio.NewReader(strings.NewReader(",-inf\r\n")))
	require.NoError(t, err)
	assert.True(t, math.IsInf(v.Double, -1))
	assert.Equal(t, ",-inf\r\n", v.ToRESP3String())
}

// randomRESP is a valid value of every RESP2 and RESP3 type, the null bulk string and attributes included.
func randomRESP(random *rand.Rand, depth int) string {
	kinds := "+-:$_,#!=(*%~>|"
	if depth >= 3 {
		kinds = "+-:$_,#!=("
	}
	text := func() string {
		alphabet := "ab c\x00é"
		var b strings.Builder
		for range random.Intn(8) {
			b.WriteByte(alphabet[random.Intn(len(alphabet))])
		}
		return b.String()
	}
	blob := func(s string) string { return strconv.Itoa(len(s)) + "\r\n" + s + "\r\n" }
	aggregate := func(header byte, n int, each func() string) string {
		var b strings.Builder
		b.WriteString(string(header) + strconv.Itoa(n) + "\r\n")
		for range n {
			b.WriteString(each())
		}
		return b.String()
	}
	child := func() string { return randomRESP(random, depth+1) }
	switch kind := kinds[random.Intn(len(kinds))]; kind {
	case '+', '-':
		return string(kind) + text() + "\r\n"
	case ':':
		return ":" + strconv.FormatInt(random.Int63()-random.Int63(), 10) + "\r\n"
	case '$':
		if random.Intn(5) == 0 {
			return "$-1\r\n"
		}
		return "$" + blob(text()+"\r\n"+text())
	case '_':
		return "_\r\n"
	case ',':
		return "," + []string{"1.5", "-0.25", "3", "1e10", "nan", "0"}[random.Intn(6)] + "\r\n"
	case '#':
		return "#" + []string{"t", "f"}[random.Intn(2)] + "\r\n"
	case '!':
		return "!" + blob(text())
	case '=':
		return "=" + blob("txt:"+text())
	case '(':
		return "(" + strconv.FormatInt(random.Int63(), 10) + "123456789012345678901234567890\r\n"
	case '*':
		if random.Intn(6) == 0 {
			return "*-1\r\n"
		}
		return aggregate('*', random.Intn(4), child)
	case '~', '>':
		return aggregate(kind, random.Intn(4), child)
	case '%':
		return aggregate('%', random.Intn(3), func() string { return child() + child() })
	default:
		// Attributes come before another kind of value
		value := child()
		for strings.HasPrefix(value, "|") {
			value = child()
		}
		return aggregate('|', 1+random.Intn(2), func() string { return child() + child() }) + value
	}
}

// describe spells out every field of a value, its map keys in order, since the maps key on pointers.
func describe(v *resp3.Value) string {
	var b strings.Builder
	var walk func(v *resp3.Value)
	pairs := func(name string, m *linkedhashmap.Map) {
		if m == nil {
			return
		}
		b.WriteString(" " + name + "[")
		m.Each(func(k, val interface{}) {
			walk(k.(*resp3.Value))
			walk(val.(*resp3.Value))
		})
		b.WriteString("]")
	}
	walk = func(v *resp3.Value) {
		fmt.Fprintf(&b, "{%c %q %q %q %d %t %x %v %t", v.Type, v.Str, v.StrFmt, v.Err, v.Integer, v.Boolean,
			math.Float64bits(v.Double), v.BigInt, v.NullBulkString)
		pairs("attrs", v.Attrs)
		if v.Elems != nil {
			b.WriteString(" elems[")
			for _, e := range v.Elems {
				walk(e)
			}
			b.WriteString("]")
		}
		pairs("kv", v.KV)
		b.WriteString("}")
	}
	walk(v)
	return b.String()
}
