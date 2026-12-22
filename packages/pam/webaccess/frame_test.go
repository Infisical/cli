package webaccess

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(t, WriteFrame(&buf, []byte(`{"type":"ready"}`), 1024))
	require.NoError(t, WriteFrame(&buf, []byte{}, 1024))
	require.Equal(t, []byte{0, 0, 0, 16}, buf.Bytes()[:4])

	first, err := ReadFrame(&buf, 1024)
	require.NoError(t, err)
	require.Equal(t, `{"type":"ready"}`, string(first))
	second, err := ReadFrame(&buf, 1024)
	require.NoError(t, err)
	require.Empty(t, second)
	_, err = ReadFrame(&buf, 1024)
	require.ErrorIs(t, err, io.EOF)
}

func TestFrameLimits(t *testing.T) {
	var buf bytes.Buffer
	require.ErrorIs(t, WriteFrame(&buf, make([]byte, 11), 10), ErrFrameTooLarge)
	require.Zero(t, buf.Len())

	buf.Write([]byte{0x7f, 0xff, 0xff, 0xff})
	_, err := ReadFrame(&buf, 10)
	require.ErrorIs(t, err, ErrFrameTooLarge)
}

func TestFrameTruncated(t *testing.T) {
	_, err := ReadFrame(bytes.NewReader([]byte{0, 0, 0, 5, 'a'}), 10)
	require.True(t, errors.Is(err, io.ErrUnexpectedEOF))
}

func TestRowKeepsColumnOrderAndRepeatedNames(t *testing.T) {
	row := NewRow(3)
	row.Set("zeta", "1")
	row.Set("alpha", nil)
	row.Set("zeta", "2")
	row.Set("html", "<b>&</b>")
	row.Set("<k>", true)
	encoded, err := row.MarshalJSON()
	require.NoError(t, err)
	require.Equal(t, `{"zeta":"2","alpha":null,"html":"<b>&</b>","<k>":true}`, string(encoded))
	require.Equal(t, len(encoded), RowBytes(row))
	require.Equal(t, []string{"zeta", "alpha", "html", "<k>"}, row.Keys())
	value, ok := row.Get("zeta")
	require.True(t, ok)
	require.Equal(t, "2", value)
}

func TestRowShapeFoldsRepeatedNamesAsSetDoes(t *testing.T) {
	shape := NewRowShape([]string{"zeta", "alpha", "zeta", "html"})
	first := shape.Row([]any{"1", nil, "2", "<b>&</b>"})
	encoded, err := first.MarshalJSON()
	require.NoError(t, err)
	require.Equal(t, `{"zeta":"2","alpha":null,"html":"<b>&</b>"}`, string(encoded))

	second := shape.Row([]any{"3", "a"})
	encoded, err = second.MarshalJSON()
	require.NoError(t, err)
	require.Equal(t, `{"zeta":"3","alpha":"a","html":null}`, string(encoded))

	// Rows share the shape's keys, so a key added to one stays out of the others
	unique := NewRowShape([]string{"a", "b"})
	one, two := unique.Row([]any{1, 2}), unique.Row([]any{3, 4})
	one.Set("c", 5)
	two.Set("d", 6)
	require.Equal(t, []string{"a", "b", "c"}, one.Keys())
	require.Equal(t, []string{"a", "b", "d"}, two.Keys())
}

func TestRowEncodesValuesAsEncodingJSONDoes(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	pieces := []string{"a", "é", "😀", "\u2028", "\u2029", "<", ">", "&", "\"", "\\", "\x7f", "\xff", "\xe2\x80", "\xed\xa0\x80", "\ufffd"}
	for b := range 0x20 {
		pieces = append(pieces, string(rune(b)))
	}
	randomString := func() string {
		var s strings.Builder
		for range random.Intn(8) {
			s.WriteString(pieces[random.Intn(len(pieces))])
		}
		return s.String()
	}
	floats := []float64{0, math.Copysign(0, -1), 1, -1, 0.1, 1e-6, 9.99e-7, 1e-7, 1e20, 1e21, 123456789012345680000, 1.5e300, -2.5e-300, math.MaxFloat64, math.SmallestNonzeroFloat64, 9007199254740993}
	values := []any{nil, true, false, int64(-42), 7, json.Number("12.50"), json.RawMessage(`{"a":[1,2]}`), []any{"x", 1.5}, map[string]any{"<k>": "&"}}
	for _, f := range floats {
		values = append(values, f, -f)
	}
	for range 2000 {
		values = append(values, randomString(), random.NormFloat64()*math.Pow(10, float64(random.Intn(60)-30)))
	}
	for _, value := range values {
		want, err := marshalNoEscape(value)
		require.NoError(t, err)
		got, err := appendJSONValue(nil, value)
		require.NoError(t, err)
		require.Equal(t, string(want), string(got), "%#v", value)
	}
	for range 500 {
		key := randomString()
		want, err := marshalNoEscape(key)
		require.NoError(t, err)
		require.Equal(t, string(want), string(appendJSONString(nil, key)), "%q", key)
	}

	for _, bad := range []any{math.NaN(), math.Inf(1)} {
		_, err := NewRowShape([]string{"x"}).Row([]any{bad}).MarshalJSON()
		require.Error(t, err)
	}
}

func TestEmptyRow(t *testing.T) {
	encoded, err := json.Marshal(NewRow(0))
	require.NoError(t, err)
	require.Equal(t, `{}`, string(encoded))
}
