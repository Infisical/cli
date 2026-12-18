package webaccess

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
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

func TestEmptyRow(t *testing.T) {
	encoded, err := json.Marshal(NewRow(0))
	require.NoError(t, err)
	require.Equal(t, `{}`, string(encoded))
}
