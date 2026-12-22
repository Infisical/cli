package mssql

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDecodeValues(t *testing.T) {
	le32 := func(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

	t.Run("bigint as a string and real widened as JavaScript does", func(t *testing.T) {
		assert.Equal(t, "-9223372036854775808", decodeFixed("BigInt", binary.LittleEndian.AppendUint64(nil, 1<<63), false))
		assert.Equal(t, 1.100000023841858, decodeFixed("Real", le32(0x3F8CCCCD), false))
		assert.Equal(t, true, decodeFixed("Bit", []byte{1}, false))
	})

	t.Run("money and smallmoney divided by 10,000", func(t *testing.T) {
		money := append(le32(0), le32(123400)...)
		assert.Equal(t, 12.34, decodeFixed("Money", money, false))
		assert.Equal(t, -214748.3648, decodeFixed("SmallMoney", le32(0x80000000), false))
	})

	t.Run("datetime rounds 1/300 s ticks to milliseconds", func(t *testing.T) {
		value := append(le32(45291), le32(299)...)
		d := decodeFixed("DateTime", value, false).(jsDate)
		assert.Equal(t, "2024-01-02 00:00:00.997", formatValue(d, "DateTime", -1))
	})

	t.Run("datetime2 and time keep every tick", func(t *testing.T) {
		d := decodeTemporal("Time", []byte{0x87, 0xD6, 0x12, 0x00, 0x00}[:5], 7).(jsDate)
		assert.Equal(t, "00:00:00.1234567", formatValue(d, "Time", 7))
	})

	t.Run("numeric divides the stored integer by 10^scale", func(t *testing.T) {
		assert.Equal(t, 1.5, decodeNumeric(append([]byte{1}, le32(150)...), 2))
		assert.Equal(t, -123.456, decodeNumeric(append([]byte{0}, le32(123456)...), 3))
	})

	t.Run("uniqueidentifier swaps its first three groups", func(t *testing.T) {
		b := []byte{0xFF, 0x19, 0x96, 0x6F, 0x86, 0x8B, 0x11, 0xD0, 0xB4, 0x2D, 0x00, 0xC0, 0x4F, 0xC9, 0x64, 0xFF}
		assert.Equal(t, "6F9619FF-8B86-D011-B42D-00C04FC964FF", guidString(b))
	})

	t.Run("sql_variant gives its base type's value", func(t *testing.T) {
		assert.Equal(t, float64(7), decodeVariant(append([]byte{0x38, 0}, le32(7)...)))
		assert.Equal(t, 1.5, decodeVariant(append([]byte{0x6A, 2, 10, 2, 1}, le32(150)...)))
	})

	t.Run("a short sql_variant is a protocol error rather than a crash", func(t *testing.T) {
		decode := func(b []byte) (recovered any) {
			defer func() { recovered = recover() }()
			decodeVariant(b)
			return nil
		}
		for _, b := range [][]byte{
			{0x24, 0},
			{0x38, 0, 7, 0},
			{0x28, 0, 1},
			{0x2A, 0, 1, 2, 3, 4, 5, 6},
			{0x6C, 1, 10},
			{0x6C, 2, 10, 2},
			{0xA7, 2, 0, 0, 'a'},
		} {
			assert.IsType(t, protocolError{}, decode(b), "% x", b)
		}
	})

	t.Run("varchar decodes in its collation's code page", func(t *testing.T) {
		latin1 := parseCollation([]byte{0x09, 0x04, 0xD0, 0x00, 0x34})
		assert.Equal(t, "café €", latin1.decode([]byte{'c', 'a', 'f', 0xE9, ' ', 0x80}))
		utf8 := parseCollation([]byte{0x09, 0x04, 0xD0, 0x04, 0x00})
		assert.Equal(t, "é", utf8.decode([]byte{0xC3, 0xA9}))
	})

	t.Run("varchar decodes the characters Windows adds to a double-byte code page as tedious did", func(t *testing.T) {
		japanese := parseCollation([]byte{0x11, 0x04, 0xD0, 0x00, 0x00})
		assert.Equal(t, "日本\uE000ｱ\uE03E\uE03F\uE0BB\uE69B\uE69C\uE757",
			japanese.decode([]byte{0x93, 0xFA, 0x96, 0x7B, 0xF0, 0x40, 0xB1, 0xF0, 0x7E, 0xF0, 0x80, 0xF0, 0xFC, 0xF8, 0xFC, 0xF9, 0x40, 0xF9, 0xFC}))
		assert.Equal(t, "\u212B@", japanese.decode([]byte{0x81, 0xF0, 0x40}), "a user-defined lead byte that trails another character")
		assert.Equal(t, "\uFFFD", japanese.decode([]byte{0xF0}))

		big5 := parseCollation([]byte{0x04, 0x04, 0xD0, 0x00, 0x00})
		assert.Equal(t, "中▓中", big5.decode([]byte{0xA4, 0xA4, 0xF9, 0xFE, 0xA4, 0xA4}))
	})
}
