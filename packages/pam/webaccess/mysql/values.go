package mysql

import (
	"encoding/binary"
	"encoding/hex"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	gomysql "github.com/go-mysql-org/go-mysql/mysql"
)

// The platform read values with mysql2 (supportBigNumbers, bigNumberStrings, dateStrings and a typeCast for JSON,
// BIT(1) and TINYINT(1)); these conversions reproduce what it sent for each column type.

const binaryCharset = 63

const mysqlTypeVector = 0xf2

// mysql2 decodes these collations as ISO-8859-1. Every other text collation a server sends for a result is a
// Unicode one unless the user changed character_set_results, and those are decoded as UTF-8.
var latin1Charsets = map[uint16]bool{5: true, 8: true, 15: true, 31: true, 47: true, 48: true, 49: true, 94: true}

type column struct {
	name    string
	typ     uint8
	length  uint32
	charset uint16
}

// resultShape is how one result's columns become row keys, decided once per result.
type resultShape struct {
	columns []column
	keys    []string
	// keyColumns[i] is the column whose value keys[i] takes: the last one of that name, as a later assignment wins
	keyColumns []int
	rowShape   *webaccess.RowShape
}

func newResultShape(fields []*gomysql.Field) *resultShape {
	shape := &resultShape{columns: make([]column, len(fields))}
	last := map[string]int{}
	var order []string
	for i, f := range fields {
		name := decodeText(f.Name, utf8Charset)
		shape.columns[i] = column{name: name, typ: f.Type, length: f.ColumnLength, charset: f.Charset}
		if _, seen := last[name]; !seen {
			order = append(order, name)
		}
		last[name] = i
	}
	shape.keys = jsKeyOrder(order)
	shape.keyColumns = make([]int, len(shape.keys))
	for i, key := range shape.keys {
		shape.keyColumns[i] = last[key]
	}
	shape.rowShape = webaccess.NewRowShape(shape.keys)
	return shape
}

func (s *resultShape) fields() []webaccess.Field {
	out := make([]webaccess.Field, len(s.columns))
	for i, c := range s.columns {
		out[i] = webaccess.Field{Name: c.name}
	}
	return out
}

func (s *resultShape) row(values []gomysql.FieldValue) *webaccess.Row {
	cells := make([]any, len(s.keys))
	for i := range s.keys {
		idx := s.keyColumns[i]
		cells[i] = convertValue(s.columns[idx], values[idx])
	}
	return s.rowShape.Row(cells)
}

// jsKeyOrder orders keys as a JavaScript object enumerates them: array indexes first, ascending, then the rest in
// insertion order.
func jsKeyOrder(keys []string) []string {
	var indexes, rest []string
	for _, key := range keys {
		if isArrayIndex(key) {
			indexes = append(indexes, key)
		} else {
			rest = append(rest, key)
		}
	}
	sort.SliceStable(indexes, func(i, j int) bool {
		a, _ := strconv.ParseUint(indexes[i], 10, 64)
		b, _ := strconv.ParseUint(indexes[j], 10, 64)
		return a < b
	})
	return append(indexes, rest...)
}

func isArrayIndex(key string) bool {
	if key == "" || len(key) > 10 || (len(key) > 1 && key[0] == '0') {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < '0' || key[i] > '9' {
			return false
		}
	}
	n, err := strconv.ParseUint(key, 10, 64)
	return err == nil && n < math.MaxUint32
}

const utf8Charset = 0

func decodeText(b []byte, charset uint16) string {
	if latin1Charsets[charset] {
		runes := make([]rune, len(b))
		for i, c := range b {
			runes[i] = rune(c)
		}
		return string(runes)
	}
	if utf8.Valid(b) {
		return string(b)
	}
	return strings.ToValidUTF8(string(b), "�")
}

func intString(v gomysql.FieldValue) string {
	if v.Type == gomysql.FieldValueTypeUnsigned {
		return strconv.FormatUint(v.AsUint64(), 10)
	}
	if v.Type == gomysql.FieldValueTypeSigned {
		return strconv.FormatInt(v.AsInt64(), 10)
	}
	return string(v.AsString())
}

func intNumber(v gomysql.FieldValue) any {
	if v.Type == gomysql.FieldValueTypeUnsigned {
		return v.AsUint64()
	}
	if v.Type == gomysql.FieldValueTypeSigned {
		return v.AsInt64()
	}
	n, err := strconv.ParseFloat(string(v.AsString()), 64)
	if err != nil {
		return nil
	}
	return jsonNumber(n)
}

func convertValue(c column, v gomysql.FieldValue) any {
	if v.Type == gomysql.FieldValueTypeNull {
		return nil
	}
	switch c.typ {
	case gomysql.MYSQL_TYPE_JSON:
		// mysql2 decoded JSON text as Latin-1, garbling anything outside ASCII; it is decoded as UTF-8 here instead
		return decodeText(v.AsString(), utf8Charset)
	case gomysql.MYSQL_TYPE_BIT:
		if c.length == 1 {
			if b := v.AsString(); len(b) > 0 && b[0] == 1 {
				return "true"
			}
			return "false"
		}
	case gomysql.MYSQL_TYPE_TINY:
		if c.length == 1 {
			return intString(v)
		}
		return intNumber(v)
	case gomysql.MYSQL_TYPE_SHORT, gomysql.MYSQL_TYPE_LONG, gomysql.MYSQL_TYPE_INT24, gomysql.MYSQL_TYPE_YEAR:
		return intNumber(v)
	case gomysql.MYSQL_TYPE_LONGLONG:
		return intString(v)
	case gomysql.MYSQL_TYPE_FLOAT, gomysql.MYSQL_TYPE_DOUBLE:
		if v.Type == gomysql.FieldValueTypeFloat {
			return jsonNumber(mysql2Float(v.AsFloat64()))
		}
		n, err := strconv.ParseFloat(string(v.AsString()), 64)
		if err != nil {
			return nil
		}
		return jsonNumber(n)
	case gomysql.MYSQL_TYPE_NULL:
		return nil
	case gomysql.MYSQL_TYPE_DECIMAL, gomysql.MYSQL_TYPE_NEWDECIMAL,
		gomysql.MYSQL_TYPE_DATE, gomysql.MYSQL_TYPE_DATETIME, gomysql.MYSQL_TYPE_TIMESTAMP, gomysql.MYSQL_TYPE_TIME:
		return string(v.AsString())
	case gomysql.MYSQL_TYPE_GEOMETRY:
		return parseGeometry(v.AsString())
	case mysqlTypeVector:
		return parseVector(v.AsString())
	}
	if c.charset == binaryCharset {
		return `\x` + hex.EncodeToString(v.AsString())
	}
	return decodeText(v.AsString(), c.charset)
}

// mysql2 parsed short floats digit by digit and divided by a power of ten, which can differ from a correctly
// rounded parse in the last bit once the digits pass 2^53.
func mysql2Float(v float64) float64 {
	text := strconv.FormatFloat(v, 'f', -1, 64)
	if len(text) > 17 || len(text) == 0 {
		return v
	}
	result, factor := 0.0, 1.0
	pastDot := false
	i := 0
	negative := false
	if text[0] == '-' {
		negative = true
		i++
	}
	for ; i < len(text); i++ {
		ch := text[i]
		if ch == '.' {
			pastDot = true
			continue
		}
		result = result*10 + float64(ch-'0')
		if pastDot {
			factor *= 10
		}
	}
	if negative {
		factor = -factor
	}
	return result / factor
}

// jsonNumber returns what JSON.stringify writes for a number: null for NaN and infinities, and 0 for -0.
func jsonNumber(f float64) any {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil
	}
	if f == 0 {
		return 0
	}
	return f
}

type point struct {
	X any `json:"x"`
	Y any `json:"y"`
}

// parseGeometry reads MySQL's internal geometry format (a 4-byte SRID, then WKB) into the objects mysql2 made.
func parseGeometry(buf []byte) any {
	if len(buf) == 0 {
		return nil
	}
	offset := 4
	var parse func() any
	readUint32 := func(little bool) uint32 {
		var v uint32
		if little {
			v = binary.LittleEndian.Uint32(buf[offset:])
		} else {
			v = binary.BigEndian.Uint32(buf[offset:])
		}
		offset += 4
		return v
	}
	readDouble := func(little bool) any {
		var bits uint64
		if little {
			bits = binary.LittleEndian.Uint64(buf[offset:])
		} else {
			bits = binary.BigEndian.Uint64(buf[offset:])
		}
		offset += 8
		return jsonNumber(math.Float64frombits(bits))
	}
	readPoint := func(little bool) point {
		x := readDouble(little)
		y := readDouble(little)
		return point{X: x, Y: y}
	}
	parse = func() any {
		if offset+5 > len(buf) {
			return nil
		}
		little := buf[offset] != 0
		offset++
		wkbType := readUint32(little)
		switch wkbType {
		case 1:
			if offset+16 > len(buf) {
				return nil
			}
			return readPoint(little)
		case 2:
			if offset+4 > len(buf) {
				return nil
			}
			numPoints := readUint32(little)
			if float64(numPoints) > float64(len(buf)-offset)/16 {
				return nil
			}
			line := []any{}
			for i := numPoints; i > 0; i-- {
				if offset+16 > len(buf) {
					break
				}
				line = append(line, readPoint(little))
			}
			return line
		case 3:
			if offset+4 > len(buf) {
				return nil
			}
			numRings := readUint32(little)
			if float64(numRings) > float64(len(buf)-offset)/4 {
				return nil
			}
			rings := []any{}
			for i := numRings; i > 0; i-- {
				if offset+4 > len(buf) {
					break
				}
				numPoints := readUint32(little)
				ring := []any{}
				for j := numPoints; j > 0; j-- {
					if offset+16 > len(buf) {
						break
					}
					ring = append(ring, readPoint(little))
				}
				rings = append(rings, ring)
			}
			return rings
		case 4, 5, 6, 7:
			if offset+4 > len(buf) {
				return nil
			}
			num := readUint32(little)
			if float64(num) > float64(len(buf)-offset)/9 {
				return nil
			}
			items := []any{}
			for i := num; i > 0; i-- {
				items = append(items, parse())
			}
			return items
		}
		return nil
	}
	return parse()
}

func parseVector(buf []byte) []any {
	out := []any{}
	for offset := 0; offset+4 <= len(buf); offset += 4 {
		out = append(out, jsonNumber(float64(math.Float32frombits(binary.LittleEndian.Uint32(buf[offset:])))))
	}
	return out
}
