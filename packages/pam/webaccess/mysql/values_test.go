package mysql

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"testing"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	gomysql "github.com/go-mysql-org/go-mysql/mysql"
	"github.com/stretchr/testify/require"
)

func textValue(t *testing.T, f *gomysql.Field, raw []byte) gomysql.FieldValue {
	t.Helper()
	var packet []byte
	if raw == nil {
		packet = []byte{0xfb}
	} else {
		packet = gomysql.PutLengthEncodedString(raw)
	}
	values, err := gomysql.RowData(packet).ParseText([]*gomysql.Field{f}, nil)
	require.NoError(t, err)
	return values[0]
}

func convert(t *testing.T, typ uint8, length uint32, charset uint16, flag uint16, raw []byte) any {
	t.Helper()
	f := &gomysql.Field{Type: typ, ColumnLength: length, Charset: charset, Flag: flag}
	return convertValue(column{typ: typ, length: length, charset: charset}, textValue(t, f, raw))
}

func encoded(t *testing.T, value any) string {
	t.Helper()
	row := webaccess.NewRow(1)
	row.Set("v", value)
	out, err := row.MarshalJSON()
	require.NoError(t, err)
	return string(out)
}

func wkb(srid uint32, parts ...any) []byte {
	out := binary.LittleEndian.AppendUint32(nil, srid)
	for _, part := range parts {
		switch v := part.(type) {
		case byte:
			out = append(out, v)
		case uint32:
			out = binary.LittleEndian.AppendUint32(out, v)
		case float64:
			out = binary.LittleEndian.AppendUint64(out, math.Float64bits(v))
		}
	}
	return out
}

func TestConvertValue(t *testing.T) {
	const utf8mb4, latin1, unsigned = 255, 8, gomysql.UNSIGNED_FLAG
	cases := []struct {
		name    string
		typ     uint8
		length  uint32
		charset uint16
		flag    uint16
		raw     []byte
		want    string
	}{
		{"null value", gomysql.MYSQL_TYPE_LONG, 11, binaryCharset, 0, nil, `null`},
		{"null type", gomysql.MYSQL_TYPE_NULL, 0, binaryCharset, 0, nil, `null`},
		{"tinyint is a number", gomysql.MYSQL_TYPE_TINY, 4, binaryCharset, 0, []byte("-5"), `-5`},
		{"tinyint(1) is a string", gomysql.MYSQL_TYPE_TINY, 1, binaryCharset, 0, []byte("1"), `"1"`},
		{"tinyint(1) keeps its full value", gomysql.MYSQL_TYPE_TINY, 1, binaryCharset, 0, []byte("-128"), `"-128"`},
		{"unsigned tinyint", gomysql.MYSQL_TYPE_TINY, 3, binaryCharset, unsigned, []byte("255"), `255`},
		{"smallint", gomysql.MYSQL_TYPE_SHORT, 6, binaryCharset, 0, []byte("-300"), `-300`},
		{"mediumint", gomysql.MYSQL_TYPE_INT24, 9, binaryCharset, 0, []byte("8000000"), `8000000`},
		{"unsigned int", gomysql.MYSQL_TYPE_LONG, 10, binaryCharset, unsigned, []byte("4294967295"), `4294967295`},
		{"year", gomysql.MYSQL_TYPE_YEAR, 4, binaryCharset, unsigned, []byte("2024"), `2024`},
		{"bigint is a string", gomysql.MYSQL_TYPE_LONGLONG, 20, binaryCharset, 0, []byte("-9007199254740993"), `"-9007199254740993"`},
		{"small bigint is still a string", gomysql.MYSQL_TYPE_LONGLONG, 1, binaryCharset, 0, []byte("1"), `"1"`},
		{"unsigned bigint", gomysql.MYSQL_TYPE_LONGLONG, 20, binaryCharset, unsigned, []byte("18446744073709551615"), `"18446744073709551615"`},
		{"float", gomysql.MYSQL_TYPE_FLOAT, 12, binaryCharset, 0, []byte("1.5"), `1.5`},
		{"double", gomysql.MYSQL_TYPE_DOUBLE, 22, binaryCharset, 0, []byte("3.141592653589793"), `3.141592653589793`},
		{"double with exponent", gomysql.MYSQL_TYPE_DOUBLE, 22, binaryCharset, 0, []byte("1e300"), `1e+300`},
		{"tiny double", gomysql.MYSQL_TYPE_DOUBLE, 22, binaryCharset, 0, []byte("1.5e-7"), `1.5e-7`},
		{"negative zero", gomysql.MYSQL_TYPE_DOUBLE, 22, binaryCharset, 0, []byte("-0"), `0`},
		{"integral double", gomysql.MYSQL_TYPE_DOUBLE, 22, binaryCharset, 0, []byte("42"), `42`},
		{"decimal is a string", gomysql.MYSQL_TYPE_NEWDECIMAL, 12, binaryCharset, 0, []byte("12.340"), `"12.340"`},
		{"old decimal", gomysql.MYSQL_TYPE_DECIMAL, 12, binaryCharset, 0, []byte("1.5"), `"1.5"`},
		{"date", gomysql.MYSQL_TYPE_DATE, 10, binaryCharset, 0, []byte("2024-02-29"), `"2024-02-29"`},
		{"zero date", gomysql.MYSQL_TYPE_DATE, 10, binaryCharset, 0, []byte("0000-00-00"), `"0000-00-00"`},
		{"datetime", gomysql.MYSQL_TYPE_DATETIME, 23, binaryCharset, 0, []byte("2024-02-29 13:45:01.123"), `"2024-02-29 13:45:01.123"`},
		{"timestamp", gomysql.MYSQL_TYPE_TIMESTAMP, 19, binaryCharset, 0, []byte("2024-03-01 00:00:00"), `"2024-03-01 00:00:00"`},
		{"time", gomysql.MYSQL_TYPE_TIME, 10, binaryCharset, 0, []byte("-838:59:59"), `"-838:59:59"`},
		{"json text", gomysql.MYSQL_TYPE_JSON, 4294967295, binaryCharset, 0, []byte(`{"a": "é", "b": [1, null]}`), `"{\"a\": \"é\", \"b\": [1, null]}"`},
		{"bit(1) set", gomysql.MYSQL_TYPE_BIT, 1, binaryCharset, unsigned, []byte{1}, `"true"`},
		{"bit(1) clear", gomysql.MYSQL_TYPE_BIT, 1, binaryCharset, unsigned, []byte{0}, `"false"`},
		{"bit(8) is binary", gomysql.MYSQL_TYPE_BIT, 8, binaryCharset, unsigned, []byte{0xa5}, `"\\xa5"`},
		{"varbinary", gomysql.MYSQL_TYPE_VAR_STRING, 4, binaryCharset, 0, []byte{0xde, 0xad, 0xbe, 0xef}, `"\\xdeadbeef"`},
		{"empty blob", gomysql.MYSQL_TYPE_BLOB, 65535, binaryCharset, 0, []byte{}, `"\\x"`},
		{"text", gomysql.MYSQL_TYPE_BLOB, 262140, utf8mb4, 0, []byte("héllo <&>"), `"héllo <&>"`},
		{"varchar", gomysql.MYSQL_TYPE_VAR_STRING, 80, utf8mb4, 0, []byte("日本"), `"日本"`},
		{"enum", gomysql.MYSQL_TYPE_STRING, 4, utf8mb4, gomysql.ENUM_FLAG, []byte("b"), `"b"`},
		{"set", gomysql.MYSQL_TYPE_STRING, 12, utf8mb4, gomysql.SET_FLAG, []byte("x,y"), `"x,y"`},
		{"latin1 text", gomysql.MYSQL_TYPE_VAR_STRING, 20, latin1, 0, []byte{'c', 0xe9}, `"cé"`},
		{"invalid utf8", gomysql.MYSQL_TYPE_VAR_STRING, 20, utf8mb4, 0, []byte{'a', 0xff}, `"a` + "�" + `"`},
		{"point", gomysql.MYSQL_TYPE_GEOMETRY, 0, binaryCharset, 0, wkb(0, byte(1), uint32(1), 1.0, 2.5), `{"x":1,"y":2.5}`},
		{"big-endian point", gomysql.MYSQL_TYPE_GEOMETRY, 0, binaryCharset, 0,
			append(binary.LittleEndian.AppendUint32(nil, 0), 0, 0, 0, 0, 1, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0), `{"x":1,"y":-2}`},
		{"linestring", gomysql.MYSQL_TYPE_GEOMETRY, 0, binaryCharset, 0, wkb(4326, byte(1), uint32(2), uint32(2), 0.0, 0.0, 1.5, -2.0), `[{"x":0,"y":0},{"x":1.5,"y":-2}]`},
		{"polygon", gomysql.MYSQL_TYPE_GEOMETRY, 0, binaryCharset, 0,
			wkb(0, byte(1), uint32(3), uint32(1), uint32(3), 0.0, 0.0, 1.0, 0.0, 0.0, 0.0), `[[{"x":0,"y":0},{"x":1,"y":0},{"x":0,"y":0}]]`},
		{"multipoint", gomysql.MYSQL_TYPE_GEOMETRY, 0, binaryCharset, 0,
			wkb(0, byte(1), uint32(4), uint32(2), byte(1), uint32(1), 1.0, 2.0, byte(1), uint32(1), 3.0, 4.0), `[{"x":1,"y":2},{"x":3,"y":4}]`},
		{"unknown geometry", gomysql.MYSQL_TYPE_GEOMETRY, 0, binaryCharset, 0, wkb(0, byte(1), uint32(99)), `null`},
		{"truncated geometry", gomysql.MYSQL_TYPE_GEOMETRY, 0, binaryCharset, 0, wkb(0, byte(1), uint32(1), 1.0), `null`},
		{"empty geometry", gomysql.MYSQL_TYPE_GEOMETRY, 0, binaryCharset, 0, []byte{}, `null`},
		{"NaN coordinate", gomysql.MYSQL_TYPE_GEOMETRY, 0, binaryCharset, 0, wkb(0, byte(1), uint32(1), math.NaN(), 1.0), `{"x":null,"y":1}`},
		{"vector", mysqlTypeVector, 0, binaryCharset, 0,
			binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, math.Float32bits(0.5)), math.Float32bits(0.1)), `[0.5,0.10000000149011612]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, `{"v":`+tc.want+`}`, encoded(t, convert(t, tc.typ, tc.length, tc.charset, tc.flag, tc.raw)))
		})
	}
}

func TestMysql2Float(t *testing.T) {
	for _, v := range []float64{0, 1.5, -2.25, 3.141592653589793, 0.1, 123456.789, 1e-7, 1e21, 0.30000000000000004, -1234.5678} {
		require.Equal(t, v, mysql2Float(v), "%v", v)
	}
}

func TestJSKeyOrder(t *testing.T) {
	require.Equal(t,
		[]string{"0", "1", "10", "b", "a", "01", "4294967295", "-1", "1.5"},
		jsKeyOrder([]string{"b", "1", "a", "0", "01", "4294967295", "10", "-1", "1.5"}))
}

func TestResultShape(t *testing.T) {
	str := func(name string) *gomysql.Field {
		return &gomysql.Field{Name: []byte(name), Type: gomysql.MYSQL_TYPE_VAR_STRING, Charset: 255}
	}
	fields := []*gomysql.Field{str("b"), str("a"), str("2"), str("b")}
	shape := newResultShape(fields)
	require.Equal(t, []webaccess.Field{{Name: "b"}, {Name: "a"}, {Name: "2"}, {Name: "b"}}, shape.fields())

	var packet []byte
	for _, v := range []string{"first", "x", "two", "last"} {
		packet = append(packet, gomysql.PutLengthEncodedString([]byte(v))...)
	}
	values, err := gomysql.RowData(packet).ParseText(fields, nil)
	require.NoError(t, err)
	out, err := shape.row(values).MarshalJSON()
	require.NoError(t, err)
	require.Equal(t, `{"2":"two","b":"last","a":"x"}`, string(out))
}

type causeWrapper struct{ cause error }

func (c causeWrapper) Error() string { return "wrapped: " + c.cause.Error() }
func (c causeWrapper) Cause() error  { return c.cause }

func TestDescribeError(t *testing.T) {
	cases := []struct {
		name          string
		err           error
		message, code string
		fatal         bool
	}{
		{"server error", &gomysql.MyError{Code: 1146, Message: "Table 'a.b' doesn't exist"}, "Table 'a.b' doesn't exist", "ER_NO_SUCH_TABLE", false},
		{"wrapped server error", causeWrapper{&gomysql.MyError{Code: 1317, Message: "Query execution was interrupted"}}, "Query execution was interrupted", "ER_QUERY_INTERRUPTED", false},
		{"unknown server code", &gomysql.MyError{Code: 60000, Message: "odd"}, "odd", "", false},
		{"closed connection", errConnectionClosed, closedConnectionMessage, "", true},
		{"connect timeout", context.DeadlineExceeded, "connect ETIMEDOUT", "ETIMEDOUT", true},
		{"connection lost", io.EOF, "Connection lost: The server closed the connection.", "PROTOCOL_CONNECTION_LOST", true},
		{"malformed reply", gomysql.ErrMalformPacket, "Connection lost: The server closed the connection.", "PROTOCOL_CONNECTION_LOST", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			message, code := describeError(tc.err)
			require.Equal(t, tc.message, message)
			require.Equal(t, tc.code, code)
			require.Equal(t, tc.fatal, isFatal(tc.err))
		})
	}

	described := wrapDescribed(io.EOF)
	require.Equal(t, connectionLostMessage, described.Error())
	require.True(t, errors.Is(described, io.EOF))
}

func TestParseTableDetail(t *testing.T) {
	detail, err := parseTableDetail(`{"columns": [{"name": "id", "type": "int", "nullable": 0, "identityGeneration": "AUTO_INCREMENT"},
		{"name": "a", "type": "text", "nullable": 1, "identityGeneration": null}, {"name": "b", "type": "text", "nullable": true}],
		"foreignKeys": [{"columns": ["a"], "targetTable": "t", "targetSchema": "s", "targetColumns": ["x"], "constraintName": "fk"}],
		"primaryKeys": ["id"]}`)
	require.NoError(t, err)
	auto := "AUTO_INCREMENT"
	require.Equal(t, webaccess.TableDetail{
		Columns: []webaccess.Column{
			{Name: "id", Type: "int", Nullable: false, IdentityGeneration: &auto},
			{Name: "a", Type: "text", Nullable: true},
			{Name: "b", Type: "text", Nullable: true},
		},
		PrimaryKeys: []string{"id"},
		ForeignKeys: []webaccess.ForeignKey{{ConstraintName: "fk", Columns: []string{"a"}, TargetSchema: "s", TargetTable: "t", TargetColumns: []string{"x"}}},
	}, detail)

	_, err = parseTableDetail("{")
	require.Error(t, err)
	var syntax *json.SyntaxError
	require.ErrorAs(t, err, &syntax)
}
