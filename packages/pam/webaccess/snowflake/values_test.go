package snowflake

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/stretchr/testify/require"
)

// Captured by running the platform's Node driver (snowflake-sdk 3.4.0, fetchAsString ["Boolean", "Number"]) against
// a server answering as the gateway's proxy does, then applying the platform's DATE cut.
var goldenColumns = `[{"name": "N0", "type": "fixed", "scale": 0}, {"name": "N2", "type": "fixed", "scale": 2}, {"name": "R", "type": "real"}, {"name": "T", "type": "text"}, {"name": "B", "type": "boolean"}, {"name": "D", "type": "date"}, {"name": "TM", "type": "time", "scale": 9}, {"name": "TM3", "type": "time", "scale": 3}, {"name": "NTZ", "type": "timestamp_ntz", "scale": 9}, {"name": "NTZ0", "type": "timestamp_ntz", "scale": 0}, {"name": "TZ", "type": "timestamp_tz", "scale": 9}, {"name": "V", "type": "variant"}, {"name": "O", "type": "object"}, {"name": "A", "type": "array"}, {"name": "G", "type": "geography"}]`
var goldenRows = []struct{ raw, want string }{
	{"[\"12345678901234567890123\", \"-1.50\", \"1.5\", \"hi <&> \\\"q\\\" \\\\ é 😀\", \"1\", \"19723\", \"45296.123456789\", \"0.999\", \"1705314600.123456789\", \"1705314600\", \"1705314600.123456789 1740\", \"{\\n  \\\"b\\\": 12345678901234567890,\\n  \\\"a\\\": [1, 2.50, -0, 1e21, 1e-7, 0.000001],\\n  \\\"10\\\": true, \\\"2\\\": null, \\\"01\\\": \\\"x\\\", \\\"b\\\": \\\"dup\\\"\\n}\", \"{\\\"k\\\":\\\"v<>&\\\"}\", \"[1,\\\"x\\\",null]\", \"{\\\"type\\\":\\\"Point\\\"}\"]", "{\"N0\":\"12345678901234567890123\",\"N2\":\"-1.50\",\"R\":\"1.5\",\"T\":\"hi <&> \\\"q\\\" \\\\ é 😀\",\"B\":\"TRUE\",\"D\":\"2024-01-01\",\"TM\":\"1970-01-01T12:34:56Z\",\"TM3\":\"1970-01-01T00:00:00Z\",\"NTZ\":\"2024-01-15T10:30:00Z\",\"NTZ0\":\"2024-01-15T10:30:00Z\",\"TZ\":\"2024-01-15T15:30:00+05:00\",\"V\":{\"2\":null,\"10\":true,\"b\":\"dup\",\"a\":[1,2.5,0,1e+21,1e-7,0.000001],\"01\":\"x\"},\"O\":{\"k\":\"v<>&\"},\"A\":[1,\"x\",null],\"G\":\"{\\\"type\\\":\\\"Point\\\"}\"}"},
	{"[null, null, null, null, null, null, null, null, null, null, null, null, null, null, null]", "{\"N0\":\"NULL\",\"N2\":\"NULL\",\"R\":\"NULL\",\"T\":null,\"B\":\"NULL\",\"D\":null,\"TM\":\"NULL\",\"TM3\":\"NULL\",\"NTZ\":null,\"NTZ0\":null,\"TZ\":null,\"V\":null,\"O\":null,\"A\":null,\"G\":null}"},
	{"[\"0\", \"0.00\", \"NaN\", \"\", \"0\", \"-1\", \"0\", \"0\", \"-1.5\", \"-1\", \"0 1440\", \"\\\"str\\\"\", \"{}\", \"[]\", \"x\"]", "{\"N0\":\"0\",\"N2\":\"0.00\",\"R\":\"NaN\",\"T\":\"\",\"B\":\"FALSE\",\"D\":\"1969-12-31\",\"TM\":\"1970-01-01T00:00:00Z\",\"TM3\":\"1970-01-01T00:00:00Z\",\"NTZ\":\"1969-12-31T23:59:58Z\",\"NTZ0\":\"1969-12-31T23:59:59Z\",\"TZ\":\"1970-01-01T00:00:00Z\",\"V\":\"str\",\"O\":{},\"A\":[],\"G\":\"x\"}"},
	{"[\"-7\", \"3.14\", \"-inf\", \"x\", \"TRUE\", \"2932896\", \"86399.999999999\", \"86399.999\", \"253402300799.999999999\", \"-62135596800\", \"-1705314600.5 1000\", \"12345678901234567890\", \"{\\\"a\\\":{\\\"b\\\":1}}\", \"[[1]]\", \"\"]", "{\"N0\":\"-7\",\"N2\":\"3.14\",\"R\":\"-inf\",\"T\":\"x\",\"B\":\"TRUE\",\"D\":\"9999-12-31\",\"TM\":\"1970-01-01T23:59:59Z\",\"TM3\":\"1970-01-01T23:59:59Z\",\"NTZ\":\"9999-12-31T23:59:59Z\",\"NTZ0\":\"0001-01-01T00:00:00Z\",\"TZ\":\"1915-12-18T06:09:59-07:20\",\"V\":12345678901234567000,\"O\":{\"a\":{\"b\":1}},\"A\":[[1]],\"G\":\"\"}"},
	{"[\"99999999999999999999999999999999999999\", \"1E+5\", \"1.7976931348623157e308\", \"tab\\there\\nnl\", \"false\", \"-719162\", \"1.5\", \"1.5\", \"951782400.000999999\", \"1709164800\", \"1709164800.25 2879\", \"[]\", \"{\\\"z\\\":1,\\\"y\\\":2}\", \"[{\\\"b\\\":1,\\\"a\\\":2}]\", \"y\"]", "{\"N0\":\"99999999999999999999999999999999999999\",\"N2\":\"1E+5\",\"R\":\"1.7976931348623157e308\",\"T\":\"tab\\there\\nnl\",\"B\":\"FALSE\",\"D\":\"0001-01-01\",\"TM\":\"1970-01-01T00:00:01Z\",\"TM3\":\"1970-01-01T00:00:01Z\",\"NTZ\":\"2000-02-29T00:00:00Z\",\"NTZ0\":\"2024-02-29T00:00:00Z\",\"TZ\":\"2024-02-29T23:59:00+23:59\",\"V\":[],\"O\":{\"z\":1,\"y\":2},\"A\":[{\"b\":1,\"a\":2}],\"G\":\"y\"}"},
}

func mustColumns(t *testing.T, raw string) []column {
	t.Helper()
	var columns []column
	require.NoError(t, json.Unmarshal([]byte(raw), &columns))
	return columns
}

func TestValuesMatchWhatTheNodeDriverProduced(t *testing.T) {
	columns := mustColumns(t, goldenColumns)
	for _, golden := range goldenRows {
		row, _, err := valueConverter{}.buildRow(columns, json.RawMessage(golden.raw))
		require.NoError(t, err)
		encoded, err := row.MarshalJSON()
		require.NoError(t, err)
		require.Equal(t, golden.want, string(encoded))
	}
}

func TestDuplicateColumnNamesKeepTheFirstPlaceAndTheLastValue(t *testing.T) {
	columns := mustColumns(t, `[{"name":"A","type":"text"},{"name":"B","type":"text"},{"name":"A","type":"fixed","scale":0}]`)
	row, _, err := valueConverter{}.buildRow(columns, json.RawMessage(`["x","y","3"]`))
	require.NoError(t, err)
	encoded, err := row.MarshalJSON()
	require.NoError(t, err)
	require.Equal(t, `{"A":"3","B":"y"}`, string(encoded))
}

// The Node driver failed on these without the BINARY_OUTPUT_FORMAT and TIMEZONE parameters the proxy never sent,
// so the values follow JSON.stringify of a Buffer and the session's time zone instead.
func TestBinaryIsSentAsANodeBuffer(t *testing.T) {
	value, _ := valueConverter{}.convert(column{Name: "X", Type: "binary"}, "48656C6C6F")
	encoded, err := marshalJS(value)
	require.NoError(t, err)
	require.Equal(t, `{"type":"Buffer","data":[72,101,108,108,111]}`, string(encoded))

	empty, _ := valueConverter{}.convert(column{Name: "X", Type: "binary"}, "")
	encoded, err = marshalJS(empty)
	require.NoError(t, err)
	require.Equal(t, `{"type":"Buffer","data":[]}`, string(encoded))

	null, _ := valueConverter{}.convert(column{Name: "X", Type: "binary"}, nil)
	require.Nil(t, null)
}

func TestTimestampLtzUsesTheSessionTimeZone(t *testing.T) {
	ltz := column{Name: "L", Type: "timestamp_ltz"}

	value, _ := valueConverter{}.convert(ltz, "1705314600.123456789")
	require.Equal(t, "2024-01-15T10:30:00Z", value)

	location, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Skip("no time zone database on this host")
	}
	value, _ = valueConverter{ltzLocation: location}.convert(ltz, "1705314600.123456789")
	require.Equal(t, "2024-01-15T02:30:00-08:00", value)

	null, _ := valueConverter{}.convert(ltz, nil)
	require.Nil(t, null)
}

func TestUnparseableValuesAreSentAsTheyCame(t *testing.T) {
	for _, tc := range []struct{ kind, raw string }{
		{"variant", "{not json"},
		{"variant", "NaN"},
		{"date", "soon"},
		{"timestamp_ntz", "later"},
		{"timestamp_tz", "1705314600"},
		{"binary", "XYZ"},
	} {
		value, _ := valueConverter{}.convert(column{Name: "C", Type: tc.kind}, tc.raw)
		require.Equal(t, tc.raw, value, tc.kind)
	}
}

// The platform counted a DATE at the length the driver serialized it, before cutting it to the date.
func TestDateBytesAreCountedAtTheDriversLength(t *testing.T) {
	columns := mustColumns(t, `[{"name":"D","type":"date"}]`)
	row, extra, err := valueConverter{}.buildRow(columns, json.RawMessage(`["19723"]`))
	require.NoError(t, err)
	require.Equal(t, len(`{"D":"2024-01-01T00:00:00Z"}`), webaccess.RowBytes(row)+extra)

	_, extra, err = valueConverter{}.buildRow(columns, json.RawMessage(`[null]`))
	require.NoError(t, err)
	require.Zero(t, extra)
}

func rawRows(n int, cell string) []json.RawMessage {
	rows := make([]json.RawMessage, n)
	for i := range rows {
		rows[i] = json.RawMessage(`["` + cell + `"]`)
	}
	return rows
}

func TestReadRowsTruncatesByRowCount(t *testing.T) {
	result := &statementResult{columns: []column{{Name: "N", Type: "text"}}, rows: rawRows(1000, "x")}
	rows, truncated, err := valueConverter{}.readRows(result, webaccess.MaxRows, webaccess.MaxResultBytes)
	require.NoError(t, err)
	require.Len(t, rows, 1000)
	require.False(t, truncated)

	result.rows = rawRows(1001, "x")
	rows, truncated, err = valueConverter{}.readRows(result, webaccess.MaxRows, webaccess.MaxResultBytes)
	require.NoError(t, err)
	require.Len(t, rows, 1000)
	require.True(t, truncated)
}

func TestReadRowsTruncatesByBytes(t *testing.T) {
	row := `{"N":"xxxx"}`
	result := &statementResult{columns: []column{{Name: "N", Type: "text"}}, rows: rawRows(10, "xxxx")}

	rows, truncated, err := valueConverter{}.readRows(result, 1000, 3*len(row))
	require.NoError(t, err)
	require.Len(t, rows, 3)
	require.True(t, truncated)

	rows, truncated, err = valueConverter{}.readRows(result, 1000, 10*len(row))
	require.NoError(t, err)
	require.Len(t, rows, 10)
	require.False(t, truncated)
}

func TestParseJSValueKeepsJavaScriptKeyOrder(t *testing.T) {
	value, err := parseJSValue(`{"b":1,"4294967295":0,"7":0,"a":{"1":0,"z":0,"0":0},"b":2}`)
	require.NoError(t, err)
	encoded, err := marshalJS(value)
	require.NoError(t, err)
	require.Equal(t, `{"7":0,"b":2,"4294967295":0,"a":{"0":0,"1":0,"z":0}}`, string(encoded))

	_, err = parseJSValue(`{"a":1} trailing`)
	require.Error(t, err)
}
