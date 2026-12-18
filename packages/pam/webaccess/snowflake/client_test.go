package snowflake

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func fakeResponse(success bool, data any, code, message string) io.Reader {
	w := httptest.NewRecorder()
	writeFake(w, success, data, code, message)
	return w.Body
}

func TestQueryResponseKeepsOnlyTheRowsItsLimitAllows(t *testing.T) {
	rowset := make([][]any, 5000)
	for i := range rowset {
		rowset[i] = []any{strings.Repeat("x", 100)}
	}
	data := rowsData(fakeResult{rowtype: []map[string]any{textColumn("C")}, rowset: rowset})
	rowBytes := len(`{"C":"` + strings.Repeat("x", 100) + `"}`)
	read := func(limit rowLimit) *statementResult {
		result, err := readQueryResponse(context.Background(), fakeResponse(true, data, "", ""), valueConverter{}, limit)
		require.NoError(t, err)
		return result
	}

	result := read(rowLimit{rows: 1000, bytes: 1 << 20})
	require.Len(t, result.rows, 1000)
	require.True(t, result.truncated)
	require.Equal(t, "C", result.columns[0].Name)
	require.EqualValues(t, 5000, *result.returned)

	result = read(rowLimit{rows: 1000, bytes: 10 * rowBytes})
	require.Len(t, result.rows, 10)
	require.True(t, result.truncated)

	result = read(rowLimit{rows: 5000})
	require.Len(t, result.rows, 5000)
	require.False(t, result.truncated)

	require.Len(t, read(rowLimit{}).rows, 5000)
}

// The gateway escapes &, < and > and keeps a variant's indentation, so a row can arrive several times larger than
// the browser is sent it, and binary arrives smaller
func TestQueryResponseSizesRowsAsTheBrowserIsSentThem(t *testing.T) {
	limit := rowLimit{rows: 1000, bytes: 1000}
	for _, c := range []struct {
		name   string
		column string
		cell   string
		kept   bool
	}{
		{"escaped text", "text", strings.Repeat("&", 500), true},
		{"indented variant", "variant", "[\n" + strings.Repeat("  1,\n", 400) + "  1\n]", true},
		{"binary", "binary", strings.Repeat("ff", 300), false},
	} {
		column := map[string]any{"name": "C", "type": c.column, "nullable": true}
		body := fakeResponse(true, rowsData(fakeResult{rowtype: []map[string]any{column}, rowset: [][]any{{c.cell}}}), "", "")
		if c.kept {
			require.Greater(t, body.(*bytes.Buffer).Len(), 2*limit.bytes, c.name)
		} else {
			require.Less(t, body.(*bytes.Buffer).Len(), limit.bytes, c.name)
		}

		result, err := readQueryResponse(context.Background(), body, valueConverter{}, limit)
		require.NoError(t, err, c.name)
		require.Equal(t, c.kept, len(result.rows) == 1, c.name)
		require.Equal(t, !c.kept, result.truncated, c.name)
	}
}

func TestQueryResponseFailureCarriesItsCodeAndSQLState(t *testing.T) {
	body := fakeResponse(false, map[string]any{"sqlState": "42S02", "queryId": "q"}, "002003", "Object 'NOPE' does not exist")
	_, err := readQueryResponse(context.Background(), body, valueConverter{}, rowLimit{})
	require.Equal(t, &sfError{message: "Object 'NOPE' does not exist", code: "002003", sqlState: "42S02"}, err)
}

func TestQueryResponseThatCannotBeRead(t *testing.T) {
	for _, body := range []string{
		`{"data":{"rowset":5},"success":true}`,
		`{"data":{"rowtype":"C"},"success":true}`,
		`{"data":[],"success":true}`,
		`{"data":{"rowtype":[{"name":"C","type":"text"}],"rowset":[5]},"success":true}`,
		// A row's size depends on its columns, so it can't be measured before they arrive
		`{"data":{"rowset":[["a"]],"rowtype":[{"name":"C","type":"text"}]},"success":true}`,
	} {
		_, err := readQueryResponse(context.Background(), strings.NewReader(body), valueConverter{}, rowLimit{})
		require.ErrorIs(t, err, errUnreadableQueryResponse, body)
	}

	_, err := readQueryResponse(context.Background(), strings.NewReader(`{"data":{"rowtype":[{"name":"C","type":"text"}],"rowset":[["a"],`), valueConverter{}, rowLimit{})
	var lost *networkError
	require.ErrorAs(t, err, &lost)
}
