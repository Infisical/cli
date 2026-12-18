package snowflake

import (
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
	rowBytes := len(`["` + strings.Repeat("x", 100) + `"]`)

	result, err := readQueryResponse(context.Background(), fakeResponse(true, data, "", ""), rowLimit{rows: 1000, bytes: 1 << 20})
	require.NoError(t, err)
	require.Len(t, result.rows, 1000)
	require.True(t, result.rowsDropped)
	require.Equal(t, "C", result.columns[0].Name)
	require.EqualValues(t, 5000, *result.returned)

	result, err = readQueryResponse(context.Background(), fakeResponse(true, data, "", ""), rowLimit{rows: 1000, bytes: 10 * rowBytes})
	require.NoError(t, err)
	require.Len(t, result.rows, 10)
	require.True(t, result.rowsDropped)

	result, err = readQueryResponse(context.Background(), fakeResponse(true, data, "", ""), rowLimit{})
	require.NoError(t, err)
	require.Len(t, result.rows, 5000)
	require.False(t, result.rowsDropped)
}

func TestQueryResponseFailureCarriesItsCodeAndSQLState(t *testing.T) {
	body := fakeResponse(false, map[string]any{"sqlState": "42S02", "queryId": "q"}, "002003", "Object 'NOPE' does not exist")
	_, err := readQueryResponse(context.Background(), body, rowLimit{})
	require.Equal(t, &sfError{message: "Object 'NOPE' does not exist", code: "002003", sqlState: "42S02"}, err)
}

func TestQueryResponseThatCannotBeRead(t *testing.T) {
	for _, body := range []string{
		`{"data":{"rowset":5},"success":true}`,
		`{"data":{"rowtype":"C"},"success":true}`,
		`{"data":[],"success":true}`,
	} {
		_, err := readQueryResponse(context.Background(), strings.NewReader(body), rowLimit{})
		require.ErrorIs(t, err, errUnreadableQueryResponse, body)
	}

	_, err := readQueryResponse(context.Background(), strings.NewReader(`{"data":{"rowset":[["a"],`), rowLimit{})
	var lost *networkError
	require.ErrorAs(t, err, &lost)
}
