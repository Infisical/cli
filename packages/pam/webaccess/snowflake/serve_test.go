package snowflake

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const step = 10 * time.Second

func defaultResults(sql string) fakeResult {
	switch {
	case sql == "SELECT 1":
		return fakeResult{rowtype: []map[string]any{{"name": "1", "type": "fixed", "scale": 0}}, rowset: [][]any{{"1"}}}
	case strings.HasPrefix(sql, "SELECT SCHEMA_NAME"):
		return fakeResult{rowtype: []map[string]any{textColumn("name")}, rowset: [][]any{{"ANALYTICS"}, {"PUBLIC"}}}
	case strings.HasPrefix(sql, "SELECT TABLE_NAME"):
		return fakeResult{rowtype: []map[string]any{textColumn("name"), textColumn("tableType")}, rowset: [][]any{{"ORDERS", "BASE TABLE"}, {"V_ORDERS", "VIEW"}}}
	case strings.Contains(sql, "INFORMATION_SCHEMA.COLUMNS"):
		return fakeResult{
			rowtype: []map[string]any{textColumn("name"), textColumn("type"), textColumn("isNullable"), textColumn("identityGeneration")},
			rowset:  [][]any{{"ID", "NUMBER", "NO", "BY DEFAULT"}, {"NOTE", "TEXT", "YES", nil}},
		}
	case strings.HasPrefix(sql, "SHOW PRIMARY KEYS"):
		return fakeResult{
			rowtype: []map[string]any{textColumn("column_name"), {"name": "key_sequence", "type": "fixed", "scale": 0}},
			rowset:  [][]any{{"ID", "1"}},
		}
	case strings.HasPrefix(sql, "SHOW IMPORTED KEYS"):
		return fakeResult{
			rowtype: []map[string]any{textColumn("fk_name"), textColumn("fk_column_name"), textColumn("pk_schema_name"), textColumn("pk_table_name"), textColumn("pk_column_name"), {"name": "key_sequence", "type": "fixed", "scale": 0}},
			rowset:  [][]any{{"FK_CUSTOMER", "CUSTOMER_ID", "PUBLIC", "CUSTOMERS", "ID", "1"}},
		}
	case strings.HasPrefix(sql, "SELECT * FROM MISSING"):
		return fakeResult{fail: &fakeFailure{code: "002003", message: "SQL compilation error:\nObject 'MISSING' does not exist or not authorized.", sqlState: "42S02"}}
	case strings.HasPrefix(sql, "INSERT"):
		return fakeResult{rowtype: []map[string]any{{"name": "number of rows inserted", "type": "fixed", "scale": 0}}, rowset: [][]any{{"3"}}}
	default:
		return fakeResult{rowtype: []map[string]any{{"name": "STATUS", "type": "text"}}, rowset: [][]any{{"Statement executed successfully."}}}
	}
}

func openTab(t *testing.T, h *webaccesstest.Harness) string {
	t.Helper()
	id := uuid.NewString()
	h.Send(map[string]any{"type": "open-connection", "id": id})
	opened := h.Expect("connection-opened", step)
	require.Equal(t, id, opened.String("id"))
	require.Nil(t, opened["nativeConnectionId"])
	return opened.String("connectionId")
}

func runQuery(t *testing.T, h *webaccesstest.Harness, connectionID, sql string) webaccesstest.Message {
	t.Helper()
	id := uuid.NewString()
	h.Send(map[string]any{"type": "query", "id": id, "connectionId": connectionID, "sql": sql})
	msg := h.Next(step)
	require.Equal(t, id, msg.String("id"))
	return msg
}

func TestSessionRunsQueriesAndMetadataLikeThePlatform(t *testing.T) {
	proxy := newFakeProxy(t, defaultResults)
	h := startFake(t, proxy)

	ready := h.Expect("ready", step)
	require.Equal(t, "Connected to warehouse-prod (SALES) as ANALYST\n\n", ready.String("data"))

	schemasID := uuid.NewString()
	h.Send(map[string]any{"type": "get-schemas", "id": schemasID})
	schemas := h.Expect("schemas", step)
	require.Equal(t, []any{map[string]any{"name": "ANALYTICS"}, map[string]any{"name": "PUBLIC"}}, schemas["data"])

	h.Send(map[string]any{"type": "get-tables", "id": uuid.NewString(), "schema": "PUBLIC"})
	tables := h.Expect("tables", step)
	require.Equal(t, []any{
		map[string]any{"name": "ORDERS", "tableType": "BASE TABLE"},
		map[string]any{"name": "V_ORDERS", "tableType": "VIEW"},
	}, tables["data"])

	tab := openTab(t, h)

	result := runQuery(t, h, tab, "INSERT INTO t VALUES (1), (2), (3)")
	require.Equal(t, "query-result", result.Type())
	require.Equal(t, []any{map[string]any{"number of rows inserted": "3"}}, result["rows"])
	require.Equal(t, []any{map[string]any{"name": "number of rows inserted"}}, result["fields"])
	require.EqualValues(t, 1, result["rowCount"])
	require.Equal(t, "INSERT", result["command"])
	require.Equal(t, false, result["isTruncated"])
	require.Equal(t, false, result["transactionOpen"])
	require.NotContains(t, result, "messages")

	h.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": tab, "schema": "PUBLIC", "table": "ORDERS"})
	detail := h.Expect("table-detail", step)
	require.Equal(t, map[string]any{
		"columns": []any{
			map[string]any{"name": "ID", "type": "NUMBER", "nullable": false, "identityGeneration": "BY DEFAULT"},
			map[string]any{"name": "NOTE", "type": "TEXT", "nullable": true, "identityGeneration": nil},
		},
		"primaryKeys": []any{"ID"},
		"foreignKeys": []any{map[string]any{
			"constraintName": "FK_CUSTOMER", "columns": []any{"CUSTOMER_ID"}, "targetSchema": "PUBLIC",
			"targetTable": "CUSTOMERS", "targetColumns": []any{"ID"},
		}},
	}, detail["data"])

	var columnsRequest, tablesRequest fakeRequest
	for _, r := range proxy.recorded() {
		if strings.Contains(r.sqlText, "INFORMATION_SCHEMA.COLUMNS") {
			columnsRequest = r
		}
		if strings.HasPrefix(r.sqlText, "SELECT TABLE_NAME") {
			tablesRequest = r
		}
	}
	require.JSONEq(t, `{"1":{"type":"TEXT","value":"PUBLIC"},"2":{"type":"TEXT","value":"ORDERS"}}`, string(columnsRequest.bindings))
	require.JSONEq(t, `{"1":{"type":"TEXT","value":"PUBLIC"}}`, string(tablesRequest.bindings))
	require.Contains(t, proxy.statements(), `SHOW PRIMARY KEYS IN TABLE "PUBLIC"."ORDERS"`)
	require.Contains(t, proxy.statements(), `SHOW IMPORTED KEYS IN TABLE "PUBLIC"."ORDERS"`)

	h.Send(map[string]any{"type": "control", "data": "quit"})
	end := h.Expect("session_end", step)
	require.Equal(t, "Goodbye", end.String("reason"))
}

// Every dial is a new proxy that logs in to Snowflake again, so a tab must keep to the one connection it opened
func TestATabUsesExactlyOneConnection(t *testing.T) {
	proxy := newFakeProxy(t, defaultResults)
	h := startFake(t, proxy)
	h.Expect("ready", step)
	require.Equal(t, 1, proxy.dialCount())

	tab := openTab(t, h)
	for i := 0; i < 10; i++ {
		require.Equal(t, "query-result", runQuery(t, h, tab, "SELECT 1; SELECT 2").Type())
	}
	h.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": tab, "schema": "PUBLIC", "table": "ORDERS"})
	h.Expect("table-detail", step)
	require.Equal(t, 2, proxy.dialCount())

	tabConn := 0
	for _, r := range proxy.recorded() {
		if strings.HasPrefix(r.sqlText, "SELECT 2") {
			if tabConn == 0 {
				tabConn = r.conn
			}
			require.Equal(t, tabConn, r.conn)
		}
	}

	h.Send(map[string]any{"type": "get-schemas", "id": uuid.NewString()})
	h.Expect("schemas", step)
	require.Equal(t, 3, proxy.dialCount())
}

func TestEmptyScriptReturnsAnEmptyResult(t *testing.T) {
	proxy := newFakeProxy(t, defaultResults)
	h := startFake(t, proxy)
	h.Expect("ready", step)
	tab := openTab(t, h)

	result := runQuery(t, h, tab, " ;  ; ")
	require.Equal(t, "query-result", result.Type())
	require.Equal(t, []any{}, result["rows"])
	require.Equal(t, []any{}, result["fields"])
	require.Nil(t, result["rowCount"])
	require.Equal(t, "", result["command"])
}

func TestAFailedStatementRollsBackAnOpenTransaction(t *testing.T) {
	proxy := newFakeProxy(t, defaultResults)
	h := startFake(t, proxy)
	h.Expect("ready", step)
	tab := openTab(t, h)

	require.Equal(t, true, runQuery(t, h, tab, "BEGIN")["transactionOpen"])
	require.Equal(t, true, runQuery(t, h, tab, "INSERT INTO t VALUES (1)")["transactionOpen"])

	failed := runQuery(t, h, tab, "SELECT * FROM MISSING")
	require.Equal(t, "error", failed.Type())
	require.Equal(t, "SQL compilation error:\nObject 'MISSING' does not exist or not authorized.", failed.String("error"))
	require.Equal(t, "42S02", failed.String("detail"))
	require.Equal(t, false, failed["transactionOpen"])
	statements := proxy.statements()
	require.Equal(t, "ROLLBACK", statements[len(statements)-1])

	outside := runQuery(t, h, tab, "SELECT * FROM MISSING")
	require.Equal(t, false, outside["transactionOpen"])
	require.Equal(t, "SELECT * FROM MISSING", proxy.statements()[len(proxy.statements())-1])
}

func TestTransactionStateFollowsTheStatementsRun(t *testing.T) {
	proxy := newFakeProxy(t, defaultResults)
	h := startFake(t, proxy)
	h.Expect("ready", step)
	tab := openTab(t, h)

	require.Equal(t, true, runQuery(t, h, tab, "begin transaction")["transactionOpen"])
	require.Equal(t, false, runQuery(t, h, tab, "CREATE TABLE t (id INT)")["transactionOpen"])
	require.Equal(t, true, runQuery(t, h, tab, "START TRANSACTION; SELECT 1")["transactionOpen"])
	require.Equal(t, false, runQuery(t, h, tab, "COMMIT")["transactionOpen"])
}

// PUT and GET let the platform's driver read and write its own filesystem. They are refused before they are sent,
// and nothing on the gateway host is read or written.
func TestFileTransfersAreRefusedAndNeverTouchTheFilesystem(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret.txt")
	require.NoError(t, os.WriteFile(secret, []byte("do not upload"), 0o600))
	target := filepath.Join(dir, "downloaded")

	proxy := newFakeProxy(t, defaultResults)
	h := startFake(t, proxy)
	h.Expect("ready", step)
	tab := openTab(t, h)

	for _, sql := range []string{
		"PUT file://" + secret + " @~/staged",
		"get @~/staged file://" + target,
		"-- hidden\n/* behind comments */ PUT file://" + secret + " @~",
		"SELECT 1; GET @~/x file://" + target,
	} {
		refused := runQuery(t, h, tab, sql)
		require.Equal(t, "error", refused.Type(), sql)
		require.Equal(t, "PUT and GET file transfers are not supported in web access", refused.String("error"))
		require.NotContains(t, refused, "detail")
	}

	for _, statement := range proxy.statements() {
		require.False(t, isFileTransferStatement(statement), "a file transfer reached the proxy: %q", statement)
	}
	_, err := os.Stat(target)
	require.True(t, os.IsNotExist(err))
	contents, err := os.ReadFile(secret)
	require.NoError(t, err)
	require.Equal(t, "do not upload", string(contents))

	require.Equal(t, true, runQuery(t, h, tab, "BEGIN")["transactionOpen"])
	refused := runQuery(t, h, tab, "PUT file://"+secret+" @~")
	require.Equal(t, false, refused["transactionOpen"])
	statements := proxy.statements()
	require.Equal(t, "ROLLBACK", statements[len(statements)-1])
}

// The client reaches nothing but the gateway's proxy, whatever the host's proxy settings say
func TestTheClientIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	proxy := newFakeProxy(t, defaultResults)
	h := startFake(t, proxy)
	h.Expect("ready", step)
	tab := openTab(t, h)
	require.Equal(t, "query-result", runQuery(t, h, tab, "SELECT 1").Type())
}

func TestCancelAbortsTheRunningStatementOverASecondConnection(t *testing.T) {
	proxy := newFakeProxy(t, defaultResults)
	h := startFake(t, proxy)
	h.Expect("ready", step)
	tab := openTab(t, h)

	queryID := uuid.NewString()
	h.Send(map[string]any{"type": "query", "id": queryID, "connectionId": tab, "sql": "CALL SYSTEM$WAIT(60)"})
	require.Eventually(t, func() bool {
		for _, r := range proxy.recorded() {
			if strings.HasPrefix(r.sqlText, "CALL SYSTEM$WAIT") {
				return true
			}
		}
		return false
	}, step, 10*time.Millisecond)

	h.Send(map[string]any{"type": "cancel", "connectionId": tab})
	cancelled := h.Expect("error", step)
	require.Equal(t, queryID, cancelled.String("id"))
	require.Equal(t, "SQL execution canceled", cancelled.String("error"))
	require.Equal(t, "57014", cancelled.String("detail"))

	var query, abort fakeRequest
	for _, r := range proxy.recorded() {
		if strings.HasPrefix(r.sqlText, "CALL SYSTEM$WAIT") {
			query = r
		}
		if r.path == "/queries/v1/abort-request" {
			abort = r
		}
	}
	require.NotEmpty(t, query.requestID)
	require.Equal(t, query.requestID, abort.abortID)
	require.NotEqual(t, query.conn, abort.conn)
	require.Equal(t, `Snowflake Token="`+fakeToken+`"`, abort.auth)
	for _, r := range proxy.recorded() {
		if r.conn == abort.conn {
			require.Equal(t, "/queries/v1/abort-request", r.path, "the abort connection carried another request")
		}
	}

	require.Equal(t, "query-result", runQuery(t, h, tab, "SELECT 1").Type())

	before := proxy.dialCount()
	h.Send(map[string]any{"type": "cancel", "connectionId": tab})
	h.NoMessage(200 * time.Millisecond)
	require.Equal(t, before, proxy.dialCount(), "a cancel with nothing running dialed the proxy")
}

func TestATerminatedProxyClosesTheTab(t *testing.T) {
	proxy := newFakeProxy(t, defaultResults)
	h := startFake(t, proxy)
	h.Expect("ready", step)
	tab := openTab(t, h)

	proxy.killConnections()
	closed := h.Expect("connection-closed", step)
	require.Equal(t, tab, closed.String("connectionId"))
	require.Equal(t, "Session ended", closed.String("reason"))

	gone := runQuery(t, h, tab, "SELECT 1")
	require.Equal(t, "Connection not found", gone.String("error"))
}

func TestATerminatedProxyDuringAStatementClosesTheTab(t *testing.T) {
	proxy := newFakeProxy(t, defaultResults)
	h := startFake(t, proxy)
	h.Expect("ready", step)
	tab := openTab(t, h)

	h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": tab, "sql": "CALL SYSTEM$WAIT(60)"})
	require.Eventually(t, func() bool {
		for _, r := range proxy.recorded() {
			if strings.HasPrefix(r.sqlText, "CALL SYSTEM$WAIT") {
				return true
			}
		}
		return false
	}, step, 10*time.Millisecond)

	proxy.killConnections()
	closed := h.Expect("connection-closed", step)
	require.Equal(t, "Session ended", closed.String("reason"))
	h.NoMessage(300 * time.Millisecond)
}

func TestOpenFailsWhenTheProxyCannotStart(t *testing.T) {
	proxy := newFakeProxy(t, defaultResults)
	h := startFake(t, proxy)
	h.Expect("ready", step)

	proxy.mu.Lock()
	proxy.refuse = true
	proxy.mu.Unlock()

	id := uuid.NewString()
	h.Send(map[string]any{"type": "open-connection", "id": id})
	failed := h.Expect("connection-open-failed", step)
	require.Equal(t, id, failed.String("id"))
	require.Equal(t, "Unable to reach Snowflake through the gateway: Network error. Could not reach Snowflake.", failed.String("error"))

	h.Send(map[string]any{"type": "get-schemas", "id": uuid.NewString()})
	metadata := h.Expect("error", step)
	require.Equal(t, "Unable to reach Snowflake through the gateway: Network error. Could not reach Snowflake.", metadata.String("error"))
}

func TestSetupFailsWhenSnowflakeIsUnreachable(t *testing.T) {
	proxy := newFakeProxy(t, defaultResults)
	proxy.refuse = true
	h := startFake(t, proxy)

	output := h.Expect("output", step)
	require.Equal(t, "Failed to connect: Unable to reach Snowflake through the gateway: Network error. Could not reach Snowflake.\n", output.String("data"))
	require.Error(t, h.WaitClosed(step))
}

func TestMetadataErrorsCarryTheSQLState(t *testing.T) {
	proxy := newFakeProxy(t, func(sql string) fakeResult {
		if strings.HasPrefix(sql, "SELECT TABLE_NAME") {
			return fakeResult{fail: &fakeFailure{code: "002003", message: "Schema 'NOPE' does not exist", sqlState: "02000"}}
		}
		return defaultResults(sql)
	})
	h := startFake(t, proxy)
	h.Expect("ready", step)

	h.Send(map[string]any{"type": "get-tables", "id": uuid.NewString(), "schema": "NOPE"})
	failed := h.Expect("error", step)
	require.Equal(t, "Schema 'NOPE' does not exist", failed.String("error"))
	require.Equal(t, "02000", failed.String("detail"))
	require.NotContains(t, failed, "connectionId")
}

func TestQueryResultTruncatesAtMaxRows(t *testing.T) {
	rowset := make([][]any, 1500)
	for i := range rowset {
		rowset[i] = []any{"x"}
	}
	proxy := newFakeProxy(t, func(sql string) fakeResult {
		if sql == "SELECT * FROM BIG" {
			return fakeResult{rowtype: []map[string]any{textColumn("C")}, rowset: rowset}
		}
		return defaultResults(sql)
	})
	h := startFake(t, proxy)
	h.Expect("ready", step)
	tab := openTab(t, h)

	result := runQuery(t, h, tab, "SELECT * FROM BIG")
	require.Len(t, result["rows"], 1000)
	require.Equal(t, true, result["isTruncated"])
	require.EqualValues(t, 1500, result["rowCount"])
}

func TestTableDetailForAnUnknownTable(t *testing.T) {
	proxy := newFakeProxy(t, func(sql string) fakeResult {
		if strings.Contains(sql, "INFORMATION_SCHEMA.COLUMNS") {
			return fakeResult{rowtype: []map[string]any{textColumn("name")}}
		}
		return defaultResults(sql)
	})
	h := startFake(t, proxy)
	h.Expect("ready", step)
	tab := openTab(t, h)
	require.Equal(t, true, runQuery(t, h, tab, "BEGIN")["transactionOpen"])

	id := uuid.NewString()
	h.Send(map[string]any{"type": "get-table-detail", "id": id, "connectionId": tab, "schema": "PUBLIC", "table": "NOPE"})
	failed := h.Expect("error", step)
	require.Equal(t, id, failed.String("id"))
	require.Equal(t, "Table not found or no metadata available", failed.String("error"))
	require.Equal(t, true, failed["transactionOpen"])
	for _, statement := range proxy.statements() {
		require.False(t, strings.HasPrefix(statement, "SHOW"), statement)
	}
}

var pageQuery = regexp.MustCompile(`(?s)^SELECT \* FROM \((.*)\) ORDER BY (.+) LIMIT (\d+) OFFSET (\d+)$`)

// cappedResults answers the way the gateway's proxy does under Max Rows Returned: every result stops at maxRows,
// and a page of a metadata query is served from the rows of the query it wraps.
func cappedResults(maxRows int, results func(sql string) fakeResult) func(sql string) fakeResult {
	return func(sql string) fakeResult {
		offset := 0
		if match := pageQuery.FindStringSubmatch(sql); match != nil {
			sql = match[1]
			offset, _ = strconv.Atoi(match[4])
		}
		result := results(sql)
		rows := result.rowset
		if offset < len(rows) {
			rows = rows[offset:]
		} else {
			rows = nil
		}
		if len(rows) > maxRows {
			rows = rows[:maxRows]
		}
		result.rowset = rows
		return result
	}
}

func TestUnderMaxRowsReturnedTheExplorerStillListsEverySchemaTableAndColumn(t *testing.T) {
	proxy := newFakeProxy(t, cappedResults(2, func(sql string) fakeResult {
		switch {
		case strings.HasPrefix(sql, "SELECT SCHEMA_NAME"):
			return fakeResult{rowtype: []map[string]any{textColumn("name")}, rowset: [][]any{{"A"}, {"B"}, {"C"}, {"D"}, {"E"}}}
		case strings.HasPrefix(sql, "SELECT TABLE_NAME"):
			return fakeResult{rowtype: []map[string]any{textColumn("name"), textColumn("tableType")}, rowset: [][]any{{"T1", "BASE TABLE"}, {"T2", "BASE TABLE"}, {"T3", "VIEW"}}}
		case strings.Contains(sql, "INFORMATION_SCHEMA.COLUMNS"):
			return fakeResult{
				rowtype: []map[string]any{textColumn("name"), textColumn("type"), textColumn("isNullable"), textColumn("identityGeneration"), {"name": "position", "type": "fixed", "scale": 0}},
				rowset:  [][]any{{"C1", "NUMBER", "NO", nil, "1"}, {"C2", "TEXT", "YES", nil, "2"}, {"C3", "TEXT", "YES", nil, "3"}, {"C4", "TEXT", "YES", nil, "4"}},
			}
		}
		return defaultResults(sql)
	}))
	h := startFakeCapped(t, proxy, 2)
	h.Expect("ready", step)

	h.Send(map[string]any{"type": "get-schemas", "id": uuid.NewString()})
	require.Equal(t, []any{
		map[string]any{"name": "A"}, map[string]any{"name": "B"}, map[string]any{"name": "C"},
		map[string]any{"name": "D"}, map[string]any{"name": "E"},
	}, h.Expect("schemas", step)["data"])

	h.Send(map[string]any{"type": "get-tables", "id": uuid.NewString(), "schema": "PUBLIC"})
	require.Equal(t, []any{
		map[string]any{"name": "T1", "tableType": "BASE TABLE"},
		map[string]any{"name": "T2", "tableType": "BASE TABLE"},
		map[string]any{"name": "T3", "tableType": "VIEW"},
	}, h.Expect("tables", step)["data"])

	tab := openTab(t, h)
	h.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": tab, "schema": "PUBLIC", "table": "WIDE"})
	detail := h.Expect("table-detail", step)["data"].(map[string]any)
	var columns []any
	for _, column := range detail["columns"].([]any) {
		columns = append(columns, column.(map[string]any)["name"])
	}
	require.Equal(t, []any{"C1", "C2", "C3", "C4"}, columns)
	require.Contains(t, proxy.statements(), `SELECT * FROM (`+columnsQuery+`) ORDER BY "position" LIMIT 2 OFFSET 2`)
}

func TestThePlatformsAIReadsEveryTableAndItsColumnsUnderMaxRowsReturned(t *testing.T) {
	proxy := newFakeProxy(t, cappedResults(2, func(sql string) fakeResult {
		switch {
		case strings.Contains(sql, `AS "rank"`):
			return fakeResult{
				rowtype: []map[string]any{textColumn("schemaName"), textColumn("tableName"), {"name": "rank", "type": "fixed", "scale": 0}},
				rowset:  [][]any{{"SALES", "ORDERS", "0"}, {"SALES", "USERS", "0"}, {"AUDIT", `it"s`, "1"}},
			}
		case strings.Contains(sql, "PARSE_JSON(?)"):
			return fakeResult{
				rowtype: []map[string]any{textColumn("schemaName"), textColumn("tableName"), textColumn("name"), textColumn("type"), {"name": "position", "type": "fixed", "scale": 0}},
				rowset:  [][]any{{"AUDIT", `it"s`, "AT", "TIMESTAMP_NTZ", "1"}, {"SALES", "ORDERS", "ID", "NUMBER", "1"}, {"SALES", "ORDERS", "NOTE", "TEXT", "2"}},
			}
		}
		return defaultResults(sql)
	}))
	h := startFakeCapped(t, proxy, 2)
	h.Expect("ready", step)

	h.Send(map[string]any{"type": "get-table-list", "id": uuid.NewString(), "schema": "SALES", "limit": 10_000})
	require.Equal(t, []any{
		map[string]any{"schemaName": "SALES", "tableName": "ORDERS"},
		map[string]any{"schemaName": "SALES", "tableName": "USERS"},
		map[string]any{"schemaName": "AUDIT", "tableName": `it"s`},
	}, h.Expect("table-list", step)["data"])

	h.Send(map[string]any{"type": "get-columns-for-tables", "id": uuid.NewString(), "limit": 5_000, "tables": []any{
		map[string]any{"schemaName": "SALES", "tableName": "ORDERS"},
		map[string]any{"schemaName": "AUDIT", "tableName": `it"s`},
	}})
	require.Equal(t, []any{
		map[string]any{"schemaName": "AUDIT", "tableName": `it"s`, "name": "AT", "type": "TIMESTAMP_NTZ"},
		map[string]any{"schemaName": "SALES", "tableName": "ORDERS", "name": "ID", "type": "NUMBER"},
		map[string]any{"schemaName": "SALES", "tableName": "ORDERS", "name": "NOTE", "type": "TEXT"},
	}, h.Expect("columns-for-tables", step)["data"])

	bindings := map[string]string{}
	for _, request := range proxy.recorded() {
		if request.sqlText != "" {
			bindings[request.sqlText] = string(request.bindings)
		}
	}
	tableList := tableListQuery(10_000)
	require.JSONEq(t, `{"1":{"type":"TEXT","value":"SALES"}}`, bindings[tableList])
	require.JSONEq(t, `{"1":{"type":"TEXT","value":"SALES"}}`, bindings[`SELECT * FROM (`+tableList+`) ORDER BY "rank", "schemaName", "tableName" LIMIT 2 OFFSET 2`])
	columns := columnsForTablesQuery(5_000)
	require.JSONEq(t, `{"1":{"type":"TEXT","value":"[[\"SALES\",\"ORDERS\"],[\"AUDIT\",\"it\\\"s\"]]"}}`, bindings[columns])
	require.Contains(t, bindings, `SELECT * FROM (`+columns+`) ORDER BY "schemaName", "tableName", "position" LIMIT 2 OFFSET 2`)
}

func TestATableWhoseKeyMaxRowsReturnedMayHaveCutIsReadOnly(t *testing.T) {
	proxy := newFakeProxy(t, cappedResults(2, func(sql string) fakeResult {
		if strings.HasPrefix(sql, "SHOW PRIMARY KEYS") {
			return fakeResult{
				rowtype: []map[string]any{textColumn("column_name"), {"name": "key_sequence", "type": "fixed", "scale": 0}},
				rowset:  [][]any{{"A", "1"}, {"B", "2"}, {"C", "3"}},
			}
		}
		return defaultResults(sql)
	}))
	h := startFakeCapped(t, proxy, 2)
	h.Expect("ready", step)
	tab := openTab(t, h)

	h.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": tab, "schema": "PUBLIC", "table": "ORDERS"})
	require.Equal(t, []any{}, h.Expect("table-detail", step)["data"].(map[string]any)["primaryKeys"])
}

func TestAResultAsLongAsMaxRowsReturnedSaysSo(t *testing.T) {
	proxy := newFakeProxy(t, cappedResults(2, func(sql string) fakeResult {
		switch sql {
		case "SELECT * FROM BIG":
			return fakeResult{rowtype: []map[string]any{textColumn("C")}, rowset: [][]any{{"1"}, {"2"}, {"3"}}}
		case "SELECT * FROM SMALL":
			return fakeResult{rowtype: []map[string]any{textColumn("C")}, rowset: [][]any{{"1"}}}
		}
		return defaultResults(sql)
	}))
	h := startFakeCapped(t, proxy, 2)
	h.Expect("ready", step)
	tab := openTab(t, h)

	big := runQuery(t, h, tab, "SELECT * FROM BIG")
	require.Len(t, big["rows"], 2)
	require.Equal(t, []any{"Infisical: returned 2 rows, the most this account gets from a query (Max Rows Returned)"}, big["messages"])
	require.NotContains(t, runQuery(t, h, tab, "SELECT * FROM SMALL"), "messages")
}

func TestRowCapMessagesNamesTheCap(t *testing.T) {
	require.Nil(t, rowCapMessages(5, 0))
	require.Nil(t, rowCapMessages(1, 2))
	require.Equal(t, []string{"Infisical: returned 1 row, the most this account gets from a query (Max Rows Returned)"}, rowCapMessages(1, 1))
}
