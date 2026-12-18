package snowflake

// Web access sessions driven through the real Snowflake proxy against a fake Snowflake. They live here rather than
// in the e2e module because the proxy's upstream address is fixed to snowflakecomputing.com, so pointing it at a
// fake needs the package's unexported upstream fields; no production code changes for them.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	sfwebaccess "github.com/Infisical/infisical-merge/packages/pam/webaccess/snowflake"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker/workertest"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const webAccessStep = 60 * time.Second

type upstreamCall struct {
	path      string
	requestID string
	sqlText   string
	bindings  json.RawMessage
	abortID   string
}

// fakeSnowflake answers the parts of Snowflake's REST API the proxy's upstream client uses.
type fakeSnowflake struct {
	t      *testing.T
	server *httptest.Server

	logins  atomic.Int32
	logouts atomic.Int32

	mu      sync.Mutex
	calls   []upstreamCall
	aborted map[string]chan struct{}
	waiting map[string]string
	polls   map[string]int
}

func newFakeSnowflake(t *testing.T) *fakeSnowflake {
	f := &fakeSnowflake{t: t, aborted: map[string]chan struct{}{}, waiting: map[string]string{}, polls: map[string]int{}}
	f.server = httptest.NewTLSServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeSnowflake) record(call upstreamCall) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeSnowflake) statements() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, call := range f.calls {
		if call.path == "/queries/v1/query-request" {
			out = append(out, call.sqlText)
		}
	}
	return out
}

func (f *fakeSnowflake) call(match func(upstreamCall) bool) (upstreamCall, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, call := range f.calls {
		if match(call) {
			return call, true
		}
	}
	return upstreamCall{}, false
}

func reply(w http.ResponseWriter, body map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func success(data any) map[string]any {
	return map[string]any{"success": true, "data": data, "code": nil, "message": nil}
}

func failure(code, message, sqlState string) map[string]any {
	return map[string]any{"success": false, "data": map[string]any{"sqlState": sqlState, "queryId": uuid.NewString()}, "code": code, "message": message}
}

func resultData(rowtype []map[string]any, rowset [][]any, extra map[string]any) map[string]any {
	if rowset == nil {
		rowset = [][]any{}
	}
	data := map[string]any{"rowtype": rowtype, "rowset": rowset, "total": len(rowset), "queryId": uuid.NewString(), "queryResultFormat": "json"}
	for k, v := range extra {
		data[k] = v
	}
	return data
}

func col(name, kind string, scale ...int) map[string]any {
	c := map[string]any{"name": name, "type": kind, "nullable": true, "length": nil, "precision": nil, "scale": nil}
	if len(scale) > 0 {
		c["scale"] = scale[0]
	}
	return c
}

var typesRowtype = []map[string]any{
	col("N", "fixed", 0), col("DEC", "fixed", 2), col("F", "real"), col("S", "text"), col("B", "boolean"),
	col("D", "date"), col("TM", "time", 9), col("NTZ", "timestamp_ntz", 9), col("LTZ", "timestamp_ltz", 9),
	col("TZ", "timestamp_tz", 9), col("V", "variant"), col("O", "object"), col("A", "array"), col("BIN", "binary"),
}

var typesRowset = [][]any{
	{"12345678901234567890123", "-1.50", "1.5", "héllo <&>", "1", "19723", "45296.123456789", "1705314600.123456789",
		"1705314600.5", "1705314600.123456789 1740", "{\"b\":12345678901234567890,\"a\":[1,2.50]}", "{\"k\":\"v\"}", "[1,\"x\",null]", "48656C6C6F"},
	{nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil},
}

const typesWant = `{"N":"12345678901234567890123","DEC":"-1.50","F":"1.5","S":"héllo <&>","B":"TRUE","D":"2024-01-01",` +
	`"TM":"1970-01-01T12:34:56Z","NTZ":"2024-01-15T10:30:00Z","LTZ":"2024-01-15T02:30:00-08:00","TZ":"2024-01-15T15:30:00+05:00",` +
	`"V":{"b":12345678901234567000,"a":[1,2.5]},"O":{"k":"v"},"A":[1,"x",null],"BIN":{"type":"Buffer","data":[72,101,108,108,111]}}`

const typesNullWant = `{"N":"NULL","DEC":"NULL","F":"NULL","S":null,"B":"NULL","D":null,"TM":"NULL","NTZ":null,"LTZ":null,` +
	`"TZ":null,"V":null,"O":null,"A":null,"BIN":null}`

func (f *fakeSnowflake) handle(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SQLText   string          `json:"sqlText"`
		Bindings  json.RawMessage `json:"bindings"`
		RequestID string          `json:"requestId"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.record(upstreamCall{path: r.URL.Path, requestID: r.URL.Query().Get("requestId"), sqlText: body.SQLText, bindings: body.Bindings, abortID: body.RequestID})

	switch {
	case r.URL.Path == "/session/v1/login-request":
		f.logins.Add(1)
		reply(w, success(map[string]any{
			"token": "upstream-token", "masterToken": "upstream-master",
			"parameters":  []map[string]any{{"name": "TIMEZONE", "value": "America/Los_Angeles"}, {"name": "AUTOCOMMIT", "value": true}},
			"sessionInfo": map[string]any{"databaseName": "SALES", "schemaName": "PUBLIC", "warehouseName": "WH", "roleName": "ANALYST"},
		}))
		return
	case r.URL.Path == "/session" && r.URL.Query().Get("delete") == "true":
		f.logouts.Add(1)
		reply(w, success(map[string]any{}))
		return
	case strings.HasPrefix(r.URL.Path, "/chunks/"):
		var index int
		fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/chunks/"), "%d", &index)
		var rows []string
		for i := 0; i < 500; i++ {
			rows = append(rows, fmt.Sprintf(`["%d"]`, 100+index*500+i))
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, strings.Join(rows, ",\n"))
		return
	case r.URL.Path == "/queries/v1/abort-request":
		f.mu.Lock()
		if ch, ok := f.aborted[body.RequestID]; ok {
			close(ch)
			delete(f.aborted, body.RequestID)
		}
		f.mu.Unlock()
		reply(w, success(map[string]any{}))
		return
	case strings.HasPrefix(r.URL.Path, "/queries/") && strings.HasSuffix(r.URL.Path, "/result"):
		f.pollResult(w, r)
		return
	}

	if r.Header.Get("Authorization") != `Snowflake Token="upstream-token"` {
		reply(w, failure("390114", "Authentication token has expired", ""))
		return
	}
	reply(w, f.answer(body.SQLText, r.URL.Query().Get("requestId")))
}

// A slow statement comes back in progress, and every poll waits until Snowflake is told to abort it.
func (f *fakeSnowflake) pollResult(w http.ResponseWriter, r *http.Request) {
	queryID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/queries/"), "/result")
	f.mu.Lock()
	requestID := f.waiting[queryID]
	ch := f.aborted[requestID]
	f.polls[queryID]++
	polls := f.polls[queryID]
	f.mu.Unlock()

	if requestID == "" {
		if polls < 3 {
			reply(w, map[string]any{"success": false, "code": "333334", "message": "in progress", "data": map[string]any{"getResultUrl": r.URL.Path, "queryId": queryID}})
			return
		}
		reply(w, success(resultData([]map[string]any{col("POLLED", "text")}, [][]any{{"done"}}, nil)))
		return
	}
	if ch == nil {
		reply(w, failure("000604", "SQL execution canceled", "57014"))
		return
	}
	select {
	case <-ch:
		reply(w, failure("000604", "SQL execution canceled", "57014"))
	case <-r.Context().Done():
	case <-time.After(500 * time.Millisecond):
		reply(w, map[string]any{"success": false, "code": "333334", "message": "in progress", "data": map[string]any{"getResultUrl": r.URL.Path, "queryId": queryID}})
	}
}

func (f *fakeSnowflake) answer(sql, requestID string) map[string]any {
	statement := strings.TrimSpace(sql)
	upper := strings.ToUpper(statement)
	switch {
	case upper == "SELECT 1":
		return success(resultData([]map[string]any{col("1", "fixed", 0)}, [][]any{{"1"}}, nil))
	case upper == "SELECT * FROM TYPES":
		return success(resultData(typesRowtype, typesRowset, nil))
	case upper == "SELECT * FROM BIG":
		rowset := make([][]any, 100)
		for i := range rowset {
			rowset[i] = []any{fmt.Sprint(i)}
		}
		chunks := []map[string]any{}
		for i := 0; i < 4; i++ {
			chunks = append(chunks, map[string]any{"url": fmt.Sprintf("%s/chunks/%d", f.server.URL, i), "rowCount": 500})
		}
		data := resultData([]map[string]any{col("ID", "fixed", 0)}, rowset, map[string]any{"chunks": chunks, "chunkHeaders": map[string]string{"x-test": "1"}})
		data["total"] = 2100
		return success(data)
	case upper == "SELECT * FROM WIDE":
		wide := strings.Repeat("w", 1<<20)
		rowset := make([][]any, 20)
		for i := range rowset {
			rowset[i] = []any{wide}
		}
		return success(resultData([]map[string]any{col("BLOB", "text")}, rowset, nil))
	case upper == "SELECT * FROM POLLED":
		return map[string]any{"success": false, "code": "333334", "message": "in progress", "data": map[string]any{"getResultUrl": "/queries/polled-1/result", "queryId": "polled-1"}}
	case strings.HasPrefix(upper, "CALL SYSTEM$WAIT"):
		queryID := uuid.NewString()
		f.mu.Lock()
		f.aborted[requestID] = make(chan struct{})
		f.waiting[queryID] = requestID
		f.mu.Unlock()
		return map[string]any{"success": false, "code": "333334", "message": "in progress", "data": map[string]any{"getResultUrl": "/queries/" + queryID + "/result", "queryId": queryID}}
	case strings.HasPrefix(upper, "SELECT * FROM MISSING"):
		return failure("002003", "SQL compilation error:\nObject 'MISSING' does not exist or not authorized.", "42S02")
	case strings.HasPrefix(upper, "SELECT SCHEMA_NAME"):
		return success(resultData([]map[string]any{col("name", "text")}, [][]any{{"ANALYTICS"}, {"PUBLIC"}}, nil))
	case strings.HasPrefix(upper, "SELECT TABLE_NAME"):
		return success(resultData([]map[string]any{col("name", "text"), col("tableType", "text")}, [][]any{{"ORDERS", "BASE TABLE"}}, nil))
	case strings.Contains(upper, "INFORMATION_SCHEMA.COLUMNS"):
		return success(resultData([]map[string]any{col("name", "text"), col("type", "text"), col("isNullable", "text"), col("identityGeneration", "text")},
			[][]any{{"ID", "NUMBER", "NO", "ALWAYS"}, {"CUSTOMER_ID", "NUMBER", "YES", nil}}, nil))
	case strings.HasPrefix(upper, "SHOW PRIMARY KEYS"):
		return success(resultData([]map[string]any{col("column_name", "text"), col("key_sequence", "fixed", 0)}, [][]any{{"ID", "1"}}, nil))
	case strings.HasPrefix(upper, "SHOW IMPORTED KEYS"):
		return success(resultData(
			[]map[string]any{col("fk_name", "text"), col("fk_column_name", "text"), col("pk_schema_name", "text"), col("pk_table_name", "text"), col("pk_column_name", "text"), col("key_sequence", "fixed", 0)},
			[][]any{{"FK_CUSTOMER", "CUSTOMER_ID", "PUBLIC", "CUSTOMERS", "ID", "1"}}, nil))
	case strings.HasPrefix(upper, "INSERT"):
		return success(resultData([]map[string]any{col("number of rows inserted", "fixed", 0)}, [][]any{{"2"}}, nil))
	default:
		return success(resultData([]map[string]any{col("status", "text")}, [][]any{{"Statement executed successfully."}}, nil))
	}
}

type webAccessEnv struct {
	upstream *fakeSnowflake
	recorder *webaccesstest.RecordingLogger
	harness  *webaccesstest.Harness
	kill     context.CancelFunc
}

// startWebAccess serves each dial the way HandlePAMProxy's Snowflake case does, with the proxy's upstream pointed
// at the fake.
func startWebAccess(t *testing.T, blocked ...string) *webAccessEnv {
	t.Helper()
	upstream := newFakeSnowflake(t)
	recorder := &webaccesstest.RecordingLogger{}
	sessionID := uuid.NewString()
	patterns := make([]*regexp.Regexp, 0, len(blocked))
	for _, pattern := range blocked {
		patterns = append(patterns, regexp.MustCompile(pattern))
	}
	config := SnowflakeProxyConfig{
		Account: "acme-test", Username: "ANALYST", AuthMethod: AuthMethodPassword, Password: "upstream-secret",
		Database: "SALES", SessionID: sessionID, SessionExpiry: time.Now().Add(time.Hour),
		SessionLogger: recorder, BlockedCommands: patterns,
	}
	killCtx, kill := context.WithCancel(context.Background())
	t.Cleanup(kill)

	serve := func(ctx context.Context, conn net.Conn) error {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			select {
			case <-killCtx.Done():
				cancel()
			case <-ctx.Done():
			}
		}()

		proxy := NewSnowflakeProxy(config)
		client := newUpstream(config)
		client.baseURL = upstream.server.URL
		client.client = &http.Client{Transport: upstream.server.Client().Transport, Timeout: statementTimeout}
		loginCtx, loginCancel := context.WithTimeout(ctx, loginTimeout)
		defer loginCancel()
		if err := client.login(loginCtx); err != nil {
			conn.Close()
			return err
		}
		token, err := sessionToken(config)
		if err != nil {
			return err
		}
		proxy.upstream, proxy.token, proxy.sessionCtx, proxy.parameters = client, token, client.sessionCtx, client.parameters
		defer proxy.Close()
		return proxy.HandleConnection(ctx, conn)
	}

	h := workertest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeSnowflake,
		Init:         webaccess.Init{ResourceName: "snowflake-prod", AccountType: session.ResourceTypeSnowflake},
		Credentials:  &session.PAMCredentials{Username: "ANALYST", Database: "SALES", Account: "acme-test"},
		Dial:         webaccesstest.DialVia(serve),
		Handler:      sfwebaccess.Serve,
	})
	return &webAccessEnv{upstream: upstream, recorder: recorder, harness: h, kill: kill}
}

func (e *webAccessEnv) openTab(t *testing.T) string {
	t.Helper()
	id := uuid.NewString()
	e.harness.Send(map[string]any{"type": "open-connection", "id": id})
	opened := e.harness.Expect("connection-opened", webAccessStep)
	require.Equal(t, id, opened.String("id"))
	require.Nil(t, opened["nativeConnectionId"])
	return opened.String("connectionId")
}

func (e *webAccessEnv) query(t *testing.T, tab, sql string) webaccesstest.Message {
	t.Helper()
	id := uuid.NewString()
	e.harness.Send(map[string]any{"type": "query", "id": id, "connectionId": tab, "sql": sql})
	msg := e.harness.Next(webAccessStep)
	require.Equal(t, id, msg.String("id"), "unexpected message %v", msg)
	return msg
}

// The harness decodes messages into maps, so key order is checked by the dialect's own tests rather than here
func rowJSON(t *testing.T, row any) string {
	t.Helper()
	encoded, err := json.Marshal(row)
	require.NoError(t, err)
	return string(encoded)
}

func TestSnowflakeWebAccessFullSession(t *testing.T) {
	if _, err := time.LoadLocation("America/Los_Angeles"); err != nil {
		t.Skip("no time zone database on this host")
	}
	env := startWebAccess(t)
	h := env.harness

	ready := h.Expect("ready", webAccessStep)
	require.Equal(t, "Connected to snowflake-prod (SALES) as ANALYST\n\n", ready.String("data"))

	h.Send(map[string]any{"type": "get-schemas", "id": uuid.NewString()})
	require.JSONEq(t, `[{"name":"ANALYTICS"},{"name":"PUBLIC"}]`, rowJSON(t, h.Expect("schemas", webAccessStep)["data"]))
	h.Send(map[string]any{"type": "get-tables", "id": uuid.NewString(), "schema": "PUBLIC"})
	require.JSONEq(t, `[{"name":"ORDERS","tableType":"BASE TABLE"}]`, rowJSON(t, h.Expect("tables", webAccessStep)["data"]))
	tablesCall, ok := env.upstream.call(func(c upstreamCall) bool { return strings.HasPrefix(c.sqlText, "SELECT TABLE_NAME") })
	require.True(t, ok)
	require.JSONEq(t, `{"1":{"type":"TEXT","value":"PUBLIC"}}`, string(tablesCall.bindings))

	tab := env.openTab(t)

	types := env.query(t, tab, "SELECT * FROM types")
	require.Equal(t, "query-result", types.Type())
	rows := types["rows"].([]any)
	require.Len(t, rows, 2)
	require.JSONEq(t, typesWant, rowJSON(t, rows[0]))
	require.JSONEq(t, typesNullWant, rowJSON(t, rows[1]))
	require.Len(t, types["fields"], len(typesRowtype))
	require.EqualValues(t, 2, types["rowCount"])
	require.Equal(t, "SELECT", types["command"])

	multi := env.query(t, tab, "SELECT 1; INSERT INTO orders VALUES (1), (2)")
	require.JSONEq(t, `[{"number of rows inserted":"2"}]`, rowJSON(t, multi["rows"]))
	require.Equal(t, "INSERT", multi["command"])
	require.EqualValues(t, 1, multi["rowCount"])

	polled := env.query(t, tab, "SELECT * FROM polled")
	require.JSONEq(t, `[{"POLLED":"done"}]`, rowJSON(t, polled["rows"]))

	big := env.query(t, tab, "SELECT * FROM big")
	require.Len(t, big["rows"], 1000)
	require.Equal(t, true, big["isTruncated"])
	require.EqualValues(t, 2100, big["rowCount"])
	require.JSONEq(t, `{"ID":"999"}`, rowJSON(t, big["rows"].([]any)[999]))

	wide := env.query(t, tab, "SELECT * FROM wide")
	require.Equal(t, true, wide["isTruncated"])
	require.Len(t, wide["rows"], 15)

	failed := env.query(t, tab, "SELECT * FROM missing")
	require.Equal(t, "error", failed.Type())
	require.Equal(t, "SQL compilation error:\nObject 'MISSING' does not exist or not authorized.", failed.String("error"))
	require.Equal(t, "42S02", failed.String("detail"))
	require.Equal(t, false, failed["transactionOpen"])

	require.Equal(t, true, env.query(t, tab, "BEGIN")["transactionOpen"])
	require.Equal(t, true, env.query(t, tab, "INSERT INTO orders VALUES (3)")["transactionOpen"])
	inTransaction := env.query(t, tab, "SELECT * FROM missing")
	require.Equal(t, false, inTransaction["transactionOpen"])
	statements := env.upstream.statements()
	require.Equal(t, "ROLLBACK", statements[len(statements)-1])
	require.Equal(t, true, env.query(t, tab, "BEGIN")["transactionOpen"])
	require.Equal(t, false, env.query(t, tab, "COMMIT")["transactionOpen"])

	h.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": tab, "schema": "PUBLIC", "table": "ORDERS"})
	detail := h.Expect("table-detail", webAccessStep)
	require.JSONEq(t, `{"columns":[{"name":"ID","type":"NUMBER","nullable":false,"identityGeneration":"ALWAYS"},`+
		`{"name":"CUSTOMER_ID","type":"NUMBER","nullable":true,"identityGeneration":null}],"primaryKeys":["ID"],`+
		`"foreignKeys":[{"constraintName":"FK_CUSTOMER","columns":["CUSTOMER_ID"],"targetSchema":"PUBLIC","targetTable":"CUSTOMERS","targetColumns":["ID"]}]}`,
		rowJSON(t, detail["data"]))
	columnsCall, ok := env.upstream.call(func(c upstreamCall) bool { return strings.Contains(c.sqlText, "INFORMATION_SCHEMA.COLUMNS") })
	require.True(t, ok)
	require.JSONEq(t, `{"1":{"type":"TEXT","value":"PUBLIC"},"2":{"type":"TEXT","value":"ORDERS"}}`, string(columnsCall.bindings))

	// One login for the reachability check, one each for schemas and tables, one for the tab
	require.EqualValues(t, 4, env.upstream.logins.Load())

	logoutsBefore := env.upstream.logouts.Load()
	h.Send(map[string]any{"type": "close-connection", "connectionId": tab})
	require.Eventually(t, func() bool { return env.upstream.logouts.Load() == logoutsBefore+1 }, webAccessStep, 20*time.Millisecond)
	gone := env.query(t, tab, "SELECT 1")
	require.Equal(t, "Connection not found", gone.String("error"))

	inputs := env.recorder.Inputs()
	for _, want := range []string{"SELECT * FROM types", "SELECT 1", "INSERT INTO orders VALUES (1), (2)", "SELECT * FROM missing", "BEGIN", "ROLLBACK", "COMMIT", `SHOW PRIMARY KEYS IN TABLE "PUBLIC"."ORDERS"`} {
		require.Contains(t, inputs, want)
	}

	h.Send(map[string]any{"type": "control", "data": "quit"})
	require.Equal(t, "Goodbye", h.Expect("session_end", webAccessStep).String("reason"))
	require.NoError(t, h.WaitClosed(webAccessStep))
}

func TestSnowflakeWebAccessBlockedCommands(t *testing.T) {
	env := startWebAccess(t, `(?i)^\s*drop\b`)
	env.harness.Expect("ready", webAccessStep)
	tab := env.openTab(t)

	blocked := env.query(t, tab, "SELECT 1; drop table orders")
	require.Equal(t, "error", blocked.Type())
	require.Equal(t, "This statement is blocked by the command blocking policy on this account.", blocked.String("error"))
	require.NotContains(t, blocked, "detail")

	for _, statement := range env.upstream.statements() {
		require.NotContains(t, strings.ToLower(statement), "drop")
	}
	var recorded session.SessionLogEntry
	for _, entry := range env.recorder.Entries {
		if entry.Input == "drop table orders" {
			recorded = entry
		}
	}
	require.True(t, strings.HasPrefix(recorded.Output, "BLOCKED:"), "the blocked statement was not recorded: %+v", env.recorder.Entries)
	require.Equal(t, "query-result", env.query(t, tab, "SELECT 1").Type())
}

func TestSnowflakeWebAccessFileTransfersNeverReachTheProxy(t *testing.T) {
	env := startWebAccess(t)
	env.harness.Expect("ready", webAccessStep)
	tab := env.openTab(t)

	for _, sql := range []string{"PUT file:///etc/passwd @~", "-- x\nget @~/f file:///tmp/", "SELECT 1; PUT file:///etc/hosts @~"} {
		refused := env.query(t, tab, sql)
		require.Equal(t, "PUT and GET file transfers are not supported in web access", refused.String("error"))
	}
	for _, input := range env.recorder.Inputs() {
		upper := strings.ToUpper(input)
		require.NotContains(t, upper, "PUT FILE")
		require.NotContains(t, upper, "GET @")
	}
	for _, statement := range env.upstream.statements() {
		require.NotContains(t, strings.ToUpper(statement), "FILE://")
	}
}

func TestSnowflakeWebAccessCancel(t *testing.T) {
	env := startWebAccess(t)
	h := env.harness
	h.Expect("ready", webAccessStep)
	tab := env.openTab(t)

	queryID := uuid.NewString()
	h.Send(map[string]any{"type": "query", "id": queryID, "connectionId": tab, "sql": "CALL SYSTEM$WAIT(10, 'MINUTES')"})
	require.Eventually(t, func() bool {
		_, ok := env.upstream.call(func(c upstreamCall) bool { return strings.HasPrefix(c.sqlText, "CALL SYSTEM$WAIT") })
		return ok
	}, webAccessStep, 20*time.Millisecond)

	h.Send(map[string]any{"type": "cancel", "connectionId": tab})
	cancelled := h.Expect("error", webAccessStep)
	require.Equal(t, queryID, cancelled.String("id"))
	require.NotEmpty(t, cancelled.String("error"))

	statement, _ := env.upstream.call(func(c upstreamCall) bool { return strings.HasPrefix(c.sqlText, "CALL SYSTEM$WAIT") })
	abort, ok := env.upstream.call(func(c upstreamCall) bool { return c.path == "/queries/v1/abort-request" })
	require.True(t, ok, "Snowflake was never told to abort")
	require.Equal(t, statement.requestID, abort.abortID)

	require.Equal(t, "query-result", env.query(t, tab, "SELECT 1").Type())
}

func TestSnowflakeWebAccessTerminatedSessionClosesTabs(t *testing.T) {
	env := startWebAccess(t)
	h := env.harness
	h.Expect("ready", webAccessStep)
	first := env.openTab(t)
	second := env.openTab(t)

	env.kill()
	closed := map[string]string{}
	for len(closed) < 2 {
		msg := h.Expect("connection-closed", webAccessStep)
		closed[msg.String("connectionId")] = msg.String("reason")
	}
	require.Equal(t, map[string]string{first: "Session ended", second: "Session ended"}, closed)
}

func TestSnowflakeWebAccessMaxConnections(t *testing.T) {
	env := startWebAccess(t)
	h := env.harness
	h.Expect("ready", webAccessStep)
	for i := 0; i < 20; i++ {
		env.openTab(t)
	}
	id := uuid.NewString()
	h.Send(map[string]any{"type": "open-connection", "id": id})
	failed := h.Expect("connection-open-failed", webAccessStep)
	require.Equal(t, "Maximum 20 connections per session reached", failed.String("error"))
}
