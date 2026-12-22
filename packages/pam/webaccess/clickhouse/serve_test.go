package clickhouse

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	chproxy "github.com/Infisical/infisical-merge/packages/pam/handlers/clickhouse"
	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const wait = 10 * time.Second

type seenRequest struct {
	query    url.Values
	rawQuery string
	headers  http.Header
	body     string
}

// fakeClickHouse stands in for the server behind the gateway's real ClickHouse proxy.
type fakeClickHouse struct {
	t       *testing.T
	mu      sync.Mutex
	seen    []seenRequest
	respond func(w http.ResponseWriter, r *http.Request, body string) bool
	// Requests that hold until the client goes away, keyed by query_id
	slowStarted chan string
}

func (f *fakeClickHouse) requests() []seenRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]seenRequest(nil), f.seen...)
}

func (f *fakeClickHouse) bodies() []string {
	var out []string
	for _, r := range f.requests() {
		out = append(out, r.body)
	}
	return out
}

func writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	_, _ = io.WriteString(w, body)
}

func writeCHError(w http.ResponseWriter, status int, body string) {
	w.Header().Set("X-ClickHouse-Exception-Code", "1")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (f *fakeClickHouse) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	body := string(raw)
	f.mu.Lock()
	f.seen = append(f.seen, seenRequest{query: r.URL.Query(), rawQuery: r.URL.RawQuery, headers: r.Header.Clone(), body: body})
	f.mu.Unlock()

	if f.respond != nil && f.respond(w, r, body) {
		return
	}

	switch {
	case body == "SELECT 1 \nFORMAT JSON":
		writeJSON(w, `{"meta":[{"name":"1","type":"UInt8"}],"data":[{"1":1}],"rows":1}`)
	case strings.HasPrefix(body, "SELECT name AS name\n  FROM system.databases"):
		writeJSON(w, `{"meta":[{"name":"name","type":"String"}],"data":[{"name":"default"},{"name":"system"}],"rows":2}`)
	case strings.Contains(body, "FROM system.tables"):
		writeJSON(w, `{"meta":[],"data":[{"name":"events","tableType":"table"},{"name":"v","tableType":"view"}],"rows":2}`)
	case strings.Contains(body, "FROM system.columns"):
		if r.URL.Query().Get("param_table") == "missing" {
			writeJSON(w, `{"meta":[],"data":[],"rows":0}`)
			return
		}
		writeJSON(w, `{"meta":[],"data":[{"name":"id","type":"UInt64","nullable":0,"isInPrimaryKey":1},{"name":"note","type":"Nullable(String)","nullable":1,"isInPrimaryKey":0}],"rows":2}`)
	case strings.HasPrefix(body, "KILL QUERY"):
		w.WriteHeader(http.StatusOK)
	case body == "SLOW":
		if f.slowStarted != nil {
			f.slowStarted <- r.URL.Query().Get("query_id")
		}
		<-r.Context().Done()
	case body == "BAD":
		writeCHError(w, http.StatusInternalServerError,
			"Code: 60. DB::Exception: Unknown table expression identifier 'nope' in scope SELECT * FROM nope. (UNKNOWN_TABLE) (version 25.8.1.1 (official build))\n")
	case body == "INSERT INTO t VALUES (1),(2)":
		w.Header().Set("X-ClickHouse-Summary", `{"read_rows":"2","written_rows":"2","result_rows":"2"}`)
		w.WriteHeader(http.StatusOK)
	case strings.HasPrefix(body, "SELECT 'one'"):
		writeJSON(w, `{"meta":[{"name":"x","type":"String"}],"data":[["one"]],"rows":1}`)
	case strings.Contains(body, "SELECT 'two'"):
		writeJSON(w, `{"meta":[{"name":"y","type":"String"},{"name":"y","type":"String"}],"data":[["two","dup"]],"rows":1}`)
	case body == "HUGE":
		writeJSON(w, `{"meta":[{"name":"s","type":"String"}],"data":[["`+strings.Repeat("x", webaccess.MaxResultBytes)+`"]]}`)
	case body == "MAPS":
		writeJSON(w, `{"meta":[{"name":"m","type":"Array(Map(String, String))"}],"data":[[[`+strings.Repeat("{},", 1<<20)+`{}]]]}`)
	case strings.HasPrefix(body, "--") && !strings.Contains(body, "\n"):
		w.WriteHeader(http.StatusOK)
	case body == "TABSEPARATED":
		_, _ = io.WriteString(w, "1\tone\n")
	default:
		writeJSON(w, `{"meta":[{"name":"n","type":"UInt8"}],"data":[[1]],"rows":1}`)
	}
}

type fixture struct {
	h        *webaccesstest.Harness
	upstream *fakeClickHouse
	logger   *webaccesstest.RecordingLogger
	dials    *atomic.Int64
	// Connections the proxy opened to the fake server
	upstreamConns *atomic.Int64

	mu    sync.Mutex
	gone  bool
	conns []net.Conn
}

// proxyGone ends every connection to the proxy and fails new ones, as when the session's gateway goes away.
func (f *fixture) proxyGone() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gone = true
	for _, conn := range f.conns {
		conn.Close()
	}
}

type fixtureOptions struct {
	blocked  []string
	database string
	respond  func(w http.ResponseWriter, r *http.Request, body string) bool
	slow     chan string
	upstream string
}

func startFixture(t *testing.T, opts fixtureOptions) *fixture {
	t.Helper()
	upstream := &fakeClickHouse{t: t, respond: opts.respond, slowStarted: opts.slow}
	upstreamConns := &atomic.Int64{}
	server := httptest.NewUnstartedServer(upstream)
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			upstreamConns.Add(1)
		}
	}
	server.Start()
	t.Cleanup(server.Close)

	target := strings.TrimPrefix(server.URL, "http://")
	if opts.upstream != "" {
		target = opts.upstream
	}

	var patterns []*regexp.Regexp
	for _, pattern := range opts.blocked {
		patterns = append(patterns, regexp.MustCompile(pattern))
	}
	logger := &webaccesstest.RecordingLogger{}
	proxy := chproxy.NewClickHouseProxy(chproxy.ClickHouseProxyConfig{
		TargetAddr:      target,
		Username:        "pam_svc",
		Password:        "s3cret", // ggignore
		Database:        opts.database,
		SessionID:       "test-session",
		SessionLogger:   logger,
		BlockedCommands: patterns,
	})

	f := &fixture{upstream: upstream, logger: logger, dials: &atomic.Int64{}, upstreamConns: upstreamConns}
	viaProxy := webaccesstest.DialVia(proxy.HandleConnection)
	dial := func(ctx context.Context) (net.Conn, error) {
		f.dials.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.gone {
			client, server := net.Pipe()
			server.Close()
			return client, nil
		}
		conn, err := viaProxy(ctx)
		if err == nil {
			f.conns = append(f.conns, conn)
		}
		return conn, err
	}

	f.h = webaccesstest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeClickhouse,
		Init:         webaccess.Init{ResourceName: "analytics-ch", AccountType: "clickhouse"},
		Credentials:  &session.PAMCredentials{Username: "pam_svc", Database: opts.database},
		Dial:         dial,
		Handler:      Serve,
	})
	return f
}

func (f *fixture) ready(t *testing.T) webaccesstest.Message {
	t.Helper()
	return f.h.Expect("ready", wait)
}

func (f *fixture) open(t *testing.T) string {
	t.Helper()
	id := uuid.NewString()
	f.h.Send(map[string]any{"type": "open-connection", "id": id})
	msg := f.h.Expect("connection-opened", wait)
	require.Equal(t, id, msg.String("id"))
	return msg.String("connectionId")
}

func (f *fixture) query(t *testing.T, connectionID, sql string) (string, webaccesstest.Message) {
	t.Helper()
	id := uuid.NewString()
	f.h.Send(map[string]any{"type": "query", "id": id, "connectionId": connectionID, "sql": sql})
	return id, f.h.Next(wait)
}

func TestReadyAndVerifyRequest(t *testing.T) {
	f := startFixture(t, fixtureOptions{database: "analytics"})
	msg := f.ready(t)
	assert.Equal(t, "Connected to analytics-ch (analytics) as pam_svc\n\n", msg.String("data"))
	assert.Equal(t, "", msg.String("prompt"))

	reqs := f.upstream.requests()
	require.Len(t, reqs, 1)
	verify := reqs[0]
	assert.Equal(t, "SELECT 1 \nFORMAT JSON", verify.body)
	assert.Empty(t, verify.query.Get("session_id"), "the reachability check runs outside any session")
	_, err := uuid.Parse(verify.query.Get("query_id"))
	assert.NoError(t, err)
	assert.Equal(t, "analytics", verify.query.Get("database"))
	assert.Equal(t, "pam_svc", verify.headers.Get("X-ClickHouse-User"), "the proxy supplies the account")
	assert.Equal(t, "Infisical", verify.headers.Get("User-Agent"))
}

func TestReadyWithoutDatabase(t *testing.T) {
	f := startFixture(t, fixtureOptions{})
	assert.Equal(t, "Connected to analytics-ch as pam_svc\n\n", f.ready(t).String("data"))
	assert.False(t, f.upstream.requests()[0].query.Has("database"))
}

func TestVerifyFailureFailsSetup(t *testing.T) {
	f := startFixture(t, fixtureOptions{respond: func(w http.ResponseWriter, _ *http.Request, _ string) bool {
		writeCHError(w, http.StatusUnauthorized, "Code: 516. DB::Exception: pam_svc: Authentication failed. (AUTHENTICATION_FAILED)\n")
		return true
	}})
	msg := f.h.Expect("output", wait)
	assert.Equal(t, "Failed to connect: "+unreachableMessage+"\n", msg.String("data"))
	assert.Error(t, f.h.WaitClosed(wait))
}

func TestQueryRequestShapeAndResult(t *testing.T) {
	f := startFixture(t, fixtureOptions{database: "analytics"})
	f.ready(t)
	connectionID := f.open(t)

	id, msg := f.query(t, connectionID, "  SELECT n FROM t;  ")
	require.Equal(t, "query-result", msg.Type(), "%v", msg)
	assert.Equal(t, id, msg.String("id"))
	assert.Equal(t, connectionID, msg.String("connectionId"))
	assert.Equal(t, []any{map[string]any{"n": float64(1)}}, msg["rows"])
	assert.Equal(t, []any{map[string]any{"name": "n"}}, msg["fields"])
	assert.Equal(t, float64(1), msg["rowCount"])
	assert.Equal(t, false, msg["isTruncated"])
	assert.Equal(t, false, msg["transactionOpen"])
	assert.Equal(t, "SELECT", msg["command"])
	assert.Contains(t, msg, "executionTimeMs")
	assert.NotContains(t, msg, "messages")

	reqs := f.upstream.requests()
	probe, statement := reqs[1], reqs[2]
	sessionID := probe.query.Get("session_id")
	assert.True(t, strings.HasPrefix(sessionID, "00000000-0000-4000-8000-000000000001-"), sessionID)
	assert.Equal(t, sessionID, statement.query.Get("session_id"), "a tab's statements share its ClickHouse session")

	assert.Equal(t, "SELECT n FROM t", statement.body, "the statement goes as typed, without a FORMAT clause")
	queryID := statement.query.Get("query_id")
	// The proxy re-encodes the query string in sorted order; the order the driver sends is in TestSearchParamsOrder
	assert.Equal(t, url.Values{
		"query_id":             {queryID},
		"default_format":       {"JSONCompact"},
		"max_execution_time":   {"30"},
		"max_result_rows":      {"1001"},
		"result_overflow_mode": {"break"},
		"wait_end_of_query":    {"1"},
		"database":             {"analytics"},
		"session_id":           {sessionID},
	}, statement.query)
}

func TestDMLTakesRowCountFromSummary(t *testing.T) {
	f := startFixture(t, fixtureOptions{})
	f.ready(t)
	connectionID := f.open(t)
	_, msg := f.query(t, connectionID, "INSERT INTO t VALUES (1),(2)")
	require.Equal(t, "query-result", msg.Type(), "%v", msg)
	assert.Equal(t, float64(2), msg["rowCount"])
	assert.Equal(t, []any{}, msg["rows"])
	assert.Equal(t, []any{}, msg["fields"])
	assert.Equal(t, "INSERT", msg["command"])
}

func TestMultiStatementReturnsTheLastResult(t *testing.T) {
	f := startFixture(t, fixtureOptions{})
	f.ready(t)
	connectionID := f.open(t)
	_, msg := f.query(t, connectionID, "SELECT 'one'; -- a;b\nSELECT 'two' AS y, 'dup' AS y;")
	require.Equal(t, "query-result", msg.Type(), "%v", msg)
	assert.Equal(t, []any{map[string]any{"y": "two", "y_1": "dup"}}, msg["rows"])
	assert.Equal(t, []any{map[string]any{"name": "y"}, map[string]any{"name": "y_1"}}, msg["fields"])

	bodies := f.upstream.bodies()
	assert.Equal(t, []string{"SELECT 'one'", "-- a;b\nSELECT 'two' AS y, 'dup' AS y"}, bodies[len(bodies)-2:])
}

func TestEmptyScript(t *testing.T) {
	f := startFixture(t, fixtureOptions{})
	f.ready(t)
	connectionID := f.open(t)
	before := len(f.upstream.requests())
	_, msg := f.query(t, connectionID, " ;; -- nothing\n")
	require.Equal(t, "query-result", msg.Type(), "%v", msg)
	assert.Nil(t, msg["rowCount"])
	assert.Equal(t, "", msg["command"])
	assert.Equal(t, before+1, len(f.upstream.requests()), "only the comment remains, and it is sent")
}

func TestServerErrorKeepsTheClientWording(t *testing.T) {
	f := startFixture(t, fixtureOptions{})
	f.ready(t)
	connectionID := f.open(t)
	id, msg := f.query(t, connectionID, "BAD")
	require.Equal(t, "error", msg.Type())
	assert.Equal(t, id, msg.String("id"))
	assert.Equal(t, connectionID, msg.String("connectionId"))
	assert.Equal(t, false, msg["transactionOpen"])
	assert.Equal(t, "Unknown table expression identifier 'nope' in scope SELECT * FROM nope. ", msg.String("error"))
	assert.Equal(t, "UNKNOWN_TABLE (code 60)", msg.String("detail"))

	_, msg = f.query(t, connectionID, "SELECT 1")
	assert.Equal(t, "query-result", msg.Type(), "the tab keeps working after an error")
}

func TestFormatClauseAndOversizedResults(t *testing.T) {
	f := startFixture(t, fixtureOptions{})
	f.ready(t)
	connectionID := f.open(t)

	_, msg := f.query(t, connectionID, "TABSEPARATED")
	require.Equal(t, "error", msg.Type())
	assert.Equal(t, errUndisplayableFormat.Error(), msg.String("error"))
	assert.NotContains(t, msg, "detail")

	_, msg = f.query(t, connectionID, "HUGE")
	require.Equal(t, "error", msg.Type())
	assert.Equal(t, resultTooLargeError(webaccess.MaxResultBytes).Error(), msg.String("error"))

	_, msg = f.query(t, connectionID, "MAPS")
	require.Equal(t, "error", msg.Type())
	assert.Equal(t, resultTooLargeError(webaccess.MaxResultBytes).Error(), msg.String("error"))
}

func TestBlockedStatementIsRefused(t *testing.T) {
	f := startFixture(t, fixtureOptions{blocked: []string{`(?i)\bDROP\b`}})
	f.ready(t)
	connectionID := f.open(t)
	_, msg := f.query(t, connectionID, "DROP TABLE events")
	require.Equal(t, "error", msg.Type())
	assert.Equal(t, "This statement is blocked by the command blocking policy on this account. ", msg.String("error"))
	assert.Equal(t, "ACCESS_DENIED (code 497)", msg.String("detail"))
	assert.NotContains(t, f.upstream.bodies(), "DROP TABLE events")
	assert.Contains(t, f.logger.Inputs(), "DROP TABLE events")
}

func TestScriptSharesOneConnection(t *testing.T) {
	f := startFixture(t, fixtureOptions{})
	f.ready(t)
	connectionID := f.open(t)
	dials, upstreamConns := f.dials.Load(), f.upstreamConns.Load()

	_, msg := f.query(t, connectionID, strings.Repeat("SELECT 1;", 50))
	require.Equal(t, "query-result", msg.Type(), "%v", msg)
	assert.Len(t, f.upstream.bodies(), 52)
	assert.LessOrEqual(t, f.dials.Load()-dials, int64(1))
	assert.LessOrEqual(t, f.upstreamConns.Load()-upstreamConns, int64(1))
}

func TestCancelAbortsAndKills(t *testing.T) {
	slow := make(chan string, 4)
	f := startFixture(t, fixtureOptions{slow: slow})
	f.ready(t)
	connectionID := f.open(t)

	id := uuid.NewString()
	f.h.Send(map[string]any{"type": "query", "id": id, "connectionId": connectionID, "sql": "SLOW"})
	var queryID string
	select {
	case queryID = <-slow:
	case <-time.After(wait):
		t.Fatal("the statement never reached ClickHouse")
	}
	f.h.Send(map[string]any{"type": "cancel", "connectionId": connectionID})

	msg := f.h.Expect("error", wait)
	assert.Equal(t, id, msg.String("id"))
	assert.Equal(t, "Query cancelled", msg.String("error"))
	assert.NotContains(t, msg, "detail")
	assert.Equal(t, false, msg["transactionOpen"])

	require.Eventually(t, func() bool {
		for _, r := range f.upstream.requests() {
			if strings.HasPrefix(r.body, "KILL QUERY") {
				return r.body == "KILL QUERY WHERE query_id = {queryId:String}" &&
					r.query.Get("param_queryId") == queryID && !r.query.Has("session_id")
			}
		}
		return false
	}, wait, 20*time.Millisecond)

	_, msg = f.query(t, connectionID, "SELECT 1")
	assert.Equal(t, "query-result", msg.Type(), "a cancel does not carry over to the next statement")
}

func TestCancelStopsTheRestOfAScript(t *testing.T) {
	slow := make(chan string, 4)
	f := startFixture(t, fixtureOptions{slow: slow})
	f.ready(t)
	connectionID := f.open(t)
	f.h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": "SLOW; SELECT 'after'"})
	<-slow
	f.h.Send(map[string]any{"type": "cancel", "connectionId": connectionID})
	assert.Equal(t, "Query cancelled", f.h.Expect("error", wait).String("error"))
	assert.NotContains(t, f.upstream.bodies(), "SELECT 'after'")
}

func TestCloseConnectionKillsTheRunningStatement(t *testing.T) {
	slow := make(chan string, 4)
	f := startFixture(t, fixtureOptions{slow: slow})
	f.ready(t)
	connectionID := f.open(t)
	f.h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": "SLOW"})
	queryID := <-slow
	f.h.Send(map[string]any{"type": "close-connection", "connectionId": connectionID})
	require.Eventually(t, func() bool {
		for _, r := range f.upstream.requests() {
			if strings.HasPrefix(r.body, "KILL QUERY") && r.query.Get("param_queryId") == queryID {
				return true
			}
		}
		return false
	}, wait, 20*time.Millisecond)
	f.h.NoMessage(300 * time.Millisecond)

	_, msg := f.query(t, connectionID, "SELECT 1")
	assert.Equal(t, "Connection not found", msg.String("error"))
}

func TestProxyGoneClosesTheTab(t *testing.T) {
	f := startFixture(t, fixtureOptions{})
	f.ready(t)
	connectionID := f.open(t)
	f.proxyGone()
	f.h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": "SELECT 1"})
	msg := f.h.Expect("connection-closed", wait)
	assert.Equal(t, connectionID, msg.String("connectionId"))
	assert.Equal(t, "Session ended", msg.String("reason"))
	f.h.NoMessage(300 * time.Millisecond)
}

func TestUpstreamUnreachableIsAnErrorNotAClosedTab(t *testing.T) {
	var open atomic.Bool
	open.Store(true)
	f := startFixture(t, fixtureOptions{respond: func(w http.ResponseWriter, _ *http.Request, body string) bool {
		if body == "SELECT 1" && !open.Load() {
			hijacker := w.(http.Hijacker)
			conn, _, _ := hijacker.Hijack()
			conn.Close()
			return true
		}
		return false
	}})
	f.ready(t)
	connectionID := f.open(t)
	open.Store(false)
	_, msg := f.query(t, connectionID, "SELECT 1")
	require.Equal(t, "error", msg.Type(), "%v", msg)
	assert.True(t, strings.HasPrefix(msg.String("error"), "The gateway could not reach ClickHouse: "), msg.String("error"))
	assert.Equal(t, "NETWORK_ERROR (code 210)", msg.String("detail"))
}

func TestOpenFailure(t *testing.T) {
	f := startFixture(t, fixtureOptions{respond: func(w http.ResponseWriter, r *http.Request, _ string) bool {
		if r.URL.Query().Has("session_id") {
			writeCHError(w, http.StatusInternalServerError, "Code: 373. DB::Exception: Session is locked by a concurrent client. (SESSION_IS_LOCKED)\n")
			return true
		}
		return false
	}})
	f.ready(t)
	id := uuid.NewString()
	f.h.Send(map[string]any{"type": "open-connection", "id": id})
	msg := f.h.Expect("connection-open-failed", wait)
	assert.Equal(t, id, msg.String("id"))
	assert.Equal(t, unreachableMessage, msg.String("error"))
}

func TestMetadata(t *testing.T) {
	f := startFixture(t, fixtureOptions{})
	f.ready(t)

	id := uuid.NewString()
	f.h.Send(map[string]any{"type": "get-schemas", "id": id})
	msg := f.h.Expect("schemas", wait)
	assert.Equal(t, id, msg.String("id"))
	assert.Equal(t, []any{map[string]any{"name": "default"}, map[string]any{"name": "system"}}, msg["data"])

	id = uuid.NewString()
	f.h.Send(map[string]any{"type": "get-tables", "id": id, "schema": "it's\tdb"})
	msg = f.h.Expect("tables", wait)
	assert.Equal(t, []any{
		map[string]any{"name": "events", "tableType": "table"},
		map[string]any{"name": "v", "tableType": "view"},
	}, msg["data"])

	reqs := f.upstream.requests()
	last := reqs[len(reqs)-1]
	assert.Equal(t, `it\'s\tdb`, last.query.Get("param_schema"))
	assert.Empty(t, last.query.Get("session_id"), "metadata runs outside the tabs' sessions")
	assert.Equal(t, tablesQuery+" \nFORMAT JSON", last.body)
}

func TestMetadataError(t *testing.T) {
	f := startFixture(t, fixtureOptions{respond: func(w http.ResponseWriter, _ *http.Request, body string) bool {
		if strings.Contains(body, "system.databases") {
			writeCHError(w, http.StatusForbidden, "Code: 497. DB::Exception: pam_svc: Not enough privileges. (ACCESS_DENIED)\n")
			return true
		}
		return false
	}})
	f.ready(t)
	id := uuid.NewString()
	f.h.Send(map[string]any{"type": "get-schemas", "id": id})
	msg := f.h.Expect("error", wait)
	assert.Equal(t, id, msg.String("id"))
	assert.Equal(t, "pam_svc: Not enough privileges. ", msg.String("error"))
	assert.Equal(t, "ACCESS_DENIED (code 497)", msg.String("detail"))
	assert.NotContains(t, msg, "connectionId")
	assert.NotContains(t, msg, "transactionOpen")
}

func TestTableDetail(t *testing.T) {
	f := startFixture(t, fixtureOptions{})
	f.ready(t)
	connectionID := f.open(t)

	id := uuid.NewString()
	f.h.Send(map[string]any{"type": "get-table-detail", "id": id, "connectionId": connectionID, "schema": "default", "table": "events"})
	msg := f.h.Expect("table-detail", wait)
	assert.Equal(t, id, msg.String("id"))
	assert.Equal(t, false, msg["transactionOpen"])
	assert.Equal(t, map[string]any{
		"columns": []any{
			map[string]any{"name": "id", "type": "UInt64", "nullable": false, "identityGeneration": nil},
			map[string]any{"name": "note", "type": "Nullable(String)", "nullable": true, "identityGeneration": nil},
		},
		"primaryKeys": []any{"id"},
		"foreignKeys": []any{},
	}, msg["data"])

	reqs := f.upstream.requests()
	last := reqs[len(reqs)-1]
	assert.Equal(t, "events", last.query.Get("param_table"))
	assert.NotEmpty(t, last.query.Get("session_id"), "table detail runs on the tab's session")

	f.h.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": connectionID, "schema": "default", "table": "missing"})
	msg = f.h.Expect("error", wait)
	assert.Equal(t, "Table not found or no metadata available", msg.String("error"))
	assert.Equal(t, false, msg["transactionOpen"])
}

func TestQuit(t *testing.T) {
	f := startFixture(t, fixtureOptions{})
	f.ready(t)
	f.open(t)
	f.h.Send(map[string]any{"type": "control", "data": "quit"})
	msg := f.h.Expect("session_end", wait)
	assert.Equal(t, "Goodbye", msg.String("reason"))
	assert.NoError(t, f.h.WaitClosed(wait))
}

// recordingConn keeps every byte the driver writes, so a test can see exactly what left the gateway.
type recordingConn struct {
	net.Conn
	mu      *sync.Mutex
	written *bytes.Buffer
}

func (c *recordingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.written.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// Every byte goes through Dial, carries no credentials of its own, and a statement that names a local file is
// sent to the server as text: the HTTP interface has no client-side file loading to trigger.
func TestDriverOnlyTalksThroughDial(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")

	upstream := &fakeClickHouse{t: t, respond: func(w http.ResponseWriter, _ *http.Request, body string) bool {
		if strings.Contains(body, "INFILE") || strings.Contains(body, "OUTFILE") {
			writeCHError(w, http.StatusBadRequest, "Code: 78. DB::Exception: Query has infile and was send directly to server. (UNKNOWN_TYPE_OF_QUERY)\n")
			return true
		}
		if body == "REDIRECT" {
			w.Header().Set("Location", "http://198.51.100.1/steal")
			w.WriteHeader(http.StatusFound)
			return true
		}
		return false
	}}
	server := httptest.NewServer(upstream)
	defer server.Close()
	proxy := chproxy.NewClickHouseProxy(chproxy.ClickHouseProxyConfig{
		TargetAddr: strings.TrimPrefix(server.URL, "http://"),
		Username:   "pam_svc",
		SessionID:  "test-session",
	})

	var mu sync.Mutex
	written := &bytes.Buffer{}
	var dials atomic.Int64
	viaProxy := webaccesstest.DialVia(proxy.HandleConnection)
	h := webaccesstest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeClickhouse,
		Init:         webaccess.Init{ResourceName: "ch"},
		Credentials:  &session.PAMCredentials{Username: "pam_svc", Password: "never-sent"}, // ggignore
		Dial: func(ctx context.Context) (net.Conn, error) {
			dials.Add(1)
			conn, err := viaProxy(ctx)
			if err != nil {
				return nil, err
			}
			return &recordingConn{Conn: conn, mu: &mu, written: written}, nil
		},
		Handler: Serve,
	})
	h.Expect("ready", wait)
	connectionID := ""
	{
		id := uuid.NewString()
		h.Send(map[string]any{"type": "open-connection", "id": id})
		connectionID = h.Expect("connection-opened", wait).String("connectionId")
	}

	for _, sql := range []string{"INSERT INTO t FROM INFILE '/etc/passwd'", "SELECT 1 INTO OUTFILE '/tmp/clickhouse-webaccess-test'"} {
		h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": sql})
		msg := h.Expect("error", wait)
		assert.Equal(t, "Query has infile and was send directly to server. ", msg.String("error"))
	}
	assert.NoFileExists(t, "/tmp/clickhouse-webaccess-test")

	h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": "REDIRECT"})
	msg := h.Expect("error", wait)
	assert.Equal(t, "Query execution failed", msg.String("error"), "a redirect is not followed")
	assert.NotContains(t, msg, "detail")

	assert.Contains(t, upstream.bodies(), "INSERT INTO t FROM INFILE '/etc/passwd'")
	mu.Lock()
	sent := written.String()
	mu.Unlock()
	assert.NotContains(t, strings.ToLower(sent), "authorization")
	assert.NotContains(t, sent, "never-sent")
	assert.NotContains(t, sent, "root:")
	assert.NotContains(t, sent, "CONNECT ")
	assert.Positive(t, dials.Load())
	assert.Equal(t, len(upstream.requests()), strings.Count(sent, "POST /?"), "every request goes through the session's dial, and none elsewhere")
}
