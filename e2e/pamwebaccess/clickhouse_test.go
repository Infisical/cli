package pamwebaccess

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	chproxy "github.com/Infisical/infisical-merge/packages/pam/handlers/clickhouse"
	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	chwebaccess "github.com/Infisical/infisical-merge/packages/pam/webaccess/clickhouse"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker/workertest"
)

const (
	clickhouseWAImage    = "clickhouse/clickhouse-server:25.8"
	clickhouseWAUser     = "pam"
	clickhouseWAPassword = "e2e-clickhouse-secret" // ggignore
	clickhouseWADatabase = "analytics"
	// Long enough to cancel, short enough to finish within max_execution_time if a kill is missed
	clickhouseWASlowQuery = "SELECT sleepEachRow(0.5) FROM system.numbers LIMIT 50 SETTINGS max_block_size = 1"
)

type clickhouseWAServer struct {
	addr string
}

func startClickHouseWAServer(t *testing.T) clickhouseWAServer {
	t.Helper()
	ctr := startContainer(t, testcontainers.ContainerRequest{
		Image:        clickhouseWAImage,
		ExposedPorts: []string{"8123/tcp"},
		Env: map[string]string{
			"CLICKHOUSE_USER":     clickhouseWAUser,
			"CLICKHOUSE_PASSWORD": clickhouseWAPassword,
			"CLICKHOUSE_DB":       clickhouseWADatabase,
		},
		HostConfigModifier: func(hc *container.HostConfig) {
			hc.Memory = 1 << 30
			hc.Ulimits = []*container.Ulimit{{Name: "nofile", Soft: 262144, Hard: 262144}}
		},
		WaitingFor: wait.ForHTTP("/ping").WithPort("8123/tcp").WithStartupTimeout(startupTimeout),
	})
	server := clickhouseWAServer{addr: fmt.Sprintf("%s:%d", ctr.Host, ctr.Port("8123/tcp"))}
	require.Eventually(t, func() bool {
		_, err := server.exec("SELECT 1")
		return err == nil
	}, startupTimeout, 500*time.Millisecond)
	return server
}

// exec runs a statement straight against the server, outside the gateway, as an administrator would.
func (s clickhouseWAServer) exec(statement string) (string, error) {
	req, err := http.NewRequest(http.MethodPost, "http://"+s.addr+"/?database="+clickhouseWADatabase, strings.NewReader(statement))
	if err != nil {
		return "", err
	}
	req.Header.Set("X-ClickHouse-User", clickhouseWAUser)
	req.Header.Set("X-ClickHouse-Key", clickhouseWAPassword)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", resp.Status, body)
	}
	return string(body), nil
}

func (s clickhouseWAServer) mustExec(t *testing.T, statement string) string {
	t.Helper()
	out, err := s.exec(statement)
	require.NoError(t, err, statement)
	return out
}

// clickhouseWADialer hands connections to the real proxy and can drop every live one, which is what the platform
// sees when the gateway's side of the session goes away.
type clickhouseWADialer struct {
	mu    sync.Mutex
	live  map[net.Conn]struct{}
	inner func(ctx context.Context) (net.Conn, error)
	gone  bool
}

func (d *clickhouseWADialer) dial(ctx context.Context) (net.Conn, error) {
	d.mu.Lock()
	gone := d.gone
	d.mu.Unlock()
	if gone {
		return nil, net.ErrClosed
	}
	conn, err := d.inner(ctx)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.live[conn] = struct{}{}
	d.mu.Unlock()
	return conn, nil
}

func (d *clickhouseWADialer) dropAll() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.gone = true
	for conn := range d.live {
		conn.Close()
	}
}

type clickhouseWASession struct {
	*webaccesstest.Harness
	recording *webaccesstest.RecordingLogger
	dialer    *clickhouseWADialer
}

func startClickHouseWASession(t *testing.T, server clickhouseWAServer, blocked ...string) *clickhouseWASession {
	t.Helper()
	var patterns []*regexp.Regexp
	for _, pattern := range blocked {
		patterns = append(patterns, regexp.MustCompile(pattern))
	}
	recording := &webaccesstest.RecordingLogger{}
	proxy := chproxy.NewClickHouseProxy(chproxy.ClickHouseProxyConfig{
		TargetAddr:      server.addr,
		Username:        clickhouseWAUser,
		Password:        clickhouseWAPassword,
		Database:        clickhouseWADatabase,
		SessionID:       "00000000-0000-4000-8000-000000000001",
		SessionLogger:   recording,
		BlockedCommands: patterns,
	})
	dialer := &clickhouseWADialer{live: map[net.Conn]struct{}{}, inner: webaccesstest.DialVia(proxy.HandleConnection)}
	host, port, _ := net.SplitHostPort(server.addr)
	h := workertest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeClickhouse,
		Init:         webaccess.Init{ResourceName: "e2e-clickhouse", AccountType: "clickhouse"},
		Credentials: &session.PAMCredentials{
			Host:     host,
			Port:     clickhouseWAAtoi(t, port),
			Username: clickhouseWAUser,
			Password: clickhouseWAPassword,
			Database: clickhouseWADatabase,
		},
		Dial:    dialer.dial,
		Handler: chwebaccess.Serve,
	})
	msg := h.Expect("ready", stepTimeout)
	require.Equal(t, "Connected to e2e-clickhouse (analytics) as pam\n\n", msg.String("data"))
	return &clickhouseWASession{Harness: h, recording: recording, dialer: dialer}
}

func clickhouseWAAtoi(t *testing.T, value string) int {
	t.Helper()
	var n int
	_, err := fmt.Sscanf(value, "%d", &n)
	require.NoError(t, err)
	return n
}

func (s *clickhouseWASession) open(t *testing.T) string {
	t.Helper()
	id := uuid.NewString()
	s.Send(map[string]any{"type": "open-connection", "id": id})
	msg := s.Expect("connection-opened", stepTimeout)
	require.Equal(t, id, msg.String("id"))
	require.Nil(t, msg["nativeConnectionId"])
	return msg.String("connectionId")
}

func (s *clickhouseWASession) sendQuery(connectionID, sql string) string {
	id := uuid.NewString()
	s.Send(map[string]any{"type": "query", "id": id, "connectionId": connectionID, "sql": sql})
	return id
}

func (s *clickhouseWASession) query(t *testing.T, connectionID, sql string) webaccesstest.Message {
	t.Helper()
	id := s.sendQuery(connectionID, sql)
	msg := s.Next(stepTimeout + 30*time.Second)
	require.Equal(t, id, msg.String("id"), "%v", msg)
	return msg
}

func (s *clickhouseWASession) result(t *testing.T, connectionID, sql string) webaccesstest.Message {
	t.Helper()
	msg := s.query(t, connectionID, sql)
	require.Equal(t, "query-result", msg.Type(), "%s: %v", sql, msg)
	return msg
}

func (s *clickhouseWASession) failure(t *testing.T, connectionID, sql string) webaccesstest.Message {
	t.Helper()
	msg := s.query(t, connectionID, sql)
	require.Equal(t, "error", msg.Type(), "%s: %v", sql, msg)
	require.Equal(t, connectionID, msg.String("connectionId"))
	require.Equal(t, false, msg["transactionOpen"])
	return msg
}

func clickhouseWARows(msg webaccesstest.Message) []map[string]any {
	raw, _ := msg["rows"].([]any)
	out := make([]map[string]any, len(raw))
	for i, row := range raw {
		out[i], _ = row.(map[string]any)
	}
	return out
}

func (s clickhouseWAServer) waitNoRunningQuery(t *testing.T, marker string) {
	t.Helper()
	require.Eventually(t, func() bool {
		out, err := s.exec(fmt.Sprintf("SELECT count() FROM system.processes WHERE query LIKE '%%%s%%' AND query NOT LIKE '%%system.processes%%'", marker))
		return err == nil && strings.TrimSpace(out) == "0"
	}, stepTimeout, 200*time.Millisecond, "the statement is still running on the server")
}

func (s clickhouseWAServer) waitRunningQuery(t *testing.T, marker string) {
	t.Helper()
	require.Eventually(t, func() bool {
		out, err := s.exec(fmt.Sprintf("SELECT count() FROM system.processes WHERE query LIKE '%%%s%%' AND query NOT LIKE '%%system.processes%%'", marker))
		return err == nil && strings.TrimSpace(out) != "0"
	}, stepTimeout, 100*time.Millisecond, "the statement never started on the server")
}

func TestClickHouseWebAccess(t *testing.T) {
	server := startClickHouseWAServer(t)
	server.mustExec(t, "CREATE TABLE analytics.events (id UInt64, tenant String, note Nullable(String)) ENGINE = MergeTree ORDER BY (id, tenant)")
	server.mustExec(t, "CREATE VIEW analytics.events_view AS SELECT id FROM analytics.events")
	server.mustExec(t, "INSERT INTO analytics.events VALUES (1, 'acme', NULL), (2, 'globex', 'hi')")

	t.Run("metadata", func(t *testing.T) {
		s := startClickHouseWASession(t, server)

		s.Send(map[string]any{"type": "get-schemas", "id": uuid.NewString()})
		schemas := s.Expect("schemas", stepTimeout)
		var names []string
		for _, schema := range schemas["data"].([]any) {
			names = append(names, schema.(map[string]any)["name"].(string))
		}
		assert.Contains(t, names, "analytics")
		assert.Contains(t, names, "system")
		assert.NotContains(t, names, "information_schema")

		s.Send(map[string]any{"type": "get-tables", "id": uuid.NewString(), "schema": "analytics"})
		tables := s.Expect("tables", stepTimeout)
		assert.Equal(t, []any{
			map[string]any{"name": "events", "tableType": "table"},
			map[string]any{"name": "events_view", "tableType": "view"},
		}, tables["data"])

		connectionID := s.open(t)
		s.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": connectionID, "schema": "analytics", "table": "events"})
		detail := s.Expect("table-detail", stepTimeout)
		assert.Equal(t, map[string]any{
			"columns": []any{
				map[string]any{"name": "id", "type": "UInt64", "nullable": false, "identityGeneration": nil},
				map[string]any{"name": "tenant", "type": "String", "nullable": false, "identityGeneration": nil},
				map[string]any{"name": "note", "type": "Nullable(String)", "nullable": true, "identityGeneration": nil},
			},
			"primaryKeys": []any{"id", "tenant"},
			"foreignKeys": []any{},
		}, detail["data"])

		s.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": connectionID, "schema": "analytics", "table": "nope"})
		assert.Equal(t, "Table not found or no metadata available", s.Expect("error", stepTimeout).String("error"))
	})

	t.Run("the platform's AI reads every database's tables, the browsed one first, and their columns", func(t *testing.T) {
		server.mustExec(t, "CREATE DATABASE IF NOT EXISTS ai_b")
		server.mustExec(t, "CREATE TABLE IF NOT EXISTS ai_b.`it's\\\\here` (id UInt8, label LowCardinality(String)) ENGINE = Memory")
		s := startClickHouseWASession(t, server)

		tables := listTables(t, s.Harness, "ai_b", 10_000)
		require.Equal(t, tableRef("ai_b", `it's\here`), tables[0])
		require.Contains(t, tables, tableRef("analytics", "events"))
		schemas := schemasOf(tables)
		require.NotContains(t, schemas, "system")
		require.NotContains(t, schemas, "information_schema")
		require.NotContains(t, schemas, "INFORMATION_SCHEMA")
		require.Equal(t, []any{tableRef("ai_b", `it's\here`)}, listTables(t, s.Harness, "ai_b", 1))

		require.Equal(t, []any{
			columnRef("ai_b", `it's\here`, "id", "UInt8"),
			columnRef("ai_b", `it's\here`, "label", "LowCardinality(String)"),
			columnRef("analytics", "events", "id", "UInt64"),
			columnRef("analytics", "events", "tenant", "String"),
			columnRef("analytics", "events", "note", "Nullable(String)"),
		}, listColumns(t, s.Harness, 10_000, [2]string{"analytics", "events"}, [2]string{"ai_b", `it's\here`}))
		require.Equal(t, []any{columnRef("analytics", "events", "id", "UInt64")}, listColumns(t, s.Harness, 1, [2]string{"analytics", "events"}))
	})

	t.Run("value encodings", func(t *testing.T) {
		s := startClickHouseWASession(t, server)
		connectionID := s.open(t)
		msg := s.result(t, connectionID, `SELECT
			toUInt64(18446744073709551615) AS u64, toInt64(-5) AS i64, toUInt32(7) AS u32, toFloat64(1.5) AS f,
			nan AS n, inf AS i, -0.0 AS nz, toDecimal64(123.456, 3) AS d,
			toDecimal128('12345678901234567890.12', 2) AS d128, toDate('2024-01-02') AS dt,
			toDateTime('2024-01-02 03:04:05', 'UTC') AS dtm, toDateTime64('2024-01-02 03:04:05.123', 3, 'UTC') AS dt64,
			[1, 2] AS arr, map('b', 1, 'a', 2) AS m, map(2, 'x', 1, 'y') AS mi, tuple(1, 'a') AS tup,
			CAST((1, 'a'), 'Tuple(x UInt8, y String)') AS ntup, CAST(NULL, 'Nullable(String)') AS nul, true AS b,
			toUUID('00000000-0000-0000-0000-000000000001') AS uuid, unhex('ff00e282') AS bin,
			toFixedString('ab', 4) AS fs, CAST('a', 'Enum8(\'a\' = 1)') AS e, toIPv4('1.2.3.4') AS ip, 1 AS `+"`1`")
		rows := clickhouseWARows(msg)
		require.Len(t, rows, 1)
		// The same values the platform's JSON.parse and JSON.stringify produced from this output
		assert.Equal(t, map[string]any{
			"1": float64(1), "u64": 18446744073709552000.0, "i64": float64(-5), "u32": float64(7), "f": 1.5,
			"n": nil, "i": nil, "nz": float64(0), "d": 123.456, "d128": 12345678901234567000.0,
			"dt": "2024-01-02", "dtm": "2024-01-02 03:04:05", "dt64": "2024-01-02 03:04:05.123",
			"arr": "[1,2]", "m": `{"b":1,"a":2}`, "mi": `{"1":"y","2":"x"}`, "tup": `[1,"a"]`, "ntup": `{"x":1,"y":"a"}`,
			"nul": nil, "b": true, "uuid": "00000000-0000-0000-0000-000000000001", "bin": "\ufffd\u0000\ufffd",
			"fs": "ab\u0000\u0000", "e": "a", "ip": "1.2.3.4",
		}, rows[0])
		assert.Equal(t, "u64", msg["fields"].([]any)[0].(map[string]any)["name"])
		assert.Len(t, msg["fields"], 25)
		assert.Equal(t, float64(1), msg["rowCount"])
		assert.Equal(t, "SELECT", msg["command"])
	})

	t.Run("statements, scripts and tab sessions", func(t *testing.T) {
		s := startClickHouseWASession(t, server)
		connectionID := s.open(t)

		msg := s.result(t, connectionID, "CREATE TABLE analytics.wa_items (id UInt32, name String) ENGINE = MergeTree ORDER BY id")
		assert.Equal(t, "CREATE", msg["command"])
		assert.Equal(t, float64(0), msg["rowCount"])
		assert.Equal(t, []any{}, msg["rows"])

		msg = s.result(t, connectionID, "INSERT INTO analytics.wa_items VALUES (1, 'one'), (2, 'two'), (3, 'three')")
		assert.Equal(t, "INSERT", msg["command"])
		assert.Equal(t, float64(3), msg["rowCount"])

		msg = s.result(t, connectionID, "SET max_threads = 3; -- keeps; going\nSELECT name, name FROM analytics.wa_items WHERE name != 'a;b' ORDER BY id;")
		assert.Equal(t, "SELECT", msg["command"])
		assert.Equal(t, []map[string]any{{"name": "one", "name_1": "one"}, {"name": "two", "name_1": "two"}, {"name": "three", "name_1": "three"}}, clickhouseWARows(msg))

		// A tab keeps its ClickHouse session, so SET and temporary tables last between its statements
		msg = s.result(t, connectionID, "SELECT getSetting('max_threads') AS t")
		assert.Equal(t, "3", fmt.Sprint(clickhouseWARows(msg)[0]["t"]))
		s.result(t, connectionID, "CREATE TEMPORARY TABLE wa_tmp (x UInt8); INSERT INTO wa_tmp VALUES (9)")
		assert.Equal(t, []map[string]any{{"x": float64(9)}}, clickhouseWARows(s.result(t, connectionID, "SELECT x FROM wa_tmp")))

		other := s.open(t)
		assert.NotEqual(t, "3", fmt.Sprint(clickhouseWARows(s.result(t, other, "SELECT getSetting('max_threads') AS t"))[0]["t"]))
		assert.Contains(t, s.failure(t, other, "SELECT x FROM wa_tmp").String("detail"), "(code 60)")

		msg = s.result(t, connectionID, "SELECT number FROM numbers(3) FORMAT JSON")
		assert.Equal(t, []map[string]any{{"number": float64(0)}, {"number": float64(1)}, {"number": float64(2)}}, clickhouseWARows(msg))

		msg = s.failure(t, connectionID, "SELECT 1 FORMAT TabSeparated")
		assert.Equal(t, "This statement returned a format the explorer can't display as a grid. Remove the FORMAT clause, or use the CLI to read the output as it is.", msg.String("error"))

		inputs := strings.Join(s.recording.Inputs(), "\n")
		assert.Contains(t, inputs, "INSERT INTO analytics.wa_items VALUES (1, 'one'), (2, 'two'), (3, 'three')")
		assert.Contains(t, inputs, "SET max_threads = 3")
		assert.Contains(t, inputs, "-- keeps; going\nSELECT name, name FROM analytics.wa_items")
	})

	t.Run("errors", func(t *testing.T) {
		s := startClickHouseWASession(t, server)
		connectionID := s.open(t)

		msg := s.failure(t, connectionID, "SELECT * FROM analytics.nope")
		assert.True(t, strings.HasPrefix(msg.String("error"), "Unknown table expression identifier 'analytics.nope'"), msg.String("error"))
		assert.Equal(t, "UNKNOWN_TABLE (code 60)", msg.String("detail"))

		msg = s.failure(t, connectionID, "SELEC 1")
		assert.True(t, strings.HasPrefix(msg.String("error"), "Syntax error: failed at position 1 (SELEC)"), msg.String("error"))
		assert.Equal(t, "SYNTAX_ERROR (code 62)", msg.String("detail"))

		msg = s.failure(t, connectionID, "SELECT 1; SELECT throwIf(1, 'stop here'); SELECT 3")
		assert.Contains(t, msg.String("error"), "stop here")
		assert.Equal(t, "FUNCTION_THROW_IF_VALUE_IS_NON_ZERO (code 395)", msg.String("detail"))
		assert.NotContains(t, strings.Join(s.recording.Inputs(), "\n"), "SELECT 3")

		s.result(t, connectionID, "SELECT 1")
	})

	t.Run("truncation", func(t *testing.T) {
		s := startClickHouseWASession(t, server)
		connectionID := s.open(t)

		msg := s.result(t, connectionID, "SELECT number FROM numbers(5000)")
		assert.Len(t, msg["rows"], webaccess.MaxRows)
		assert.Equal(t, true, msg["isTruncated"])
		assert.Greater(t, msg["rowCount"].(float64), float64(webaccess.MaxRows))

		msg = s.result(t, connectionID, "SELECT number FROM numbers(1000)")
		assert.Len(t, msg["rows"], 1000)
		assert.Equal(t, false, msg["isTruncated"])

		msg = s.failure(t, connectionID, "SELECT repeat('x', 100000) AS s FROM numbers(200)")
		assert.Equal(t, "This statement returned more than the 16 MB a browser session can hold. Narrow the query, or use the CLI with your own client to read the full result.", msg.String("error"))
		assert.NotContains(t, msg, "detail")
	})

	t.Run("cancel", func(t *testing.T) {
		s := startClickHouseWASession(t, server)
		connectionID := s.open(t)
		marker := "wa_cancel_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
		id := s.sendQuery(connectionID, clickhouseWASlowQuery+", log_comment = '"+marker+"'")
		server.waitRunningQuery(t, marker)
		s.Send(map[string]any{"type": "cancel", "connectionId": connectionID})
		msg := s.Expect("error", stepTimeout)
		assert.Equal(t, id, msg.String("id"))
		assert.Equal(t, "Query cancelled", msg.String("error"))
		assert.NotContains(t, msg, "detail")
		server.waitNoRunningQuery(t, marker)

		s.result(t, connectionID, "SELECT 1")
	})

	t.Run("server-side kill", func(t *testing.T) {
		s := startClickHouseWASession(t, server)
		connectionID := s.open(t)
		marker := "wa_kill_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
		id := s.sendQuery(connectionID, clickhouseWASlowQuery+", log_comment = '"+marker+"'")
		server.waitRunningQuery(t, marker)
		server.mustExec(t, fmt.Sprintf("KILL QUERY WHERE query LIKE '%%%s%%' AND query NOT LIKE '%%KILL%%' SYNC", marker))
		msg := s.Expect("error", stepTimeout)
		assert.Equal(t, id, msg.String("id"))
		assert.True(t, strings.HasPrefix(msg.String("error"), "Query was cancelled"), msg.String("error"))
		assert.Equal(t, "QUERY_WAS_CANCELLED (code 394)", msg.String("detail"))
		s.result(t, connectionID, "SELECT 1")
	})

	t.Run("gateway connection lost", func(t *testing.T) {
		s := startClickHouseWASession(t, server)
		connectionID := s.open(t)
		marker := "wa_lost_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
		s.sendQuery(connectionID, clickhouseWASlowQuery+", log_comment = '"+marker+"'")
		server.waitRunningQuery(t, marker)
		s.dialer.dropAll()
		msg := s.Expect("connection-closed", stepTimeout)
		assert.Equal(t, connectionID, msg.String("connectionId"))
		assert.Equal(t, "Session ended", msg.String("reason"))
		s.NoMessage(500 * time.Millisecond)
		server.mustExec(t, fmt.Sprintf("KILL QUERY WHERE query LIKE '%%%s%%' AND query NOT LIKE '%%KILL%%'", marker))
	})

	t.Run("connections and quit", func(t *testing.T) {
		s := startClickHouseWASession(t, server)
		first := s.open(t)
		for i := 1; i < 20; i++ {
			s.open(t)
		}
		id := uuid.NewString()
		s.Send(map[string]any{"type": "open-connection", "id": id})
		msg := s.Expect("connection-open-failed", stepTimeout)
		assert.Equal(t, id, msg.String("id"))
		assert.Equal(t, "Maximum 20 connections per session reached", msg.String("error"))

		marker := "wa_close_" + strings.ReplaceAll(uuid.NewString()[:8], "-", "")
		s.sendQuery(first, clickhouseWASlowQuery+", log_comment = '"+marker+"'")
		server.waitRunningQuery(t, marker)
		s.Send(map[string]any{"type": "close-connection", "connectionId": first})
		server.waitNoRunningQuery(t, marker)
		assert.Equal(t, "Connection not found", s.query(t, first, "SELECT 1").String("error"))
		s.open(t)

		s.Send(map[string]any{"type": "control", "data": "quit"})
		assert.Equal(t, "Goodbye", s.Expect("session_end", stepTimeout).String("reason"))
		assert.NoError(t, s.WaitClosed(stepTimeout))
	})

	t.Run("blocked command", func(t *testing.T) {
		s := startClickHouseWASession(t, server, `(?i)\bDROP\b`)
		connectionID := s.open(t)
		msg := s.failure(t, connectionID, "DROP TABLE analytics.events")
		assert.Equal(t, "This statement is blocked by the command blocking policy on this account. ", msg.String("error"))
		assert.Equal(t, "ACCESS_DENIED (code 497)", msg.String("detail"))
		assert.Equal(t, "2", strings.TrimSpace(server.mustExec(t, "SELECT count() FROM analytics.events")))

		var blocked bool
		for _, entry := range s.recording.Entries {
			if entry.Input == "DROP TABLE analytics.events" && strings.HasPrefix(entry.Output, "BLOCKED") {
				blocked = true
			}
		}
		assert.True(t, blocked, "the recording shows the refusal")
		s.result(t, connectionID, "SELECT 1")
	})

	t.Run("client file features stay off", func(t *testing.T) {
		s := startClickHouseWASession(t, server)
		connectionID := s.open(t)
		target := fmt.Sprintf("%s/clickhouse-wa-%s", os.TempDir(), uuid.NewString())

		msg := s.failure(t, connectionID, "SELECT 1 INTO OUTFILE '"+target+"'")
		assert.Equal(t, "INTO_OUTFILE_NOT_ALLOWED (code 358)", msg.String("detail"))
		assert.NoFileExists(t, target)

		msg = s.failure(t, connectionID, "INSERT INTO analytics.events FROM INFILE '/etc/hosts' FORMAT CSV")
		assert.Equal(t, "UNKNOWN_TYPE_OF_QUERY (code 78)", msg.String("detail"))
		assert.Equal(t, "2", strings.TrimSpace(server.mustExec(t, "SELECT count() FROM analytics.events")))
	})

	t.Run("unreachable server fails setup", func(t *testing.T) {
		proxy := chproxy.NewClickHouseProxy(chproxy.ClickHouseProxyConfig{
			TargetAddr: server.addr,
			Username:   clickhouseWAUser,
			Password:   "wrong-password",
			SessionID:  "00000000-0000-4000-8000-000000000001",
		})
		h := workertest.Start(t, webaccesstest.Config{
			ResourceType: session.ResourceTypeClickhouse,
			Init:         webaccess.Init{ResourceName: "e2e-clickhouse"},
			Credentials:  &session.PAMCredentials{Username: clickhouseWAUser},
			Proxy:        proxy.HandleConnection,
			Handler:      chwebaccess.Serve,
		})
		msg := h.Expect("output", stepTimeout)
		assert.Equal(t, "Failed to connect: Could not reach ClickHouse through the gateway. Check that the account's host and port are correct and that the gateway can reach them.\n", msg.String("data"))
		requireSetupFailed(t, h)
	})
}
