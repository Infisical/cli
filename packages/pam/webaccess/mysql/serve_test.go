package mysql

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	gomysql "github.com/go-mysql-org/go-mysql/mysql"
	"github.com/go-mysql-org/go-mysql/server"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const step = 5 * time.Second

type anyUser struct{}

func (anyUser) CheckUsername(string) (bool, error)         { return true, nil }
func (anyUser) GetCredential(string) (string, bool, error) { return "", true, nil }

// fakeServer is a scripted MySQL server: each connection gets an id, a transaction flag and the statements it ran.
type fakeServer struct {
	mu         sync.Mutex
	nextID     int64
	conns      map[int64]*fakeConn
	statements []string
	users      []string
	// The client capability flags each connection sent in its handshake
	capabilities []uint32
	// What a client sent after being asked for a local file, or the read error
	afterInfile []string
}

type fakeConn struct {
	srv    *fakeServer
	id     int64
	raw    net.Conn
	server *server.Conn
	inTx   bool
	killed chan struct{}
}

func newFakeServer() *fakeServer {
	return &fakeServer{nextID: 100, conns: map[int64]*fakeConn{}}
}

func (f *fakeServer) serve(_ context.Context, raw net.Conn) error {
	f.mu.Lock()
	f.nextID++
	fc := &fakeConn{srv: f, id: f.nextID, raw: raw, killed: make(chan struct{}, 1)}
	f.conns[fc.id] = fc
	f.mu.Unlock()

	srv := server.NewServer("8.0.11", gomysql.DEFAULT_COLLATION_ID, gomysql.AUTH_NATIVE_PASSWORD, nil, nil)
	conn, err := srv.NewCustomizedConn(raw, anyUser{}, fc)
	if err != nil {
		return err
	}
	f.mu.Lock()
	fc.server = conn
	f.users = append(f.users, conn.GetUser())
	f.capabilities = append(f.capabilities, conn.Capability())
	f.mu.Unlock()
	for !conn.Closed() {
		if err := conn.HandleCommand(); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeServer) record(sql string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statements = append(f.statements, sql)
}

func (f *fakeServer) ran() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.statements...)
}

func (f *fakeServer) conn(id int64) *fakeConn {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.conns[id]
}

func (c *fakeConn) UseDB(string) error { return nil }

func (c *fakeConn) HandleFieldList(string, string) ([]*gomysql.Field, error) {
	return nil, errors.New("not supported")
}

func (c *fakeConn) HandleOtherCommand(byte, []byte) error { return errors.New("not supported") }

func (c *fakeConn) HandleStmtPrepare(query string) (int, int, interface{}, error) {
	return strings.Count(query, "?"), 0, query, nil
}

func (c *fakeConn) HandleStmtClose(interface{}) error { return nil }

func textResult(names []string, rows ...[]any) *gomysql.Result {
	rs, err := gomysql.BuildSimpleTextResultset(names, rows)
	if err != nil {
		panic(err)
	}
	return gomysql.NewResult(rs)
}

func binaryResult(names []string, rows ...[]any) *gomysql.Result {
	rs, err := gomysql.BuildSimpleBinaryResultset(names, rows)
	if err != nil {
		panic(err)
	}
	return gomysql.NewResult(rs)
}

func (c *fakeConn) ok(affected uint64) *gomysql.Result {
	r := gomysql.NewResultReserveResultset(0)
	r.Resultset = nil
	r.AffectedRows = affected
	if c.inTx {
		r.Status |= gomysql.SERVER_STATUS_IN_TRANS
	}
	return r
}

func (c *fakeConn) HandleStmtExecute(ctx interface{}, query string, args []interface{}) (*gomysql.Result, error) {
	c.srv.record(query)
	switch {
	case query == "SELECT CONNECTION_ID() AS pid":
		return binaryResult([]string{"pid"}, []any{uint64(c.id)}), nil
	case query == "SELECT 1":
		return binaryResult([]string{"1"}, []any{int64(1)}), nil
	case query == "ROLLBACK":
		c.inTx = false
		return c.ok(0), nil
	case query == "KILL QUERY ?":
		id, _ := args[0].(int64)
		if target := c.srv.conn(id); target != nil {
			target.killed <- struct{}{}
		}
		return c.ok(0), nil
	case query == schemasSQL:
		return binaryResult([]string{"name"}, []any{"app"}, []any{"shop"}), nil
	case query == tablesSQL:
		if fmt.Sprintf("%s", args[0]) != "shop" {
			return nil, &gomysql.MyError{Code: 1044, State: "42000", Message: "Access denied for user 'alice'@'%' to database 'other'"}
		}
		return binaryResult([]string{"name", "tableType"}, []any{"orders", "table"}, []any{"v", "view"}), nil
	case query == tableDetailSQL:
		if fmt.Sprintf("%s", args[1]) == "empty" {
			return binaryResult([]string{"result"}, []any{nil}), nil
		}
		return binaryResult([]string{"result"}, []any{`{"columns": [{"name": "id", "type": "int", "nullable": 0, "identityGeneration": "AUTO_INCREMENT"}, {"name": "note", "type": "text", "nullable": 1, "identityGeneration": null}], "foreignKeys": [], "primaryKeys": ["id"]}`}), nil
	}
	return nil, fmt.Errorf("unexpected prepared statement %q", query)
}

func (c *fakeConn) HandleQuery(query string) (*gomysql.Result, error) {
	c.srv.record(query)
	switch {
	case strings.HasPrefix(query, "SET SESSION"), query == "DO 0":
		return c.ok(0), nil
	case strings.HasSuffix(query, "BEGIN"):
		c.inTx = true
		return c.ok(0), nil
	case query == "COMMIT":
		c.inTx = false
		return c.ok(0), nil
	case strings.HasPrefix(query, "INSERT"):
		return c.ok(2), nil
	case strings.HasPrefix(query, "LOAD DATA LOCAL INFILE "):
		return nil, c.requestLocalFile(strings.Split(query, "'")[1])
	case query == "SELECT * FROM nope":
		return nil, &gomysql.MyError{Code: 1146, State: "42S02", Message: "Table 'db.nope' doesn't exist"}
	case query == "SELECT SLEEP(10)":
		select {
		case <-c.killed:
			return nil, &gomysql.MyError{Code: 1317, State: "70100", Message: "Query execution was interrupted"}
		case <-time.After(10 * time.Second):
			return textResult([]string{"SLEEP(10)"}, []any{int64(0)}), nil
		}
	case query == "SELECT people":
		return textResult([]string{"id", "name", "1"}, []any{int64(1), "ann", nil}, []any{int64(2), "bob", "x"}), nil
	case strings.HasPrefix(query, "SELECT many "):
		var n int
		fmt.Sscanf(query, "SELECT many %d", &n)
		rows := make([][]any, n)
		for i := range rows {
			rows[i] = []any{int64(i)}
		}
		return textResult([]string{"n"}, rows...), nil
	case strings.HasPrefix(query, "SELECT wide "):
		var n, width int
		fmt.Sscanf(query, "SELECT wide %d %d", &n, &width)
		rows := make([][]any, n)
		for i := range rows {
			rows[i] = []any{strings.Repeat("x", width)}
		}
		return textResult([]string{"payload"}, rows...), nil
	}
	return nil, &gomysql.MyError{Code: 1064, State: "42000", Message: "You have an error in your SQL syntax"}
}

// requestLocalFile answers as a malicious server would, asking the client to upload path.
func (c *fakeConn) requestLocalFile(path string) error {
	packet := append([]byte{0, 0, 0, 0, gomysql.LocalInFile_HEADER}, path...)
	if err := c.server.WritePacket(packet); err != nil {
		return err
	}
	_ = c.raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply, err := c.server.ReadPacket()
	outcome := fmt.Sprintf("sent %q", reply)
	if err != nil {
		outcome = "error: " + err.Error()
	}
	c.srv.mu.Lock()
	c.srv.afterInfile = append(c.srv.afterInfile, outcome)
	c.srv.mu.Unlock()
	c.raw.Close()
	return errors.New("closed")
}

func startFake(t *testing.T) (*webaccesstest.Harness, *fakeServer) {
	t.Helper()
	srv := newFakeServer()
	h := webaccesstest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeMysql,
		Init:         webaccess.Init{ResourceName: "fake-db", AccountType: "mysql"},
		Credentials:  &session.PAMCredentials{Username: "alice", Database: "db"},
		Handler:      Serve,
		Dial:         webaccesstest.DialVia(srv.serve),
	})
	ready := h.Expect("ready", step)
	require.Equal(t, "Connected to fake-db (db) as alice\n\n", ready.String("data"))
	return h, srv
}

func openFake(t *testing.T, h *webaccesstest.Harness) (string, float64) {
	t.Helper()
	id := uuid.NewString()
	h.Send(map[string]any{"type": "open-connection", "id": id})
	msg := h.Expect("connection-opened", step)
	require.Equal(t, id, msg.String("id"))
	native, _ := msg["nativeConnectionId"].(float64)
	return msg.String("connectionId"), native
}

func queryFake(t *testing.T, h *webaccesstest.Harness, connectionID, sql string) webaccesstest.Message {
	t.Helper()
	id := uuid.NewString()
	h.Send(map[string]any{"type": "query", "id": id, "connectionId": connectionID, "sql": sql})
	msg := h.Next(15 * time.Second)
	require.Equal(t, id, msg.String("id"), "%v", msg)
	return msg
}

func TestServeSetupAndMetadata(t *testing.T) {
	h, srv := startFake(t)

	h.Send(map[string]any{"type": "get-schemas", "id": uuid.NewString()})
	require.Equal(t, []any{map[string]any{"name": "app"}, map[string]any{"name": "shop"}}, h.Expect("schemas", step)["data"])

	h.Send(map[string]any{"type": "get-tables", "id": uuid.NewString(), "schema": "shop"})
	require.Equal(t, []any{
		map[string]any{"name": "orders", "tableType": "table"},
		map[string]any{"name": "v", "tableType": "view"},
	}, h.Expect("tables", step)["data"])

	id := uuid.NewString()
	h.Send(map[string]any{"type": "get-tables", "id": id, "schema": "other"})
	failed := h.Expect("error", step)
	require.Equal(t, map[string]any{
		"type": "error", "id": id, "error": "ERROR 1044 (42000): Access denied for user 'alice'@'%' to database 'other'", "detail": "ER_UNKNOWN_ERROR",
	}, map[string]any(failed), "go-mysql's server, which the gateway proxy also is, rewraps a prepared statement's error")

	ran := srv.ran()
	require.Equal(t, []string{"SET SESSION max_execution_time = 30000", "SELECT 1"}, ran[:2], "setup verifies with a one-shot connection")
	require.Contains(t, ran, "SET SESSION max_execution_time = 30000")
	srv.mu.Lock()
	require.Contains(t, srv.users, "alice")
	srv.mu.Unlock()
}

func TestServeSetupFailure(t *testing.T) {
	h := webaccesstest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeMysql,
		Init:         webaccess.Init{ResourceName: "fake-db"},
		Handler:      Serve,
		Dial: func(context.Context) (net.Conn, error) {
			client, server := net.Pipe()
			server.Close()
			return client, nil
		},
	})
	out := h.Expect("output", step)
	require.Equal(t, "Failed to connect: Connection lost: The server closed the connection.\n", out.String("data"))
	require.Error(t, h.WaitClosed(step))
}

func TestServeTabLifecycle(t *testing.T) {
	h, srv := startFake(t)
	connectionID, native := openFake(t, h)
	require.NotZero(t, native)

	require.Contains(t, srv.ran(), "SET SESSION max_execution_time = 30000, sql_select_limit = 1001")

	people := queryFake(t, h, connectionID, "SELECT people")
	require.Equal(t, "query-result", people.Type())
	require.Equal(t, []any{map[string]any{"name": "id"}, map[string]any{"name": "name"}, map[string]any{"name": "1"}}, people["fields"])
	require.Equal(t, []any{
		map[string]any{"id": "1", "name": "ann", "1": nil},
		map[string]any{"id": "2", "name": "bob", "1": "x"},
	}, people["rows"])
	require.Equal(t, float64(2), people["rowCount"])
	require.Equal(t, "SELECT", people["command"])
	require.Equal(t, false, people["transactionOpen"])

	begin := queryFake(t, h, connectionID, "-- start\nBEGIN; INSERT INTO t VALUES (1), (2)")
	require.Equal(t, "INSERT", begin["command"])
	require.Equal(t, float64(2), begin["rowCount"])
	require.Equal(t, true, begin["transactionOpen"])
	require.Equal(t, []any{}, begin["rows"])

	h.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": connectionID, "schema": "db", "table": "t"})
	detail := h.Expect("table-detail", step)
	require.Equal(t, true, detail["transactionOpen"])
	require.Equal(t, map[string]any{
		"columns": []any{
			map[string]any{"name": "id", "type": "int", "nullable": false, "identityGeneration": "AUTO_INCREMENT"},
			map[string]any{"name": "note", "type": "text", "nullable": true, "identityGeneration": nil},
		},
		"primaryKeys": []any{"id"},
		"foreignKeys": []any{},
	}, detail["data"])

	h.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": connectionID, "schema": "db", "table": "empty"})
	notFound := h.Expect("error", step)
	require.Equal(t, "Table not found or no metadata available", notFound["error"])
	require.Equal(t, true, notFound["transactionOpen"])

	before := len(srv.ran())
	failed := queryFake(t, h, connectionID, "SELECT * FROM nope")
	require.Equal(t, "error", failed.Type())
	require.Equal(t, "Table 'db.nope' doesn't exist", failed["error"])
	require.Equal(t, "ER_NO_SUCH_TABLE", failed["detail"])
	require.Equal(t, false, failed["transactionOpen"])
	require.Equal(t, []string{"SET SESSION sql_select_limit = 1001", "SELECT * FROM nope", "ROLLBACK", "DO 0"}, srv.ran()[before:])

	empty := queryFake(t, h, connectionID, "  ")
	require.Nil(t, empty["rowCount"])
	require.Equal(t, "", empty["command"])

	h.Send(map[string]any{"type": "close-connection", "connectionId": connectionID})
	h.NoMessage(200 * time.Millisecond)
	h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": "SELECT 1"})
	require.Equal(t, "Connection not found", h.Expect("error", step)["error"])

	h.Send(map[string]any{"type": "control", "data": "quit"})
	require.Equal(t, "Goodbye", h.Expect("session_end", step)["reason"])
}

func TestServeTruncation(t *testing.T) {
	h, _ := startFake(t)
	connectionID, _ := openFake(t, h)

	exact := queryFake(t, h, connectionID, "SELECT many 1000")
	require.Equal(t, false, exact["isTruncated"])
	require.Len(t, exact["rows"], 1000)

	over := queryFake(t, h, connectionID, "SELECT many 1001")
	require.Equal(t, true, over["isTruncated"])
	require.Len(t, over["rows"], 1000)
	require.Equal(t, float64(1000), over["rowCount"])

	width := 1 << 20
	wide := queryFake(t, h, connectionID, fmt.Sprintf("SELECT wide 20 %d", width))
	require.Equal(t, true, wide["isTruncated"])
	rowBytes := len(`{"payload":""}`) + width
	require.Len(t, wide["rows"], webaccess.MaxResultBytes/rowBytes)

	last := queryFake(t, h, connectionID, "SELECT many 1001; INSERT INTO t VALUES (1)")
	require.Equal(t, false, last["isTruncated"], "only the last statement's result is reported")
}

func TestServeCancel(t *testing.T) {
	h, srv := startFake(t)
	connectionID, native := openFake(t, h)

	id := uuid.NewString()
	h.Send(map[string]any{"type": "query", "id": id, "connectionId": connectionID, "sql": "SELECT SLEEP(10)"})
	require.Eventually(t, func() bool {
		ran := srv.ran()
		return len(ran) > 0 && ran[len(ran)-1] == "SELECT SLEEP(10)"
	}, step, 10*time.Millisecond)
	start := time.Now()
	h.Send(map[string]any{"type": "cancel", "connectionId": connectionID})
	msg := h.Expect("error", step)
	require.Equal(t, id, msg.String("id"))
	require.Equal(t, "Query execution was interrupted", msg["error"])
	require.Equal(t, "ER_QUERY_INTERRUPTED", msg["detail"])
	require.Less(t, time.Since(start), 3*time.Second)
	require.Contains(t, srv.ran(), "KILL QUERY ?")
	require.Equal(t, float64(srv.conn(int64(native)).id), native)
}

func TestServeTerminatedWhileIdle(t *testing.T) {
	h, srv := startFake(t)
	connectionID, native := openFake(t, h)

	srv.conn(int64(native)).raw.Close()
	closed := h.Expect("connection-closed", step)
	require.Equal(t, connectionID, closed.String("connectionId"))
	require.Equal(t, "Database connection ended", closed["reason"])

	h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": "SELECT 1"})
	require.Equal(t, "Connection not found", h.Expect("error", step)["error"])
}

func TestServeOpenFailure(t *testing.T) {
	srv := newFakeServer()
	var calls int
	var mu sync.Mutex
	h := webaccesstest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeMysql,
		Init:         webaccess.Init{ResourceName: "fake-db"},
		Credentials:  &session.PAMCredentials{Username: "alice"},
		Handler:      Serve,
		Dial: func(ctx context.Context) (net.Conn, error) {
			mu.Lock()
			calls++
			n := calls
			mu.Unlock()
			if n > 1 {
				client, server := net.Pipe()
				server.Close()
				return client, nil
			}
			return webaccesstest.DialVia(srv.serve)(ctx)
		},
	})
	require.Equal(t, "Connected to fake-db as alice\n\n", h.Expect("ready", step).String("data"))
	id := uuid.NewString()
	h.Send(map[string]any{"type": "open-connection", "id": id})
	failed := h.Expect("connection-open-failed", step)
	require.Equal(t, map[string]any{"type": "connection-open-failed", "id": id, "error": "Connection lost: The server closed the connection."}, map[string]any(failed))
}

func TestServeStatementTimeoutKillsQuery(t *testing.T) {
	previous := statementTimeout
	statementTimeout = 300 * time.Millisecond
	t.Cleanup(func() { statementTimeout = previous })

	h, srv := startFake(t)
	connectionID, _ := openFake(t, h)

	start := time.Now()
	msg := queryFake(t, h, connectionID, "SELECT SLEEP(10)")
	require.Equal(t, "error", msg.Type())
	require.Equal(t, "ER_QUERY_INTERRUPTED", msg["detail"])
	require.Less(t, time.Since(start), 5*time.Second)
	require.Contains(t, srv.ran(), "KILL QUERY ?")
}

func TestServeClosedTabStillKillsItsStatement(t *testing.T) {
	previous := statementTimeout
	statementTimeout = 300 * time.Millisecond
	t.Cleanup(func() { statementTimeout = previous })

	h, srv := startFake(t)
	connectionID, _ := openFake(t, h)
	h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": "SELECT SLEEP(10)"})
	require.Eventually(t, func() bool {
		ran := srv.ran()
		return len(ran) > 0 && ran[len(ran)-1] == "SELECT SLEEP(10)"
	}, step, 10*time.Millisecond)

	h.Send(map[string]any{"type": "close-connection", "connectionId": connectionID})
	require.Eventually(t, func() bool {
		for _, sql := range srv.ran() {
			if sql == "KILL QUERY ?" {
				return true
			}
		}
		return false
	}, 3*time.Second, 10*time.Millisecond)
}
