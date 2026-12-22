package webaccess_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const wait = 5 * time.Second

type fakeDialect struct {
	verifyErr   error
	openErr     error
	openDelay   time.Duration
	schemasErr  error
	columnsErr  error
	opened      atomic.Int32
	mu          sync.Mutex
	connections []*fakeConnection
	listLimits  []int

	// Ends each connection with this reason as the explorer reads its native ID, just after opening it
	endsAsOpened string
}

func (d *fakeDialect) Name() string                 { return "Fake" }
func (d *fakeDialect) Verify(context.Context) error { return d.verifyErr }
func (d *fakeDialect) MetadataError(err error) *webaccess.QueryError {
	return &webaccess.QueryError{Message: err.Error(), Detail: "metadata detail"}
}

func (d *fakeDialect) FetchSchemas(context.Context) ([]webaccess.SchemaInfo, error) {
	if d.schemasErr != nil {
		return nil, d.schemasErr
	}
	return []webaccess.SchemaInfo{{Name: "public"}}, nil
}

func (d *fakeDialect) FetchTables(_ context.Context, schema string) ([]webaccess.TableInfo, error) {
	if schema == "empty" {
		return nil, nil
	}
	return []webaccess.TableInfo{{Name: "users", TableType: "table"}}, nil
}

func (d *fakeDialect) FetchTableList(_ context.Context, schema string, limit int) ([]webaccess.TableRef, error) {
	d.mu.Lock()
	d.listLimits = append(d.listLimits, limit)
	d.mu.Unlock()
	if schema == "empty" {
		return nil, nil
	}
	return []webaccess.TableRef{{SchemaName: schema, TableName: "users"}, {SchemaName: "audit", TableName: "events"}}, nil
}

func (d *fakeDialect) FetchColumnsForTables(_ context.Context, tables []webaccess.TableRef, limit int) ([]webaccess.SchemaColumn, error) {
	if d.columnsErr != nil {
		return nil, d.columnsErr
	}
	var columns []webaccess.SchemaColumn
	for _, table := range tables {
		for _, name := range []string{"id", "email"} {
			columns = append(columns, webaccess.SchemaColumn{SchemaName: table.SchemaName, TableName: table.TableName, Name: name, Type: "text"})
		}
	}
	return columns[:min(len(columns), limit)], nil
}

func (d *fakeDialect) lastListLimit() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.listLimits[len(d.listLimits)-1]
}

func (d *fakeDialect) Open(ctx context.Context, onTerminated func(string)) (webaccess.Connection, error) {
	if d.openDelay > 0 {
		select {
		case <-time.After(d.openDelay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if d.openErr != nil {
		return nil, d.openErr
	}
	id := int64(d.opened.Add(1))
	c := &fakeConnection{id: id, terminate: onTerminated, release: make(chan struct{}), endsAsOpened: d.endsAsOpened}
	d.mu.Lock()
	d.connections = append(d.connections, c)
	d.mu.Unlock()
	return c, nil
}

func (d *fakeDialect) connection(i int) *fakeConnection {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.connections[i]
}

type fakeConnection struct {
	id        int64
	terminate func(string)
	release   chan struct{}
	cancelled atomic.Int32
	closed    atomic.Int32
	running   atomic.Int32

	endsAsOpened string
}

func (c *fakeConnection) NativeID() *int64 {
	if c.endsAsOpened != "" {
		c.terminate(c.endsAsOpened)
	}
	return &c.id
}
func (c *fakeConnection) Cancel() { c.cancelled.Add(1); c.releaseOnce() }
func (c *fakeConnection) Close()  { c.closed.Add(1); c.releaseOnce() }

func (c *fakeConnection) releaseOnce() {
	defer func() { _ = recover() }()
	close(c.release)
}

func (c *fakeConnection) TableDetail(_ context.Context, schema, table string) (*webaccess.TableDetailResult, error) {
	if table == "missing" {
		return nil, &webaccess.QueryError{Message: "Table not found or no metadata available", TransactionOpen: true}
	}
	return &webaccess.TableDetailResult{TransactionOpen: false, Data: webaccess.TableDetail{
		Columns: []webaccess.Column{{Name: "id", Type: "int4"}},
	}}, nil
}

func (c *fakeConnection) Query(ctx context.Context, sql string) (*webaccess.QueryResult, error) {
	c.running.Add(1)
	defer c.running.Add(-1)
	switch {
	case sql == "block":
		select {
		case <-c.release:
			return nil, &webaccess.QueryError{Message: "canceling statement due to user request"}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	case sql == "fail":
		return nil, &webaccess.QueryError{Message: "boom", Detail: "d", Hint: "h", Messages: []string{"notice"}, TransactionOpen: false}
	case sql == "plain error":
		return nil, errors.New("plain")
	case strings.HasPrefix(sql, "echo "):
		row := webaccess.NewRow(2)
		row.Set("b", strings.TrimPrefix(sql, "echo "))
		row.Set("a", nil)
		count := int64(1)
		return &webaccess.QueryResult{
			Rows:            []*webaccess.Row{row},
			Fields:          []webaccess.Field{{Name: "b"}, {Name: "a"}},
			RowCount:        &count,
			Command:         "SELECT",
			TransactionOpen: true,
			ExecutionTimeMs: 3,
		}, nil
	default:
		return &webaccess.QueryResult{Command: "CREATE"}, nil
	}
}

func startExplorer(t *testing.T, dialect *fakeDialect) *webaccesstest.Harness {
	t.Helper()
	return webaccesstest.Start(t, webaccesstest.Config{
		ResourceType: "fake",
		Init:         webaccess.Init{ResourceName: "orders-db"},
		Credentials:  &session.PAMCredentials{Username: "app", Database: "orders"},
		Handler: func(ctx context.Context, s *webaccess.Session) error {
			return webaccess.ServeDataExplorer(ctx, s, dialect)
		},
	})
}

func openTab(t *testing.T, h *webaccesstest.Harness) string {
	t.Helper()
	id := uuid.NewString()
	h.Send(map[string]any{"type": "open-connection", "id": id})
	msg := h.Expect("connection-opened", wait)
	require.Equal(t, id, msg.String("id"))
	return msg.String("connectionId")
}

func TestDataExplorerReady(t *testing.T) {
	h := startExplorer(t, &fakeDialect{})
	ready := h.Expect("ready", wait)
	require.Equal(t, "Connected to orders-db (orders) as app\n\n", ready.String("data"))
	require.Equal(t, "", ready.String("prompt"))
}

func TestDataExplorerReadyWithoutDatabase(t *testing.T) {
	h := webaccesstest.Start(t, webaccesstest.Config{
		Init:        webaccess.Init{ResourceName: "cache"},
		Credentials: &session.PAMCredentials{Username: "app"},
		Handler: func(ctx context.Context, s *webaccess.Session) error {
			return webaccess.ServeDataExplorer(ctx, s, &fakeDialect{})
		},
	})
	require.Equal(t, "Connected to cache as app\n\n", h.Expect("ready", wait).String("data"))
}

func TestDataExplorerSetupFailure(t *testing.T) {
	h := startExplorer(t, &fakeDialect{verifyErr: errors.New("connection refused")})
	msg := h.Expect("output", wait)
	require.Equal(t, "Failed to connect: connection refused\n", msg.String("data"))
	err := h.WaitClosed(wait)
	require.ErrorContains(t, err, "connection refused")
}

func TestDataExplorerQueryRoundTrip(t *testing.T) {
	h := startExplorer(t, &fakeDialect{})
	h.Expect("ready", wait)
	connectionID := openTab(t, h)

	id := uuid.NewString()
	h.Send(map[string]any{"type": "query", "id": id, "connectionId": connectionID, "sql": "echo <&>"})
	msg := h.Expect("query-result", wait)
	require.Equal(t, id, msg.String("id"))
	require.Equal(t, connectionID, msg.String("connectionId"))
	require.Equal(t, []any{map[string]any{"b": "<&>", "a": nil}}, msg["rows"])
	require.Equal(t, []any{map[string]any{"name": "b"}, map[string]any{"name": "a"}}, msg["fields"])
	require.Equal(t, float64(1), msg["rowCount"])
	require.Equal(t, false, msg["isTruncated"])
	require.Equal(t, true, msg["transactionOpen"])
	require.Equal(t, "SELECT", msg["command"])
	require.Equal(t, float64(3), msg["executionTimeMs"])
	_, hasMessages := msg["messages"]
	require.False(t, hasMessages)

	h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": "create"})
	msg = h.Expect("query-result", wait)
	require.Equal(t, []any{}, msg["rows"])
	require.Equal(t, []any{}, msg["fields"])
	require.Nil(t, msg["rowCount"])
	require.Contains(t, msg, "rowCount")
}

func TestDataExplorerQueryErrors(t *testing.T) {
	h := startExplorer(t, &fakeDialect{})
	h.Expect("ready", wait)
	connectionID := openTab(t, h)

	id := uuid.NewString()
	h.Send(map[string]any{"type": "query", "id": id, "connectionId": connectionID, "sql": "fail"})
	msg := h.Expect("error", wait)
	require.Equal(t, map[string]any{
		"type": "error", "id": id, "connectionId": connectionID, "transactionOpen": false,
		"error": "boom", "detail": "d", "hint": "h", "messages": []any{"notice"},
	}, map[string]any(msg))

	h.Send(map[string]any{"type": "query", "id": id, "connectionId": connectionID, "sql": "plain error"})
	msg = h.Expect("error", wait)
	require.Equal(t, "plain", msg.String("error"))
	require.Equal(t, false, msg["transactionOpen"])

	h.Send(map[string]any{"type": "query", "id": id, "connectionId": uuid.NewString(), "sql": "echo x"})
	msg = h.Expect("error", wait)
	require.Equal(t, "Connection not found", msg.String("error"))
	require.NotContains(t, msg, "transactionOpen")
}

func TestDataExplorerTableDetail(t *testing.T) {
	h := startExplorer(t, &fakeDialect{})
	h.Expect("ready", wait)
	connectionID := openTab(t, h)

	h.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": connectionID, "schema": "public", "table": "users"})
	msg := h.Expect("table-detail", wait)
	require.Equal(t, map[string]any{
		"columns":     []any{map[string]any{"name": "id", "type": "int4", "nullable": false, "identityGeneration": nil}},
		"primaryKeys": []any{},
		"foreignKeys": []any{},
	}, msg["data"])
	require.Equal(t, false, msg["transactionOpen"])

	h.Send(map[string]any{"type": "get-table-detail", "id": uuid.NewString(), "connectionId": connectionID, "schema": "public", "table": "missing"})
	msg = h.Expect("error", wait)
	require.Equal(t, "Table not found or no metadata available", msg.String("error"))
	require.Equal(t, true, msg["transactionOpen"])
}

func TestDataExplorerMetadata(t *testing.T) {
	dialect := &fakeDialect{}
	h := startExplorer(t, dialect)
	h.Expect("ready", wait)

	id := uuid.NewString()
	h.Send(map[string]any{"type": "get-schemas", "id": id})
	msg := h.Expect("schemas", wait)
	require.Equal(t, id, msg.String("id"))
	require.Equal(t, []any{map[string]any{"name": "public"}}, msg["data"])

	h.Send(map[string]any{"type": "get-tables", "id": id, "schema": "public"})
	msg = h.Expect("tables", wait)
	require.Equal(t, []any{map[string]any{"name": "users", "tableType": "table"}}, msg["data"])

	h.Send(map[string]any{"type": "get-tables", "id": id, "schema": "empty"})
	require.Equal(t, []any{}, h.Expect("tables", wait)["data"])

	dialect.schemasErr = errors.New("permission denied for schema")
	h.Send(map[string]any{"type": "get-schemas", "id": id})
	msg = h.Expect("error", wait)
	require.Equal(t, map[string]any{"type": "error", "id": id, "error": "permission denied for schema", "detail": "metadata detail"}, map[string]any(msg))
}

func TestDataExplorerListsTablesAndColumnsForThePlatform(t *testing.T) {
	dialect := &fakeDialect{}
	h := startExplorer(t, dialect)
	h.Expect("ready", wait)

	id := uuid.NewString()
	h.Send(map[string]any{"type": "get-table-list", "id": id, "schema": "public", "limit": 10_000})
	msg := h.Expect("table-list", wait)
	require.Equal(t, id, msg.String("id"))
	require.Equal(t, []any{
		map[string]any{"schemaName": "public", "tableName": "users"},
		map[string]any{"schemaName": "audit", "tableName": "events"},
	}, msg["data"])
	require.Equal(t, 10_000, dialect.lastListLimit())

	h.Send(map[string]any{"type": "get-table-list", "id": id, "schema": "public", "limit": 1})
	require.Equal(t, []any{map[string]any{"schemaName": "public", "tableName": "users"}}, h.Expect("table-list", wait)["data"])

	h.Send(map[string]any{"type": "get-table-list", "id": id, "schema": "public", "limit": 1_000_000})
	h.Expect("table-list", wait)
	require.Equal(t, 10_000, dialect.lastListLimit())

	h.Send(map[string]any{"type": "get-table-list", "id": id, "schema": "empty", "limit": 10})
	require.Equal(t, []any{}, h.Expect("table-list", wait)["data"])

	h.Send(map[string]any{
		"type": "get-columns-for-tables", "id": id, "limit": 3,
		"tables": []any{map[string]any{"schemaName": "public", "tableName": "users"}, map[string]any{"schemaName": "audit", "tableName": "events"}},
	})
	msg = h.Expect("columns-for-tables", wait)
	require.Equal(t, id, msg.String("id"))
	require.Equal(t, []any{
		map[string]any{"schemaName": "public", "tableName": "users", "name": "id", "type": "text"},
		map[string]any{"schemaName": "public", "tableName": "users", "name": "email", "type": "text"},
		map[string]any{"schemaName": "audit", "tableName": "events", "name": "id", "type": "text"},
	}, msg["data"])

	most := make([]any, 500)
	for i := range most {
		most[i] = map[string]any{"schemaName": "public", "tableName": fmt.Sprintf("t%d", i)}
	}
	h.Send(map[string]any{"type": "get-columns-for-tables", "id": id, "limit": 10_000, "tables": most})
	require.Len(t, h.Expect("columns-for-tables", wait)["data"], 1000)

	dialect.columnsErr = errors.New("permission denied for table users")
	h.Send(map[string]any{
		"type": "get-columns-for-tables", "id": id, "limit": 3,
		"tables": []any{map[string]any{"schemaName": "public", "tableName": "users"}},
	})
	require.Equal(t, map[string]any{"type": "error", "id": id, "error": "permission denied for table users", "detail": "metadata detail"}, map[string]any(h.Expect("error", wait)))
}

func TestDataExplorerMetadataDoesNotWaitForATab(t *testing.T) {
	dialect := &fakeDialect{}
	h := startExplorer(t, dialect)
	h.Expect("ready", wait)
	connectionID := openTab(t, h)

	h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": "block"})
	require.Eventually(t, func() bool { return dialect.connection(0).running.Load() == 1 }, wait, 10*time.Millisecond)

	h.Send(map[string]any{"type": "get-schemas", "id": uuid.NewString()})
	h.Expect("schemas", wait)
}

func TestDataExplorerCancel(t *testing.T) {
	dialect := &fakeDialect{}
	h := startExplorer(t, dialect)
	h.Expect("ready", wait)
	connectionID := openTab(t, h)

	queryID := uuid.NewString()
	h.Send(map[string]any{"type": "query", "id": queryID, "connectionId": connectionID, "sql": "block"})
	require.Eventually(t, func() bool { return dialect.connection(0).running.Load() == 1 }, wait, 10*time.Millisecond)

	h.Send(map[string]any{"type": "cancel", "connectionId": connectionID})
	msg := h.Expect("error", wait)
	require.Equal(t, queryID, msg.String("id"))
	require.Equal(t, "canceling statement due to user request", msg.String("error"))
	require.Equal(t, int32(1), dialect.connection(0).cancelled.Load())

	h.Send(map[string]any{"type": "cancel", "connectionId": uuid.NewString()})
	h.NoMessage(100 * time.Millisecond)
}

func TestDataExplorerQueriesOnATabRunInOrder(t *testing.T) {
	h := startExplorer(t, &fakeDialect{})
	h.Expect("ready", wait)
	connectionID := openTab(t, h)

	for i := 0; i < 20; i++ {
		h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": fmt.Sprintf("echo %d", i)})
	}
	for i := 0; i < 20; i++ {
		msg := h.Expect("query-result", wait)
		require.Equal(t, fmt.Sprint(i), msg["rows"].([]any)[0].(map[string]any)["b"])
	}
}

func TestDataExplorerCloseConnection(t *testing.T) {
	dialect := &fakeDialect{}
	h := startExplorer(t, dialect)
	h.Expect("ready", wait)
	connectionID := openTab(t, h)

	h.Send(map[string]any{"type": "close-connection", "connectionId": connectionID})
	require.Eventually(t, func() bool { return dialect.connection(0).closed.Load() == 1 }, wait, 10*time.Millisecond)

	h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": "echo x"})
	require.Equal(t, "Connection not found", h.Expect("error", wait).String("error"))
}

func TestDataExplorerUnexpectedTermination(t *testing.T) {
	dialect := &fakeDialect{}
	h := startExplorer(t, dialect)
	h.Expect("ready", wait)
	connectionID := openTab(t, h)

	dialect.connection(0).terminate("Database connection ended")
	msg := h.Expect("connection-closed", wait)
	require.Equal(t, map[string]any{"type": "connection-closed", "connectionId": connectionID, "reason": "Database connection ended"}, map[string]any(msg))
	require.Equal(t, int32(1), dialect.connection(0).closed.Load())

	dialect.connection(0).terminate("again")
	h.NoMessage(100 * time.Millisecond)

	h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": "echo x"})
	require.Equal(t, "Connection not found", h.Expect("error", wait).String("error"))
}

func TestDataExplorerConnectionEndingAsItOpensIsAnnouncedFirst(t *testing.T) {
	h := startExplorer(t, &fakeDialect{endsAsOpened: "Database connection ended"})
	h.Expect("ready", wait)

	connectionID := openTab(t, h)
	msg := h.Expect("connection-closed", wait)
	require.Equal(t, connectionID, msg.String("connectionId"))
	require.Equal(t, "Database connection ended", msg.String("reason"))
}

func TestDataExplorerOpenFailure(t *testing.T) {
	h := startExplorer(t, &fakeDialect{openErr: &webaccess.QueryError{Message: "too many connections for role"}})
	h.Expect("ready", wait)
	id := uuid.NewString()
	h.Send(map[string]any{"type": "open-connection", "id": id})
	msg := h.Expect("connection-open-failed", wait)
	require.Equal(t, map[string]any{"type": "connection-open-failed", "id": id, "error": "too many connections for role"}, map[string]any(msg))
}

func TestDataExplorerConnectionLimit(t *testing.T) {
	h := startExplorer(t, &fakeDialect{})
	h.Expect("ready", wait)
	for i := 0; i < 20; i++ {
		openTab(t, h)
	}
	id := uuid.NewString()
	h.Send(map[string]any{"type": "open-connection", "id": id})
	msg := h.Expect("connection-open-failed", wait)
	require.Equal(t, "Maximum 20 connections per session reached", msg.String("error"))
}

func TestDataExplorerQuit(t *testing.T) {
	dialect := &fakeDialect{}
	h := startExplorer(t, dialect)
	h.Expect("ready", wait)
	openTab(t, h)

	h.Send(map[string]any{"type": "control", "data": "quit"})
	msg := h.Expect("session_end", wait)
	require.Equal(t, "Goodbye", msg.String("reason"))
	require.NoError(t, h.WaitClosed(wait))
	require.Equal(t, int32(1), dialect.connection(0).closed.Load())
}

func TestDataExplorerPlatformClosingTheTunnelClosesTabs(t *testing.T) {
	dialect := &fakeDialect{}
	h := startExplorer(t, dialect)
	h.Expect("ready", wait)
	connectionID := openTab(t, h)
	h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": "block"})
	require.Eventually(t, func() bool { return dialect.connection(0).running.Load() == 1 }, wait, 10*time.Millisecond)

	h.Close()
	require.True(t, h.Closed())
	require.Equal(t, int32(1), dialect.connection(0).closed.Load())
}

func TestDataExplorerTabStillConnectingWhenSessionEnds(t *testing.T) {
	dialect := &fakeDialect{openDelay: 200 * time.Millisecond}
	h := startExplorer(t, dialect)
	h.Expect("ready", wait)
	h.Send(map[string]any{"type": "open-connection", "id": uuid.NewString()})
	h.Close()
	require.True(t, h.Closed())
}

func TestDataExplorerIgnoresInvalidMessages(t *testing.T) {
	h := startExplorer(t, &fakeDialect{})
	h.Expect("ready", wait)
	connectionID := openTab(t, h)

	for _, raw := range []string{
		`not json`,
		`{"type":"unknown","id":"` + uuid.NewString() + `"}`,
		`{"type":"get-schemas","id":"not-a-uuid"}`,
		`{"type":"get-schemas","id":"{` + uuid.NewString() + `}"}`,
		`{"type":"get-tables","id":"` + uuid.NewString() + `"}`,
		`{"type":"query","id":"` + uuid.NewString() + `","connectionId":"` + connectionID + `"}`,
		`{"type":"query","id":"` + uuid.NewString() + `","connectionId":"` + connectionID + `","sql":"` + strings.Repeat("x", 50*1024+1) + `"}`,
		`{"type":"query","id":"` + uuid.NewString() + `","connectionId":"` + connectionID + `","sql":"` + strings.Repeat("é", 50*1024+1) + `"}`,
		`{"type":"get-table-detail","id":"` + uuid.NewString() + `","connectionId":"` + connectionID + `","schema":"public"}`,
		`{"type":"control"}`,
		`{"type":"control","data":"reset"}`,
		`{"type":"activity"}`,
		`{"type":"get-table-list","id":"` + uuid.NewString() + `","limit":10}`,
		`{"type":"get-table-list","id":"` + uuid.NewString() + `","schema":"public"}`,
		`{"type":"get-table-list","id":"` + uuid.NewString() + `","schema":"public","limit":0}`,
		`{"type":"get-table-list","id":"` + uuid.NewString() + `","schema":"public","limit":1.5}`,
		`{"type":"get-columns-for-tables","id":"` + uuid.NewString() + `","limit":10}`,
		`{"type":"get-columns-for-tables","id":"` + uuid.NewString() + `","limit":10,"tables":[]}`,
		`{"type":"get-columns-for-tables","id":"` + uuid.NewString() + `","tables":[{"schemaName":"public","tableName":"users"}]}`,
		`{"type":"get-columns-for-tables","id":"` + uuid.NewString() + `","limit":10,"tables":[` +
			strings.TrimSuffix(strings.Repeat(`{"schemaName":"public","tableName":"users"},`, 501), ",") + `]}`,
	} {
		h.SendRaw([]byte(raw))
	}
	h.NoMessage(200 * time.Millisecond)

	h.Send(map[string]any{"type": "query", "id": uuid.NewString(), "connectionId": connectionID, "sql": strings.Repeat("x", 50*1024)})
	h.Expect("query-result", wait)
}

func TestDataExplorerRefusesOversizedInboundFrame(t *testing.T) {
	h := startExplorer(t, &fakeDialect{})
	h.Expect("ready", wait)
	go h.SendUnchecked([]byte(`{"type":"activity","pad":"` + strings.Repeat("x", webaccess.MaxInboundFrameBytes) + `"}`))
	require.NoError(t, h.WaitClosed(wait))
}
