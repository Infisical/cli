package mysql

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"sync"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/go-mysql-org/go-mysql/client"
	gomysql "github.com/go-mysql-org/go-mysql/mysql"
	"github.com/rs/zerolog/log"
)

const (
	tabConnectTimeout     = 30 * time.Second
	oneShotConnectTimeout = 10 * time.Second
	cancelConnectTimeout  = 5 * time.Second
	quitWriteTimeout      = time.Second

	terminatedReason = "Database connection ended"
	tableNotFound    = "Table not found or no metadata available"
)

// max_execution_time only stops SELECTs, so every statement also gets a KILL QUERY after this long
var statementTimeout = 30 * time.Second

var selectLimitSQL = fmt.Sprintf("SET SESSION sql_select_limit = %d", webaccess.MaxRows+1)

// Nothing the user runs may make the driver read a local file for LOAD DATA LOCAL INFILE (the driver also refuses
// the server's request for one), and statements are split here rather than sent as one multi-statement batch.
const refusedCapabilities = gomysql.CLIENT_LOCAL_FILES | gomysql.CLIENT_MULTI_STATEMENTS |
	gomysql.CLIENT_MULTI_RESULTS | gomysql.CLIENT_PS_MULTI_RESULTS

// connect opens a connection through the session's proxy, which injects the real credentials: like the platform
// did through its relay, it presents the username with an empty password and no TLS.
func connect(ctx context.Context, s *webaccess.Session, timeout time.Duration) (*client.Conn, net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()

	var mu sync.Mutex
	var raw net.Conn
	dialer := func(dialCtx context.Context, _, _ string) (net.Conn, error) {
		conn, err := s.Dial(dialCtx)
		if err != nil {
			return nil, err
		}
		_ = conn.SetDeadline(deadline)
		mu.Lock()
		raw = conn
		mu.Unlock()
		return conn, nil
	}
	stop := context.AfterFunc(ctx, func() {
		mu.Lock()
		defer mu.Unlock()
		if raw != nil {
			raw.Close()
		}
	})

	username, database := "", ""
	if s.Credentials != nil {
		username, database = s.Credentials.Username, s.Credentials.Database
	}
	conn, err := client.ConnectWithDialer(ctx, "tcp", "localhost", username, "", database, dialer, func(c *client.Conn) error {
		c.UnsetCapability(refusedCapabilities)
		return nil
	})
	stopped := stop()
	if err != nil {
		mu.Lock()
		if raw != nil {
			raw.Close()
		}
		mu.Unlock()
		if ctx.Err() == context.DeadlineExceeded {
			return nil, nil, context.DeadlineExceeded
		}
		return nil, nil, err
	}
	if !stopped {
		return nil, nil, context.Cause(ctx)
	}
	_ = raw.SetDeadline(time.Time{})
	return conn, raw, nil
}

func quit(conn *client.Conn, raw net.Conn) {
	_ = raw.SetWriteDeadline(time.Now().Add(quitWriteTimeout))
	if err := conn.Quit(); err != nil {
		conn.Close()
	}
}

// executePrepared runs a statement the way mysql2's execute() did: prepared, even without parameters.
func executePrepared(conn *client.Conn, query string, args ...any) (*gomysql.Result, error) {
	stmt, err := conn.Prepare(query)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	return stmt.Execute(args...)
}

func withOneShot[T any](ctx context.Context, s *webaccess.Session, fn func(conn *client.Conn) (T, error)) (T, error) {
	var zero T
	conn, raw, err := connect(ctx, s, oneShotConnectTimeout)
	if err != nil {
		return zero, err
	}
	defer quit(conn, raw)
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	if _, err := conn.Execute("SET SESSION max_execution_time = 30000"); err != nil {
		return zero, err
	}
	return fn(conn)
}

func stringColumn(result *gomysql.Result, row int, name string) string {
	idx, ok := result.FieldNames[name]
	if !ok || row >= len(result.Values) {
		return ""
	}
	value := result.Values[row][idx]
	if value.Type == gomysql.FieldValueTypeNull {
		return ""
	}
	return decodeText(value.AsString(), result.Fields[idx].Charset)
}

type tabConn struct {
	session      *webaccess.Session
	conn         *client.Conn
	raw          net.Conn
	nativeID     *int64
	onTerminated func(reason string)
	stop         chan struct{}
	stopOnce     sync.Once

	// Read and written only by the one goroutine that runs this tab's statements
	inTransaction bool

	mu        sync.Mutex
	disposing bool
	busy      bool
}

func openTab(ctx context.Context, s *webaccess.Session, onTerminated func(reason string)) (*tabConn, error) {
	conn, raw, err := connect(ctx, s, tabConnectTimeout)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*tabConn, error) {
		quit(conn, raw)
		return nil, err
	}

	pidResult, err := executePrepared(conn, "SELECT CONNECTION_ID() AS pid")
	if err != nil {
		return fail(err)
	}
	var nativeID *int64
	if len(pidResult.Values) > 0 && len(pidResult.Values[0]) > 0 {
		value := pidResult.Values[0][0]
		var id int64
		switch value.Type {
		case gomysql.FieldValueTypeUnsigned:
			id = int64(value.AsUint64())
		case gomysql.FieldValueTypeSigned:
			id = value.AsInt64()
		}
		if value.Type != gomysql.FieldValueTypeNull {
			nativeID = &id
		}
	}

	if _, err := conn.Execute(fmt.Sprintf("SET SESSION max_execution_time = 30000, sql_select_limit = %d", webaccess.MaxRows+1)); err != nil {
		return fail(err)
	}

	tc := &tabConn{
		session:      s,
		conn:         conn,
		raw:          raw,
		nativeID:     nativeID,
		onTerminated: onTerminated,
		stop:         make(chan struct{}),
	}
	done := webaccess.ConnDone(raw)
	s.Go(func() { tc.watch(done) })
	return tc, nil
}

// watch reports a connection the proxy stopped serving while the tab was idle, as mysql2's 'end' event did.
func (tc *tabConn) watch(done <-chan struct{}) {
	select {
	case <-done:
		tc.terminate()
	case <-tc.stop:
	}
}

func (tc *tabConn) terminate() {
	tc.mu.Lock()
	if tc.disposing {
		tc.mu.Unlock()
		return
	}
	tc.disposing = true
	tc.mu.Unlock()
	tc.stopOnce.Do(func() { close(tc.stop) })
	tc.raw.Close()
	tc.onTerminated(terminatedReason)
}

func (tc *tabConn) begin() error {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if tc.disposing {
		return errConnectionClosed
	}
	tc.busy = true
	return nil
}

func (tc *tabConn) end() {
	tc.mu.Lock()
	tc.busy = false
	tc.mu.Unlock()
}

func (tc *tabConn) NativeID() *int64 {
	return tc.nativeID
}

func (tc *tabConn) Close() {
	tc.mu.Lock()
	tc.disposing = true
	idle := !tc.busy
	tc.mu.Unlock()
	tc.stopOnce.Do(func() { close(tc.stop) })
	if idle {
		quit(tc.conn, tc.raw)
		return
	}
	tc.raw.Close()
}

// Cancel kills the running statement from a second connection, as the platform did.
func (tc *tabConn) Cancel() {
	if tc.nativeID == nil {
		return
	}
	conn, raw, err := connect(context.Background(), tc.session, cancelConnectTimeout)
	if err != nil {
		log.Debug().Err(err).Str("sessionId", tc.session.SessionID).Msg("Failed to connect to cancel a MySQL query")
		return
	}
	defer quit(conn, raw)
	if _, err := executePrepared(conn, "KILL QUERY ?", *tc.nativeID); err != nil {
		log.Debug().Err(err).Str("sessionId", tc.session.SessionID).Msg("Failed to cancel a MySQL query")
	}
}

func (tc *tabConn) refreshTransactionState() {
	result, err := tc.conn.Execute("DO 0")
	if err != nil {
		tc.inTransaction = false
		return
	}
	tc.inTransaction = result.Status&gomysql.SERVER_STATUS_IN_TRANS != 0
}

// fail answers a failed request as the platform did: it rolls back whatever transaction was open, then reports.
func (tc *tabConn) fail(message, code string, fatal bool) *webaccess.QueryError {
	if fatal {
		// A broken connection can leave the driver mid-reply, so nothing more is sent on it
		tc.raw.Close()
		tc.session.Go(tc.terminate)
	}
	_, _ = executePrepared(tc.conn, "ROLLBACK")
	tc.refreshTransactionState()
	return &webaccess.QueryError{Message: message, Detail: code, TransactionOpen: tc.inTransaction}
}

func (tc *tabConn) failErr(err error) *webaccess.QueryError {
	message, code := describeError(err)
	return tc.fail(message, code, isFatal(err))
}

func (tc *tabConn) TableDetail(_ context.Context, schema, table string) (*webaccess.TableDetailResult, error) {
	if err := tc.begin(); err != nil {
		return nil, queryError(err, tc.inTransaction)
	}
	defer tc.end()

	result, err := executePrepared(tc.conn, tableDetailSQL, schema, table, schema, table, schema, table)
	if err != nil {
		return nil, tc.failErr(err)
	}
	raw := ""
	if len(result.Values) > 0 && len(result.Values[0]) > 0 && result.Values[0][0].Type != gomysql.FieldValueTypeNull {
		raw = string(result.Values[0][0].AsString())
	}
	if raw == "" {
		return nil, &webaccess.QueryError{Message: tableNotFound, TransactionOpen: tc.inTransaction}
	}
	detail, err := parseTableDetail(raw)
	if err != nil {
		return nil, tc.fail(err.Error(), "", false)
	}
	return &webaccess.TableDetailResult{TransactionOpen: tc.inTransaction, Data: detail}, nil
}

// MySQL casts TRUE to the JSON number 1, so "nullable" arrives as 1 or 0.
func parseTableDetail(raw string) (webaccess.TableDetail, error) {
	var parsed struct {
		Columns []struct {
			Name               string  `json:"name"`
			Type               string  `json:"type"`
			Nullable           any     `json:"nullable"`
			IdentityGeneration *string `json:"identityGeneration"`
		} `json:"columns"`
		PrimaryKeys []string               `json:"primaryKeys"`
		ForeignKeys []webaccess.ForeignKey `json:"foreignKeys"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return webaccess.TableDetail{}, err
	}
	detail := webaccess.TableDetail{PrimaryKeys: parsed.PrimaryKeys, ForeignKeys: parsed.ForeignKeys}
	for _, c := range parsed.Columns {
		nullable := false
		switch v := c.Nullable.(type) {
		case bool:
			nullable = v
		case float64:
			nullable = v != 0
		}
		detail.Columns = append(detail.Columns, webaccess.Column{Name: c.Name, Type: c.Type, Nullable: nullable, IdentityGeneration: c.IdentityGeneration})
	}
	return detail, nil
}

type statementResult struct {
	shape     *resultShape
	rows      []*webaccess.Row
	truncated bool
	affected  uint64
}

// stream reads a statement's rows as they arrive, so rows past the limits are dropped rather than held.
func (tc *tabConn) stream(sql string) (*statementResult, error) {
	var result gomysql.Result
	out := &statementResult{rows: []*webaccess.Row{}}
	size := 0
	err := tc.conn.ExecuteSelectStreaming(sql, &result, func(values []gomysql.FieldValue) error {
		if out.truncated {
			return nil
		}
		if len(out.rows) == webaccess.MaxRows {
			out.truncated = true
			return nil
		}
		row := out.shape.row(values)
		size += webaccess.RowBytes(row)
		if size > webaccess.MaxResultBytes {
			out.truncated = true
			return nil
		}
		out.rows = append(out.rows, row)
		return nil
	}, func(r *gomysql.Result) error {
		out.shape = newResultShape(r.Fields)
		return nil
	})
	if err != nil {
		return nil, err
	}
	out.affected = result.AffectedRows
	return out, nil
}

func (tc *tabConn) streamWithTimeout(sql string) (*statementResult, error) {
	timer := time.AfterFunc(statementTimeout, tc.Cancel)
	out, err := tc.stream(sql)
	// Closing a tab only drops this end of its connection while the server runs the statement on, so the kill still
	// comes at the limit, as it did on the platform
	if err == nil || !tc.isDisposing() {
		timer.Stop()
	}
	return out, err
}

func (tc *tabConn) isDisposing() bool {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return tc.disposing
}

func (tc *tabConn) Query(_ context.Context, sql string) (*webaccess.QueryResult, error) {
	if err := tc.begin(); err != nil {
		return nil, queryError(err, tc.inTransaction)
	}
	defer tc.end()

	start := time.Now()
	var (
		rows      []*webaccess.Row
		fields    []webaccess.Field
		rowCount  *int64
		command   string
		truncated bool
	)
	for _, stmt := range splitStatements(sql) {
		if _, err := tc.conn.Execute(selectLimitSQL); err != nil {
			return nil, tc.failErr(err)
		}
		out, err := tc.streamWithTimeout(stmt)
		if err != nil {
			return nil, tc.failErr(err)
		}
		if out.shape != nil {
			count := int64(len(out.rows))
			rows, fields, rowCount, command, truncated = out.rows, out.shape.fields(), &count, "SELECT", out.truncated
		} else {
			count := int64(out.affected)
			rows, fields, rowCount, command, truncated = nil, nil, &count, extractCommand(stmt), false
		}
	}
	tc.refreshTransactionState()

	return &webaccess.QueryResult{
		Rows:            rows,
		Fields:          fields,
		RowCount:        rowCount,
		IsTruncated:     truncated,
		TransactionOpen: tc.inTransaction,
		Command:         command,
		ExecutionTimeMs: int64(math.Floor(float64(time.Since(start).Microseconds())/1000 + 0.5)),
	}, nil
}
