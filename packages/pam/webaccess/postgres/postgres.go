package postgres

import (
	"context"
	"errors"
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/rs/zerolog/log"
)

const (
	connectTimeout        = 30 * time.Second
	metadataTimeout       = 10 * time.Second
	statementTimeoutMs    = "30000"
	cancelTimeout         = 5 * time.Second
	boolOID               = 16
	maxNotices            = 50
	cockroachdbAccount    = "cockroachdb"
	splitDisagreementText = "Infisical couldn't split this script into statements. Run its statements one at a time."
)

// The rows of a statement are read in batches of these sizes, as the platform's cursor read them.
const (
	firstBatchRows = 10
	maxBatchRows   = 250
)

// Serve runs a PostgreSQL or CockroachDB data explorer session.
func Serve(ctx context.Context, s *webaccess.Session) error {
	return webaccess.ServeDataExplorer(ctx, s, newDialect(s))
}

type dialect struct {
	s           *webaccess.Session
	cockroachdb bool
}

func newDialect(s *webaccess.Session) *dialect {
	return &dialect{s: s, cockroachdb: s.AccountType == cockroachdbAccount}
}

func (d *dialect) Name() string {
	if d.cockroachdb {
		return "CockroachDB"
	}
	return "Postgres"
}

// connect opens a connection through the gateway's Postgres proxy, which injects the real credentials. The
// configuration is built here in full, so nothing on the gateway host (PG* variables, a passfile, a service
// file, certificates) can change where or how it connects.
func (d *dialect) connect(ctx context.Context, timeout time.Duration, withSchema bool, notices *noticeSink) (*pgconn.PgConn, net.Conn, error) {
	username, database, schema := "", "", ""
	if d.s.Credentials != nil {
		username, database, schema = d.s.Credentials.Username, d.s.Credentials.Database, d.s.Credentials.Schema
	}

	// A password is set only so that pgconn never looks for a passfile; the proxy ignores it.
	config, err := pgconn.ParseConfig("host=localhost port=5432 sslmode=disable password=unused connect_timeout=0")
	if err != nil {
		return nil, nil, err
	}
	config.User = username
	config.Database = database
	// The proxy ignores the address, but pgconn names it when a login fails
	if credentials := d.s.Credentials; credentials != nil && credentials.Host != "" {
		config.Host = credentials.Host
		if credentials.Port > 0 && credentials.Port <= math.MaxUint16 {
			config.Port = uint16(credentials.Port)
		}
	}
	config.TLSConfig = nil
	config.Fallbacks = nil
	config.ValidateConnect = nil
	config.AfterConnect = nil
	config.ConnectTimeout = 0
	config.OnNotice = notices.receive
	config.RuntimeParams = map[string]string{
		"client_encoding":   "UTF8",
		"statement_timeout": statementTimeoutMs,
	}
	// A startup option rather than a SET, so it is in place before the first statement and the session
	// recording doesn't show a query the user never ran
	if withSchema && schema != "" {
		config.RuntimeParams["options"] = buildSearchPathStartupOption(schema)
	}

	var served net.Conn
	var servedMu sync.Mutex
	config.LookupFunc = func(_ context.Context, host string) ([]string, error) { return []string{host}, nil }
	config.DialFunc = func(dialCtx context.Context, _, _ string) (net.Conn, error) {
		conn, err := d.s.Dial(dialCtx)
		if err == nil {
			servedMu.Lock()
			if served == nil {
				served = conn
			}
			servedMu.Unlock()
		}
		return conn, err
	}

	connectCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	pg, err := pgconn.ConnectConfig(connectCtx, config)
	if err != nil {
		// Only the server's reason, as the platform showed it, rather than pgconn's account of the attempt
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			return nil, nil, toQueryError(pgErr, false)
		}
		return nil, nil, err
	}
	servedMu.Lock()
	conn := served
	servedMu.Unlock()
	return pg, conn, nil
}

func (d *dialect) withMetadataConnection(ctx context.Context, fn func(pg *pgconn.PgConn, notices *noticeSink) error) error {
	notices := &noticeSink{}
	pg, _, err := d.connect(ctx, metadataTimeout, false, notices)
	if err != nil {
		return err
	}
	defer closeQuietly(pg)
	return fn(pg, notices)
}

func closeQuietly(pg *pgconn.PgConn) {
	ctx, cancel := context.WithTimeout(context.Background(), cancelTimeout)
	defer cancel()
	_ = pg.Close(ctx)
}

func (d *dialect) Verify(ctx context.Context) error {
	return d.withMetadataConnection(ctx, func(pg *pgconn.PgConn, _ *noticeSink) error {
		_, err := pg.Exec(ctx, "SELECT 1").ReadAll()
		return err
	})
}

func (d *dialect) FetchSchemas(ctx context.Context) ([]webaccess.SchemaInfo, error) {
	var schemas []webaccess.SchemaInfo
	err := d.withMetadataConnection(ctx, func(pg *pgconn.PgConn, notices *noticeSink) error {
		rows, err := queryAllRows(ctx, pg, notices, schemasQuery, nil, "name")
		if err != nil {
			return err
		}
		for _, row := range rows {
			schemas = append(schemas, webaccess.SchemaInfo{Name: string(row[0])})
		}
		return nil
	})
	return schemas, err
}

func (d *dialect) FetchTables(ctx context.Context, schema string) ([]webaccess.TableInfo, error) {
	var tables []webaccess.TableInfo
	err := d.withMetadataConnection(ctx, func(pg *pgconn.PgConn, notices *noticeSink) error {
		rows, err := queryAllRows(ctx, pg, notices, tablesQuery, [][]byte{[]byte(schema)}, "name")
		if err != nil {
			return err
		}
		tables = toTables(rows)
		return nil
	})
	return tables, err
}

func (d *dialect) FetchTableList(ctx context.Context, schema string, limit int) ([]webaccess.TableRef, error) {
	var tables []webaccess.TableRef
	err := d.withMetadataConnection(ctx, func(pg *pgconn.PgConn, notices *noticeSink) error {
		rows, err := queryAllRows(ctx, pg, notices, tableListQuery, tableListParams(schema, limit), tableListOrder)
		if err != nil {
			return err
		}
		tables = make([]webaccess.TableRef, 0, len(rows))
		for _, row := range rows {
			tables = append(tables, webaccess.TableRef{SchemaName: string(row[0]), TableName: string(row[1])})
		}
		return nil
	})
	return tables, err
}

func (d *dialect) FetchColumnsForTables(ctx context.Context, tables []webaccess.TableRef, limit int) ([]webaccess.SchemaColumn, error) {
	var columns []webaccess.SchemaColumn
	err := d.withMetadataConnection(ctx, func(pg *pgconn.PgConn, notices *noticeSink) error {
		rows, err := queryAllRows(ctx, pg, notices, columnsForTablesQuery, columnsForTablesParams(tables, limit), columnsForTablesOrder)
		if err != nil {
			return err
		}
		columns = make([]webaccess.SchemaColumn, 0, len(rows))
		for _, row := range rows {
			columns = append(columns, webaccess.SchemaColumn{
				SchemaName: string(row[0]), TableName: string(row[1]), Name: string(row[2]), Type: string(row[3]),
			})
		}
		return nil
	})
	return columns, err
}

func (d *dialect) MetadataError(err error) *webaccess.QueryError {
	return toQueryError(err, false)
}

func toQueryError(err error, transactionOpen bool) *webaccess.QueryError {
	var qe *webaccess.QueryError
	if errors.As(err, &qe) {
		return qe
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return &webaccess.QueryError{Message: pgErr.Message, Detail: pgErr.Detail, Hint: pgErr.Hint, TransactionOpen: transactionOpen}
	}
	return &webaccess.QueryError{Message: err.Error(), TransactionOpen: transactionOpen}
}

func (d *dialect) Open(ctx context.Context, onTerminated func(reason string)) (webaccess.Connection, error) {
	notices := &noticeSink{}
	pg, served, err := d.connect(ctx, connectTimeout, true, notices)
	if err != nil {
		return nil, err
	}
	c := &connection{d: d, pg: pg, served: served, notices: notices, closed: make(chan struct{})}
	if done := webaccess.ConnDone(served); done != nil {
		d.s.Go(func() {
			select {
			case <-done:
				if !c.isClosing() {
					onTerminated("Database connection ended")
				}
			case <-c.closed:
			}
		})
	}
	return c, nil
}

type connection struct {
	d  *dialect
	pg *pgconn.PgConn
	// The connection to the gateway's proxy under pg
	served  net.Conn
	notices *noticeSink

	// pg can't be used from two goroutines at once, so a Close that arrives while a call is using it only shuts
	// served, which ends the call, and the call closes pg as it returns
	mu        sync.Mutex
	busy      bool
	closeOnce sync.Once
	closed    chan struct{}
}

// use runs fn, which uses pg, unless the tab is closing.
func (c *connection) use(fn func() error) error {
	c.mu.Lock()
	if c.isClosing() {
		c.mu.Unlock()
		return &webaccess.QueryError{Message: "Connection closed"}
	}
	c.busy = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.busy = false
		closing := c.isClosing()
		c.mu.Unlock()
		if closing {
			closeQuietly(c.pg)
		}
	}()
	return fn()
}

func (c *connection) isClosing() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

func (c *connection) NativeID() *int64 {
	pid := int64(c.pg.PID())
	return &pid
}

func (c *connection) Close() {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		close(c.closed)
		busy := c.busy
		c.mu.Unlock()
		if !busy {
			closeQuietly(c.pg)
		} else if c.served != nil {
			_ = c.served.Close()
		}
	})
}

// Cancel sends the protocol-level cancel psql sends, since CockroachDB has no pg_cancel_backend().
func (c *connection) Cancel() {
	ctx, cancel := context.WithTimeout(context.Background(), cancelTimeout)
	defer cancel()
	if err := c.pg.CancelRequest(ctx); err != nil {
		log.Debug().Err(err).Str("sessionId", c.d.s.SessionID).Msg("Failed to cancel the running Postgres statement")
	}
}

// standardStrings reports the server's standard_conforming_strings. A server that doesn't report it is taken to
// have it on, as PostgreSQL has by default since 9.1.
func (c *connection) standardStrings() bool {
	return c.pg.ParameterStatus("standard_conforming_strings") != "off"
}

func (c *connection) transactionOpen() bool {
	return c.pg.TxStatus() != 'I'
}

// failed rolls back whatever transaction the failure left open, as the platform did, so the tab is usable again.
func (c *connection) failed(ctx context.Context, err error) error {
	qe := toQueryError(err, false)
	if !c.pg.IsClosed() {
		// ROLLBACK fails when no transaction is open, which is fine
		_, _ = c.pg.Exec(ctx, "ROLLBACK").ReadAll()
	}
	result := *qe
	result.TransactionOpen = false
	return &result
}

func (c *connection) TableDetail(ctx context.Context, schema, table string) (*webaccess.TableDetailResult, error) {
	var result *webaccess.TableDetailResult
	err := c.use(func() error {
		detail, err := tableDetail(ctx, c.pg, c.notices, schema, table)
		if err != nil {
			return c.failed(ctx, err)
		}
		result = &webaccess.TableDetailResult{TransactionOpen: c.transactionOpen(), Data: detail}
		return nil
	})
	return result, err
}

func (c *connection) Query(ctx context.Context, sql string) (*webaccess.QueryResult, error) {
	var result *webaccess.QueryResult
	err := c.use(func() error {
		var err error
		result, err = c.query(ctx, sql)
		return err
	})
	return result, err
}

func (c *connection) query(ctx context.Context, sql string) (*webaccess.QueryResult, error) {
	start := time.Now()
	// Only the gateway's row limit notice: column masking doesn't apply to notice text, so a routine's RAISE NOTICE
	// could carry a masked value
	var notices []string
	defer c.notices.set(func(message string) {
		if len(notices) < maxNotices && gatewayRowLimitNotice.MatchString(message) {
			notices = append(notices, message)
		}
	})()

	statements, err := c.splitStatements(ctx, sql)
	if err != nil {
		return nil, c.failed(ctx, err)
	}

	result := &webaccess.QueryResult{}
	for _, statement := range statements {
		if err := c.runStatement(ctx, statement, result); err != nil {
			return nil, c.failed(ctx, err)
		}
	}
	result.TransactionOpen = c.transactionOpen()
	result.ExecutionTimeMs = time.Since(start).Milliseconds()
	result.Messages = notices
	return result, nil
}

// runStatement runs one statement and leaves its result in out, which keeps only the last statement's. Its rows
// are read through a portal in batches, as the platform's cursor read them, so a statement with a huge result
// stops once enough of it has been read rather than running to its end.
func (c *connection) runStatement(ctx context.Context, statement string, out *webaccess.QueryResult) error {
	statement = strings.TrimSpace(statement)
	if isCopyFromStdin(statement, c.standardStrings()) {
		// The browser has no file to send, so the copy is refused the way node-postgres refused it
		_, err := c.pg.CopyFrom(ctx, noCopySource{}, statement)
		return err
	}

	fe := c.pg.Frontend()
	batch := firstBatchRows
	fe.Send(&pgproto3.Parse{Query: statement})
	fe.Send(&pgproto3.Bind{})
	fe.Send(&pgproto3.Describe{ObjectType: 'P'})
	fe.Send(&pgproto3.Execute{MaxRows: uint32(batch)})
	fe.Send(&pgproto3.Flush{})
	if err := c.flush(); err != nil {
		return err
	}

	var descriptions []pgconn.FieldDescription
	var shape *webaccess.RowShape
	var fields []webaccess.Field
	var rows []*webaccess.Row
	var tag string
	var failure error
	bytes, received := 0, 0
	truncated, synced := false, false
	for {
		msg, err := c.pg.ReceiveMessage(ctx)
		if err != nil {
			c.abandon()
			return err
		}
		switch m := msg.(type) {
		case *pgproto3.RowDescription:
			descriptions = make([]pgconn.FieldDescription, len(m.Fields))
			fields = make([]webaccess.Field, len(m.Fields))
			names := make([]string, len(m.Fields))
			for i, field := range m.Fields {
				descriptions[i] = pgconn.FieldDescription{Name: string(field.Name), DataTypeOID: field.DataTypeOID}
				fields[i] = webaccess.Field{Name: descriptions[i].Name}
				names[i] = descriptions[i].Name
			}
			shape = webaccess.NewRowShape(names)
		case *pgproto3.DataRow:
			received++
			// Rows past the cap in a batch already asked for are still read off the connection, and dropped
			if truncated || len(rows) == webaccess.MaxRows {
				truncated = true
				continue
			}
			row := toRow(shape, descriptions, m.Values)
			bytes += webaccess.RowBytes(row)
			if bytes > webaccess.MaxResultBytes {
				truncated = true
				continue
			}
			rows = append(rows, row)
		case *pgproto3.PortalSuspended:
			// A batch shorter than asked for means the gateway held the rest back under Max Rows Returned, and says
			// so in a notice
			if truncated || received < batch {
				fe.Send(&pgproto3.Close{ObjectType: 'P'})
				fe.Send(&pgproto3.Sync{})
				synced = true
			} else {
				// Grows instead of guessing from earlier rows, since the first rows can be much narrower or wider
				// than the rest, and stops one past the cap so a longer result shows as truncated
				batch = min(batch*2, maxBatchRows, webaccess.MaxRows+1-len(rows))
				received = 0
				fe.Send(&pgproto3.Execute{MaxRows: uint32(batch)})
				fe.Send(&pgproto3.Flush{})
			}
			if err := c.flush(); err != nil {
				return err
			}
		case *pgproto3.CommandComplete:
			tag = string(m.CommandTag)
			if err := c.sync(&synced); err != nil {
				return err
			}
		case *pgproto3.EmptyQueryResponse:
			if err := c.sync(&synced); err != nil {
				return err
			}
		case *pgproto3.CopyInResponse:
			// A COPY FROM STDIN the check above didn't recognize
			fe.Send(&pgproto3.CopyFail{Message: "No source stream defined"})
			if err := c.flush(); err != nil {
				return err
			}
		case *pgproto3.ErrorResponse:
			// One can also come after CommandComplete, from a deferred constraint checked at commit
			if failure == nil {
				failure = pgconn.ErrorResponseToPgError(m)
			}
			if err := c.sync(&synced); err != nil {
				return err
			}
		case *pgproto3.ReadyForQuery:
			if !synced {
				continue
			}
			if failure != nil {
				return failure
			}
			out.Rows = rows
			out.Fields = fields
			out.Command = commandOf(tag)
			out.IsTruncated = truncated
			// A portal closed early has no command tag, so count what was read when rows came back
			if len(fields) > 0 {
				count := int64(len(rows))
				out.RowCount = &count
			} else {
				out.RowCount = rowCountOf(tag)
			}
			return nil
		}
	}
}

// sync ends the statement's exchange, once.
func (c *connection) sync(synced *bool) error {
	if *synced {
		return nil
	}
	*synced = true
	c.pg.Frontend().Send(&pgproto3.Sync{})
	return c.flush()
}

func (c *connection) flush() error {
	if err := c.pg.Frontend().Flush(); err != nil {
		c.abandon()
		return err
	}
	return nil
}

// abandon closes a connection whose exchange with the server broke off partway, as pgconn does when one of its
// own calls fails: the rest of the reply couldn't be told from the next one, and the server is asked to stop the
// statement, which would otherwise run on.
func (c *connection) abandon() {
	if c.pg.IsClosed() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), cancelTimeout)
	defer cancel()
	_ = c.pg.CancelRequest(ctx)
	closeQuietly(c.pg)
}

// toRow keeps the server's text for every value, as the platform did: only booleans are spelled out, and a
// bytea stays in its \x hex form.
func toRow(shape *webaccess.RowShape, descriptions []pgconn.FieldDescription, values [][]byte) *webaccess.Row {
	cells := make([]any, len(descriptions))
	for i, description := range descriptions {
		value := values[i]
		switch {
		case value == nil:
		case description.DataTypeOID == boolOID:
			if string(value) == "t" {
				cells[i] = "true"
			} else {
				cells[i] = "false"
			}
		default:
			cells[i] = string(value)
		}
	}
	return shape.Row(cells)
}

// splitStatements splits a script into the statements to run one at a time, and refuses one it cannot split
// reliably so that none of it runs. PostgreSQL parses the whole script first: a Parse message for a script with
// several statements fails with a syntax error that carries no position, without analysing or running any of
// it, while a real syntax error carries the position of the mistake. CockroachDB parses it with SHOW SYNTAX.
func (c *connection) splitStatements(ctx context.Context, sql string) ([]string, error) {
	statements := splitStatementsLexically(sql, c.standardStrings())
	if len(statements) <= 1 {
		return statements, nil
	}
	if c.d.cockroachdb {
		count, err := c.countCockroachdbStatements(ctx, sql)
		if err != nil {
			return nil, err
		}
		if count != len(statements) {
			return nil, &webaccess.QueryError{Message: splitDisagreementText}
		}
		return statements, nil
	}

	// On the tab's own connection, since a role may be allowed only one, and only with no transaction open, since
	// the failed Parse would abort it. In a transaction the script runs as split, as psql would run it, and a
	// statement that fails rolls the transaction back.
	if c.pg.TxStatus() != 'I' {
		return statements, nil
	}
	_, err := c.pg.Prepare(ctx, "", sql, nil)
	if err == nil {
		return nil, &webaccess.QueryError{Message: splitDisagreementText}
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return nil, err
	}
	if pgErr.Code == "42601" && pgErr.Position == 0 {
		return statements, nil
	}
	if pgErr.Code == "42601" {
		return nil, err
	}
	// Anything else came from analysing a single statement, which the server only does when it found one
	return nil, &webaccess.QueryError{Message: splitDisagreementText}
}

// countCockroachdbStatements uses SHOW SYNTAX, which parses a script without running it.
func (c *connection) countCockroachdbStatements(ctx context.Context, script string) (int, error) {
	result, err := c.pg.Exec(ctx, "SHOW SYNTAX "+escapeLiteral(script)).ReadAll()
	if err != nil {
		return 0, err
	}
	if len(result) == 0 {
		return 0, errors.New("CockroachDB did not answer SHOW SYNTAX")
	}
	last := result[len(result)-1]
	fieldIndex, messageIndex := -1, -1
	for i, description := range last.FieldDescriptions {
		switch description.Name {
		case "field":
			fieldIndex = i
		case "message":
			messageIndex = i
		}
	}
	if fieldIndex == -1 || messageIndex == -1 {
		return 0, errors.New("CockroachDB answered SHOW SYNTAX in an unexpected shape")
	}
	values := map[string]string{}
	count := 0
	for _, row := range last.Rows {
		field := string(row[fieldIndex])
		if field == "sql" {
			count++
		}
		if _, seen := values[field]; !seen {
			values[field] = string(row[messageIndex])
		}
	}
	if message, ok := values["error"]; ok && message != "" {
		return 0, &webaccess.QueryError{Message: message, Detail: values["detail"], Hint: values["hint"]}
	}
	return count, nil
}

// escapeLiteral quotes a string the way node-postgres's escapeLiteral does.
func escapeLiteral(value string) string {
	hasBackslash := strings.Contains(value, `\`)
	escaped := strings.ReplaceAll(value, `'`, `''`)
	if hasBackslash {
		escaped = strings.ReplaceAll(escaped, `\`, `\\`)
		return ` E'` + escaped + `'`
	}
	return `'` + escaped + `'`
}

type noCopySource struct{}

func (noCopySource) Read([]byte) (int, error) {
	return 0, errors.New("No source stream defined")
}
