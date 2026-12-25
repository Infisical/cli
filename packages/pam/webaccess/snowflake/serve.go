package snowflake

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/rs/zerolog/log"
)

// The gateway's Snowflake proxy speaks Snowflake's REST API, so the explorer is an HTTP client of it. It never
// performs stage file transfers: PUT and GET are refused before they are sent, and nothing here reads or writes
// local files.
func Serve(ctx context.Context, s *webaccess.Session) error {
	return webaccess.ServeDataExplorer(ctx, s, &dialect{s: s})
}

const sessionEndedReason = "Session ended"

// A dropped proxy connection surfaces as a failed request a moment before the proxy reports it stopped
const connectionLossGrace = time.Second

type dialect struct {
	s *webaccess.Session
}

func (d *dialect) Name() string { return "Snowflake" }

func (d *dialect) account() string {
	if d.s.Credentials == nil {
		return ""
	}
	return d.s.Credentials.Account
}

// oneShot runs fn on a client of its own, so metadata never waits behind a tab's statement.
func (d *dialect) oneShot(ctx context.Context, fn func(c *restClient) error) error {
	c, err := connectThroughProxy(ctx, d.s.Dial, d.account())
	if err != nil {
		return err
	}
	defer c.close()
	return fn(c)
}

func (d *dialect) Verify(ctx context.Context) error {
	return d.oneShot(ctx, func(c *restClient) error {
		_, err := c.query(ctx, "SELECT 1")
		return err
	})
}

func (d *dialect) FetchSchemas(ctx context.Context) ([]webaccess.SchemaInfo, error) {
	var schemas []webaccess.SchemaInfo
	err := d.oneShot(ctx, func(c *restClient) error {
		rows, err := executeAll(ctx, c, schemasQuery, nil, `"name"`, d.s.MaxRowsReturned)
		if err != nil {
			return err
		}
		schemas = make([]webaccess.SchemaInfo, 0, len(rows))
		for _, row := range rows {
			name, _ := row.Get("name")
			schemas = append(schemas, webaccess.SchemaInfo{Name: jsString(name)})
		}
		return nil
	})
	return schemas, err
}

func (d *dialect) FetchTables(ctx context.Context, schema string) ([]webaccess.TableInfo, error) {
	var tables []webaccess.TableInfo
	err := d.oneShot(ctx, func(c *restClient) error {
		rows, err := executeAll(ctx, c, tablesQuery, []string{schema}, `"name"`, d.s.MaxRowsReturned)
		if err != nil {
			return err
		}
		tables = make([]webaccess.TableInfo, 0, len(rows))
		for _, row := range rows {
			name, _ := row.Get("name")
			tableType, _ := row.Get("tableType")
			tables = append(tables, webaccess.TableInfo{Name: jsString(name), TableType: jsString(tableType)})
		}
		return nil
	})
	return tables, err
}

func (d *dialect) FetchTableList(ctx context.Context, schema string, limit int) ([]webaccess.TableRef, error) {
	var tables []webaccess.TableRef
	err := d.oneShot(ctx, func(c *restClient) error {
		rows, err := executeAll(ctx, c, tableListQuery(limit), []string{schema}, tableListOrder, d.s.MaxRowsReturned)
		if err != nil {
			return err
		}
		tables = make([]webaccess.TableRef, 0, len(rows))
		for _, row := range rows {
			schemaName, _ := row.Get("schemaName")
			tableName, _ := row.Get("tableName")
			tables = append(tables, webaccess.TableRef{SchemaName: jsString(schemaName), TableName: jsString(tableName)})
		}
		return nil
	})
	return tables, err
}

func (d *dialect) FetchColumnsForTables(ctx context.Context, tables []webaccess.TableRef, limit int) ([]webaccess.SchemaColumn, error) {
	bind, err := tablePairsBind(tables)
	if err != nil {
		return nil, err
	}
	var columns []webaccess.SchemaColumn
	err = d.oneShot(ctx, func(c *restClient) error {
		rows, err := executeAll(ctx, c, columnsForTablesQuery(limit), []string{bind}, columnsForTablesOrder, d.s.MaxRowsReturned)
		if err != nil {
			return err
		}
		columns = make([]webaccess.SchemaColumn, 0, len(rows))
		for _, row := range rows {
			schemaName, _ := row.Get("schemaName")
			tableName, _ := row.Get("tableName")
			name, _ := row.Get("name")
			columnType, _ := row.Get("type")
			columns = append(columns, webaccess.SchemaColumn{
				SchemaName: jsString(schemaName), TableName: jsString(tableName), Name: jsString(name), Type: jsString(columnType),
			})
		}
		return nil
	})
	return columns, err
}

func (d *dialect) MetadataError(err error) *webaccess.QueryError {
	var failure *sfError
	if errors.As(err, &failure) {
		return &webaccess.QueryError{Message: failure.message, Detail: failure.sqlState}
	}
	return &webaccess.QueryError{Message: err.Error()}
}

func (d *dialect) Open(ctx context.Context, onTerminated func(reason string)) (webaccess.Connection, error) {
	c, err := connectThroughProxy(ctx, d.s.Dial, d.account())
	if err != nil {
		return nil, err
	}
	conn := &connection{
		client:    c,
		ctx:       ctx,
		sessionID: d.s.SessionID,
		maxRows:   d.s.MaxRowsReturned,
		closed:    make(chan struct{}),
		lost:      webaccess.ConnDone(c.connection()),
	}
	conn.onTerminated = func(reason string) {
		conn.terminateOnce.Do(func() { onTerminated(reason) })
	}
	if conn.lost != nil {
		d.s.Go(conn.watch)
	}
	return conn, nil
}

type connection struct {
	client    *restClient
	ctx       context.Context
	sessionID string
	maxRows   int

	isInTransaction bool

	onTerminated  func(reason string)
	terminateOnce sync.Once
	lost          <-chan struct{}
	closed        chan struct{}
	closeOnce     sync.Once
}

// watch closes the tab when the proxy stops serving its connection, which is what a terminated session does.
func (c *connection) watch() {
	select {
	case <-c.lost:
		select {
		case <-c.closed:
		default:
			c.onTerminated(sessionEndedReason)
		}
	case <-c.closed:
	}
}

// Snowflake has no numeric backend id
func (c *connection) NativeID() *int64 { return nil }

func (c *connection) Cancel() {
	if err := c.client.cancel(c.ctx); err != nil {
		log.Debug().Err(err).Str("sessionId", c.sessionID).Msg("Failed to cancel a Snowflake statement")
	}
}

func (c *connection) Close() {
	c.closeOnce.Do(func() {
		close(c.closed)
		c.client.close()
	})
}

// connectionLost reports whether err means the proxy connection is gone, waiting briefly for the proxy to say so.
func (c *connection) connectionLost(err error) bool {
	var network *networkError
	if !errors.As(err, &network) || c.lost == nil {
		return false
	}
	select {
	case <-c.lost:
		return true
	case <-c.closed:
		return false
	case <-time.After(connectionLossGrace):
		return false
	}
}

func (c *connection) failure(ctx context.Context, err error) error {
	select {
	case <-c.closed:
		return err
	default:
	}
	// The tunnel is gone once the session is terminated, so the tab is closed rather than left waiting
	if c.connectionLost(err) {
		c.onTerminated(sessionEndedReason)
		return err
	}

	// Snowflake leaves a failed statement's transaction open, holding its locks until the session ends
	if c.isInTransaction {
		_, _ = c.client.query(ctx, "ROLLBACK")
		c.isInTransaction = false
	}

	qe := &webaccess.QueryError{Message: err.Error(), TransactionOpen: c.isInTransaction}
	var failure *sfError
	if errors.As(err, &failure) {
		qe.Detail = failure.sqlState
	}
	return qe
}

func (c *connection) TableDetail(ctx context.Context, schema, table string) (*webaccess.TableDetailResult, error) {
	columns, err := executeAll(ctx, c.client, columnsQuery, []string{schema, table}, `"position"`, c.maxRows)
	if err != nil {
		return nil, c.failure(ctx, err)
	}
	if len(columns) == 0 {
		return nil, &webaccess.QueryError{Message: "Table not found or no metadata available", TransactionOpen: c.isInTransaction}
	}
	primaryKeys, err := c.client.execute(ctx, showPrimaryKeysQuery(schema, table))
	if err != nil {
		return nil, c.failure(ctx, err)
	}
	importedKeys, err := c.client.execute(ctx, showImportedKeysQuery(schema, table))
	if err != nil {
		return nil, c.failure(ctx, err)
	}
	return &webaccess.TableDetailResult{
		TransactionOpen: c.isInTransaction,
		Data: webaccess.TableDetail{
			Columns:     toColumns(columns),
			PrimaryKeys: toPrimaryKeys(primaryKeys, c.maxRows),
			ForeignKeys: toForeignKeys(importedKeys),
		},
	}, nil
}

func (c *connection) Query(ctx context.Context, sql string) (*webaccess.QueryResult, error) {
	started := time.Now()
	result := &webaccess.QueryResult{Rows: []*webaccess.Row{}, Fields: []webaccess.Field{}}

	limit := rowLimit{rows: webaccess.MaxRows, bytes: webaccess.MaxResultBytes}
	for _, statement := range splitStatements(sql) {
		executed, err := c.client.queryWithin(ctx, limit, statement)
		if err != nil {
			return nil, c.failure(ctx, err)
		}

		result.Command = extractCommand(statement)
		c.isInTransaction = nextTransactionState(result.Command, c.isInTransaction)
		result.Rows = executed.rows
		result.Fields = make([]webaccess.Field, 0, len(executed.columns))
		for _, col := range executed.columns {
			result.Fields = append(result.Fields, webaccess.Field{Name: col.Name})
		}
		// The driver could not count updated rows without the statement type the proxy leaves out, so it
		// reported the rows returned, which for DML is the one summary row
		result.RowCount = executed.returned
		result.IsTruncated = executed.truncated
	}

	result.TransactionOpen = c.isInTransaction
	result.ExecutionTimeMs = time.Since(started).Round(time.Millisecond).Milliseconds()
	result.Messages = rowCapMessages(len(result.Rows), c.maxRows)
	return result, nil
}

// execute runs a statement and returns all of its rows, as the platform's executeSnowflakeSql did.
func (c *restClient) execute(ctx context.Context, sql string, binds ...string) ([]*webaccess.Row, error) {
	executed, err := c.query(ctx, sql, binds...)
	if err != nil {
		return nil, err
	}
	return executed.rows, nil
}

func rowShape(columns []column) *webaccess.RowShape {
	names := make([]string, len(columns))
	for i, col := range columns {
		names[i] = col.Name
	}
	return webaccess.NewRowShape(names)
}

func (vc valueConverter) buildRow(shape *webaccess.RowShape, columns []column, raw json.RawMessage) (*webaccess.Row, int, error) {
	var cells []any
	if err := json.Unmarshal(raw, &cells); err != nil {
		return nil, 0, errUnreadableQueryResponse
	}
	values := make([]any, len(columns))
	extra := 0
	for i, col := range columns {
		var cell any
		if i < len(cells) {
			cell = cells[i]
		}
		value, counted := vc.convert(col, cell)
		values[i] = value
		extra += counted
	}
	return shape.Row(values), extra, nil
}
