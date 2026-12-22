package clickhouse

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

func Serve(ctx context.Context, s *webaccess.Session) error {
	database := ""
	if s.Credentials != nil {
		database = s.Credentials.Database
	}
	return webaccess.ServeDataExplorer(ctx, s, &dialect{sessionID: s.SessionID, dial: s.Dial, database: database})
}

type dialect struct {
	sessionID string
	dial      func(ctx context.Context) (net.Conn, error)
	database  string
}

func (d *dialect) Name() string {
	return "ClickHouse"
}

func (d *dialect) oneShot() *client {
	return newClient(d.dial, d.database, "")
}

func (d *dialect) Verify(ctx context.Context) error {
	c := d.oneShot()
	defer c.close()
	if err := c.probe(ctx); err != nil {
		log.Error().Err(err).Str("sessionId", d.sessionID).Msg("Failed to reach ClickHouse")
		return errors.New(unreachableMessage)
	}
	return nil
}

func (d *dialect) FetchSchemas(ctx context.Context) ([]webaccess.SchemaInfo, error) {
	c := d.oneShot()
	defer c.close()
	rows, err := c.queryJSON(ctx, schemasQuery, nil)
	if err != nil {
		return nil, err
	}
	schemas := make([]webaccess.SchemaInfo, 0, len(rows))
	for _, row := range rows {
		schemas = append(schemas, webaccess.SchemaInfo{Name: stringField(row, "name")})
	}
	return schemas, nil
}

func (d *dialect) FetchTables(ctx context.Context, schema string) ([]webaccess.TableInfo, error) {
	c := d.oneShot()
	defer c.close()
	rows, err := c.queryJSON(ctx, tablesQuery, []queryParam{{"schema", schema}})
	if err != nil {
		return nil, err
	}
	tables := make([]webaccess.TableInfo, 0, len(rows))
	for _, row := range rows {
		tables = append(tables, webaccess.TableInfo{Name: stringField(row, "name"), TableType: stringField(row, "tableType")})
	}
	return tables, nil
}

func (d *dialect) FetchTableList(ctx context.Context, schema string, limit int) ([]webaccess.TableRef, error) {
	c := d.oneShot()
	defer c.close()
	rows, err := c.queryJSON(ctx, tableListQuery, []queryParam{{"schema", schema}, {"limit", limit}})
	if err != nil {
		return nil, err
	}
	tables := make([]webaccess.TableRef, 0, len(rows))
	for _, row := range rows {
		tables = append(tables, webaccess.TableRef{SchemaName: stringField(row, "schemaName"), TableName: stringField(row, "tableName")})
	}
	return tables, nil
}

func (d *dialect) FetchColumnsForTables(ctx context.Context, tables []webaccess.TableRef, limit int) ([]webaccess.SchemaColumn, error) {
	schemas, names := make([]string, len(tables)), make([]string, len(tables))
	for i, table := range tables {
		schemas[i], names[i] = table.SchemaName, table.TableName
	}
	c := d.oneShot()
	defer c.close()
	rows, err := c.queryJSON(ctx, columnsForTablesQuery, []queryParam{{"schemas", schemas}, {"tables", names}, {"limit", limit}})
	if err != nil {
		return nil, err
	}
	columns := make([]webaccess.SchemaColumn, 0, len(rows))
	for _, row := range rows {
		columns = append(columns, webaccess.SchemaColumn{
			SchemaName: stringField(row, "schemaName"),
			TableName:  stringField(row, "tableName"),
			Name:       stringField(row, "name"),
			Type:       stringField(row, "type"),
		})
	}
	return columns, nil
}

func (d *dialect) MetadataError(err error) *webaccess.QueryError {
	return metadataError(err)
}

func (d *dialect) Open(ctx context.Context, onTerminated func(reason string)) (webaccess.Connection, error) {
	// A ClickHouse session keeps a tab's SET statements and temporary tables between its requests
	c := newClient(d.dial, d.database, d.sessionID+"-"+uuid.NewString())
	if err := c.probe(ctx); err != nil {
		c.close()
		log.Error().Err(err).Str("sessionId", d.sessionID).Msg("Failed to open a ClickHouse session")
		return nil, &webaccess.QueryError{Message: unreachableMessage}
	}
	return &connection{dialect: d, client: c, onTerminated: onTerminated}, nil
}

type connection struct {
	dialect      *dialect
	client       *client
	onTerminated func(reason string)

	mu             sync.Mutex
	disposing      bool
	cancelled      bool
	runningQueryID string
	abort          context.CancelFunc
}

func (c *connection) NativeID() *int64 {
	return nil
}

func (c *connection) begin() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.disposing {
		return &webaccess.QueryError{Message: "Connection not found"}
	}
	c.cancelled = false
	return nil
}

// fail words a failure as the platform did, or ends the tab when the proxy stopped answering altogether.
func (c *connection) fail(err error) error {
	c.mu.Lock()
	cancelled := c.cancelled
	relayGone := !cancelled && !c.disposing && isTransportError(err)
	if relayGone {
		c.disposing = true
	}
	c.mu.Unlock()

	if relayGone {
		c.onTerminated("Session ended")
		return err
	}
	if cancelled {
		return &webaccess.QueryError{Message: "Query cancelled"}
	}
	message, detail := errorFields(err)
	return &webaccess.QueryError{Message: message, Detail: detail}
}

func (c *connection) TableDetail(ctx context.Context, schema, table string) (*webaccess.TableDetailResult, error) {
	if err := c.begin(); err != nil {
		return nil, err
	}
	data, err := c.client.queryJSON(ctx, columnsQuery, []queryParam{{"schema", schema}, {"table", table}})
	if err != nil {
		return nil, c.fail(err)
	}
	if len(data) == 0 {
		return nil, &webaccess.QueryError{Message: "Table not found or no metadata available"}
	}
	rows := toColumnRows(data)
	return &webaccess.TableDetailResult{Data: webaccess.TableDetail{
		Columns:     toColumns(rows),
		PrimaryKeys: toPrimaryKeys(rows),
		ForeignKeys: []webaccess.ForeignKey{},
	}}, nil
}

func (c *connection) Query(ctx context.Context, sql string) (*webaccess.QueryResult, error) {
	if err := c.begin(); err != nil {
		return nil, err
	}
	start := time.Now()

	last := &statementResult{rows: []*webaccess.Row{}, fields: []webaccess.Field{}}
	lastCommand := ""
	for _, statement := range splitStatements(sql) {
		lastCommand = extractCommand(statement)
		result, err := c.runStatement(ctx, statement)
		if err != nil {
			return nil, c.fail(err)
		}
		last = result
	}

	return &webaccess.QueryResult{
		Rows:            last.rows,
		Fields:          last.fields,
		RowCount:        last.rowCount,
		IsTruncated:     last.isTruncated,
		Command:         lastCommand,
		ExecutionTimeMs: time.Since(start).Round(time.Millisecond).Milliseconds(),
	}, nil
}

var errCancelledBetweenStatements = errors.New("Query cancelled")

func (c *connection) runStatement(ctx context.Context, statement string) (*statementResult, error) {
	queryID := uuid.NewString()
	reqCtx, abort := context.WithCancel(ctx)
	defer abort()

	c.mu.Lock()
	if c.cancelled {
		c.mu.Unlock()
		return nil, errCancelledBetweenStatements
	}
	c.runningQueryID = queryID
	c.abort = abort
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		c.runningQueryID = ""
		c.abort = nil
		c.mu.Unlock()
	}()

	resp, err := c.client.post(reqCtx, statement, queryID, nil, []param{
		{"default_format", "JSONCompact"},
		{"max_execution_time", "30"},
		{"max_result_rows", strconv.Itoa(maxRows + 1)},
		{"result_overflow_mode", "break"},
		{"wait_end_of_query", "1"},
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, truncated, err := readBody(resp.Body, webaccess.MaxResultBytes)
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, resultTooLargeError(webaccess.MaxResultBytes)
	}

	var summary any
	if header := resp.Header.Get("X-ClickHouse-Summary"); header != "" {
		summary, _ = parseJS(header)
	}
	return parseStatementBody(decodeUTF8(raw), summary)
}

// Aborting only drops this side of the request; the statement runs on until ClickHouse is told to kill it.
// Called with mu held.
func (c *connection) cancelRunningStatement() {
	c.cancelled = true
	if c.abort != nil {
		c.abort()
	}
	queryID := c.runningQueryID
	if queryID == "" {
		return
	}
	webaccess.Go(nil, func() {
		ctx, cancel := context.WithTimeout(context.Background(), killTimeout)
		defer cancel()
		killer := c.dialect.oneShot()
		defer killer.close()
		if err := killer.command(ctx, "KILL QUERY WHERE query_id = {queryId:String}", []queryParam{{"queryId", queryID}}); err != nil {
			log.Debug().Err(err).Str("sessionId", c.dialect.sessionID).Msg("Failed to kill a ClickHouse query")
		}
	})
}

func (c *connection) Cancel() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.disposing {
		return
	}
	c.cancelRunningStatement()
}

func (c *connection) Close() {
	c.mu.Lock()
	if !c.disposing {
		c.disposing = true
		c.cancelRunningStatement()
	}
	c.mu.Unlock()
	c.client.close()
}
