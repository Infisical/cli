package mssql

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
)

const (
	tabConnectTimeout      = 30 * time.Second
	metadataConnectTimeout = 10 * time.Second
)

// metadataRequestTimeout ends a metadata statement the server doesn't answer, as tedious's requestTimeout did
var metadataRequestTimeout = requestTimeout

// rowCollector keeps every row of a request, keyed by column name, as tedious's row events were.
type rowCollector struct {
	cols []*column
	rows []map[string]any
}

func (c *rowCollector) columnMetadata(cols []*column) { c.cols = cols }
func (c *rowCollector) rowBudget() int                { return math.MaxInt }
func (c *rowCollector) done(*int64)                   {}
func (c *rowCollector) doneInProc(*int64)             {}
func (c *rowCollector) doneProc()                     {}

func (c *rowCollector) row(values []any, _ bool) {
	row := make(map[string]any, len(values))
	for i, v := range values {
		if i < len(c.cols) {
			row[c.cols[i].name] = v
		}
	}
	c.rows = append(c.rows, row)
}

// queryRows runs a metadata statement, through sp_executesql when it has parameters, as the platform did.
func queryRows(conn *tdsConn, sql string, params ...[2]string) ([]map[string]any, error) {
	collector := &rowCollector{}
	var err error
	if len(params) > 0 {
		err = conn.execSQL(sql, params, collector, listeners{}, metadataRequestTimeout)
	} else {
		err = conn.execBatch(sql, collector, listeners{}, metadataRequestTimeout)
	}
	if err != nil {
		return nil, err
	}
	return collector.rows, nil
}

func stringValue(v any) string {
	s, _ := v.(string)
	return s
}

type tab struct {
	conn         *tdsConn
	onTerminated func(reason string)
	disposing    atomic.Bool
	terminate    sync.Once
}

func openTab(ctx context.Context, opts connectOptions, onTerminated func(reason string)) (*tab, error) {
	opts.timeout = tabConnectTimeout
	conn, err := connect(ctx, opts)
	if err != nil {
		return nil, err
	}
	t := &tab{conn: conn, onTerminated: onTerminated}
	webaccess.Go(nil, func() {
		<-conn.Dead()
		t.ended()
	})
	return t, nil
}

func (t *tab) ended() {
	if t.disposing.Load() {
		return
	}
	t.terminate.Do(func() {
		t.disposing.Store(true)
		t.onTerminated("Database connection ended")
	})
}

// The platform reported no server process id for SQL Server tabs.
func (t *tab) NativeID() *int64 {
	return nil
}

func (t *tab) Cancel() {
	if t.disposing.Load() {
		return
	}
	t.conn.Cancel()
}

func (t *tab) Close() {
	t.disposing.Store(true)
	t.conn.Close()
}

// queryError leaves the user's transaction as SQL Server left it, as SSMS does; the badge shows whether it is open.
func (t *tab) queryError(err error) error {
	var se *socketError
	if errors.As(err, &se) {
		t.ended()
	}
	original := err
	batchContext := ""
	var messages []string
	var script *scriptError
	if errors.As(err, &script) {
		original = script.original
		batchContext = script.batchContext
		if len(script.messages) > 0 {
			messages = script.messages
		}
	}
	message, detail := errorFields(original)
	if message == "" {
		message = "Query execution failed"
	}
	if batchContext != "" {
		message += "\n\n" + batchContext
	}
	return &webaccess.QueryError{Message: message, Detail: detail, Messages: messages, TransactionOpen: t.conn.InTransaction()}
}

func (t *tab) TableDetail(_ context.Context, schema, table string) (*webaccess.TableDetailResult, error) {
	params := [][2]string{{"schema", schema}, {"table", table}}
	columnRows, err := queryRows(t.conn, columnsQuery, params...)
	if err != nil {
		return nil, t.queryError(err)
	}
	if len(columnRows) == 0 {
		return nil, &webaccess.QueryError{Message: "Table not found or no metadata available", TransactionOpen: t.conn.InTransaction()}
	}
	pkRows, err := queryRows(t.conn, primaryKeysQuery, params...)
	if err != nil {
		return nil, t.queryError(err)
	}
	fkRows, err := queryRows(t.conn, foreignKeysQuery, params...)
	if err != nil {
		return nil, t.queryError(err)
	}

	detail := webaccess.TableDetail{Columns: []webaccess.Column{}, PrimaryKeys: []string{}}
	for _, row := range columnRows {
		column := webaccess.Column{Name: stringValue(row["name"]), Type: stringValue(row["type"])}
		column.Nullable, _ = row["nullable"].(bool)
		if identity, ok := row["identityGeneration"].(string); ok {
			column.IdentityGeneration = &identity
		}
		detail.Columns = append(detail.Columns, column)
	}
	for _, row := range pkRows {
		detail.PrimaryKeys = append(detail.PrimaryKeys, stringValue(row["name"]))
	}
	fks := make([]foreignKeyColumnRow, 0, len(fkRows))
	for _, row := range fkRows {
		fks = append(fks, foreignKeyColumnRow{
			constraintName: stringValue(row["constraintName"]),
			columnName:     stringValue(row["columnName"]),
			targetSchema:   stringValue(row["targetSchema"]),
			targetTable:    stringValue(row["targetTable"]),
			targetColumn:   stringValue(row["targetColumn"]),
		})
	}
	detail.ForeignKeys = groupForeignKeys(fks)
	return &webaccess.TableDetailResult{TransactionOpen: t.conn.InTransaction(), Data: detail}, nil
}

func (t *tab) Query(_ context.Context, sql string) (*webaccess.QueryResult, error) {
	start := time.Now()
	result, err := runScript(t.conn, sql, requestTimeout)
	if err != nil {
		return nil, t.queryError(err)
	}
	elapsed := float64(time.Since(start).Nanoseconds()) / 1e6
	out := &webaccess.QueryResult{
		TransactionOpen: t.conn.InTransaction(),
		ExecutionTimeMs: int64(jsRound(elapsed)),
		Messages:        result.messages,
	}
	if out.Messages == nil {
		out.Messages = []string{}
	}
	switch result.outcome.kind {
	case outcomeRows:
		count := int64(len(result.outcome.rows))
		out.Rows = result.outcome.rows
		out.Fields = result.outcome.fields
		out.RowCount = &count
		out.IsTruncated = result.outcome.isTruncated
		out.Command = "SELECT"
	case outcomeCount:
		count := result.outcome.rowCount
		out.RowCount = &count
		out.Command = extractSingleStatementCommand(sql)
	default:
		out.Command = extractLastCommand(sql)
	}
	return out, nil
}
