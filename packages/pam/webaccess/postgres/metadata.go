package postgres

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/jackc/pgx/v5/pgconn"
)

// These queries name pg_catalog, since a temporary table or view the user creates would otherwise shadow a catalog
// of the same name. They select plain catalog columns and build everything else here: a computed value (CASE,
// json_build_object, a scalar subquery, unnest) has no source column, so an account that shows only listed columns
// gets it back masked from the gateway.

const schemasQuery = `
    SELECT nspname AS name
    FROM pg_catalog.pg_namespace
    WHERE nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
      AND nspname NOT LIKE 'pg_temp_%'
      AND nspname NOT LIKE 'pg_toast_temp_%'
    ORDER BY nspname
  `

const tablesQuery = `
    SELECT c.relname AS name, c.relkind
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = $1
      AND c.relkind IN ('r', 'v', 'm', 'f', 'p')
    ORDER BY c.relname
  `

const tableListQuery = `
    SELECT n.nspname AS "schemaName", c.relname AS "tableName"
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'v', 'm', 'f', 'p')
      AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast', 'crdb_internal', 'pg_extension')
      AND n.nspname NOT LIKE 'pg_temp_%'
      AND n.nspname NOT LIKE 'pg_toast_temp_%'
    ORDER BY n.nspname <> $1, n.nspname, c.relname
    LIMIT $2
  `

const tableListOrder = `"schemaName" <> $1, "schemaName", "tableName"`

const columnsForTablesQuery = `
    SELECT n.nspname AS "schemaName", c.relname AS "tableName", a.attname AS name, t.typname AS type, a.attnum
    FROM pg_catalog.pg_attribute a
    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
    WHERE (n.nspname, c.relname) IN (SELECT unnest($1::text[]), unnest($2::text[]))
      AND a.attnum > 0 AND NOT a.attisdropped
    ORDER BY n.nspname, c.relname, a.attnum
    LIMIT $3
  `

const columnsForTablesOrder = `"schemaName", "tableName", attnum`

const tableColumnsQuery = `
    SELECT a.attrelid, a.attnum, a.attname, a.attndims, a.attnotnull, a.attidentity,
      t.typname, t.typlen, bt.typname AS elemtypname
    FROM pg_catalog.pg_attribute a
    JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
    LEFT JOIN pg_catalog.pg_type bt ON bt.oid = t.typelem
    WHERE n.nspname = $1 AND c.relname = $2 AND a.attnum > 0 AND NOT a.attisdropped
    ORDER BY a.attnum
  `

const tableConstraintsQuery = `
    SELECT con.conname, con.contype, con.conkey, con.confkey, con.confrelid, tn.nspname, tc.relname
    FROM pg_catalog.pg_constraint con
    JOIN pg_catalog.pg_class c ON c.oid = con.conrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    LEFT JOIN pg_catalog.pg_class tc ON tc.oid = con.confrelid
    LEFT JOIN pg_catalog.pg_namespace tn ON tn.oid = tc.relnamespace
    WHERE n.nspname = $1 AND c.relname = $2 AND con.contype IN ('p', 'f')
    ORDER BY con.conname
  `

const columnNamesQuery = `
    SELECT a.attrelid, a.attnum, a.attname
    FROM pg_catalog.pg_attribute a
    WHERE a.attrelid = ANY($1::oid[]) AND a.attnum > 0 AND NOT a.attisdropped
    ORDER BY a.attrelid, a.attnum
  `

// The gateway's exact row limit wording. A prefix alone isn't enough, since the user's SQL can RAISE any text.
var gatewayRowLimitNotice = regexp.MustCompile(
	`^Infisical: returned \d{1,10} (rows? and held back the rest|of \d{1,20} rows) \(Max Rows Returned\)$`)

const maxMetadataRows = 10_000

// noticeSink hands the notices a connection receives to whoever is reading its current result.
type noticeSink struct {
	mu     sync.Mutex
	listen func(message string)
}

func (n *noticeSink) receive(_ *pgconn.PgConn, notice *pgconn.Notice) {
	n.mu.Lock()
	listen := n.listen
	n.mu.Unlock()
	if listen != nil {
		listen(notice.Message)
	}
}

// set routes notices to listen until the returned func is called.
func (n *noticeSink) set(listen func(message string)) func() {
	n.mu.Lock()
	n.listen = listen
	n.mu.Unlock()
	return func() {
		n.mu.Lock()
		n.listen = nil
		n.mu.Unlock()
	}
}

// queryAllRows reads a metadata query in full. Max Rows Returned caps these queries too, which would drop a schema's
// last tables or a wide table's last columns, so when the gateway reports it held rows back, the rest is read in
// pages of the size it let through.
func queryAllRows(ctx context.Context, pg *pgconn.PgConn, notices *noticeSink, query string, params [][]byte, orderBy string) ([][][]byte, error) {
	limited := false
	defer notices.set(func(message string) {
		if gatewayRowLimitNotice.MatchString(message) {
			limited = true
		}
	})()

	rows, err := readRows(ctx, pg, query, params)
	if err != nil || !limited || len(rows) == 0 {
		return rows, err
	}
	pageSize := len(rows)
	for offset := pageSize; offset < maxMetadataRows; offset += pageSize {
		page, err := readRows(ctx, pg,
			fmt.Sprintf("SELECT * FROM (%s) page ORDER BY %s LIMIT %d OFFSET %d", query, orderBy, pageSize, offset), params)
		if err != nil {
			return nil, err
		}
		rows = append(rows, page...)
		if len(page) < pageSize {
			break
		}
	}
	return rows, nil
}

func readRows(ctx context.Context, pg *pgconn.PgConn, query string, params [][]byte) ([][][]byte, error) {
	result := pg.ExecParams(ctx, query, params, nil, nil, nil).Read()
	if result.Err != nil {
		return nil, result.Err
	}
	return result.Rows, nil
}

// textArray is a text[] parameter as node-postgres wrote one
func textArray(values []string) []byte {
	escape := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	var b strings.Builder
	b.WriteByte('{')
	for i, value := range values {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('"')
		b.WriteString(escape.Replace(value))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return []byte(b.String())
}

func tableListParams(schema string, limit int) [][]byte {
	return [][]byte{[]byte(schema), []byte(strconv.Itoa(limit))}
}

func columnsForTablesParams(tables []webaccess.TableRef, limit int) [][]byte {
	schemas, names := make([]string, len(tables)), make([]string, len(tables))
	for i, table := range tables {
		schemas[i], names[i] = table.SchemaName, table.TableName
	}
	return [][]byte{textArray(schemas), textArray(names), []byte(strconv.Itoa(limit))}
}

var tableTypes = map[string]string{
	"r": "table",
	"v": "view",
	"m": "materialized_view",
	"f": "foreign_table",
	"p": "partitioned_table",
}

func toTables(rows [][][]byte) []webaccess.TableInfo {
	tables := make([]webaccess.TableInfo, 0, len(rows))
	for _, row := range rows {
		tableType, ok := tableTypes[string(row[1])]
		if !ok {
			tableType = "other"
		}
		tables = append(tables, webaccess.TableInfo{Name: string(row[0]), TableType: tableType})
	}
	return tables
}

var identityGenerations = map[string]string{"a": "ALWAYS", "d": "BY DEFAULT"}

// tableDetail reads a table's columns and keys with the queries above, on the given connection.
func tableDetail(ctx context.Context, pg *pgconn.PgConn, notices *noticeSink, schema, table string) (webaccess.TableDetail, error) {
	params := [][]byte{[]byte(schema), []byte(table)}
	columns, err := queryAllRows(ctx, pg, notices, tableColumnsQuery, params, "attnum")
	if err != nil {
		return webaccess.TableDetail{}, err
	}
	constraints, err := queryAllRows(ctx, pg, notices, tableConstraintsQuery, params, "conname")
	if err != nil {
		return webaccess.TableDetail{}, err
	}

	var targetIDs []string
	seen := map[string]bool{}
	for _, constraint := range constraints {
		id := string(constraint[4])
		if string(constraint[1]) == "f" && !seen[id] {
			seen[id] = true
			targetIDs = append(targetIDs, id)
		}
	}
	var targetColumnNames [][][]byte
	if len(targetIDs) > 0 {
		ids := [][]byte{[]byte("{" + strings.Join(targetIDs, ",") + "}")}
		if targetColumnNames, err = queryAllRows(ctx, pg, notices, columnNamesQuery, ids, "attrelid, attnum"); err != nil {
			return webaccess.TableDetail{}, err
		}
	}
	return toTableDetail(columns, constraints, targetColumnNames), nil
}

// toTableDetail assembles what the explorer shows from the rows of the column, constraint and column name queries.
func toTableDetail(columns, constraints, targetColumnNames [][][]byte) webaccess.TableDetail {
	tableID := ""
	if len(columns) > 0 {
		tableID = string(columns[0][0])
	}
	names := map[string]string{}
	for _, row := range append(append([][][]byte{}, columns...), targetColumnNames...) {
		names[string(row[0])+":"+string(row[1])] = string(row[2])
	}
	resolve := func(relationID string, attnums []byte) []string {
		resolved := []string{}
		for _, attnum := range parseSmallintArray(attnums) {
			resolved = append(resolved, names[relationID+":"+attnum])
		}
		return resolved
	}

	detail := webaccess.TableDetail{Columns: []webaccess.Column{}, PrimaryKeys: []string{}, ForeignKeys: []webaccess.ForeignKey{}}
	for _, row := range columns {
		detail.Columns = append(detail.Columns, toColumn(row))
	}
	for _, row := range constraints {
		switch string(row[1]) {
		case "p":
			detail.PrimaryKeys = append(detail.PrimaryKeys, resolve(tableID, row[2])...)
		case "f":
			detail.ForeignKeys = append(detail.ForeignKeys, webaccess.ForeignKey{
				ConstraintName: string(row[0]),
				Columns:        resolve(tableID, row[2]),
				TargetSchema:   string(row[5]),
				TargetTable:    string(row[6]),
				TargetColumns:  resolve(string(row[4]), row[3]),
			})
		}
	}
	return detail
}

// toColumn reads one row of the column query: attrelid, attnum, attname, attndims, attnotnull, attidentity, typname,
// typlen, elemtypname.
func toColumn(row [][]byte) webaccess.Column {
	dims, _ := strconv.Atoi(string(row[3]))
	typeLength, _ := strconv.Atoi(string(row[7]))
	columnType := string(row[6])
	if (dims > 0 || typeLength == -1) && row[8] != nil {
		columnType = string(row[8]) + "[]"
	}
	column := webaccess.Column{
		Name:     string(row[2]),
		Type:     columnType,
		Nullable: !isTrue(row[4]),
	}
	if generation, ok := identityGenerations[string(row[5])]; ok {
		column.IdentityGeneration = &generation
	}
	return column
}

// isTrue reads a boolean in Postgres's text form, which CockroachDB can also spell out.
func isTrue(value []byte) bool {
	text := string(value)
	return text == "t" || text == "true"
}

// parseSmallintArray reads an int2[] in its text form, such as {1,3}.
func parseSmallintArray(value []byte) []string {
	text := strings.Trim(string(value), "{}")
	if text == "" {
		return nil
	}
	var attnums []string
	for _, part := range strings.Split(text, ",") {
		if part = strings.TrimSpace(part); part != "" {
			attnums = append(attnums, part)
		}
	}
	return attnums
}
