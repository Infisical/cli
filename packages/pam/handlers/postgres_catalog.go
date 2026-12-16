package handlers

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Infisical/infisical-merge/packages/pam/session/masking"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/rs/zerolog/log"
)

const pgCatalogTimeout = 5 * time.Second

type pgTable struct {
	schema  string
	name    string
	columns map[int16]string
	// wholeRow keeps wholeRowMasked's answer, which checks every column, for a result that repeats the reference.
	// A table is cached for one statement, and the rules don't change during a session.
	wholeRow *bool
}

type pgRelation struct {
	oid    uint32
	schema string
	name   string
}

// pgCatalog resolves a table OID from a RowDescription. A nil table with no error means no such table is
// visible, for example one created in the client's uncommitted transaction.
type pgCatalog interface {
	lookupTable(oid uint32) (*pgTable, error)
	// relationsNamed finds the relations a statement can read by any of names, in every schema.
	relationsNamed(names []string) ([]pgRelation, error)
	// forget drops what it learned at the end of a statement, since a rename keeps a column's OID and attnum.
	forget()
	close()
}

// Column provenance survives aliases (SELECT ssn AS x still reports the users.ssn OID), which is why
// rules match it rather than the column name. untraced says whether a value without a source column is masked.
func (p *PostgresProxy) columnMasked(field pgproto3.FieldDescription, untraced func() bool) bool {
	rules := p.config.ColumnRules
	if rules == nil {
		return false
	}
	if field.TableOID == 0 {
		return untraced()
	}

	// The protocol sends attnum unsigned, but system columns such as ctid have negative ones.
	attnum := int16(field.TableAttributeNumber)
	table, err := p.resolveTable(field.TableOID)
	if err != nil {
		return true
	}
	if table == nil {
		return untraced()
	}
	if attnum == 0 {
		return wholeRowMasked(rules, table)
	}
	column, ok := table.columns[attnum]
	if !ok {
		// A system column such as ctid, which no rule can name.
		return rules.Hides(nil)
	}
	return columnHidden(rules, table, column)
}

// A whole-row reference, such as SELECT u FROM users u, holds every column of the table, so it's masked if any
// of them would be.
func wholeRowMasked(rules *masking.ColumnRules, table *pgTable) bool {
	if table.wholeRow == nil {
		hidden := false
		for _, column := range table.columns {
			if columnHidden(rules, table, column) {
				hidden = true
				break
			}
		}
		table.wholeRow = &hidden
	}
	return *table.wholeRow
}

func columnHidden(rules *masking.ColumnRules, table *pgTable, column string) bool {
	if rules.ShowOnly() {
		if isReadableCatalog(table, column) {
			return false
		}
	} else if table.schema == "pg_catalog" && slices.Contains(pgStatisticsCatalogs, table.name) {
		return true
	}
	return rules.Hides([]string{table.schema, table.name, column})
}

// Statistics hold sample values of every column, listed ones included, and a result doesn't say which column a
// sample came from.
var pgStatisticsCatalogs = []string{"pg_stats", "pg_stats_ext", "pg_stats_ext_exprs", "pg_statistic", "pg_statistic_ext_data"}

// Clients read the system catalogs to describe tables, but these columns hold sample values of user columns,
// other sessions' query text, or secrets kept in settings, in foreign data wrapper options, or in code such as
// function bodies, view definitions and trigger arguments. A relation mapped to nil is sensitive as a whole.
var pgSensitiveCatalogColumns = map[string]map[string][]string{
	"pg_catalog": {
		"pg_stats":                nil,
		"pg_stats_ext":            nil,
		"pg_stats_ext_exprs":      nil,
		"pg_statistic":            nil,
		"pg_statistic_ext_data":   nil,
		"pg_authid":               nil,
		"pg_shadow":               nil,
		"pg_largeobject":          nil,
		"pg_stat_activity":        {"query"},
		"pg_subscription":         {"subconninfo"},
		"pg_user_mapping":         {"umoptions"},
		"pg_user_mappings":        {"umoptions"},
		"pg_foreign_data_wrapper": {"fdwoptions"},
		"pg_foreign_server":       {"srvoptions"},
		"pg_foreign_table":        {"ftoptions"},
		"pg_attribute":            {"attfdwoptions"},
		"pg_settings":             {"setting", "reset_val"},
		"pg_file_settings":        {"setting"},
		"pg_db_role_setting":      {"setconfig"},
		"pg_roles":                {"rolconfig"},
		"pg_user":                 {"useconfig"},
		"pg_proc":                 {"prosrc", "prosqlbody", "proconfig"},
		"pg_views":                {"definition"},
		"pg_matviews":             {"definition"},
		"pg_rules":                {"definition"},
		"pg_rewrite":              {"ev_action", "ev_qual"},
		"pg_trigger":              {"tgargs"},
	},
	"information_schema": {
		"_pg_user_mappings":            {"umoptions"},
		"_pg_foreign_data_wrappers":    {"fdwoptions"},
		"_pg_foreign_servers":          {"srvoptions"},
		"_pg_foreign_tables":           {"ftoptions"},
		"_pg_foreign_table_columns":    {"attfdwoptions"},
		"user_mapping_options":         {"option_value"},
		"foreign_data_wrapper_options": {"option_value"},
		"foreign_server_options":       {"option_value"},
		"foreign_table_options":        {"option_value"},
		"column_options":               {"option_value"},
		"routines":                     {"routine_definition"},
		"views":                        {"view_definition"},
		"triggers":                     {"action_statement"},
	},
}

func isReadableCatalog(table *pgTable, column string) bool {
	relations, ok := pgSensitiveCatalogColumns[table.schema]
	if !ok {
		return false
	}
	columns, sensitive := relations[table.name]
	return !sensitive || (columns != nil && !slices.Contains(columns, column))
}

// readsOnlyCatalogs reports whether every table column of a result comes from the system catalogs, as in the
// queries client tools run to describe a table. Those compute some columns too, such as psql's false AS relhasoids,
// and a notice that their masked values show as NULL would only confuse.
func (p *PostgresProxy) readsOnlyCatalogs(fields []pgproto3.FieldDescription) bool {
	found := false
	for _, field := range fields {
		if field.TableOID == 0 {
			continue
		}
		table, err := p.resolveTable(field.TableOID)
		if err != nil || table == nil {
			return false
		}
		if _, ok := pgSensitiveCatalogColumns[table.schema]; !ok {
			return false
		}
		found = true
	}
	return found
}

func (p *PostgresProxy) resolveTable(oid uint32) (*pgTable, error) {
	return p.catalog.lookupTable(oid)
}

func (p *PostgresProxy) forgetCatalog() {
	p.catalog.forget()
	clear(p.statementReads.decided)
}

func (p *PostgresProxy) closeCatalog() {
	p.catalog.close()
}

// pgSideCatalog asks the server on a second connection, since a query on the client's connection would
// interleave with its protocol stream and fail inside its aborted transactions.
type pgSideCatalog struct {
	proxy *PostgresProxy
	mu    sync.Mutex
	conn  *pgx.Conn
	// What this statement's lookups found. A table that isn't visible stays nil and a failure stays set until
	// the statement ends, so neither costs a query or a connection attempt for each column.
	tables map[uint32]*pgTable
	err    error
	// The reply goroutine can still be filtering a result when the session ends, and a connection it opened
	// after that would never be closed.
	closed bool
}

var errCatalogClosed = errors.New("the session has ended")

const pgTableColumnsQuery = `SELECT n.nspname, c.relname, a.attnum, a.attname
FROM pg_catalog.pg_attribute a
JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped`

func (c *pgSideCatalog) lookupTable(oid uint32) (*pgTable, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil, errCatalogClosed
	}
	if c.err != nil {
		return nil, c.err
	}
	if table, ok := c.tables[oid]; ok {
		return table, nil
	}
	table, err := c.readTable(oid)
	if err != nil {
		// Logged here rather than per column, since a wide result would repeat it for each.
		log.Warn().Err(err).Str("sessionID", c.proxy.config.SessionID).Uint32("tableOID", oid).
			Msg("Could not look up a result's source table, masking the statement's columns")
		c.err = err
		return nil, err
	}
	c.tables[oid] = table
	return table, nil
}

func (c *pgSideCatalog) readTable(oid uint32) (*pgTable, error) {
	ctx, cancel := context.WithTimeout(context.Background(), pgCatalogTimeout)
	defer cancel()

	rows, err := c.query(ctx, pgTableColumnsQuery, oid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var table *pgTable
	for rows.Next() {
		var schema, relname, attname string
		var attnum int16
		if err := rows.Scan(&schema, &relname, &attnum, &attname); err != nil {
			return nil, fmt.Errorf("catalog row: %w", err)
		}
		// A SQL_ASCII database sends names unconverted, and no rule can match one that isn't UTF-8.
		if !utf8.ValidString(schema) || !utf8.ValidString(relname) || !utf8.ValidString(attname) {
			return nil, fmt.Errorf("catalog row: table %d has a name that isn't UTF-8", oid)
		}
		if table == nil {
			table = &pgTable{schema: schema, name: relname, columns: map[int16]string{}}
		}
		table.columns[attnum] = attname
	}
	if err := rows.Err(); err != nil {
		c.dropConn()
		return nil, fmt.Errorf("catalog rows: %w", err)
	}
	return table, nil
}

// Casting to name cuts each to the length the server cuts a name in a statement to.
const pgRelationsNamedQuery = `SELECT c.oid, n.nspname, c.relname
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relname = ANY ($1::pg_catalog.name[]) AND c.relkind IN ('r', 'p', 'v', 'm', 'f')`

func (c *pgSideCatalog) relationsNamed(names []string) ([]pgRelation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil, errCatalogClosed
	}
	if c.err != nil {
		return nil, c.err
	}
	relations, err := c.readRelations(names)
	if err != nil {
		log.Warn().Err(err).Str("sessionID", c.proxy.config.SessionID).
			Msg("Could not look up the tables a statement names, masking its computed columns")
		c.err = err
		return nil, err
	}
	return relations, nil
}

func (c *pgSideCatalog) readRelations(names []string) ([]pgRelation, error) {
	ctx, cancel := context.WithTimeout(context.Background(), pgCatalogTimeout)
	defer cancel()

	rows, err := c.query(ctx, pgRelationsNamedQuery, names)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var relations []pgRelation
	for rows.Next() {
		var relation pgRelation
		if err := rows.Scan(&relation.oid, &relation.schema, &relation.name); err != nil {
			return nil, fmt.Errorf("catalog row: %w", err)
		}
		if !utf8.ValidString(relation.schema) || !utf8.ValidString(relation.name) {
			return nil, fmt.Errorf("catalog row: relation %d has a name that isn't UTF-8", relation.oid)
		}
		relations = append(relations, relation)
	}
	if err := rows.Err(); err != nil {
		c.dropConn()
		return nil, fmt.Errorf("catalog rows: %w", err)
	}
	return relations, nil
}

// query runs a catalog query, connecting first if there's no connection.
func (c *pgSideCatalog) query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if c.conn == nil {
		conn, err := c.connect(ctx)
		if err != nil {
			return nil, fmt.Errorf("catalog connection: %w", err)
		}
		c.conn = conn
	}
	rows, err := c.conn.Query(ctx, sql, args...)
	if err != nil {
		c.dropConn()
		return nil, fmt.Errorf("catalog query: %w", err)
	}
	return rows, nil
}

func (c *pgSideCatalog) connect(ctx context.Context) (*pgx.Conn, error) {
	host, portText, err := net.SplitHostPort(c.proxy.config.TargetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, err
	}

	config, err := pgx.ParseConfig("")
	if err != nil {
		return nil, err
	}
	config.Host = host
	config.Port = uint16(port)
	config.User = c.proxy.config.InjectUsername
	config.Password = c.proxy.config.InjectPassword
	config.Database = c.proxy.config.InjectDatabase
	config.ConnectTimeout = pgCatalogTimeout
	// connectToServer has already negotiated TLS, so pgconn must not send its own SSLRequest.
	config.TLSConfig = nil
	config.Fallbacks = nil
	config.RuntimeParams = map[string]string{
		"application_name": "infisical-pam-catalog",
		// Rules are UTF-8, and names otherwise come back in the database's encoding.
		"client_encoding": "UTF8",
		// The query's operators resolve through search_path, which a role can point at a schema the user writes to.
		"search_path": "pg_catalog",
	}
	config.LookupFunc = func(context.Context, string) ([]string, error) { return []string{host}, nil }
	config.DialFunc = func(dialCtx context.Context, _, _ string) (net.Conn, error) {
		return c.proxy.connectToServerContext(dialCtx)
	}

	return pgx.ConnectConfig(ctx, config)
}

func (c *pgSideCatalog) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.tables)
	c.err = nil
}

// A broken connection would fail every later lookup, so the next one dials again.
func (c *pgSideCatalog) dropConn() {
	if c.conn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = c.conn.Close(ctx)
	c.conn = nil
}

func (c *pgSideCatalog) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.dropConn()
}
