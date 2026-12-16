package handlers

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Infisical/infisical-merge/packages/pam/session/masking"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	ordersOID = 16500
	ssnValue  = "123-45-6789"
)

func newReadsProxy(t *testing.T, rules ...string) *PostgresProxy {
	t.Helper()
	p := newColumnProxy(t, masking.ColumnModeMaskListed, 0, rules...)
	p.catalog.(*stubCatalog).tables[ordersOID] = &pgTable{
		schema: "public", name: "orders", columns: map[int16]string{1: "id", 2: "note"},
	}
	return p
}

func computedResult() *pgproto3.RowDescription {
	return &pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{sourcedField("v", 0, 0, pgtype.TextOID)}}
}

// computedShown runs sql as a simple query whose one value is computed, and reports whether the client saw it.
func computedShown(t *testing.T, p *PostgresProxy, sql string, status byte) bool {
	t.Helper()
	_, forwarded := relay(p, []pgproto3.FrontendMessage{&pgproto3.Query{String: sql}}, []pgproto3.BackendMessage{
		computedResult(),
		dataRow([]byte(ssnValue)),
		&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")},
		&pgproto3.ReadyForQuery{TxStatus: status},
	})
	return firstValue(t, forwarded) == ssnValue
}

// command runs sql as a simple query that returns no rows, or fails.
func command(p *PostgresProxy, sql string, status byte, fails bool) {
	var answer pgproto3.BackendMessage = &pgproto3.CommandComplete{}
	if fails {
		answer = &pgproto3.ErrorResponse{Severity: "ERROR", Code: "42P05"}
	}
	relay(p, []pgproto3.FrontendMessage{&pgproto3.Query{String: sql}},
		[]pgproto3.BackendMessage{answer, &pgproto3.ReadyForQuery{TxStatus: status}})
}

// extendedCommand runs sql through the extended protocol as a statement that returns no rows, or fails.
func extendedCommand(p *PostgresProxy, sql string, fails bool) {
	var answer pgproto3.BackendMessage = &pgproto3.CommandComplete{}
	if fails {
		answer = &pgproto3.ErrorResponse{Severity: "ERROR", Code: "57014"}
	}
	relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Parse{Query: sql}, &pgproto3.Bind{}, &pgproto3.Execute{}, &pgproto3.Sync{}},
		[]pgproto3.BackendMessage{
			&pgproto3.ParseComplete{}, &pgproto3.BindComplete{}, &pgproto3.NoData{}, answer,
			&pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
}

func firstValue(t *testing.T, forwarded []pgproto3.BackendMessage) string {
	t.Helper()
	for _, msg := range forwarded {
		if row, ok := msg.(*pgproto3.DataRow); ok {
			return string(row.Values[0])
		}
	}
	t.Fatalf("no row in %v", messageTypes(forwarded))
	return ""
}

// executeShown binds the unnamed portal to statement, runs it, and reports whether the client saw its computed value.
func executeShown(t *testing.T, p *PostgresProxy, statement string) bool {
	t.Helper()
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Bind{PreparedStatement: statement}, &pgproto3.Execute{}, &pgproto3.Sync{}},
		[]pgproto3.BackendMessage{
			&pgproto3.BindComplete{}, computedResult(), dataRow([]byte(ssnValue)),
			&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")}, &pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	return firstValue(t, forwarded) == ssnValue
}

func TestColumnMaskingMasksComputedValuesOfAStatementThatNamesAListedTable(t *testing.T) {
	p := newReadsProxy(t, "public.users.ssn")
	for _, sql := range []string{
		"SELECT upper(ssn) FROM users",
		"SELECT ssn || '' FROM public.users",
		`SELECT row_to_json(u) FROM "users" u`,
		"SELECT x FROM (SELECT ssn::int AS x FROM USERS) t",
		"SELECT count(*) FROM orders; SELECT ssn FROM users",
		"SELECT most_common_vals::text FROM pg_stats",
	} {
		if computedShown(t, p, sql, 'I') {
			t.Errorf("%s: computed value shown", sql)
		}
	}
	for _, sql := range []string{
		"SELECT upper(note) FROM orders",
		"SELECT 'users', upper(note) FROM orders -- FROM users",
		`SELECT upper(note) FROM "Users"`,
		"EXPLAIN SELECT upper(ssn) FROM users",
	} {
		if !computedShown(t, p, sql, 'I') {
			t.Errorf("%s: computed value masked", sql)
		}
	}
}

func TestColumnMaskingMasksStatementsThatReadTablesWithoutNamingThem(t *testing.T) {
	p := newReadsProxy(t, "public.users.ssn")
	for _, sql := range []string{
		"SELECT query_to_xml('SELECT ssn FROM users', true, false, '')",
		"SELECT * FROM pg_catalog.table_to_xml('users', true, false, '')",
		`SELECT upper(ssn) FROM U&"\0075sers"`,
		"EXECUTE never_prepared",
		"FETCH ALL FROM never_declared",
		"SELECT upper(note) FROM orders WHERE note IN (" + strings.Repeat("'x', ", masking.SQLLexerMaxText/5) + "'x')",
	} {
		if computedShown(t, p, sql, 'I') {
			t.Errorf("%s: computed value shown", sql)
		}
	}
}

func TestColumnMaskingMasksATableItCantSeeButKeepsSystemColumns(t *testing.T) {
	p := newReadsProxy(t, "public.users.ssn")
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Query{String: "SELECT t.x, u.ctid FROM users u JOIN new_table t USING (id)"}},
		[]pgproto3.BackendMessage{
			&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{
				sourcedField("x", 99999, 1, pgtype.TextOID),
				// ctid's attnum is -1, which the protocol sends unsigned.
				sourcedField("ctid", usersOID, 65535, pgtype.TIDOID),
			}},
			dataRow([]byte("v"), []byte("(0,1)")),
		})
	row := forwarded[1].(*pgproto3.DataRow)
	if string(row.Values[0]) != masking.Placeholder || string(row.Values[1]) != "(0,1)" {
		t.Fatalf("row %q", row.Values)
	}
}

func TestColumnMaskingChecksTheColumnsOfATableAWildcardRuleCovers(t *testing.T) {
	p := newReadsProxy(t, "public.*.ssn")
	if computedShown(t, p, "SELECT upper(email) FROM users", 'I') {
		t.Error("a computed value from a table with a listed column was shown")
	}
	if !computedShown(t, p, "SELECT upper(note) FROM orders", 'I') {
		t.Error("a computed value from a table without one was masked")
	}
}

func TestColumnMaskingMasksComputedValuesWhenItCantLookUpTables(t *testing.T) {
	p := newReadsProxy(t, "public.users.ssn")
	p.catalog.(*stubCatalog).err = errors.New("connection refused")
	if computedShown(t, p, "SELECT upper(note) FROM orders", 'I') {
		t.Fatal("a computed value was shown without a table lookup")
	}
}

func TestColumnMaskingFollowsPreparedStatementsAsTheServerConfirmsThem(t *testing.T) {
	p := newReadsProxy(t, "public.users.ssn")

	// After the failed Bind the server skips the second Parse, so the unnamed statement still reads users.
	relay(p,
		[]pgproto3.FrontendMessage{
			&pgproto3.Parse{Query: "SELECT upper(ssn) FROM users"}, &pgproto3.Sync{},
			&pgproto3.Bind{PreparedStatement: "missing"}, &pgproto3.Parse{Query: "SELECT upper(note) FROM orders"},
			&pgproto3.Sync{},
		},
		[]pgproto3.BackendMessage{
			&pgproto3.ParseComplete{}, &pgproto3.ReadyForQuery{TxStatus: 'I'},
			&pgproto3.ErrorResponse{Severity: "ERROR", Code: "26000"}, &pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	if executeShown(t, p, "") {
		t.Error("a statement the server skipped decided what an earlier one showed")
	}

	relay(p,
		[]pgproto3.FrontendMessage{
			&pgproto3.Parse{Name: "s", Query: "SELECT upper(ssn) FROM users"}, &pgproto3.Close{ObjectType: 'S', Name: "s"},
			&pgproto3.Parse{Name: "s", Query: "SELECT upper(note) FROM orders"}, &pgproto3.Sync{},
		},
		[]pgproto3.BackendMessage{
			&pgproto3.ParseComplete{}, &pgproto3.CloseComplete{}, &pgproto3.ParseComplete{},
			&pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	if !executeShown(t, p, "s") {
		t.Error("a statement prepared again kept what its closed one read")
	}

	if executeShown(t, p, "never_prepared") {
		t.Error("a portal bound to a statement the gateway never saw was shown")
	}
}

func TestColumnMaskingFollowsStatementsPastABlockedCopy(t *testing.T) {
	p := newReadsProxy(t, "public.users.ssn")
	relay(p,
		[]pgproto3.FrontendMessage{
			&pgproto3.Parse{Query: "SELECT upper(note) FROM orders"}, &pgproto3.Sync{},
			&pgproto3.Parse{Query: "COPY (SELECT 1) TO STDOUT"}, &pgproto3.Bind{}, &pgproto3.Execute{},
			&pgproto3.Parse{Query: "SELECT upper(ssn) FROM users"}, &pgproto3.Sync{},
		},
		[]pgproto3.BackendMessage{
			&pgproto3.ParseComplete{}, &pgproto3.ReadyForQuery{TxStatus: 'I'},
			&pgproto3.ParseComplete{}, &pgproto3.BindComplete{}, &pgproto3.NoData{}, &pgproto3.CopyOutResponse{},
			&pgproto3.CopyData{Data: []byte("1\n")}, &pgproto3.CopyDone{}, &pgproto3.CommandComplete{CommandTag: []byte("COPY 1")},
			&pgproto3.ParseComplete{}, &pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	if executeShown(t, p, "") {
		t.Fatal("a statement parsed after a blocked COPY was missed")
	}
}

func TestColumnMaskingFollowsExecuteAndFetchToTheirStatements(t *testing.T) {
	p := newReadsProxy(t, "public.users.ssn")
	command(p, "PREPARE listed AS SELECT upper(ssn) FROM users", 'I', false)
	command(p, "PREPARE unlisted AS SELECT upper(note) FROM orders", 'I', false)
	if computedShown(t, p, "EXECUTE listed", 'I') {
		t.Error("EXECUTE of a statement that reads users was shown")
	}
	if !computedShown(t, p, "EXECUTE unlisted", 'I') {
		t.Error("EXECUTE of a statement that reads orders was masked")
	}
	// The server refuses a statement whose name is taken, so the old one still runs.
	command(p, "PREPARE listed AS SELECT 1", 'I', true)
	if computedShown(t, p, "EXECUTE listed", 'I') {
		t.Error("a refused PREPARE replaced the statement it named")
	}

	command(p, "BEGIN", 'T', false)
	command(p, "DECLARE c CURSOR FOR SELECT upper(ssn) FROM users", 'T', false)
	if computedShown(t, p, "FETCH 10 FROM c", 'T') {
		t.Error("a cursor that reads users was shown")
	}
	if computedShown(t, p, "DECLARE d CURSOR FOR SELECT upper(ssn) FROM users; FETCH ALL FROM d", 'T') {
		t.Error("a cursor declared in the same query was shown")
	}
	if !computedShown(t, p, "DECLARE e CURSOR FOR SELECT upper(note) FROM orders; FETCH ALL FROM e", 'T') {
		t.Error("a cursor that reads orders was masked")
	}
	command(p, "COMMIT", 'I', false)
	if computedShown(t, p, "FETCH ALL FROM e", 'I') {
		t.Error("a cursor that ended with its transaction was followed")
	}
	// A DO block can open a cursor under the name of one that ended.
	command(p, "BEGIN; DECLARE f CURSOR FOR SELECT upper(note) FROM orders; COMMIT", 'I', false)
	if computedShown(t, p, "FETCH ALL FROM f", 'I') {
		t.Error("a cursor that ended with the query that declared it was followed")
	}

	command(p, "DECLARE held CURSOR WITH HOLD FOR SELECT upper(ssn) FROM users", 'I', false)
	command(p, "DECLARE held CURSOR FOR SELECT upper(note) FROM orders", 'I', true)
	if computedShown(t, p, "FETCH ALL FROM held", 'I') {
		t.Error("a cursor held past its transaction was replaced by a refused one")
	}
}

func TestColumnMaskingForgetsStatementsAndCursorsTheClientDrops(t *testing.T) {
	p := newReadsProxy(t, "public.users.ssn")
	command(p, "PREPARE s AS SELECT upper(ssn) FROM users", 'I', false)
	command(p, "DEALLOCATE s", 'I', false)
	command(p, "PREPARE s AS SELECT upper(note) FROM orders", 'I', false)
	if !computedShown(t, p, "EXECUTE s", 'I') {
		t.Error("a statement prepared again after DEALLOCATE kept what the old one read")
	}

	command(p, "DECLARE c CURSOR WITH HOLD FOR SELECT upper(ssn) FROM users", 'I', false)
	command(p, "CLOSE c; DECLARE c CURSOR WITH HOLD FOR SELECT upper(note) FROM orders", 'I', false)
	if !computedShown(t, p, "FETCH ALL FROM c", 'I') {
		t.Error("a cursor declared again after CLOSE kept what the old one read")
	}

	known := &p.statementReads
	command(p, "DISCARD ALL", 'I', false)
	for i := range 100 {
		command(p, fmt.Sprintf("PREPARE s%d AS SELECT upper(note) FROM orders", i), 'I', false)
		command(p, fmt.Sprintf("DEALLOCATE PREPARE s%d", i), 'I', false)
		command(p, fmt.Sprintf(`DECLARE "c%d" CURSOR WITH HOLD FOR SELECT 1`, i), 'I', false)
		command(p, fmt.Sprintf(`CLOSE "c%d"`, i), 'I', false)
	}
	if len(known.statements) != 0 || len(known.portals) != 0 || len(known.held) != 0 || known.names != 0 {
		t.Fatalf("kept %d statements, %d cursors and %d names that were dropped",
			len(known.statements), len(known.portals), known.names)
	}
}

func TestColumnMaskingFollowsStatementsThroughSQLThatFails(t *testing.T) {
	p := newReadsProxy(t, "public.users.ssn")
	command(p, "PREPARE s AS SELECT upper(ssn) FROM users", 'I', false)
	command(p, "SELECT 1/0; DEALLOCATE s; PREPARE s AS SELECT upper(note) FROM orders", 'I', true)
	if computedShown(t, p, "EXECUTE s", 'I') {
		t.Error("SQL that failed before replacing a statement replaced it")
	}
	command(p, "DEALLOCATE s; PREPARE s AS SELECT upper(note) FROM orders", 'I', false)
	if !computedShown(t, p, "EXECUTE s", 'I') {
		t.Error("a statement prepared again after the failure was masked")
	}

	p = newReadsProxy(t, "public.users.ssn")
	command(p, "SELECT 1/0; PREPARE s AS SELECT upper(note) FROM orders", 'I', true)
	command(p, "PREPARE s AS SELECT upper(note) FROM orders", 'I', false)
	if !computedShown(t, p, "EXECUTE s", 'I') {
		t.Error("a statement first prepared after SQL that failed to prepare it was masked")
	}

	for _, more := range []string{"", strings.Repeat("PREPARE p AS SELECT 1; DEALLOCATE p; ", pgChangesFollowed)} {
		p = newReadsProxy(t, "public.users.ssn")
		command(p, "PREPARE s AS SELECT upper(note) FROM orders", 'I', false)
		command(p, "DEALLOCATE s; PREPARE s AS SELECT upper(ssn) FROM users; "+more+"SELECT 1/0", 'I', true)
		if computedShown(t, p, "EXECUTE s", 'I') {
			t.Errorf("SQL that failed after replacing a statement and %d more changes left the old one followed",
				strings.Count(more, ";"))
		}
	}

	p = newReadsProxy(t, "public.users.ssn")
	command(p, "PREPARE s AS SELECT upper(ssn) FROM users", 'I', false)
	extendedCommand(p, "DEALLOCATE s", true)
	extendedCommand(p, "PREPARE s AS SELECT upper(note) FROM orders", true)
	if computedShown(t, p, "EXECUTE s", 'I') {
		t.Error("a portal that failed changed the statement it named")
	}
}

func TestColumnMaskingBoundsTheStatementsASessionKeeps(t *testing.T) {
	p := newReadsProxy(t, "public.users.ssn")
	for i := range pgTrackedEntries {
		p.statementReads.put(false, fmt.Sprint(i), &pgReads{})
	}
	command(p, "PREPARE s AS SELECT upper(note) FROM orders", 'I', false)
	if computedShown(t, p, "EXECUTE s", 'I') {
		t.Error("a statement past the bound on statements was followed")
	}

	p = newReadsProxy(t, "public.users.ssn")
	command(p, "PREPARE s AS SELECT upper(note) FROM orders", 'I', false)
	command(p, strings.Repeat("PREPARE p AS SELECT 1; DEALLOCATE p; ", pgChangesFollowed), 'I', false)
	if computedShown(t, p, "EXECUTE s", 'I') {
		t.Error("SQL making and dropping too many statements left the others followed")
	}

	p = newReadsProxy(t, "public.users.ssn")
	p.statementReads.names = pgTrackedNames
	command(p, "PREPARE s AS SELECT upper(note) FROM orders", 'I', false)
	if computedShown(t, p, "EXECUTE s", 'I') {
		t.Error("a statement past the bound on names was followed")
	}
}

func TestColumnMaskingFollowsACursorDeclaredThroughAPreparedStatement(t *testing.T) {
	for sql, listed := range map[string]bool{
		"DECLARE c CURSOR WITH HOLD FOR SELECT upper(ssn) FROM users":   true,
		"DECLARE c CURSOR WITH HOLD FOR SELECT upper(note) FROM orders": false,
	} {
		p := newReadsProxy(t, "public.users.ssn")
		_, forwarded := relay(p,
			[]pgproto3.FrontendMessage{
				&pgproto3.Parse{Query: sql}, &pgproto3.Bind{}, &pgproto3.Execute{},
				&pgproto3.Parse{Query: "FETCH ALL FROM c"}, &pgproto3.Bind{}, &pgproto3.Execute{}, &pgproto3.Sync{},
			},
			[]pgproto3.BackendMessage{
				&pgproto3.ParseComplete{}, &pgproto3.BindComplete{}, &pgproto3.NoData{},
				&pgproto3.CommandComplete{CommandTag: []byte("DECLARE CURSOR")},
				&pgproto3.ParseComplete{}, &pgproto3.BindComplete{}, computedResult(), dataRow([]byte(ssnValue)),
				&pgproto3.CommandComplete{CommandTag: []byte("FETCH 1")}, &pgproto3.ReadyForQuery{TxStatus: 'I'},
			})
		if shown := firstValue(t, forwarded) == ssnValue; shown == listed {
			t.Errorf("%s: computed value shown %t", sql, shown)
		}
	}
}

func TestColumnMaskingLooksUpAStatementsTablesOncePerStatement(t *testing.T) {
	p := newReadsProxy(t, "public.users.ssn")
	catalog := p.catalog.(*stubCatalog)
	relay(p,
		[]pgproto3.FrontendMessage{
			&pgproto3.Parse{Name: "s", Query: "SELECT upper(note) FROM orders"},
			&pgproto3.Bind{DestinationPortal: "a", PreparedStatement: "s"}, &pgproto3.Execute{Portal: "a"},
			&pgproto3.Bind{DestinationPortal: "b", PreparedStatement: "s"}, &pgproto3.Execute{Portal: "b"},
			&pgproto3.Sync{},
		},
		[]pgproto3.BackendMessage{
			&pgproto3.ParseComplete{},
			&pgproto3.BindComplete{}, computedResult(), dataRow([]byte("a")), &pgproto3.CommandComplete{},
			&pgproto3.BindComplete{}, computedResult(), dataRow([]byte("b")), &pgproto3.CommandComplete{},
			&pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	if catalog.lookups != 1 {
		t.Fatalf("looked up the tables %d times for one statement, want 1", catalog.lookups)
	}
	executeShown(t, p, "s")
	if catalog.lookups != 2 {
		t.Fatalf("looked up the tables %d times after the next statement, want 2", catalog.lookups)
	}

	showOnly := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.id")
	computedShown(t, showOnly, "SELECT upper(ssn) FROM users", 'I')
	if lookups := showOnly.catalog.(*stubCatalog).lookups; lookups != 0 {
		t.Fatalf("show-only looked up a statement's tables %d times, want none", lookups)
	}
}
