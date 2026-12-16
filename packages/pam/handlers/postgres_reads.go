package handlers

import (
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Infisical/infisical-merge/packages/pam/session/masking"
	"github.com/jackc/pgx/v5/pgproto3"
)

// Postgres reports no source column for a value a query computes, such as upper(ssn). In mask-listed mode such a value
// is masked when the statement behind it can read a table with a listed column: when the statement names one, or reads
// tables in a way that names none of them.

// standard_conforming_strings decides whether a backslash ends a '...' string, and a statement can change it, so SQL
// is read both ways and the names found are joined.
var pgLexers = []masking.SQLLexer{
	{Postgres: true, NestedComments: true},
	{Postgres: true, NestedComments: true, BackslashEscapes: true},
}

// Functions that run a query, or read a table, given to them as text.
var pgDynamicReadFunctions = map[string]bool{
	"query_to_xml":                  true,
	"query_to_xml_and_xmlschema":    true,
	"table_to_xml":                  true,
	"table_to_xml_and_xmlschema":    true,
	"cursor_to_xml":                 true,
	"schema_to_xml":                 true,
	"schema_to_xml_and_xmlschema":   true,
	"database_to_xml":               true,
	"database_to_xml_and_xmlschema": true,
	"ts_stat":                       true,
	"ts_rewrite":                    true,
	// From the dblink and tablefunc extensions.
	"dblink":            true,
	"dblink_fetch":      true,
	"dblink_get_result": true,
	"crosstab":          true,
	"crosstab2":         true,
	"crosstab3":         true,
	"crosstab4":         true,
	"connectby":         true,
}

const (
	// SQL that names more than this is taken to read a listed table, which also bounds what a session keeps.
	pgNamesLookedUp = 10000
	// How many prepared statements and cursors a result is followed through.
	pgRunsFollowed = 16
)

// pgRun is a prepared statement that EXECUTE runs or a cursor that FETCH reads.
type pgRun struct {
	name   string
	portal bool
}

// pgReads is what some SQL can read. Prepared statements and portals share one, so it doesn't change once made.
type pgReads struct {
	// names holds every name the SQL uses outside strings and comments, any of which can be a relation.
	names map[string]bool
	// dynamic is set when the SQL can read a table without naming it.
	dynamic bool
	runs    []pgRun
	// declared holds the prepared statements PREPARE makes and the cursors DECLARE makes when the SQL runs, and held
	// the cursors among them declared WITH HOLD, which outlive their transaction.
	declared []pgRun
	held     []string
}

// pgUnknownReads stands for SQL the gateway never saw.
var pgUnknownReads = &pgReads{dynamic: true}

func pgReadsOf(sql string) *pgReads {
	if len(sql) > masking.SQLLexerMaxText {
		return pgUnknownReads
	}
	reads := &pgReads{names: map[string]bool{}}
	for _, lexer := range pgLexers {
		for _, statement := range lexer.Statements(sql) {
			reads.add(statement)
		}
	}
	reads.bound()
	return reads
}

func (r *pgReads) add(statement masking.SQLStatement) {
	switch statement.Keyword() {
	case "explain":
		// A plan holds no values from the tables it reads.
		return
	case "execute":
		name, ok := statement.NameAfterKeyword()
		r.addRun(pgRun{name: name.Text}, ok)
	case "fetch", "move":
		last := statement[len(statement)-1]
		r.addRun(pgRun{name: last.Text, portal: true}, last.Kind == masking.SQLName)
	case "prepare":
		if name, ok := statement.NameAfterKeyword(); ok && !slices.Contains(r.declared, pgRun{name: name.Text}) {
			r.declared = append(r.declared, pgRun{name: name.Text})
		}
	case "declare":
		if name, ok := statement.NameAfterKeyword(); ok {
			if cursor := (pgRun{name: name.Text, portal: true}); !slices.Contains(r.declared, cursor) {
				r.declared = append(r.declared, cursor)
			}
			if declaresHeldCursor(statement) && !slices.Contains(r.held, name.Text) {
				r.held = append(r.held, name.Text)
			}
		}
	}

	for _, reference := range statement.References() {
		for _, part := range reference.Parts {
			if part.Kind == masking.SQLUnreadable {
				r.dynamic = true
			}
			r.names[part.Text] = true
			// A database in a single-byte encoding also folds the letters of an unquoted name outside ASCII.
			if !part.Quoted {
				r.names[strings.ToLower(part.Text)] = true
			}
		}
		if reference.Call && pgDynamicReadFunctions[reference.Parts[len(reference.Parts)-1].Text] {
			r.dynamic = true
		}
	}
}

func (r *pgReads) addRun(run pgRun, ok bool) {
	if !ok {
		r.dynamic = true
		return
	}
	if !slices.Contains(r.runs, run) {
		r.runs = append(r.runs, run)
	}
}

// bound drops what a check would refuse to follow anyway, so a session can't make the gateway keep it.
func (r *pgReads) bound() {
	if len(r.names) > pgNamesLookedUp || len(r.runs) > pgRunsFollowed {
		r.dynamic = true
	}
	if r.dynamic {
		r.names, r.runs = nil, nil
	}
}

func declaresHeldCursor(statement masking.SQLStatement) bool {
	for i, token := range statement {
		if token.Kind != masking.SQLName || token.Quoted {
			continue
		}
		if token.Text == "for" {
			return false
		}
		if token.Text == "with" && i+1 < len(statement) && statement[i+1].Text == "hold" && !statement[i+1].Quoted {
			return true
		}
	}
	return false
}

// union reads both, standing for a statement or cursor that either SQL can have made. Neither one's declarations carry
// over, since running the statement doesn't run the SQL that declared it.
func (r *pgReads) union(other *pgReads) *pgReads {
	merged := &pgReads{names: map[string]bool{}, dynamic: other.dynamic}
	if r != nil {
		merged.dynamic = merged.dynamic || r.dynamic
		maps.Copy(merged.names, r.names)
		merged.runs = slices.Clone(r.runs)
	}
	maps.Copy(merged.names, other.names)
	for _, run := range other.runs {
		merged.addRun(run, true)
	}
	merged.bound()
	return merged
}

// pgStatementReads tracks what the client's prepared statements and portals read, in the order the server confirms
// them, since the server skips the rest of a batch after an error. Only the reply side uses it.
type pgStatementReads struct {
	statements map[string]*pgReads
	portals    map[string]*pgReads
	held       map[string]bool
	// decided keeps each answer for SQL that runs nothing else until the statement ends, as the catalog keeps tables.
	decided map[*pgReads]bool
}

// readsStatements reports whether results are checked against the SQL behind them, which only mask-listed needs, since
// show-only masks every value without a source column.
func (p *PostgresProxy) readsStatements() bool {
	return p.config.ColumnRules != nil && !p.config.ColumnRules.ShowOnly()
}

// readsOfMessage reads the SQL a client sends to run or prepare.
func (p *PostgresProxy) readsOfMessage(msg pgproto3.FrontendMessage) *pgReads {
	if !p.readsStatements() {
		return nil
	}
	switch m := msg.(type) {
	case *pgproto3.Query:
		return pgReadsOf(m.String)
	case *pgproto3.Parse:
		return pgReadsOf(m.Query)
	}
	return nil
}

// followStatements applies what a server message confirms about the client's prepared statements and portals.
func (p *PostgresProxy) followStatements(entry describeEntry, answered bool) {
	if !answered || !p.readsStatements() {
		return
	}
	known := &p.statementReads
	switch entry.source {
	case parseStatement:
		known.statements = setReads(known.statements, entry.statement, entry.reads)
	case bindPortal:
		reads, ok := known.statements[entry.statement]
		if !ok {
			reads = pgUnknownReads
		}
		known.portals = setReads(known.portals, entry.portal, reads)
	case closePortal:
		delete(known.portals, entry.portal)
		delete(known.held, entry.portal)
	case closeStatement:
		delete(known.statements, entry.statement)
	case describeForMasking:
		// The portal runs next, and its SQL can prepare a statement or declare a cursor.
		p.declare(known.portals[entry.portal])
	}
}

func setReads(known map[string]*pgReads, name string, reads *pgReads) map[string]*pgReads {
	if known == nil {
		known = map[string]*pgReads{}
	}
	known[name] = reads
	return known
}

// declare records the statements and cursors SQL makes as it runs. One can already exist, in which case the server
// refuses the new one, so each stands for what either SQL reads.
func (p *PostgresProxy) declare(reads *pgReads) {
	if reads == nil {
		return
	}
	known := &p.statementReads
	for _, declared := range reads.declared {
		if declared.portal {
			known.portals = setReads(known.portals, declared.name, known.portals[declared.name].union(reads))
		} else {
			known.statements = setReads(known.statements, declared.name, known.statements[declared.name].union(reads))
		}
	}
	for _, cursor := range reads.held {
		if known.held == nil {
			known.held = map[string]bool{}
		}
		known.held[cursor] = true
	}
}

// forgetPortals drops the portals that ended with a transaction, which are all but the cursors declared WITH HOLD.
func (p *PostgresProxy) forgetPortals() {
	known := &p.statementReads
	for name := range known.portals {
		if !known.held[name] {
			delete(known.portals, name)
		}
	}
}

// untracedMasked says whether a result's values without a source column are masked. It decides on first use, since
// most results have none.
func (p *PostgresProxy) untracedMasked(entry describeEntry, answered bool) func() bool {
	if p.config.ColumnRules.ShowOnly() {
		return func() bool { return true }
	}
	// Rows only follow the gateway's own Describe or a simple query, so a client's Describe needs no answer.
	var reads *pgReads
	switch {
	case answered && entry.source == describeForMasking:
		reads = p.statementReads.portals[entry.portal]
	case !answered && entry.source == syncPoint:
		reads = entry.reads
	}
	decided, masked := false, false
	return func() bool {
		if !decided {
			decided, masked = true, p.readsListedTable(reads)
		}
		return masked
	}
}

// readsListedTable reports whether SQL can read a table with a listed column. SQL the gateway never saw counts as
// reading one.
func (p *PostgresProxy) readsListedTable(reads *pgReads) bool {
	if reads == nil || reads.dynamic {
		return true
	}
	known := &p.statementReads
	if listed, ok := known.decided[reads]; ok {
		return listed
	}
	names, ok := p.namesRun(reads)
	listed := !ok || p.namesListedRelation(names)
	// What a run reads can change before the statement ends, as when a cursor is closed and declared again.
	if len(reads.runs) == 0 {
		if known.decided == nil {
			known.decided = map[*pgReads]bool{}
		}
		known.decided[reads] = listed
	}
	return listed
}

// namesRun joins the names of SQL with those of the prepared statements and cursors it runs, and of the ones they run.
// It reports false when one of them is unknown or reads tables without naming them.
func (p *PostgresProxy) namesRun(reads *pgReads) (map[string]bool, bool) {
	if len(reads.runs) == 0 {
		return reads.names, true
	}
	known := &p.statementReads
	names := maps.Clone(reads.names)
	pending := slices.Clone(reads.runs)
	followed := map[pgRun]bool{}
	for len(pending) > 0 {
		run := pending[0]
		pending = pending[1:]
		if followed[run] {
			continue
		}
		if followed[run] = true; len(followed) > pgRunsFollowed {
			return nil, false
		}

		target, ok := known.statements[run.name]
		if run.portal {
			target, ok = known.portals[run.name]
		}
		if !ok {
			// SQL can declare a cursor and fetch from it, whose names it holds already.
			if slices.Contains(reads.declared, run) {
				continue
			}
			return nil, false
		}
		if target.dynamic {
			return nil, false
		}
		maps.Copy(names, target.names)
		pending = append(pending, target.runs...)
	}
	return names, true
}

// namesListedRelation reports whether any of names is a relation with a listed column. A relation that only a rule
// with a * in its table name covers has one only if one of its columns matches.
func (p *PostgresProxy) namesListedRelation(names map[string]bool) bool {
	if len(names) == 0 {
		return false
	}
	if len(names) > pgNamesLookedUp {
		return true
	}
	lookup := make([]string, 0, len(names))
	for name := range names {
		// A client using another encoding can name a relation in bytes the catalog connection can't send.
		if !utf8.ValidString(name) {
			return true
		}
		lookup = append(lookup, name)
	}
	relations, err := p.catalog.relationsNamed(lookup)
	if err != nil {
		return true
	}

	rules := p.config.ColumnRules
	for _, relation := range relations {
		if relation.schema == "pg_catalog" && slices.Contains(pgStatisticsCatalogs, relation.name) {
			return true
		}
		switch rules.MatchRelation([]string{relation.schema, relation.name}, 2) {
		case masking.RelationListed:
			return true
		case masking.RelationMaybeListed:
			table, err := p.resolveTable(relation.oid)
			if err != nil || (table != nil && wholeRowMasked(rules, table)) {
				return true
			}
		}
	}
	return false
}
