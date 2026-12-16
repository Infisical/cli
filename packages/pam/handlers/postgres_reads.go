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
	// SQL that makes and drops more statements and cursors than this counts as dropping them all.
	pgChangesFollowed = 64
	// A session can make statements and cursors as fast as it sends SQL, so the gateway keeps at most pgTrackedEntries,
	// holding at most pgTrackedNames names between them, and treats any past that as unknown, which masks its values.
	pgTrackedEntries = 4096
	pgTrackedNames   = 200000
)

// pgRun is a prepared statement that EXECUTE runs or a cursor that FETCH reads.
type pgRun struct {
	name   string
	portal bool
}

// pgChange is a prepared statement or cursor that SQL makes or drops when it runs.
type pgChange struct {
	pgRun
	// drop is set for DEALLOCATE and CLOSE, and all for one that drops every statement or every cursor.
	drop, all bool
	// held is set for a cursor declared WITH HOLD, which outlives its transaction.
	held bool
}

// pgReads is what some SQL can read. Prepared statements and portals share one, so it doesn't change once made.
type pgReads struct {
	// names holds every name the SQL uses outside strings and comments, any of which can be a relation.
	names map[string]bool
	// dynamic is set when the SQL can read a table without naming it.
	dynamic bool
	runs    []pgRun
	// changes holds the statements and cursors the SQL makes and drops, in order, since one dropped and made again
	// reads only what the new SQL reads.
	changes []pgChange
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
		if name, ok := statement.NameAfterKeyword(); ok {
			r.addChange(pgChange{pgRun: pgRun{name: name.Text}})
		}
	case "declare":
		if name, ok := statement.NameAfterKeyword(); ok {
			r.addChange(pgChange{pgRun: pgRun{name: name.Text, portal: true}, held: declaresHeldCursor(statement)})
		}
	case "deallocate":
		r.addDrops(statement, false)
	case "close":
		r.addDrops(statement, true)
	case "discard":
		// DISCARD ALL also deallocates every statement and closes every cursor.
		if name, ok := statement.NameAfterKeyword(); ok && !name.Quoted && name.Text == "all" {
			r.addChange(pgChange{drop: true, all: true})
			r.addChange(pgChange{pgRun: pgRun{portal: true}, drop: true, all: true})
		}
	}

	for _, reference := range statement.References() {
		for _, part := range reference.Parts {
			if part.Kind == masking.SQLUnreadable {
				r.dynamic = true
			}
			r.addName(part.Text)
			// A database in a single-byte encoding also folds the letters of an unquoted name outside ASCII.
			if !part.Quoted {
				r.addName(strings.ToLower(part.Text))
			}
		}
		if reference.Call && pgDynamicReadFunctions[reference.Parts[len(reference.Parts)-1].Text] {
			r.dynamic = true
		}
	}
}

// addName keeps its own copy of name, so a statement the session keeps doesn't hold on to all of the SQL it came from.
func (r *pgReads) addName(name string) {
	if !r.names[name] {
		r.names[strings.Clone(name)] = true
	}
}

func (r *pgReads) addRun(run pgRun, ok bool) {
	if !ok {
		r.dynamic = true
		return
	}
	if !slices.Contains(r.runs, run) {
		run.name = strings.Clone(run.name)
		r.runs = append(r.runs, run)
	}
}

func (r *pgReads) addChange(change pgChange) {
	change.name = strings.Clone(change.name)
	r.changes = append(r.changes, change)
}

// addDrops records DEALLOCATE [PREPARE] { name | ALL } and CLOSE { name | ALL }. It drops every name the statement
// holds, since dropping one that's still there only leaves it unknown, which masks its computed values.
func (r *pgReads) addDrops(statement masking.SQLStatement, portal bool) {
	for _, token := range statement[1:] {
		if token.Kind == masking.SQLUnreadable || (token.Kind == masking.SQLName && !token.Quoted && token.Text == "all") {
			r.addChange(pgChange{pgRun: pgRun{portal: portal}, drop: true, all: true})
			return
		}
		if token.Kind == masking.SQLName {
			r.addChange(pgChange{pgRun: pgRun{name: token.Text, portal: portal}, drop: true})
		}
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
	if len(r.changes) > pgChangesFollowed {
		r.changes = []pgChange{{drop: true, all: true}, {pgRun: pgRun{portal: true}, drop: true, all: true}}
	}
}

// declares reports whether the SQL makes run.
func (r *pgReads) declares(run pgRun) bool {
	return slices.ContainsFunc(r.changes, func(change pgChange) bool { return !change.drop && change.pgRun == run })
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

// union reads both, standing for a statement or cursor that either SQL can have made. Neither one's changes carry over,
// since running the statement doesn't run the SQL that made it.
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
	// names counts the names the entries hold, once for each entry that holds them.
	names int
	// decided keeps each answer for SQL that runs nothing else until the statement ends, as the catalog keeps tables.
	decided map[*pgReads]bool
	// running is the SQL of the portal an Execute runs, whose changes count once it completes.
	running *pgReads
	// failed is set by an error before ReadyForQuery, which can stop a simple query part way through its SQL.
	failed bool
}

func (k *pgStatementReads) entries(portal bool) map[string]*pgReads {
	if portal {
		return k.portals
	}
	return k.statements
}

// put records what a statement or portal reads, and reports whether it did. Past pgTrackedEntries a new one stays
// unknown, and past pgTrackedNames one that's new or replaced becomes unknown.
func (k *pgStatementReads) put(portal bool, name string, reads *pgReads) bool {
	if k.statements == nil {
		k.statements, k.portals, k.held = map[string]*pgReads{}, map[string]*pgReads{}, map[string]bool{}
	}
	entries := k.entries(portal)
	old, exists := entries[name]
	if !exists && len(k.statements)+len(k.portals) >= pgTrackedEntries {
		return false
	}
	if exists {
		k.names -= len(old.names)
	}
	if k.names+len(reads.names) > pgTrackedNames {
		reads = pgUnknownReads
	}
	k.names += len(reads.names)
	entries[name] = reads
	return true
}

func (k *pgStatementReads) drop(portal bool, name string) {
	entries := k.entries(portal)
	if old, ok := entries[name]; ok {
		k.names -= len(old.names)
		delete(entries, name)
	}
	if portal {
		delete(k.held, name)
	}
}

// forget makes a statement or cursor the gateway follows stand for SQL it never saw. One it doesn't follow already counts
// as unknown, and an entry for it would stay unknown after SQL that runs makes the name again.
func (k *pgStatementReads) forget(portal bool, name string) {
	if _, ok := k.entries(portal)[name]; ok {
		k.put(portal, name, pgUnknownReads)
	}
}

func (k *pgStatementReads) dropAll(portal bool) {
	for name := range k.entries(portal) {
		k.drop(portal, name)
	}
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
func (p *PostgresProxy) followStatements(msg pgproto3.BackendMessage, entry describeEntry, answered bool) {
	if !p.readsStatements() {
		return
	}
	known := &p.statementReads
	switch msg.(type) {
	case *pgproto3.CommandComplete:
		p.applyChanges(known.running, true)
		known.running = nil
	case *pgproto3.ErrorResponse:
		// A portal runs one statement, which changes nothing when it fails, but a simple query can fail part way.
		known.running, known.failed = nil, true
	}
	if !answered {
		return
	}
	switch entry.source {
	case parseStatement:
		known.put(false, entry.statement, entry.reads)
	case bindPortal:
		reads, ok := known.statements[entry.statement]
		if !ok {
			reads = pgUnknownReads
		}
		known.put(true, entry.portal, reads)
	case closePortal:
		known.drop(true, entry.portal)
	case closeStatement:
		known.drop(false, entry.statement)
	case describeForMasking:
		known.running = known.portals[entry.portal]
	}
}

// applyChanges records the statements and cursors SQL made and dropped. SQL that failed can have run only in part, so
// each name it touches becomes unknown. A name it made stands for what it read before as well, since the gateway reads
// SQL both ways and the server only one.
func (p *PostgresProxy) applyChanges(reads *pgReads, ran bool) {
	if reads == nil {
		return
	}
	known := &p.statementReads
	for _, change := range reads.changes {
		switch {
		case !ran && change.all:
			for name := range known.entries(change.portal) {
				known.forget(change.portal, name)
			}
		case !ran:
			known.forget(change.portal, change.name)
		case change.all:
			known.dropAll(change.portal)
		case change.drop:
			known.drop(change.portal, change.name)
		default:
			old := known.entries(change.portal)[change.name]
			if known.put(change.portal, change.name, old.union(reads)) && change.held {
				known.held[change.name] = true
			}
		}
	}
}

// forgetPortals drops the portals that ended with a transaction, which are all but the cursors declared WITH HOLD.
func (p *PostgresProxy) forgetPortals() {
	known := &p.statementReads
	for name := range known.portals {
		if !known.held[name] {
			known.drop(true, name)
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
			if reads.declares(run) {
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
