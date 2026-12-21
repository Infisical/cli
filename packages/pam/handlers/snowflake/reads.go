package snowflake

import (
	"slices"
	"strings"

	"github.com/Infisical/infisical-merge/packages/pam/session/masking"
)

// Snowflake reports no source table for many computed values, such as COUNT(*). In mask-listed mode such a value is
// masked when its statement can read a table with a listed column: when the statement names one, or reads tables in
// a way that names none of them.

// A backslash escapes the next character in a '...' string, and the text is also read without that and with nested
// comments, so a name counts however the server reads the text.
var snowflakeLexers = []masking.SQLLexer{
	{BackslashEscapes: true, SlashComments: true},
	{BackslashEscapes: true, SlashComments: true, NestedComments: true},
	{SlashComments: true},
	{SlashComments: true, NestedComments: true},
}

// Statements whose results hold no table data, which Snowflake reports without a source table, as for SHOW.
var snowflakeNoDataKeywords = map[string]bool{
	"alter": true, "comment": true, "commit": true, "copy": true, "create": true, "delete": true, "desc": true,
	"describe": true, "drop": true, "explain": true, "get": true, "grant": true, "insert": true, "list": true,
	"ls": true, "merge": true, "put": true, "remove": true, "revoke": true, "rm": true, "rollback": true, "set": true,
	"show": true, "start": true, "truncate": true, "undrop": true, "unset": true, "update": true, "use": true,
}

// Functions that read a table or a result named by a value rather than in the SQL.
var snowflakeDynamicReadFunctions = map[string]bool{
	"identifier":  true,
	"result_scan": true,
	"to_query":    true,
}

// Snowflake's reserved keywords, which can't name a table unquoted.
var snowflakeReservedKeywords = map[string]bool{
	"account": true, "all": true, "alter": true, "and": true, "any": true, "as": true, "between": true, "by": true,
	"case": true, "cast": true, "check": true, "column": true, "connect": true, "connection": true,
	"constraint": true, "create": true, "cross": true, "current": true, "current_date": true, "current_time": true,
	"current_timestamp": true, "current_user": true, "database": true, "delete": true, "distinct": true, "drop": true,
	"else": true, "exists": true, "false": true, "following": true, "for": true, "from": true, "full": true,
	"grant": true, "group": true, "gscluster": true, "having": true, "ilike": true, "in": true, "increment": true,
	"inner": true, "insert": true, "intersect": true, "into": true, "is": true, "issue": true, "join": true,
	"lateral": true, "left": true, "like": true, "localtime": true, "localtimestamp": true, "minus": true,
	"natural": true, "not": true, "null": true, "of": true, "on": true, "or": true, "order": true,
	"organization": true, "qualify": true, "regexp": true, "revoke": true, "right": true, "rlike": true, "row": true,
	"rows": true, "sample": true, "schema": true, "select": true, "set": true, "some": true, "start": true,
	"table": true, "tablesample": true, "then": true, "to": true, "trigger": true, "true": true, "try_cast": true,
	"union": true, "unique": true, "update": true, "using": true, "values": true, "view": true, "when": true,
	"whenever": true, "where": true, "with": true,
}

// untracedMasked says whether a result's values without a source table are masked. It decides on first use, since
// most results have none.
func (p *SnowflakeProxy) untracedMasked(statement string) func() bool {
	rules := p.config.ColumnRules
	if rules.ShowOnly() {
		return func() bool { return true }
	}
	decided, masked := false, false
	return func() bool {
		if !decided {
			decided, masked = true, readsListedTable(statement, rules)
		}
		return masked
	}
}

// readsListedTable reports whether SQL can read a table with a listed column. A name that a rule with a * in its
// table name could match counts, since telling which table an unqualified name means takes the user's search path and
// role.
func readsListedTable(sql string, rules *masking.ColumnRules) bool {
	if len(sql) > masking.SQLLexerMaxText {
		return true
	}
	for _, lexer := range snowflakeLexers {
		for _, statement := range lexer.Statements(sql) {
			for _, part := range flowParts(statement) {
				if statementReadsListedTable(part, rules) {
					return true
				}
			}
		}
	}
	return false
}

// flowParts splits a statement at Snowflake's flow operator, ->>, which runs each part as its own statement, so a
// part that returns data can follow one that doesn't, as in SHOW TABLES ->> SELECT ...
func flowParts(statement masking.SQLStatement) []masking.SQLStatement {
	var parts []masking.SQLStatement
	start := 0
	for i := 0; i+2 < len(statement); i++ {
		if isSymbol(statement[i], "-") && isSymbol(statement[i+1], ">") && isSymbol(statement[i+2], ">") {
			parts = append(parts, statement[start:i])
			start = i + 3
			i += 2
		}
	}
	return append(parts, statement[start:])
}

func statementReadsListedTable(statement masking.SQLStatement, rules *masking.ColumnRules) bool {
	if keyword := statement.Keyword(); snowflakeNoDataKeywords[keyword] || (keyword == "begin" && startsTransaction(statement)) {
		return false
	}
	if readsUnnamedTable(statement) {
		return true
	}
	references := statement.References()
	for _, reference := range references {
		if reference.Call && snowflakeDynamicReadFunctions[strings.ToLower(reference.Parts[len(reference.Parts)-1].Text)] {
			return true
		}
	}
	// Any other statement reads a table through FROM, so without one its names are aliases, columns and keywords, as
	// in SELECT 1 AS ok, which a rule with a * in its table name would otherwise match.
	if !slices.ContainsFunc(statement, func(token masking.SQLToken) bool { return isWord(token, "from") }) {
		return false
	}
	for _, reference := range references {
		last := reference.Parts[len(reference.Parts)-1]
		if reference.Call || (len(reference.Parts) == 1 && !last.Quoted && snowflakeReservedKeywords[last.Text]) {
			continue
		}
		name := make([]string, len(reference.Parts))
		for i, part := range reference.Parts {
			name[i] = part.Text
		}
		if rules.MatchRelation(name, 3) != masking.RelationUnlisted {
			return true
		}
	}
	return false
}

// readsUnnamedTable reports whether a statement runs SQL it builds or holds in a string, or reads a table named by a
// value, as in TABLE($name).
func readsUnnamedTable(statement masking.SQLStatement) bool {
	for i, token := range statement {
		if token.Kind != masking.SQLName || token.Quoted {
			continue
		}
		switch token.Text {
		case "execute":
			if i+1 < len(statement) && isWord(statement[i+1], "immediate") {
				return true
			}
		case "as":
			// WITH p AS PROCEDURE ... AS '<body>' CALL p() runs an anonymous procedure.
			if i+1 < len(statement) && isWord(statement[i+1], "procedure") {
				return true
			}
		case "table":
			if i+2 < len(statement) && isSymbol(statement[i+1], "(") && namesByValue(statement[i+2]) {
				return true
			}
		}
	}
	return false
}

func namesByValue(token masking.SQLToken) bool {
	return token.Kind == masking.SQLString || token.Kind == masking.SQLVariable || isSymbol(token, ":")
}

// startsTransaction reports whether a statement is BEGIN [WORK | TRANSACTION] [NAME <name>]. Any other BEGIN starts a
// script, whose first statement can assign to a variable called name.
func startsTransaction(statement masking.SQLStatement) bool {
	rest := statement[1:]
	if len(rest) > 0 && (isWord(rest[0], "work") || isWord(rest[0], "transaction")) {
		rest = rest[1:]
	}
	if len(rest) == 2 && isWord(rest[0], "name") && rest[1].Kind == masking.SQLName {
		rest = rest[2:]
	}
	return len(rest) == 0
}

func isWord(token masking.SQLToken, word string) bool {
	return token.Kind == masking.SQLName && !token.Quoted && token.Text == word
}

func isSymbol(token masking.SQLToken, symbol string) bool {
	return token.Kind == masking.SQLSymbol && token.Text == symbol
}
