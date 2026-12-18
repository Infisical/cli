package snowflake

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// jsIsSpace is the set JavaScript's trim() and \s strip, which differs from unicode.IsSpace at U+0085 and U+FEFF.
func jsIsSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0x00A0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF:
		return true
	}
	return r >= 0x2000 && r <= 0x200A
}

func jsTrim(s string) string {
	return strings.TrimFunc(s, jsIsSpace)
}

// A backslash escapes inside a string literal, but not inside a quoted identifier
func skipQuoted(sql string, pos int, quote byte) int {
	escapes := quote == '\''
	i := pos + 1
	for i < len(sql) {
		switch {
		case escapes && sql[i] == '\\':
			i += 2
		case sql[i] == quote:
			if i+1 < len(sql) && sql[i+1] == quote {
				i += 2
			} else {
				return i + 1
			}
		default:
			i++
		}
	}
	return len(sql)
}

// $$ ... $$ carries SQL verbatim, semicolons included
func skipDollarQuoted(sql string, pos int) int {
	end := strings.Index(sql[pos+2:], "$$")
	if end == -1 {
		return len(sql)
	}
	return pos + 2 + end + 2
}

func hasPairAt(sql string, pos int, a, b byte) bool {
	return pos+1 < len(sql) && sql[pos] == a && sql[pos+1] == b
}

func isLineComment(sql string, pos int) bool {
	return hasPairAt(sql, pos, '-', '-') || hasPairAt(sql, pos, '/', '/')
}

func isBlockComment(sql string, pos int) bool {
	return hasPairAt(sql, pos, '/', '*')
}

func skipLineComment(sql string, pos int) int {
	i := pos + 2
	for i < len(sql) && sql[i] != '\n' {
		i++
	}
	return i
}

func skipBlockComment(sql string, pos int) int {
	i := pos + 2
	for i+1 < len(sql) && !(sql[i] == '*' && sql[i+1] == '/') {
		i++
	}
	return min(i+2, len(sql))
}

// MULTI_STATEMENT_COUNT would hide each statement's own result, so the session splits on ';' itself. Every
// delimiter is ASCII, so scanning UTF-8 bytes splits exactly where scanning the UTF-16 string did.
func splitStatements(sql string) []string {
	statements := []string{}
	pos, start := 0, 0
	for pos < len(sql) {
		ch := sql[pos]
		switch {
		case ch == '\'' || ch == '"':
			pos = skipQuoted(sql, pos, ch)
		case hasPairAt(sql, pos, '$', '$'):
			pos = skipDollarQuoted(sql, pos)
		case isLineComment(sql, pos):
			pos = skipLineComment(sql, pos)
		case isBlockComment(sql, pos):
			pos = skipBlockComment(sql, pos)
		case ch == ';':
			if statement := jsTrim(sql[start:pos]); statement != "" {
				statements = append(statements, statement)
			}
			pos++
			start = pos
		default:
			pos++
		}
	}
	if tail := jsTrim(sql[start:]); tail != "" {
		statements = append(statements, tail)
	}
	return statements
}

func extractCommand(sql string) string {
	pos := 0
	for pos < len(sql) {
		ch := sql[pos]
		switch {
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
			pos++
			continue
		case isLineComment(sql, pos):
			pos = skipLineComment(sql, pos)
			continue
		case isBlockComment(sql, pos):
			pos = skipBlockComment(sql, pos)
			continue
		}
		break
	}
	start := pos
	for pos < len(sql) && !strings.ContainsRune(" \t\n\r;(", rune(sql[pos])) {
		pos++
	}
	return strings.ToUpper(sql[start:pos])
}

// Snowflake commits an open transaction implicitly before running any of the closing commands other than
// COMMIT and ROLLBACK.
var (
	transactionOpeningCommands = map[string]bool{"BEGIN": true, "START": true}
	transactionClosingCommands = map[string]bool{
		"COMMIT": true, "ROLLBACK": true, "CREATE": true, "ALTER": true, "DROP": true, "TRUNCATE": true, "GRANT": true, "REVOKE": true,
	}
)

// rowCapMessages says that the gateway may have cut a result to the account's Max Rows Returned. A result doesn't
// say how many rows the query produced, so a result as long as the cap gets the notice, and the explorer pages by
// the cap it names, as it does with the Postgres gateway's.
func rowCapMessages(rowCount, maxRows int) []string {
	if maxRows <= 0 || rowCount < maxRows {
		return nil
	}
	noun := "rows"
	if maxRows == 1 {
		noun = "row"
	}
	return []string{fmt.Sprintf("Infisical: returned %d %s, the most this account gets from a query (Max Rows Returned)", maxRows, noun)}
}

// Snowflake reports no transaction flag on a result, so it is tracked from the statements run
func nextTransactionState(command string, current bool) bool {
	if transactionOpeningCommands[command] {
		return true
	}
	if transactionClosingCommands[command] {
		return false
	}
	return current
}

const fileTransferRefusal = "PUT and GET file transfers are not supported in web access"

// stripLeadingComments drops what the platform's /^(?:\s|--...|//...|/*...*/)*/ pattern matched.
func stripLeadingComments(sql string) string {
	pos := 0
	for pos < len(sql) {
		if r, size := utf8.DecodeRuneInString(sql[pos:]); jsIsSpace(r) {
			pos += size
			continue
		}
		if isLineComment(sql, pos) {
			pos = skipLineComment(sql, pos)
			continue
		}
		if isBlockComment(sql, pos) {
			end := strings.Index(sql[pos+2:], "*/")
			if end == -1 {
				return ""
			}
			pos += 2 + end + 2
			continue
		}
		break
	}
	return sql[pos:]
}

// The same three-character prefix check the Node driver uses to decide a statement is a file transfer
func startsWithPutOrGet(sql string) bool {
	trimmed := jsTrim(sql)
	prefix := make([]rune, 0, 3)
	for _, r := range trimmed {
		if len(prefix) == 3 {
			break
		}
		prefix = append(prefix, r)
	}
	upper := strings.ToUpper(string(prefix))
	return upper == "PUT" || upper == "GET"
}

func isFileTransferStatement(sql string) bool {
	return startsWithPutOrGet(sql) || startsWithPutOrGet(stripLeadingComments(sql))
}
