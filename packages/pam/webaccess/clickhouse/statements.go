package clickhouse

import (
	"strings"
)

// ClickHouse escapes with a backslash inside every quoted form, and also accepts the quote doubled
func skipQuoted(sql string, pos int, quote byte) int {
	i := pos + 1
	for i < len(sql) {
		switch {
		case sql[i] == '\\':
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

func isLineComment(sql string, pos int) bool {
	return (sql[pos] == '-' && pos+1 < len(sql) && sql[pos+1] == '-') || sql[pos] == '#'
}

func isBlockComment(sql string, pos int) bool {
	return sql[pos] == '/' && pos+1 < len(sql) && sql[pos+1] == '*'
}

func skipLineComment(sql string, pos int) int {
	i := pos + 1
	for i < len(sql) && sql[i] != '\n' {
		i++
	}
	return i
}

// ClickHouse nests block comments, so the first */ does not necessarily end one
func skipBlockComment(sql string, pos int) int {
	depth := 0
	i := pos
	for i < len(sql) {
		switch {
		case sql[i] == '/' && i+1 < len(sql) && sql[i+1] == '*':
			depth++
			i += 2
		case sql[i] == '*' && i+1 < len(sql) && sql[i+1] == '/':
			depth--
			i += 2
			if depth == 0 {
				return i
			}
		default:
			i++
		}
	}
	return len(sql)
}

func isTagChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'
}

// A $tag$ ... $tag$ heredoc carries its contents verbatim, semicolons included
func heredocTagAt(sql string, pos int) string {
	if sql[pos] != '$' {
		return ""
	}
	i := pos + 1
	for i < len(sql) && isTagChar(sql[i]) {
		i++
	}
	if i >= len(sql) || sql[i] != '$' {
		return ""
	}
	return sql[pos : i+1]
}

func skipHeredoc(sql string, pos int, tag string) int {
	end := strings.Index(sql[pos+len(tag):], tag)
	if end == -1 {
		return len(sql)
	}
	return pos + len(tag) + end + len(tag)
}

// The HTTP interface runs one statement per request, so an editor tab's script is split here
func splitStatements(sql string) []string {
	statements := []string{}
	pos := 0
	statementStart := 0

	for pos < len(sql) {
		ch := sql[pos]
		if tag := heredocTagAt(sql, pos); tag != "" {
			pos = skipHeredoc(sql, pos, tag)
		} else if ch == '\'' || ch == '"' || ch == '`' {
			pos = skipQuoted(sql, pos, ch)
		} else if isLineComment(sql, pos) {
			pos = skipLineComment(sql, pos)
		} else if isBlockComment(sql, pos) {
			pos = skipBlockComment(sql, pos)
		} else if ch == ';' {
			if statement := jsTrim(sql[statementStart:pos]); statement != "" {
				statements = append(statements, statement)
			}
			pos++
			statementStart = pos
		} else {
			pos++
		}
	}

	if statementStart < len(sql) {
		if tail := jsTrim(sql[statementStart:]); tail != "" {
			statements = append(statements, tail)
		}
	}
	return statements
}

func extractCommand(sql string) string {
	pos := 0
	for pos < len(sql) {
		ch := sql[pos]
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			pos++
		} else if isLineComment(sql, pos) {
			pos = skipLineComment(sql, pos)
		} else if isBlockComment(sql, pos) {
			pos = skipBlockComment(sql, pos)
		} else {
			break
		}
	}
	start := pos
	for pos < len(sql) && !strings.ContainsRune(" \t\n\r;(", rune(sql[pos])) {
		pos++
	}
	return strings.ToUpper(sql[start:pos])
}
