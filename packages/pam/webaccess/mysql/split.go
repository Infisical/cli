package mysql

import "strings"

func skipQuoted(sql string, pos int, quote byte) int {
	i := pos + 1
	backslashEscape := quote != '`'
	for i < len(sql) {
		if backslashEscape && sql[i] == '\\' {
			i += 2
		} else if sql[i] == quote {
			if i+1 < len(sql) && sql[i+1] == quote {
				i += 2
			} else {
				return i + 1
			}
		} else {
			i++
		}
	}
	return len(sql)
}

func skipToLineEnd(sql string, i int) int {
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

// MySQL needs whitespace after "--" for it to start a comment, so "1--1" is arithmetic.
func isLineComment(sql string, pos int) bool {
	if pos+1 >= len(sql) || sql[pos] != '-' || sql[pos+1] != '-' {
		return false
	}
	return pos+2 >= len(sql) || sql[pos+2] == ' ' || sql[pos+2] == '\t' || sql[pos+2] == '\n'
}

func isBlockComment(sql string, pos int) bool {
	return pos+1 < len(sql) && sql[pos] == '/' && sql[pos+1] == '*'
}

// splitStatements splits a script on ';' outside strings, identifiers and comments, since each statement is sent
// on its own: the connection never enables multi-statements.
func splitStatements(sql string) []string {
	stmts := []string{}
	pos, stmtStart := 0, 0

	for pos < len(sql) {
		ch := sql[pos]
		switch {
		case ch == '\'' || ch == '"' || ch == '`':
			pos = skipQuoted(sql, pos, ch)
		case isLineComment(sql, pos):
			pos = skipToLineEnd(sql, pos+2)
		case ch == '#':
			pos = skipToLineEnd(sql, pos+1)
		case isBlockComment(sql, pos):
			pos = skipBlockComment(sql, pos)
		case ch == ';':
			if stmt := strings.TrimSpace(sql[stmtStart:pos]); stmt != "" {
				stmts = append(stmts, stmt)
			}
			pos++
			stmtStart = pos
		default:
			pos++
		}
	}

	if tail := strings.TrimSpace(sql[stmtStart:]); tail != "" {
		stmts = append(stmts, tail)
	}
	return stmts
}

func isSpace(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r'
}

// extractCommand returns the statement's first word, upper-cased, after any leading comments.
func extractCommand(sql string) string {
	pos := 0
	n := len(sql)
	for pos < n {
		switch {
		case isSpace(sql[pos]):
			pos++
		case isLineComment(sql, pos):
			pos = skipToLineEnd(sql, pos+2)
			if pos < n {
				pos++
			}
		case sql[pos] == '#':
			pos = skipToLineEnd(sql, pos+1)
			if pos < n {
				pos++
			}
		case isBlockComment(sql, pos):
			pos = skipBlockComment(sql, pos)
		default:
			start := pos
			for pos < n && !isSpace(sql[pos]) {
				pos++
			}
			return strings.ToUpper(sql[start:pos])
		}
	}
	return ""
}
