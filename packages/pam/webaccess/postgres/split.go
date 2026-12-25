package postgres

import (
	"regexp"
	"strconv"
	"strings"
)

// The server splits a startup `options` string at whitespace, and a backslash escapes the next character.
var startupOptionEscapedChars = map[rune]bool{' ': true, '\t': true, '\n': true, '\r': true, '\f': true, '\v': true, '\\': true}

// buildSearchPathStartupOption keeps PostgreSQL's default path after the schema, so tables in public still
// resolve without a schema.
func buildSearchPathStartupOption(schema string) string {
	searchPath := `"` + strings.ReplaceAll(schema, `"`, `""`) + `","$user",public`
	var b strings.Builder
	b.WriteString("-c search_path=")
	for _, ch := range searchPath {
		if startupOptionEscapedChars[ch] {
			b.WriteByte('\\')
		}
		b.WriteRune(ch)
	}
	return b.String()
}

// Bytes of a multibyte character are letters to PostgreSQL's lexer, as they are to psql's.
func isIdentifierStart(ch byte) bool {
	return ch == '_' || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch >= 0x80
}

func isIdentifierByte(ch byte) bool {
	return isIdentifierStart(ch) || ch == '$' || (ch >= '0' && ch <= '9')
}

func isWhitespace(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f'
}

func skipQuoted(sql string, pos int, quote byte, backslashEscapes bool) int {
	i := pos + 1
	for i < len(sql) {
		switch {
		case backslashEscapes && sql[i] == '\\':
			i += 2
		case sql[i] != quote:
			i++
		case i+1 < len(sql) && sql[i+1] == quote:
			i += 2
		default:
			return i + 1
		}
	}
	return len(sql)
}

// Block comments nest in PostgreSQL and CockroachDB.
func skipBlockComment(sql string, pos int) int {
	depth := 0
	i := pos
	for i < len(sql) {
		switch {
		case strings.HasPrefix(sql[i:], "/*"):
			depth++
			i += 2
		case strings.HasPrefix(sql[i:], "*/"):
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

// dollarQuoteTag returns the $tag$ opening a dollar-quoted string at pos, if one does.
func dollarQuoteTag(sql string, pos int) string {
	if pos >= len(sql) || sql[pos] != '$' {
		return ""
	}
	i := pos + 1
	if i < len(sql) && sql[i] != '$' {
		if !isIdentifierStart(sql[i]) {
			return ""
		}
		for i < len(sql) && sql[i] != '$' && isIdentifierByte(sql[i]) {
			i++
		}
	}
	if i < len(sql) && sql[i] == '$' {
		return sql[pos : i+1]
	}
	return ""
}

// skipToken returns where the token at pos ends. standardStrings is the server's standard_conforming_strings:
// off makes a backslash escape the next character in every quoted string, not just an escape string.
func skipToken(sql string, pos int, standardStrings bool) int {
	ch := sql[pos]
	switch {
	case ch == '\'':
		// E'' strings and CockroachDB's b'' byte strings take backslash escapes
		isEscapeString := !standardStrings ||
			pos >= 1 && strings.ContainsRune("eEbB", rune(sql[pos-1])) && (pos < 2 || !isIdentifierByte(sql[pos-2]))
		return skipQuoted(sql, pos, '\'', isEscapeString)
	case ch == '"':
		return skipQuoted(sql, pos, '"', false)
	case ch == '$' && (pos == 0 || !isIdentifierByte(sql[pos-1])):
		if tag := dollarQuoteTag(sql, pos); tag != "" {
			end := strings.Index(sql[pos+len(tag):], tag)
			if end == -1 {
				return len(sql)
			}
			return pos + len(tag) + end + len(tag)
		}
	}
	return pos + 1
}

// splitStatementsLexically splits a script at the semicolons psql would end a statement at: outside quotes,
// comments and parentheses, and outside the SQL-standard body of CREATE FUNCTION or CREATE PROCEDURE (BEGIN
// ATOMIC ... END), where semicolons separate the body's statements. It follows psql's lexer, including the way
// it finds such a body.
func splitStatementsLexically(sql string, standardStrings bool) []string {
	var statements []string
	start := 0
	hasCode := false
	var words []string
	parenDepth, beginDepth := 0, 0
	pos := 0
	for pos <= len(sql) {
		if pos == len(sql) || (sql[pos] == ';' && parenDepth == 0 && beginDepth == 0) {
			if hasCode {
				statements = append(statements, strings.TrimSpace(sql[start:pos]))
			}
			start = pos + 1
			hasCode = false
			words = words[:0]
			pos++
			continue
		}
		switch {
		case strings.HasPrefix(sql[pos:], "--"):
			end := strings.IndexByte(sql[pos:], '\n')
			if end == -1 {
				pos = len(sql)
			} else {
				pos += end
			}
		case strings.HasPrefix(sql[pos:], "/*"):
			pos = skipBlockComment(sql, pos)
		case sql[pos] == '(':
			hasCode = true
			parenDepth++
			pos++
		case sql[pos] == ')':
			hasCode = true
			if parenDepth > 0 {
				parenDepth--
			}
			pos++
		case isIdentifierStart(sql[pos]) && (pos == 0 || !isIdentifierByte(sql[pos-1])):
			end := pos
			for end < len(sql) && isIdentifierByte(sql[end]) {
				end++
			}
			hasCode = true
			word := strings.ToLower(sql[pos:end])
			if len(words) < 4 {
				words = append(words, word)
			}
			if parenDepth == 0 && isRoutineDefinition(words) {
				switch word {
				case "begin":
					beginDepth++
				case "case":
					// A CASE ends with END too, which only matters inside a body
					if beginDepth > 0 {
						beginDepth++
					}
				case "end":
					if beginDepth > 0 {
						beginDepth--
					}
				}
			}
			pos = end
		default:
			hasCode = hasCode || !isWhitespace(sql[pos])
			pos = skipToken(sql, pos, standardStrings)
		}
	}
	return statements
}

func isRoutineDefinition(words []string) bool {
	if len(words) < 2 || words[0] != "create" {
		return false
	}
	if words[1] == "function" || words[1] == "procedure" {
		return true
	}
	return len(words) >= 4 && words[1] == "or" && words[2] == "replace" && (words[3] == "function" || words[3] == "procedure")
}

// commandOf returns the command word of a command tag, as node-postgres reported it: "INSERT 0 1" is INSERT and
// "CREATE TABLE" is CREATE.
func commandOf(tag string) string {
	if match := commandTagPattern.FindStringSubmatch(tag); match != nil {
		return match[1]
	}
	return ""
}

// rowCountOf returns the row count a command tag reports, or nil for a command that reports none.
func rowCountOf(tag string) *int64 {
	match := commandTagPattern.FindStringSubmatch(tag)
	if match == nil {
		return nil
	}
	digits := match[2]
	if match[3] != "" {
		digits = match[3]
	}
	if digits == "" {
		return nil
	}
	count, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return nil
	}
	return &count
}

// node-postgres's pattern, so "INSERT 0 5" counts 5 and "CREATE TABLE" counts nothing
var commandTagPattern = regexp.MustCompile(`^([A-Za-z]+)(?: (\d+))?(?: (\d+))?`)

// isCopyFromStdin reports whether a statement is COPY ... FROM STDIN, reading only words outside quotes and
// comments.
func isCopyFromStdin(statement string, standardStrings bool) bool {
	words := wordsOf(statement, standardStrings)
	if len(words) == 0 || words[0] != "copy" {
		return false
	}
	for i := 1; i+1 < len(words); i++ {
		if words[i] == "from" && words[i+1] == "stdin" {
			return true
		}
	}
	return false
}

func wordsOf(sql string, standardStrings bool) []string {
	var words []string
	pos := 0
	for pos < len(sql) {
		switch {
		case strings.HasPrefix(sql[pos:], "--"):
			end := strings.IndexByte(sql[pos:], '\n')
			if end == -1 {
				return words
			}
			pos += end
		case strings.HasPrefix(sql[pos:], "/*"):
			pos = skipBlockComment(sql, pos)
		case isIdentifierStart(sql[pos]) && (pos == 0 || !isIdentifierByte(sql[pos-1])):
			end := pos
			for end < len(sql) && isIdentifierByte(sql[end]) {
				end++
			}
			words = append(words, strings.ToLower(sql[pos:end]))
			pos = end
		default:
			pos = skipToken(sql, pos, standardStrings)
		}
	}
	return words
}
