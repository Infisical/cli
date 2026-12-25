package mssql

import (
	"fmt"
	"strings"
)

const maxGoRepeat = 100

func isSQLWhitespace(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r'
}

// jsTrim trims what JavaScript's String.prototype.trim trims, which differs from unicode.IsSpace at U+FEFF and U+0085.
func jsTrim(s string) string {
	return strings.TrimFunc(s, func(r rune) bool {
		switch r {
		case '\t', '\n', '\v', '\f', '\r', ' ', 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF:
			return true
		}
		return r >= 0x2000 && r <= 0x200A
	})
}

func skipQuoted(sql string, pos int, closer byte) int {
	i := pos + 1
	for i < len(sql) {
		if sql[i] == closer {
			if i+1 < len(sql) && sql[i+1] == closer {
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

func skipLineComment(sql string, pos int) int {
	i := pos + 2
	for i < len(sql) && sql[i] != '\n' {
		i++
	}
	return i
}

// T-SQL block comments nest
func skipBlockComment(sql string, pos int) int {
	depth := 0
	i := pos
	for i < len(sql) {
		if sql[i] == '/' && i+1 < len(sql) && sql[i+1] == '*' {
			depth++
			i += 2
		} else if sql[i] == '*' && i+1 < len(sql) && sql[i+1] == '/' {
			depth--
			i += 2
			if depth == 0 {
				return i
			}
		} else {
			i++
		}
	}
	return len(sql)
}

func isLineComment(sql string, pos int) bool {
	return sql[pos] == '-' && pos+1 < len(sql) && sql[pos+1] == '-'
}

func isBlockComment(sql string, pos int) bool {
	return sql[pos] == '/' && pos+1 < len(sql) && sql[pos+1] == '*'
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

type goRepeatError struct {
	count string
}

func (e *goRepeatError) Error() string {
	return fmt.Sprintf("GO repeat count must be between 1 and %d, got %s", maxGoRepeat, e.count)
}

// parseGoLine returns 0 for a line that is not a GO separator.
func parseGoLine(line string) (int, error) {
	trimmed := jsTrim(line)
	if len(trimmed) < 2 || strings.ToUpper(trimmed[:2]) != "GO" {
		return 0, nil
	}
	rest := trimmed[2:]
	if rest != "" && !isSQLWhitespace(rest[0]) && rest[0] != ';' && !strings.HasPrefix(rest, "--") {
		return 0, nil
	}
	if at := strings.Index(rest, "--"); at != -1 {
		rest = rest[:at]
	}
	rest = jsTrim(rest)
	if strings.HasPrefix(rest, ";") {
		rest = jsTrim(rest[1:])
	}
	if rest == "" {
		return 1, nil
	}
	if !isDigits(rest) {
		return 0, nil
	}
	count := 0
	for i := 0; i < len(rest); i++ {
		count = count*10 + int(rest[i]-'0')
		if count > maxGoRepeat {
			break
		}
	}
	if count < 1 || count > maxGoRepeat {
		return 0, &goRepeatError{count: rest}
	}
	return count, nil
}

// splitBatches splits on GO, a client-side separator (SSMS, sqlcmd) the server rejects; it only counts on its own
// line, outside strings and comments.
func splitBatches(sql string) ([]string, error) {
	var batches []string
	batchStart, pos := 0, 0

	lineEnd := func(from int) int {
		if nl := strings.IndexByte(sql[from:], '\n'); nl != -1 {
			return from + nl
		}
		return len(sql)
	}

	tryGoAt := func(lineStart int) (bool, error) {
		end := lineEnd(lineStart)
		count, err := parseGoLine(sql[lineStart:end])
		if err != nil || count == 0 {
			return false, err
		}
		if batch := jsTrim(sql[batchStart:lineStart]); batch != "" {
			for i := 0; i < count; i++ {
				batches = append(batches, batch)
			}
		}
		batchStart = min(end+1, len(sql))
		pos = batchStart
		return true, nil
	}

	consumeGoLines := func() error {
		for pos < len(sql) {
			consumed, err := tryGoAt(pos)
			if err != nil {
				return err
			}
			if !consumed {
				return nil
			}
		}
		return nil
	}

	if err := consumeGoLines(); err != nil {
		return nil, err
	}
	for pos < len(sql) {
		ch := sql[pos]
		switch {
		case ch == '\'' || ch == '"':
			pos = skipQuoted(sql, pos, ch)
		case ch == '[':
			pos = skipQuoted(sql, pos, ']')
		case isLineComment(sql, pos):
			pos = skipLineComment(sql, pos)
		case isBlockComment(sql, pos):
			pos = skipBlockComment(sql, pos)
		case ch == '\n':
			pos++
			if err := consumeGoLines(); err != nil {
				return nil, err
			}
		default:
			pos++
		}
	}

	if tail := jsTrim(sql[batchStart:]); tail != "" {
		batches = append(batches, tail)
	}
	return batches, nil
}

func splitStatements(sql string) []string {
	var stmts []string
	pos, stmtStart := 0, 0
	for pos < len(sql) {
		ch := sql[pos]
		switch {
		case ch == '\'' || ch == '"':
			pos = skipQuoted(sql, pos, ch)
		case ch == '[':
			pos = skipQuoted(sql, pos, ']')
		case isLineComment(sql, pos):
			pos = skipLineComment(sql, pos)
		case isBlockComment(sql, pos):
			pos = skipBlockComment(sql, pos)
		case ch == ';':
			if stmt := jsTrim(sql[stmtStart:pos]); stmt != "" {
				stmts = append(stmts, stmt)
			}
			pos++
			stmtStart = pos
		default:
			pos++
		}
	}
	if tail := jsTrim(sql[stmtStart:]); tail != "" {
		stmts = append(stmts, tail)
	}
	return stmts
}

func leadingWords(sql string, count int) []string {
	var words []string
	pos := 0
	for pos < len(sql) && len(words) < count {
		switch {
		case isSQLWhitespace(sql[pos]):
			pos++
		case isLineComment(sql, pos):
			pos = skipLineComment(sql, pos)
		case isBlockComment(sql, pos):
			pos = skipBlockComment(sql, pos)
		default:
			start := pos
			for pos < len(sql) && !isSQLWhitespace(sql[pos]) && sql[pos] != '(' && sql[pos] != ';' {
				pos++
			}
			if pos == start {
				return words
			}
			words = append(words, strings.ToUpper(sql[start:pos]))
		}
	}
	return words
}

// extractCommand leaves BEGIN and END unnamed when they open or close TRY, CATCH and statement blocks.
func extractCommand(sql string) string {
	words := leadingWords(sql, 2)
	first, second := "", ""
	if len(words) > 0 {
		first = words[0]
	}
	if len(words) > 1 {
		second = words[1]
	}
	if first == "BEGIN" && second != "TRAN" && second != "TRANSACTION" && second != "DISTRIBUTED" {
		return ""
	}
	if first == "END" && (second == "" || second == "TRY" || second == "CATCH") {
		return ""
	}
	return first
}

func allStatements(sql string) []string {
	batches, err := splitBatches(sql)
	if err != nil {
		return nil
	}
	var stmts []string
	for _, batch := range batches {
		stmts = append(stmts, splitStatements(batch)...)
	}
	return stmts
}

func extractLastCommand(sql string) string {
	stmts := allStatements(sql)
	if len(stmts) == 0 {
		return ""
	}
	return extractCommand(stmts[len(stmts)-1])
}

// extractSingleStatementCommand names only a lone plain verb: T-SQL statements need no semicolons, and IF, EXEC and
// WITH can wrap any verb.
func extractSingleStatementCommand(sql string) string {
	stmts := allStatements(sql)
	if len(stmts) != 1 {
		return ""
	}
	switch command := extractCommand(stmts[0]); command {
	case "INSERT", "UPDATE", "DELETE":
		return command
	}
	return ""
}

// uniqueColumnNames keys rows by name although SQL Server allows unnamed and duplicate result columns.
func uniqueColumnNames(names []string) []string {
	used := map[string]bool{}
	nextSuffix := map[string]int{}
	out := make([]string, len(names))
	for i, raw := range names {
		base := raw
		if base == "" {
			base = "(No column name)"
		}
		name := base
		n, ok := nextSuffix[base]
		if !ok {
			n = 2
		}
		for used[name] {
			name = fmt.Sprintf("%s (%d)", base, n)
			n++
		}
		nextSuffix[base] = n
		used[name] = true
		out[i] = name
	}
	return out
}

func batchOrdinal(from, to int) string {
	if from == to {
		return fmt.Sprintf("batch %d", from)
	}
	return fmt.Sprintf("batches %d-%d", from, to)
}

// describeBatchStop tells the user which GO batches ran when a script stops part way, since earlier batches are
// already committed. It returns "" for a single batch.
func describeBatchStop(index, total int, verb string) string {
	if total <= 1 {
		return ""
	}
	var after []string
	if index > 0 {
		after = append(after, batchOrdinal(1, index)+" completed")
	}
	if index < total-1 {
		after = append(after, batchOrdinal(index+2, total)+" did not run")
	}
	head := fmt.Sprintf("Batch %d of %d %s.", index+1, total, verb)
	if len(after) == 0 {
		return head
	}
	joined := strings.Join(after, "; ")
	return head + " " + strings.ToUpper(joined[:1]) + joined[1:] + "."
}

// formatThousands formats a non-negative count as toLocaleString("en-US") does.
func formatThousands(n int) string {
	s := fmt.Sprintf("%d", n)
	var b strings.Builder
	for i, ch := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(ch)
	}
	return b.String()
}
