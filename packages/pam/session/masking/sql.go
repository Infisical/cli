package masking

import "strings"

// SQLLexer splits SQL into statements and tokens the way a database server reads it, so a gateway can find the
// names a statement uses. A name the lexer misses is a table whose computed values go unmasked, so where a server
// setting changes how it reads a statement, callers scan with each value and join what they find.
type SQLLexer struct {
	// BackslashEscapes makes a backslash escape the next character in a '...' string, as Snowflake does, and as
	// PostgreSQL does with standard_conforming_strings off.
	BackslashEscapes bool
	// NestedComments makes /* */ comments nest, as PostgreSQL's do.
	NestedComments bool
	// SlashComments makes // start a comment, as it does in Snowflake.
	SlashComments bool
	// Postgres reads PostgreSQL's prefixed strings and names (E'...', B'...', X'...', N'...', U&'...', U&"...") and
	// tagged dollar quotes ($tag$...$tag$). Without it, only $$...$$ is a dollar quote, as in Snowflake.
	Postgres bool
}

// SQLLexerMaxText is the longest text callers should split. A lexer keeps every token of the text, so a gateway
// treats longer SQL as unreadable rather than hold all of it.
const SQLLexerMaxText = 256 << 10

type SQLTokenKind int

const (
	// SQLName is a name or keyword. Text is in lower case for an unquoted one and as written for a quoted one.
	SQLName SQLTokenKind = iota
	// SQLString is a string literal, whose content isn't kept.
	SQLString
	// SQLVariable is a bind parameter or variable, such as $1, $name or ?. Text is as written.
	SQLVariable
	// SQLSymbol is a number or a single punctuation or operator character.
	SQLSymbol
	// SQLUnreadable is a name written with escapes, such as PostgreSQL's U&"\0075sers", which isn't decoded.
	SQLUnreadable
)

type SQLToken struct {
	Kind   SQLTokenKind
	Text   string
	Quoted bool
}

type SQLStatement []SQLToken

// Statements splits text at the semicolons between statements and returns the tokens of each statement that has
// any. Comments are left out.
func (l SQLLexer) Statements(text string) []SQLStatement {
	var statements []SQLStatement
	var current SQLStatement
	add := func(token SQLToken) { current = append(current, token) }

	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '-' && byteAt(text, i+1) == '-', l.SlashComments && c == '/' && byteAt(text, i+1) == '/':
			i = lineCommentEnd(text, i+2)
		case c == '/' && byteAt(text, i+1) == '*':
			i = l.blockCommentEnd(text, i+2)
		case c == '\'':
			i = stringEnd(text, i+1, l.BackslashEscapes)
			add(SQLToken{Kind: SQLString})
		case c == '"':
			name, end := quotedName(text, i+1)
			add(SQLToken{Kind: SQLName, Text: name, Quoted: true})
			i = end
		case c == '$':
			if end, ok := l.dollarQuoteEnd(text, i); ok {
				add(SQLToken{Kind: SQLString})
				i = end
				break
			}
			end := i + 1
			for end < len(text) && isNameByte(text[end]) {
				end++
			}
			if end > i+1 {
				add(SQLToken{Kind: SQLVariable, Text: text[i:end]})
			} else {
				add(SQLToken{Kind: SQLSymbol, Text: "$"})
			}
			i = end
		case c == '?':
			add(SQLToken{Kind: SQLVariable, Text: "?"})
			i++
		case isNameStart(c):
			end := i + 1
			for end < len(text) && isNameByte(text[end]) {
				end++
			}
			if next, ok := l.prefixedLiteral(text, text[i:end], end, add); ok {
				i = next
				break
			}
			add(SQLToken{Kind: SQLName, Text: asciiLower(text[i:end])})
			i = end
		case c >= '0' && c <= '9':
			i = numberEnd(text, i)
			add(SQLToken{Kind: SQLSymbol, Text: "0"})
		case c == ';':
			if len(current) > 0 {
				statements = append(statements, current)
				current = nil
			}
			i++
		default:
			add(SQLToken{Kind: SQLSymbol, Text: text[i : i+1]})
			i++
		}
	}
	if len(current) > 0 {
		statements = append(statements, current)
	}
	return statements
}

// Keyword returns the statement's first word in lower case, past any opening parentheses, or "" when it starts with
// anything else.
func (s SQLStatement) Keyword() string {
	if i := s.keywordIndex(); i >= 0 {
		return s[i].Text
	}
	return ""
}

// NameAfterKeyword returns the name that follows the statement's first word, such as the statement EXECUTE runs.
func (s SQLStatement) NameAfterKeyword() (SQLToken, bool) {
	if i := s.keywordIndex(); i >= 0 && i+1 < len(s) && s[i+1].Kind == SQLName {
		return s[i+1], true
	}
	return SQLToken{}, false
}

func (s SQLStatement) keywordIndex() int {
	for i, token := range s {
		if token.Kind == SQLSymbol && token.Text == "(" {
			continue
		}
		if token.Kind == SQLName && !token.Quoted {
			return i
		}
		return -1
	}
	return -1
}

// SQLReference is a name a statement uses, such as users, public.users or u.ssn.
type SQLReference struct {
	Parts []SQLToken
	// Call is set when ( follows the name, as it does for a function.
	Call bool
}

// References returns the names the statement uses, with dotted parts joined into one reference.
func (s SQLStatement) References() []SQLReference {
	isSymbol := func(i int, symbol string) bool {
		return i < len(s) && s[i].Kind == SQLSymbol && s[i].Text == symbol
	}
	isName := func(i int) bool {
		return i < len(s) && (s[i].Kind == SQLName || s[i].Kind == SQLUnreadable)
	}

	var references []SQLReference
	for i := 0; i < len(s); i++ {
		if !isName(i) {
			continue
		}
		reference := SQLReference{Parts: []SQLToken{s[i]}}
		for {
			if isSymbol(i+1, ".") && isName(i+2) {
				reference.Parts = append(reference.Parts, s[i+2])
				i += 2
				continue
			}
			// Snowflake reads database..table as the database's PUBLIC schema.
			if isSymbol(i+1, ".") && isSymbol(i+2, ".") && isName(i+3) {
				reference.Parts = append(reference.Parts, SQLToken{Kind: SQLName, Text: "public"}, s[i+3])
				i += 3
				continue
			}
			break
		}
		reference.Call = isSymbol(i+1, "(")
		references = append(references, reference)
	}
	return references
}

// prefixedLiteral reads PostgreSQL's strings and names that start with a letter, such as E'...' or U&"...".
func (l SQLLexer) prefixedLiteral(text, word string, end int, add func(SQLToken)) (int, bool) {
	if !l.Postgres || len(word) != 1 {
		return 0, false
	}
	switch word[0] | 0x20 {
	case 'e':
		if byteAt(text, end) == '\'' {
			add(SQLToken{Kind: SQLString})
			return stringEnd(text, end+1, true), true
		}
	case 'b', 'x', 'n':
		if byteAt(text, end) == '\'' {
			add(SQLToken{Kind: SQLString})
			return stringEnd(text, end+1, l.BackslashEscapes), true
		}
	case 'u':
		if byteAt(text, end) != '&' {
			break
		}
		switch byteAt(text, end+1) {
		case '\'':
			add(SQLToken{Kind: SQLString})
			return stringEnd(text, end+2, false), true
		case '"':
			// Escapes and a UESCAPE clause can spell any name.
			name, next := quotedName(text, end+2)
			add(SQLToken{Kind: SQLUnreadable, Text: name, Quoted: true})
			return next, true
		}
	}
	return 0, false
}

func (l SQLLexer) dollarQuoteEnd(text string, start int) (int, bool) {
	end := start + 1
	if l.Postgres && end < len(text) && isNameStart(text[end]) {
		for end < len(text) && (isNameStart(text[end]) || isDigit(text[end])) {
			end++
		}
	}
	if byteAt(text, end) != '$' {
		return 0, false
	}
	delimiter := text[start : end+1]
	if close := strings.Index(text[end+1:], delimiter); close >= 0 {
		return end + 1 + close + len(delimiter), true
	}
	return len(text), true
}

func (l SQLLexer) blockCommentEnd(text string, i int) int {
	depth := 1
	for i < len(text) {
		switch {
		case text[i] == '*' && byteAt(text, i+1) == '/':
			i += 2
			if depth--; depth == 0 || !l.NestedComments {
				return i
			}
		case l.NestedComments && text[i] == '/' && byteAt(text, i+1) == '*':
			depth++
			i += 2
		default:
			i++
		}
	}
	return len(text)
}

func lineCommentEnd(text string, i int) int {
	for i < len(text) && text[i] != '\n' && text[i] != '\r' {
		i++
	}
	return i
}

func stringEnd(text string, i int, backslashEscapes bool) int {
	for i < len(text) {
		switch text[i] {
		case '\\':
			if backslashEscapes {
				i += 2
				continue
			}
		case '\'':
			if byteAt(text, i+1) != '\'' {
				return i + 1
			}
			i++
		}
		i++
	}
	return len(text)
}

func quotedName(text string, i int) (string, int) {
	var name strings.Builder
	for i < len(text) {
		if text[i] == '"' {
			if byteAt(text, i+1) != '"' {
				return name.String(), i + 1
			}
			i++
		}
		name.WriteByte(text[i])
		i++
	}
	return name.String(), len(text)
}

// numberEnd stops at anything but digits, so letters after a number start a name, which at worst finds a name that
// isn't one.
func numberEnd(text string, i int) int {
	digits := func(i int) int {
		for i < len(text) && (isDigit(text[i]) || text[i] == '_') {
			i++
		}
		return i
	}
	i = digits(i)
	if byteAt(text, i) == '.' && isDigit(byteAt(text, i+1)) {
		i = digits(i + 1)
	}
	if c := byteAt(text, i); c == 'e' || c == 'E' {
		exponent := i + 1
		if c := byteAt(text, exponent); c == '+' || c == '-' {
			exponent++
		}
		if isDigit(byteAt(text, exponent)) {
			i = digits(exponent)
		}
	}
	return i
}

func byteAt(text string, i int) byte {
	if i < len(text) {
		return text[i]
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isNameStart(c byte) bool {
	return c == '_' || (c|0x20 >= 'a' && c|0x20 <= 'z') || c >= 0x80
}

func isNameByte(c byte) bool { return isNameStart(c) || isDigit(c) || c == '$' }

// PostgreSQL folds only ASCII letters of an unquoted name in a UTF-8 database.
func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}
