package masking

import (
	"testing"

	"github.com/stretchr/testify/require"
)

var (
	postgresLexer  = SQLLexer{Postgres: true, NestedComments: true}
	snowflakeLexer = SQLLexer{BackslashEscapes: true, SlashComments: true}
)

func names(statements []SQLStatement) []string {
	found := []string{}
	for _, statement := range statements {
		for _, token := range statement {
			if token.Kind == SQLName {
				found = append(found, token.Text)
			}
		}
	}
	return found
}

func TestSQLLexerSkipsStringsAndComments(t *testing.T) {
	statements := postgresLexer.Statements(`SELECT upper(ssn) -- FROM hidden_a
		/* FROM hidden_b */ FROM Users WHERE note = 'FROM hidden_c' AND x = $tag$FROM hidden_d$tag$ AND y = $$hidden_e$$`)
	require.Equal(t, []string{"select", "upper", "ssn", "from", "users", "where", "note", "and", "x", "and", "y"},
		names(statements))
}

func TestSQLLexerFollowsEachDatabasesComments(t *testing.T) {
	text := `/* outer /* inner */ hidden */ SELECT 1`
	require.Equal(t, []string{"select"}, names(postgresLexer.Statements(text)), "PostgreSQL comments nest")
	require.Equal(t, []string{"hidden", "select"}, names(SQLLexer{}.Statements(text)))

	text = "SELECT 1 // FROM hidden\nFROM t"
	require.Equal(t, []string{"select", "from", "t"}, names(snowflakeLexer.Statements(text)))
	require.Contains(t, names(postgresLexer.Statements(text)), "hidden", "// is an operator in PostgreSQL")
}

func TestSQLLexerReadsBackslashesAsTheServerSaysTo(t *testing.T) {
	text := `SELECT 'a\' , upper(ssn) FROM users --'`
	require.Equal(t, []string{"select", "upper", "ssn", "from", "users"}, names(postgresLexer.Statements(text)))
	require.Equal(t, []string{"select"}, names(SQLLexer{Postgres: true, BackslashEscapes: true}.Statements(text)))

	// E'...' takes backslash escapes whatever the setting.
	require.Equal(t, []string{"select", "users"}, names(postgresLexer.Statements(`SELECT E'it\'s' users`)))
	require.Equal(t, []string{"select", "users"}, names(postgresLexer.Statements(`SELECT U&'d\0061t' users`)))
}

func TestSQLLexerReadsQuotedNamesAsWritten(t *testing.T) {
	statement := postgresLexer.Statements(`SELECT "Users", "a""b", ÜSERS`)[0]
	require.Equal(t, SQLToken{Kind: SQLName, Text: "Users", Quoted: true}, statement[1])
	require.Equal(t, SQLToken{Kind: SQLName, Text: `a"b`, Quoted: true}, statement[3])
	require.Equal(t, "Üsers", statement[5].Text, "only ASCII letters fold")

	statement = postgresLexer.Statements(`SELECT * FROM U&"\0075sers"`)[0]
	require.Equal(t, SQLUnreadable, statement[len(statement)-1].Kind, "an escaped name can spell any table")
}

func TestSQLLexerSplitsStatementsOutsideStrings(t *testing.T) {
	statements := postgresLexer.Statements(`PREPARE p AS SELECT ';'; ; EXECUTE p; FETCH 10 FROM "C1"`)
	require.Len(t, statements, 3)
	require.Equal(t, "prepare", statements[0].Keyword())
	name, ok := statements[1].NameAfterKeyword()
	require.True(t, ok)
	require.Equal(t, "p", name.Text)
	require.Equal(t, "fetch", statements[2].Keyword())

	require.Equal(t, "select", postgresLexer.Statements(`((SELECT 1))`)[0].Keyword())
	require.Equal(t, "", postgresLexer.Statements(`"select" 1`)[0].Keyword())
}

func TestSQLLexerKeepsVariablesAndNumbersApartFromNames(t *testing.T) {
	statement := postgresLexer.Statements(`SELECT $1, 1e5, 2users, ? FROM t$x`)[0]
	require.Equal(t, []string{"select", "users", "from", "t$x"}, names([]SQLStatement{statement}))
	require.Equal(t, SQLToken{Kind: SQLVariable, Text: "$1"}, statement[1])

	statement = snowflakeLexer.Statements(`SELECT $ssn, $1, :x FROM t`)[0]
	require.Equal(t, SQLToken{Kind: SQLVariable, Text: "$ssn"}, statement[1])
	require.Equal(t, SQLToken{Kind: SQLVariable, Text: "$1"}, statement[3])
}

func TestSQLStatementJoinsDottedReferences(t *testing.T) {
	statement := snowflakeLexer.Statements(`SELECT upper(u.ssn) FROM app.public.users u JOIN app..orders`)[0]
	var got []string
	for _, reference := range statement.References() {
		text := ""
		for i, part := range reference.Parts {
			if i > 0 {
				text += "."
			}
			text += part.Text
		}
		if reference.Call {
			text += "()"
		}
		got = append(got, text)
	}
	require.Equal(t, []string{"select", "upper()", "u.ssn", "from", "app.public.users", "u", "join", "app.public.orders"}, got)
}

func TestColumnRulesMatchRelationNames(t *testing.T) {
	c := mustRules(t, ColumnModeMaskListed, "public.users.ssn", "*.customers*.email")

	require.Equal(t, RelationListed, c.MatchRelation([]string{"users"}, 2))
	require.Equal(t, RelationListed, c.MatchRelation([]string{"PUBLIC", "Users"}, 2))
	require.Equal(t, RelationUnlisted, c.MatchRelation([]string{"archive", "users"}, 2))
	require.Equal(t, RelationListed, c.MatchRelation([]string{"db", "public", "users"}, 2), "a database name is left out")
	require.Equal(t, RelationMaybeListed, c.MatchRelation([]string{"customers_2024"}, 2))
	require.Equal(t, RelationUnlisted, c.MatchRelation([]string{"orders"}, 2))

	snowflake := mustRules(t, ColumnModeMaskListed, "app.public.users.ssn", "*.*.*.password_*")
	require.Equal(t, RelationListed, snowflake.MatchRelation([]string{"users"}, 3))
	require.Equal(t, RelationMaybeListed, snowflake.MatchRelation([]string{"orders"}, 3))
	require.Equal(t, RelationUnlisted, (*ColumnRules)(nil).MatchRelation([]string{"users"}, 3))
}
