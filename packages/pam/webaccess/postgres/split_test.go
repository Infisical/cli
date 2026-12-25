package postgres

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBuildSearchPathStartupOption(t *testing.T) {
	t.Run("puts the schema ahead of PostgreSQL's default path", func(t *testing.T) {
		require.Equal(t, `-c search_path="analytics","$user",public`, buildSearchPathStartupOption("analytics"))
	})
	t.Run("quotes the name, so its case is kept and a double quote can't end the identifier", func(t *testing.T) {
		require.Equal(t, `-c search_path="Odd""Name","$user",public`, buildSearchPathStartupOption(`Odd"Name`))
	})
	t.Run("escapes whitespace and backslashes, which the server would otherwise read as separators", func(t *testing.T) {
		require.Equal(t, `-c search_path="my\ schema\\x","$user",public`, buildSearchPathStartupOption(`my schema\x`))
	})
}

func TestSplitStatementsLexically(t *testing.T) {
	cases := []struct {
		name   string
		script string
		want   []string
	}{
		{"splits at semicolons outside quotes", "SELECT 'a;b'; SELECT 2;", []string{"SELECT 'a;b'", "SELECT 2"}},
		{"keeps boundaries after non-ASCII text", "SELECT 'Zoë Ålund'; SELECT 2; SELECT 3", []string{"SELECT 'Zoë Ålund'", "SELECT 2", "SELECT 3"}},
		{
			"passes CockroachDB syntax through",
			"UPSERT INTO t (id, v) VALUES (1, 'x;y'); SELECT * FROM t AS OF SYSTEM TIME '-1s'; SHOW CREATE TABLE t",
			[]string{"UPSERT INTO t (id, v) VALUES (1, 'x;y')", "SELECT * FROM t AS OF SYSTEM TIME '-1s'", "SHOW CREATE TABLE t"},
		},
		{
			"keeps semicolons inside quoted text and comments",
			strings.Join([]string{
				`UPSERT INTO "a;b" VALUES (E'it\'s;', b'\';', 'O''Neil;')`,
				"CREATE FUNCTION f() RETURNS INT LANGUAGE SQL AS $body$ SELECT 1; $body$",
				"SELECT $$;$$ /* outer /* inner; */ still a comment; */ -- trailing;\n",
			}, "; "),
			[]string{
				`UPSERT INTO "a;b" VALUES (E'it\'s;', b'\';', 'O''Neil;')`,
				"CREATE FUNCTION f() RETURNS INT LANGUAGE SQL AS $body$ SELECT 1; $body$",
				"SELECT $$;$$ /* outer /* inner; */ still a comment; */ -- trailing;",
			},
		},
		{"drops segments that hold only comments", "UPSERT INTO t VALUES (1); -- done\n/* end */", []string{"UPSERT INTO t VALUES (1)"}},
		{"returns nothing for an empty script", "  ;; -- nothing\n", nil},
		{"does not read a dollar inside an identifier as a quote", "SELECT a$b$c FROM t; SELECT 2", []string{"SELECT a$b$c FROM t", "SELECT 2"}},
		{"reads a positional parameter as code", "SELECT $1; SELECT 2", []string{"SELECT $1", "SELECT 2"}},
		{"treats an unterminated quote as running to the end", "SELECT 'abc; SELECT 2", []string{"SELECT 'abc; SELECT 2"}},
		{
			"keeps a SQL-standard function body whole",
			"CREATE FUNCTION add(a int, b int) RETURNS int LANGUAGE SQL BEGIN ATOMIC SELECT a + b; SELECT CASE WHEN a > 0 THEN 1 ELSE 0 END; END; SELECT add(1, 2)",
			[]string{
				"CREATE FUNCTION add(a int, b int) RETURNS int LANGUAGE SQL BEGIN ATOMIC SELECT a + b; SELECT CASE WHEN a > 0 THEN 1 ELSE 0 END; END",
				"SELECT add(1, 2)",
			},
		},
		{
			"keeps a CREATE OR REPLACE PROCEDURE body whole",
			"create or replace procedure p() language sql begin atomic insert into t values (1); insert into t values (2); end; call p()",
			[]string{
				"create or replace procedure p() language sql begin atomic insert into t values (1); insert into t values (2); end",
				"call p()",
			},
		},
		{"still splits a transaction block", "BEGIN; INSERT INTO t VALUES (1); END; SELECT 1", []string{"BEGIN", "INSERT INTO t VALUES (1)", "END", "SELECT 1"}},
		{"ignores BEGIN inside a dollar-quoted body", "CREATE FUNCTION f() RETURNS void AS $$ BEGIN END $$ LANGUAGE plpgsql; SELECT 1", []string{"CREATE FUNCTION f() RETURNS void AS $$ BEGIN END $$ LANGUAGE plpgsql", "SELECT 1"}},
		{
			"keeps semicolons inside parentheses",
			"INSERT INTO t VALUES (1); CREATE RULE r AS ON INSERT TO t DO ALSO (SELECT 1; SELECT 2); SELECT 3",
			[]string{"INSERT INTO t VALUES (1)", "CREATE RULE r AS ON INSERT TO t DO ALSO (SELECT 1; SELECT 2)", "SELECT 3"},
		},
		{"still splits after a closing parenthesis with no opening one", "SELECT 1); SELECT 2", []string{"SELECT 1)", "SELECT 2"}},
		{"treats an unclosed parenthesis as running to the end", "SELECT (1; SELECT 2", []string{"SELECT (1; SELECT 2"}},
		{
			"doesn't read a parameter named begin as a function body",
			"CREATE FUNCTION f(begin int) RETURNS int LANGUAGE sql AS 'SELECT 1'; SELECT 2",
			[]string{"CREATE FUNCTION f(begin int) RETURNS int LANGUAGE sql AS 'SELECT 1'", "SELECT 2"},
		},
		{"reads a dollar quote whose tag isn't ASCII", "SELECT $é$;$é$; SELECT 2", []string{"SELECT $é$;$é$", "SELECT 2"}},
		{
			"reads a dollar quote with a long tag",
			"SELECT $" + strings.Repeat("t", 80) + "$;$" + strings.Repeat("t", 80) + "$; SELECT 2",
			[]string{"SELECT $" + strings.Repeat("t", 80) + "$;$" + strings.Repeat("t", 80) + "$", "SELECT 2"},
		},
		{"reads a backslash in a plain string as text", `SELECT 'C:\'; SELECT 2`, []string{`SELECT 'C:\'`, "SELECT 2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, splitStatementsLexically(tc.script, true))
		})
	}

	t.Run("with standard_conforming_strings off, a backslash escapes a quote in a plain string", func(t *testing.T) {
		require.Equal(t, []string{`SELECT 'it\'s;'`, "SELECT 2"}, splitStatementsLexically(`SELECT 'it\'s;'; SELECT 2`, false))
	})
}

func TestCommandTags(t *testing.T) {
	count := func(tag string) any {
		if c := rowCountOf(tag); c != nil {
			return *c
		}
		return nil
	}
	require.Equal(t, "INSERT", commandOf("INSERT 0 5"))
	require.Equal(t, int64(5), count("INSERT 0 5"))
	require.Equal(t, "CREATE", commandOf("CREATE TABLE"))
	require.Nil(t, count("CREATE TABLE"))
	require.Equal(t, int64(3), count("UPDATE 3"))
	require.Equal(t, int64(0), count("DELETE 0"))
	require.Nil(t, count("BEGIN"))
	require.Equal(t, "START", commandOf("START TRANSACTION"))
	require.Equal(t, "", commandOf(""))
}

func TestEscapeLiteral(t *testing.T) {
	require.Equal(t, `'it''s'`, escapeLiteral("it's"))
	require.Equal(t, ` E'a\\b''c'`, escapeLiteral(`a\b'c`))
}
