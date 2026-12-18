package snowflake

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSplitStatements(t *testing.T) {
	for _, tc := range []struct {
		name string
		sql  string
		want []string
	}{
		{"single statement without a trailing semicolon", "SELECT 1", []string{"SELECT 1"}},
		{"single statement with a trailing semicolon", "SELECT 1;", []string{"SELECT 1"}},
		{"multiple statements", "SELECT 1; SELECT 2; SELECT 3", []string{"SELECT 1", "SELECT 2", "SELECT 3"}},
		{"drops empty statements", "SELECT 1;; ;SELECT 2", []string{"SELECT 1", "SELECT 2"}},
		{"empty input", "", []string{}},
		{"whitespace-only input", "   \n\t  ", []string{}},
		{"semicolon inside a string literal", "SELECT 'a;b'; SELECT 2", []string{"SELECT 'a;b'", "SELECT 2"}},
		{"semicolon inside a quoted identifier", `SELECT "col;name" FROM t; SELECT 2`, []string{`SELECT "col;name" FROM t`, "SELECT 2"}},
		{"doubled quote inside a literal", "SELECT 'it''s;fine'; SELECT 2", []string{"SELECT 'it''s;fine'", "SELECT 2"}},
		{"backslash-escaped quote inside a literal", `SELECT 'a\';b'; SELECT 2`, []string{`SELECT 'a\';b'`, "SELECT 2"}},
		{"semicolons inside a dollar-quoted block", "EXECUTE IMMEDIATE $$ BEGIN; SELECT 1; END; $$; SELECT 2", []string{"EXECUTE IMMEDIATE $$ BEGIN; SELECT 1; END; $$", "SELECT 2"}},
		{"semicolon inside a dash comment", "SELECT 1 -- a;b\n; SELECT 2", []string{"SELECT 1 -- a;b", "SELECT 2"}},
		{"semicolon inside a slash comment", "SELECT 1 // a;b\n; SELECT 2", []string{"SELECT 1 // a;b", "SELECT 2"}},
		{"semicolon inside a block comment", "SELECT 1 /* a;b */; SELECT 2", []string{"SELECT 1 /* a;b */", "SELECT 2"}},
		{"unterminated literal keeps the rest in one statement", "SELECT 'a; SELECT 2", []string{"SELECT 'a; SELECT 2"}},
		{"backslash escapes inside a literal", `SELECT 'a\'; b'; SELECT 2`, []string{`SELECT 'a\'; b'`, "SELECT 2"}},
		{"backslash does not escape inside a quoted identifier", `SELECT "a\"; SELECT 2`, []string{`SELECT "a\"`, "SELECT 2"}},
		{"multibyte text around delimiters", "SELECT 'é;😀'; SELECT '\u00a0'\u00a0;", []string{"SELECT 'é;😀'", "SELECT '\u00a0'"}},
		{"trims a byte order mark as JavaScript does", "\ufeffSELECT 1", []string{"SELECT 1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, splitStatements(tc.sql))
		})
	}
}

func TestExtractCommand(t *testing.T) {
	for sql, want := range map[string]string{
		"select * from t":                     "SELECT",
		"  \n  BEGIN":                         "BEGIN",
		"-- note\nCOMMIT":                     "COMMIT",
		"// note\nROLLBACK":                   "ROLLBACK",
		"/* note */ INSERT INTO t VALUES (1)": "INSERT",
		"COMMIT;":                             "COMMIT",
		"SELECT(1)":                           "SELECT",
		"   ":                                 "",
	} {
		require.Equal(t, want, extractCommand(sql), sql)
	}
}

func TestNextTransactionState(t *testing.T) {
	require.True(t, nextTransactionState("BEGIN", false))
	require.True(t, nextTransactionState("START", false))
	require.False(t, nextTransactionState("COMMIT", true))
	require.False(t, nextTransactionState("ROLLBACK", true))
	require.True(t, nextTransactionState("SELECT", true))
	require.False(t, nextTransactionState("SELECT", false))
}

func TestDDLImplicitlyEndsATransaction(t *testing.T) {
	require.True(t, nextTransactionState("BEGIN", false))
	require.False(t, nextTransactionState("CREATE", true))
	require.True(t, nextTransactionState("SELECT", true))
	require.False(t, nextTransactionState("COMMIT", true))
	for _, command := range []string{"ALTER", "DROP", "TRUNCATE", "GRANT", "REVOKE"} {
		require.False(t, nextTransactionState(command, true), command)
	}
}

func TestFileTransferStatementsAreRecognised(t *testing.T) {
	for _, sql := range []string{
		"PUT file:///etc/passwd @~",
		"put file:///tmp/x @stage",
		"GET @~/x file:///tmp/",
		"  \n\tget @~ file:///tmp",
		"\u00a0\ufeffPUT file:///x @~",
		"-- note\nPUT file:///x @~",
		"// note\nGET @~ file:///x",
		"/* a */ /* b */ put file:///x @~",
		"/* multi\nline */\n-- and\nGET @~ file:///x",
		"PUTX",
		"GET_DDL('table', 't')",
	} {
		require.True(t, isFileTransferStatement(sql), sql)
	}

	for _, sql := range []string{
		"SELECT 'PUT file:///x @~'",
		"SELECT 1 -- PUT",
		"/* unterminated PUT",
		"LIST @~",
		"PU",
		"",
	} {
		require.False(t, isFileTransferStatement(sql), sql)
	}
}
