package mysql

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSplitStatements(t *testing.T) {
	cases := []struct {
		name string
		sql  string
		want []string
	}{
		{"single statement without semicolon", "SELECT 1", []string{"SELECT 1"}},
		{"single statement with trailing semicolon", "SELECT 1;", []string{"SELECT 1"}},
		{"multiple statements", "SELECT 1; SELECT 2; SELECT 3", []string{"SELECT 1", "SELECT 2", "SELECT 3"}},
		{"ignores empty statements", "SELECT 1;; ;SELECT 2", []string{"SELECT 1", "SELECT 2"}},
		{"empty input", "", []string{}},
		{"whitespace only", "   \n\t  ", []string{}},
		{"semicolon inside single-quoted string", "SELECT 'a;b'; SELECT 2", []string{"SELECT 'a;b'", "SELECT 2"}},
		{"semicolon inside double-quoted string", `SELECT "a;b"; SELECT 2`, []string{`SELECT "a;b"`, "SELECT 2"}},
		{"semicolon inside backtick-quoted identifier", "SELECT `col;name` FROM t; SELECT 2", []string{"SELECT `col;name` FROM t", "SELECT 2"}},
		{"escaped quote inside string", `SELECT 'it\'s'; SELECT 2`, []string{`SELECT 'it\'s'`, "SELECT 2"}},
		{"semicolon inside line comment", "SELECT 1 -- ; not a split\n; SELECT 2", []string{"SELECT 1 -- ; not a split", "SELECT 2"}},
		{"semicolon inside hash comment", "SELECT 1 # ; not a split\n; SELECT 2", []string{"SELECT 1 # ; not a split", "SELECT 2"}},
		{"semicolon inside block comment", "SELECT 1 /* ; still one */ ; SELECT 2", []string{"SELECT 1 /* ; still one */", "SELECT 2"}},
		{"multi-line block comment", "SELECT 1 /*\n; not a split\n; still not\n*/; SELECT 2", []string{"SELECT 1 /*\n; not a split\n; still not\n*/", "SELECT 2"}},
		{"transaction statements", "BEGIN; INSERT INTO t VALUES (1); COMMIT", []string{"BEGIN", "INSERT INTO t VALUES (1)", "COMMIT"}},
		{"mixed quoting styles", "SELECT \"a;b\", 'c;d', `e;f`; SELECT 2", []string{"SELECT \"a;b\", 'c;d', `e;f`", "SELECT 2"}},
		{"doubled-quote escape in single-quoted string", "SELECT 'it''s here; still one'; SELECT 2", []string{"SELECT 'it''s here; still one'", "SELECT 2"}},
		{"doubled-quote escape in double-quoted string", `SELECT "a""b;c"; SELECT 2`, []string{`SELECT "a""b;c"`, "SELECT 2"}},
		{"doubled backtick in identifier", "SELECT `col``; name` FROM t; SELECT 2", []string{"SELECT `col``; name` FROM t", "SELECT 2"}},
		{"double-dash without trailing space is not a line comment", "SELECT 1--1; SELECT 2", []string{"SELECT 1--1", "SELECT 2"}},
		{"double-dash with trailing space is a line comment", "SELECT 1 -- comment\n; SELECT 2", []string{"SELECT 1 -- comment", "SELECT 2"}},
		{"double-dash at end of input is a line comment", "SELECT 1 --", []string{"SELECT 1 --"}},
		{"double-dash with tab is a line comment", "SELECT 1 --\tcomment\n; SELECT 2", []string{"SELECT 1 --\tcomment", "SELECT 2"}},
		{"backtick identifier with backslash is not escaped", "SELECT `col\\`; SELECT 2", []string{"SELECT `col\\`", "SELECT 2"}},
		{"backslash in single-quoted string still escapes", `SELECT 'a\';b'; SELECT 2`, []string{`SELECT 'a\';b'`, "SELECT 2"}},
		{"unterminated single-quoted string", "SELECT 'abc", []string{"SELECT 'abc"}},
		{"unterminated block comment", "SELECT 1 /* oops", []string{"SELECT 1 /* oops"}},
		{"multibyte text", "SELECT 'é;ü'; SELECT '日本'", []string{"SELECT 'é;ü'", "SELECT '日本'"}},
		{"trailing backslash in string", `SELECT 'a\`, []string{`SELECT 'a\`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, splitStatements(tc.sql))
		})
	}
}

func TestExtractCommand(t *testing.T) {
	cases := []struct {
		name string
		sql  string
		want string
	}{
		{"simple SELECT", "SELECT 1", "SELECT"},
		{"leading whitespace", "  \n  INSERT INTO t VALUES (1)", "INSERT"},
		{"leading line comment", "-- comment\nBEGIN", "BEGIN"},
		{"leading hash comment", "# comment\nCOMMIT", "COMMIT"},
		{"leading block comment", "/* note */ ROLLBACK", "ROLLBACK"},
		{"multiple leading comments", "-- first\n/* second */ # third\nDELETE FROM t", "DELETE"},
		{"double-dash without space is not a comment", "--nospc", "--NOSPC"},
		{"START TRANSACTION", "START TRANSACTION", "START"},
		{"empty input", "", ""},
		{"only comments", "-- just a comment\n", ""},
		{"lower case", "update t set a = 1", "UPDATE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, extractCommand(tc.sql))
		})
	}
}
