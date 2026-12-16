package snowflake

import (
	"testing"

	"github.com/Infisical/infisical-merge/packages/pam/session/masking"
)

func TestReadsListedTable(t *testing.T) {
	rules := columnRules(t, masking.ColumnModeMaskListed, "app.public.users.ssn")
	for _, statement := range []string{
		"SELECT COUNT(*) FROM users",
		"select upper(ssn) from app.public.users",
		`SELECT * FROM "APP"."PUBLIC"."USERS"`,
		"SELECT * FROM app..users",
		`SELECT 'a\' , upper(ssn) FROM users --'`,
		"/* /* */ SHOW TABLES */ SELECT upper(ssn) FROM users",
		"BEGIN TRANSACTION; SELECT upper(ssn) FROM users",
		"BEGIN name := (SELECT ssn FROM users LIMIT 1); RETURN name; END;",
		"SELECT * FROM TABLE(RESULT_SCAN(LAST_QUERY_ID()))",
		"SELECT * FROM IDENTIFIER('app.public.users')",
		"SELECT * FROM TABLE('users')",
		"SELECT * FROM TABLE($t)",
		"SELECT * FROM TABLE(?)",
		"SELECT * FROM TABLE(TO_QUERY('SELECT ssn FROM users'))",
		"EXECUTE IMMEDIATE $$SELECT 1$$",
		"SHOW TABLES ->> SELECT upper(ssn) FROM users",
		"WITH p AS PROCEDURE() RETURNS TABLE() LANGUAGE SQL AS $$ DECLARE rs RESULTSET DEFAULT (SELECT upper(ssn) FROM users); BEGIN RETURN TABLE(rs); END $$ CALL p()",
	} {
		if !readsListedTable(statement, rules) {
			t.Errorf("%s: want it to read a listed table", statement)
		}
	}
	for _, statement := range []string{
		"SELECT COUNT(*) FROM orders",
		"SELECT 'users' FROM orders -- users",
		"SELECT 1 // FROM users\nFROM orders",
		"SELECT $$ users $$ FROM orders",
		"SHOW TABLES LIKE 'users'",
		`SHOW PRIMARY KEYS IN TABLE "PUBLIC"."USERS"`,
		"DESCRIBE TABLE users",
		"INSERT INTO users SELECT * FROM orders",
		"BEGIN TRANSACTION NAME t",
		"CALL refresh_orders()",
		`SHOW TABLES ->> SELECT "name" FROM $1`,
	} {
		if readsListedTable(statement, rules) {
			t.Errorf("%s: want it to read no listed table", statement)
		}
	}
}

func TestReadsListedTableCountsAnyTableAWildcardRuleCanMatch(t *testing.T) {
	rules := columnRules(t, masking.ColumnModeMaskListed, "app.public.*.ssn")
	if !readsListedTable("SELECT COUNT(*) FROM orders", rules) {
		t.Error("a table the rule's pattern matches didn't count")
	}
	for _, statement := range []string{
		"SELECT 1",
		"SELECT CURRENT_DATE",
		"SELECT CURRENT_TIMESTAMP()",
		"SELECT 1 AS ok",
		"SELECT CURRENT_VERSION() version",
		"SELECT DATEADD(day, -1, CURRENT_DATE()) AS yesterday",
	} {
		if readsListedTable(statement, rules) {
			t.Errorf("%s: a statement naming no table counted", statement)
		}
	}
}
