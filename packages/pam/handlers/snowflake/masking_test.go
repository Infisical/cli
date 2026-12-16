package snowflake

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/Infisical/infisical-merge/packages/pam/session/masking"
	"github.com/stretchr/testify/require"
)

const usersRowType = `[
	{"name":"ID","type":"fixed","database":"APP","schema":"PUBLIC","table":"USERS"},
	{"name":"TAX_ID","type":"text","database":"APP","schema":"PUBLIC","table":"USERS"},
	{"name":"SSN","type":"text","database":"APP","schema":"PUBLIC","table":"USERS"},
	{"name":"SHOUT","type":"text","database":"","schema":"","table":""},
	{"name":"EMAIL","type":"text","database":"APP","schema":"PUBLIC","table":"USERS"}
]`

const usersRowSet = `[["1","123-45-6789","123-45-6789","123-45-6789","ana@acme.com"],["2",null,"987-65-4321","X","bo@acme.com"]]`

// The stub answers DESCRIBE with the table's real columns and anything else with the users result.
func snowflakeStub(t *testing.T, describeFails bool, describes *int) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		var request struct {
			SqlText string `json:"sqlText"`
		}
		require.NoError(t, json.Unmarshal(body, &request))
		w.Header().Set("Content-Type", "application/json")

		if r.URL.Path == "/session/v1/login-request" {
			fmt.Fprint(w, `{"success":true,"data":{"token":"metadata-token","masterToken":"m"}}`)
			return
		}
		if strings.HasPrefix(request.SqlText, "DESCRIBE TABLE") {
			*describes++
			if !describeFails {
				require.Equal(t, `Snowflake Token="metadata-token"`, r.Header.Get("Authorization"))
			}
			require.Equal(t, `DESCRIBE TABLE "APP"."PUBLIC"."USERS"`, request.SqlText)
			if describeFails {
				fmt.Fprint(w, `{"success":false,"code":"002003","message":"Object does not exist"}`)
				return
			}
			fmt.Fprint(w, `{"success":true,"data":{"queryResultFormat":"json","rowtype":[{"name":"name"},{"name":"type"}],
				"rowset":[["ID","NUMBER"],["SSN","VARCHAR"],["EMAIL","VARCHAR"]]}}`)
			return
		}
		fmt.Fprintf(w, `{"success":true,"data":{"queryResultFormat":"json","rowtype":%s,"rowset":%s,"total":2}}`,
			usersRowType, usersRowSet)
	}))
	t.Cleanup(server.Close)
	return server
}

func runMaskedQuery(t *testing.T, config func(*SnowflakeProxyConfig), describeFails bool) (map[string]any, int) {
	t.Helper()
	return runMaskedStatement(t, "SELECT * FROM users", config, describeFails)
}

func runMaskedStatement(t *testing.T, statement string, config func(*SnowflakeProxyConfig), describeFails bool) (map[string]any, int) {
	t.Helper()
	var describes int
	server := snowflakeStub(t, describeFails, &describes)

	proxy, _ := newTestProxy(t)
	proxy.config.AuthMethod = AuthMethodPassword
	config(&proxy.config)
	proxy.upstream = newUpstream(proxy.config)
	proxy.upstream.baseURL = server.URL
	proxy.upstream.requestID = "user-request"

	handler := proxy.handleQuery(zeroLogger{})
	body := postJSON(t, handler, proxy.token, statement, false)
	require.True(t, body["success"].(bool), body)
	// A second statement reuses the cached describe.
	postJSON(t, handler, proxy.token, statement, false)
	return body["data"].(map[string]any), describes
}

func rowSet(data map[string]any) [][]any {
	rows := [][]any{}
	for _, row := range data["rowset"].([]any) {
		rows = append(rows, row.([]any))
	}
	return rows
}

func columnRules(t *testing.T, mode string, rules ...string) *masking.ColumnRules {
	t.Helper()
	c, err := masking.NewColumnRules(mode, rules)
	require.NoError(t, err)
	return c
}

func TestColumnMaskingCatchesARenamedColumn(t *testing.T) {
	data, describes := runMaskedQuery(t, func(c *SnowflakeProxyConfig) {
		c.ColumnRules = columnRules(t, masking.ColumnModeMaskListed, "app.public.users.ssn")
	}, false)

	rows := rowSet(data)
	// SHOUT has no source table, and the statement names users.
	require.Equal(t, []any{"1", "[MASKED]", "[MASKED]", "[MASKED]", "ana@acme.com"}, rows[0])
	// A null stays null rather than becoming a placeholder.
	require.Nil(t, rows[1][1])
	require.Equal(t, 1, describes)
}

func TestColumnMaskingShowsAComputedValueFromAStatementThatNamesNoListedTable(t *testing.T) {
	data, _ := runMaskedStatement(t, "SELECT * FROM orders", func(c *SnowflakeProxyConfig) {
		c.ColumnRules = columnRules(t, masking.ColumnModeMaskListed, "app.public.users.ssn")
	}, false)
	require.Equal(t, "123-45-6789", rowSet(data)[0][3])
}

func TestShowOnlyMasksAnExpression(t *testing.T) {
	data, _ := runMaskedQuery(t, func(c *SnowflakeProxyConfig) {
		c.ColumnRules = columnRules(t, masking.ColumnModeShowOnlyListed, "app.public.users.id", "app.public.users.email")
	}, false)

	rows := rowSet(data)
	require.Equal(t, []any{"1", "[MASKED]", "[MASKED]", "[MASKED]", "ana@acme.com"}, rows[0])
}

func TestFailedDescribeMasksTheTable(t *testing.T) {
	data, describes := runMaskedQuery(t, func(c *SnowflakeProxyConfig) {
		c.ColumnRules = columnRules(t, masking.ColumnModeMaskListed, "app.public.users.ssn")
	}, true)

	rows := rowSet(data)
	// The numeric id can't hold a placeholder, so it comes back null.
	require.Equal(t, []any{nil, "[MASKED]", "[MASKED]", "[MASKED]", "[MASKED]"}, rows[0])
	// Each statement tries the metadata session, then the user's. A failure isn't cached, so the next
	// statement asks again.
	require.Equal(t, 4, describes)
}

func TestPatternMaskingCoversTextAndOtherTypes(t *testing.T) {
	data, describes := runMaskedQuery(t, func(c *SnowflakeProxyConfig) {
		c.OutputMasker = masking.NewMatcherMasker([]masking.Matcher{
			regexp.MustCompile(`\d{3}-\d{2}-\d{4}`),
			regexp.MustCompile(`^1$`),
			regexp.MustCompile(`EMAIL`),
		})
	}, false)

	rows := rowSet(data)
	require.Equal(t, []any{nil, "[MASKED]", "[MASKED]", "[MASKED]", "ana@acme.com"}, rows[0])
	require.Equal(t, "2", rows[1][0])
	require.Equal(t, "[MASKED]", data["rowtype"].([]any)[4].(map[string]any)["name"])
	require.Zero(t, describes, "patterns alone never describe a table")
}

func TestInternalQueryKeepsTheUserStatementAbortable(t *testing.T) {
	var describes int
	server := snowflakeStub(t, false, &describes)
	client := newUpstream(SnowflakeProxyConfig{Account: "acme-test"})
	client.baseURL = server.URL
	client.token = "metadata-token"
	client.requestID = "user-request"

	_, err := client.internalQuery(t.Context(), `DESCRIBE TABLE "APP"."PUBLIC"."USERS"`)

	require.NoError(t, err)
	require.Equal(t, "user-request", client.requestID)
}

func TestMaxRowsCapsTheResult(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"success":true,"data":{"queryResultFormat":"json","rowtype":[{"name":"N"}],"rowset":[["1"],["2"],["3"]],"total":3}}`)
	}))
	t.Cleanup(server.Close)

	client := newUpstream(SnowflakeProxyConfig{Account: "acme-test", MaxRows: 2})
	client.baseURL = server.URL

	result, err := client.query(t.Context(), "SELECT n FROM t", nil)

	require.NoError(t, err)
	require.Len(t, result.rows, 2)
	require.True(t, result.truncated)
	require.EqualValues(t, 3, result.data()["total"])
	require.Contains(t, result.summary(), "truncated at 2 by Max Rows Returned")

	require.Equal(t, maxRows, newUpstream(SnowflakeProxyConfig{MaxRows: maxRows * 2}).rowCap())
}

func TestPatternMaskingCoversErrors(t *testing.T) {
	proxy, _ := newTestProxy(t)
	proxy.config.OutputMasker = masking.NewMatcherMasker([]masking.Matcher{regexp.MustCompile(`\d{3}-\d{2}-\d{4}`)})

	err := proxy.maskError(&snowflakeError{code: "100038", message: "Numeric value '123-45-6789' is not recognized"}, "SELECT ssn::number FROM users", nil)

	require.Equal(t, "Numeric value '[MASKED]' is not recognized", err.Error())
}

func TestColumnMaskingHidesValuesInErrorsButNotWhatTheClientSent(t *testing.T) {
	proxy, _ := newTestProxy(t)
	proxy.config.ColumnRules = columnRules(t, masking.ColumnModeShowOnlyListed, "app.public.users.id")
	cases := []struct {
		statement, bindings, message, want string
	}{
		{
			statement: "SELECT ssn::number FROM users",
			message:   "Numeric value '123-45-6789' is not recognized",
			want:      "Numeric value '[MASKED]' is not recognized",
		},
		{
			// Guesses sent along with the statement can't reveal a value read from a row.
			statement: "/* 123 45 6789 */ SELECT ssn::number FROM users",
			message:   "Numeric value '123-45-6789' is not recognized",
			want:      "Numeric value '[MASKED]' is not recognized",
		},
		{
			// An error while the statement runs can't tell a bound value from a row's.
			statement: "SELECT ?::number",
			bindings:  `{"1": {"type": "TEXT", "value": "abc"}}`,
			message:   "Numeric value 'abc' is not recognized",
			want:      "Numeric value '[MASKED]' is not recognized",
		},
		{
			statement: "SELECT * FORM users",
			message:   "SQL compilation error:\nsyntax error line 1 at position 9 unexpected 'FORM'.",
			want:      "SQL compilation error:\nsyntax error line 1 at position 9 unexpected 'FORM'.",
		},
		{
			statement: "SELECT * FROM IDENTIFIER(?)",
			bindings:  `{"1": {"type": "TEXT", "value": "nosuchtable"}}`,
			message:   "SQL compilation error:\nObject 'NOSUCHTABLE' does not exist or not authorized.",
			want:      "SQL compilation error:\nObject 'NOSUCHTABLE' does not exist or not authorized.",
		},
		{
			// A session variable can hold a row's value, which reaches the compiler.
			statement: "SELECT * FROM IDENTIFIER($v) -- 123 45 6789",
			message:   "SQL compilation error:\nObject '123-45-6789' does not exist or not authorized.",
			want:      "SQL compilation error:\nObject '[MASKED]' does not exist or not authorized.",
		},
		{
			statement: "EXECUTE IMMEDIATE (SELECT 'SELECT * FROM ' || ssn FROM users) -- 123 45 6789",
			message:   "SQL compilation error:\nObject '123-45-6789' does not exist or not authorized.",
			want:      "SQL compilation error:\nObject '[MASKED]' does not exist or not authorized.",
		},
	}
	for _, c := range cases {
		err := proxy.maskError(&snowflakeError{code: "100038", message: c.message}, c.statement, json.RawMessage(c.bindings))
		require.Equal(t, c.want, err.Error())
	}
}

func TestColumnMaskingReadsTheWordsOfAStatementOnlyUpToTheLimit(t *testing.T) {
	proxy, _ := newTestProxy(t)
	proxy.config.ColumnRules = columnRules(t, masking.ColumnModeShowOnlyListed, "app.public.users.id")
	values := []string{"qznearword"}
	for len(values)*len("filler") < statementWordsLimit {
		values = append(values, "filler")
	}
	values = append(values, "qzfarword")
	bindings, err := json.Marshal(map[string]any{"1": map[string]any{"type": "TEXT", "value": values}})
	require.NoError(t, err)

	masked := proxy.maskError(&snowflakeError{code: "002003", message: "SQL compilation error:\nObject 'qznearword' or 'qzfarword' does not exist"},
		"INSERT INTO users (note) VALUES (?)", bindings)
	require.Equal(t, "SQL compilation error:\nObject 'qznearword' or '[MASKED]' does not exist", masked.Error())
}
