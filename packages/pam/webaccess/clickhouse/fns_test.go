package clickhouse

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSplitStatements(t *testing.T) {
	cases := []struct {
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
		{"semicolon inside a double-quoted identifier", `SELECT "col;name" FROM t; SELECT 2`, []string{`SELECT "col;name" FROM t`, "SELECT 2"}},
		{"semicolon inside a backtick identifier", "SELECT `col;name` FROM t; SELECT 2", []string{"SELECT `col;name` FROM t", "SELECT 2"}},
		{"doubled quote inside a literal", "SELECT 'it''s;fine'; SELECT 2", []string{"SELECT 'it''s;fine'", "SELECT 2"}},
		{"escaped quote inside a literal", `SELECT 'a\';b'; SELECT 2`, []string{`SELECT 'a\';b'`, "SELECT 2"}},
		{"semicolon inside a double-dash comment", "SELECT 1 -- a;b\n; SELECT 2", []string{"SELECT 1 -- a;b", "SELECT 2"}},
		{"semicolon inside a hash comment", "SELECT 1 # a;b\n; SELECT 2", []string{"SELECT 1 # a;b", "SELECT 2"}},
		{"semicolon inside a block comment", "SELECT /* a;b */ 1; SELECT 2", []string{"SELECT /* a;b */ 1", "SELECT 2"}},
		{"semicolon inside a tagged heredoc", "SELECT $doc$a;b$doc$; SELECT 2", []string{"SELECT $doc$a;b$doc$", "SELECT 2"}},
		{"semicolon inside an untagged heredoc", "SELECT $$a;b$$; SELECT 2", []string{"SELECT $$a;b$$", "SELECT 2"}},
		{"semicolon inside a nested block comment", "SELECT /* outer /* inner; */ tail; */ 1; SELECT 2", []string{"SELECT /* outer /* inner; */ tail; */ 1", "SELECT 2"}},
		{"an unterminated literal swallows the rest rather than splitting inside it", "SELECT 'oops; SELECT 2", []string{"SELECT 'oops; SELECT 2"}},
		{"a trailing backslash in an unterminated literal", `SELECT 'a\`, []string{`SELECT 'a\`}},
		{"a lone dollar sign is not a heredoc", "SELECT '$'; SELECT $a; SELECT 2", []string{"SELECT '$'", "SELECT $a", "SELECT 2"}},
		{"trims JavaScript whitespace such as a no-break space", "\u00a0SELECT 1\u00a0;\ufeffSELECT 2", []string{"SELECT 1", "SELECT 2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, splitStatements(tc.sql))
		})
	}
}

func TestExtractCommand(t *testing.T) {
	cases := map[string]string{
		"select 1":                              "SELECT",
		"  \n  INSERT INTO t VALUES (1)":        "INSERT",
		"-- a comment\nCREATE TABLE t":          "CREATE",
		"# a comment\nALTER TABLE t":            "ALTER",
		"/* a comment */ OPTIMIZE TABLE t":      "OPTIMIZE",
		"/* a /* nested */ comment */ SELECT 1": "SELECT",
		"SELECT(1)":                             "SELECT",
		"":                                      "",
		"-- only a comment":                     "",
		"/* unterminated":                       "",
	}
	for sql, want := range cases {
		assert.Equal(t, want, extractCommand(sql), "extractCommand(%q)", sql)
	}
}

func TestUniqueFieldNames(t *testing.T) {
	assert.Equal(t, []string{"a", "b"}, uniqueFieldNames([]string{"a", "b"}))
	assert.Equal(t, []string{"a", "a_1", "a_2"}, uniqueFieldNames([]string{"a", "a", "a"}))
	// A generated suffix never collides with a real column of that name
	assert.Equal(t, []string{"a", "a_1", "a_1_1"}, uniqueFieldNames([]string{"a", "a", "a_1"}))
	assert.Equal(t, []string{"a", "a_1", "a_2"}, uniqueFieldNames([]string{"a", "a_1", "a"}))
}

func mustParse(t *testing.T, text string) any {
	t.Helper()
	value, err := parseJS(text)
	require.NoError(t, err)
	return value
}

func TestToCellValue(t *testing.T) {
	// A Map, Array or Tuple becomes the text a client would print, not an object the grid cannot render
	assert.Equal(t, `{"a":"b"}`, toCellValue(mustParse(t, `{"a":"b"}`)))
	assert.Equal(t, "[1,2,3]", toCellValue(mustParse(t, `[1,2,3]`)))
	assert.Equal(t, `[1,"x"]`, toCellValue(mustParse(t, `[1,"x"]`)))

	// Scalars and nulls pass through untouched
	assert.Equal(t, "acme", toCellValue("acme"))
	assert.Equal(t, float64(7), toCellValue(float64(7)))
	assert.Nil(t, toCellValue(nil))
}

func rowsJSON(t *testing.T, rows []*webaccess.Row) string {
	t.Helper()
	encoded, err := json.Marshal(rows)
	require.NoError(t, err)
	return string(encoded)
}

func TestToRowObjects(t *testing.T) {
	data := mustParse(t, `[[1,"one"],[2,"two"]]`).([]any)
	assert.Equal(t, `[{"id":1,"name":"one"},{"id":2,"name":"two"}]`, rowsJSON(t, toRowObjects([]string{"id", "name"}, data)))

	// A missing value becomes null rather than undefined
	short := mustParse(t, `[[1]]`).([]any)
	assert.Equal(t, `[{"id":1,"name":null}]`, rowsJSON(t, toRowObjects([]string{"id", "name"}, short)))
}

func compactBody(meta []string, data [][]any) string {
	type column struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	columns := make([]column, len(meta))
	for i, name := range meta {
		columns[i] = column{Name: name, Type: "String"}
	}
	encoded, _ := json.Marshal(map[string]any{"meta": columns, "data": data, "rows": len(data)})
	return string(encoded)
}

func TestParseStatementBody(t *testing.T) {
	t.Run("an empty body takes its row count from the summary", func(t *testing.T) {
		result, err := parseStatementBody("", mustParse(t, `{"written_rows":"42"}`))
		require.NoError(t, err)
		assert.Empty(t, result.rows)
		assert.Empty(t, result.fields)
		require.NotNil(t, result.rowCount)
		assert.Equal(t, int64(42), *result.rowCount)
		assert.False(t, result.isTruncated)

		result, err = parseStatementBody("   \n ", nil)
		require.NoError(t, err)
		assert.Nil(t, result.rowCount)
	})

	t.Run("a summary without written_rows gives no row count", func(t *testing.T) {
		result, err := parseStatementBody("", mustParse(t, `{"read_rows":"1"}`))
		require.NoError(t, err)
		assert.Nil(t, result.rowCount)
	})

	t.Run("reads the JSONCompact shape the session asks for", func(t *testing.T) {
		result, err := parseStatementBody(compactBody([]string{"id", "name"}, [][]any{{1, "one"}, {2, "two"}}), nil)
		require.NoError(t, err)
		assert.Equal(t, `[{"id":1,"name":"one"},{"id":2,"name":"two"}]`, rowsJSON(t, result.rows))
		assert.Equal(t, []webaccess.Field{{Name: "id"}, {Name: "name"}}, result.fields)
		assert.Equal(t, int64(2), *result.rowCount)
		assert.False(t, result.isTruncated)
	})

	t.Run("a statement that asks for FORMAT JSON returns rows as objects already", func(t *testing.T) {
		result, err := parseStatementBody(`{"meta":[{"name":"id","type":"UInt64"}],"data":[{"id":1},{"id":2}],"rows":2}`, nil)
		require.NoError(t, err)
		assert.Equal(t, `[{"id":1},{"id":2}]`, rowsJSON(t, result.rows))
	})

	t.Run("caps the rows it returns and says it did", func(t *testing.T) {
		data := make([][]any, maxRows+1)
		for i := range data {
			data[i] = []any{i}
		}
		result, err := parseStatementBody(compactBody([]string{"n"}, data), nil)
		require.NoError(t, err)
		assert.Len(t, result.rows, maxRows)
		assert.Equal(t, int64(maxRows+1), *result.rowCount)
		assert.True(t, result.isTruncated)
	})
	t.Run("stops at the result size, which a wide result's column names reach long before its body does", func(t *testing.T) {
		names := make([]string, 400)
		for i := range names {
			names[i] = fmt.Sprintf("c%03d_%s", i, strings.Repeat("x", 176))
		}
		data := make([][]any, maxRows)
		for i := range data {
			data[i] = make([]any, len(names))
			for j := range data[i] {
				data[i][j] = i
			}
		}
		body := compactBody(names, data)
		require.Less(t, len(body), webaccess.MaxResultBytes/8)
		result, err := parseStatementBody(body, nil)
		require.NoError(t, err)
		assert.True(t, result.isTruncated)
		require.NotEmpty(t, result.rows)
		assert.Less(t, len(result.rows), maxRows)
		size := 0
		for i, row := range result.rows {
			size += webaccess.RowBytes(row)
			first, _ := row.Get(names[0])
			assert.Equal(t, float64(i), first)
		}
		assert.LessOrEqual(t, size, webaccess.MaxResultBytes)
		assert.Equal(t, int64(maxRows), *result.rowCount)
	})

	t.Run("output the grid cannot lay out fails with a reason", func(t *testing.T) {
		_, err := parseStatementBody("1\tone\n2\ttwo\n", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "FORMAT clause")

		for _, body := range []string{"null", "1", `{"meta":[]}`, `{"data":[]}`, `{"meta":{},"data":[]}`} {
			_, err := parseStatementBody(body, nil)
			assert.ErrorIs(t, err, errUndisplayableFormat, body)
		}
	})

	t.Run("a composite column arrives as text rather than an object", func(t *testing.T) {
		result, err := parseStatementBody(`{"meta":[{"name":"m","type":"Map(String, String)"}],"data":[[{"a":"b"}]],"rows":1}`, nil)
		require.NoError(t, err)
		assert.Equal(t, `[{"m":"{\"a\":\"b\"}"}]`, rowsJSON(t, result.rows))
	})

	t.Run("a repeated column name still reaches the grid", func(t *testing.T) {
		result, err := parseStatementBody(compactBody([]string{"a", "a"}, [][]any{{1, 2}}), nil)
		require.NoError(t, err)
		assert.Equal(t, `[{"a":1,"a_1":2}]`, rowsJSON(t, result.rows))
	})

	t.Run("array index column names lead, as in a JavaScript object", func(t *testing.T) {
		result, err := parseStatementBody(compactBody([]string{"x", "2", "1"}, [][]any{{"a", 2, 1}}), nil)
		require.NoError(t, err)
		assert.Equal(t, `[{"1":1,"2":2,"x":"a"}]`, rowsJSON(t, result.rows))
		assert.Equal(t, []webaccess.Field{{Name: "x"}, {Name: "2"}, {Name: "1"}}, result.fields)
	})

	t.Run("numbers are doubles, as JSON.parse reads them", func(t *testing.T) {
		result, err := parseStatementBody(`{"meta":[{"name":"a"},{"name":"b"},{"name":"c"},{"name":"d"}],"data":[[12345678901234567890,-0,1.50,"18446744073709551615"]]}`, nil)
		require.NoError(t, err)
		assert.Equal(t, `[{"a":12345678901234567000,"b":0,"c":1.5,"d":"18446744073709551615"}]`, rowsJSON(t, result.rows))
	})
}

func TestResultTooLargeMessage(t *testing.T) {
	assert.Equal(t, "This statement returned more than the 16 MB a browser session can hold. "+
		"Narrow the query, or use the CLI with your own client to read the full result.", resultTooLargeError(webaccess.MaxResultBytes).Error())
}

// Expectations below were produced by running the same inputs through Node.
func TestStringifyMatchesJavaScript(t *testing.T) {
	cases := map[string]string{
		`{"2":"b","1":"a","x":1,"01":2,"4294967295":3,"4294967294":4}`:            `{"1":"a","2":"b","4294967294":4,"x":1,"01":2,"4294967295":3}`,
		`[1.0,-0,1e21,1e-7,123456789012345678901234,0.1,1.5e300,"a\u0001<>&",[]]`: `[1,0,1e+21,1e-7,1.2345678901234569e+23,0.1,1.5e+300,"a\u0001<>&",[]]`,
		`{"a":1,"a":2,"b":3}`:                 `{"a":2,"b":3}`,
		`[1e400,-1e400,"😀"]`:                  `[null,null,"😀"]`,
		` { "a" : [ true , false , null ] } `: `{"a":[true,false,null]}`,
		`"tab\tline\nquote\"slash\/"`:         `"tab\tline\nquote\"slash/"`,
	}
	for input, want := range cases {
		assert.Equal(t, want, stringifyJS(mustParse(t, input)), input)
	}
}

func TestParseRejectsWhatJSONParseRejects(t *testing.T) {
	for _, input := range []string{"", "01", "1.", ".5", "[1,]", `{"a":1,}`, `{a:1}`, "\"raw\ncontrol\"", "tru", "[1] x", "\ufeff[1]", `"\x"`, "+1", "NaN"} {
		_, err := parseJS(input)
		assert.Error(t, err, "%q", input)
	}
}

func TestResultParseIsBounded(t *testing.T) {
	maps := `{"meta":[{"name":"m","type":"Array(Map(String, String))"}],"data":[[[` + strings.Repeat("{},", 1<<20) + `{}]]]}`
	_, err := parseStatementBody(maps, nil)
	assert.EqualError(t, err, resultTooLargeError(webaccess.MaxResultBytes).Error())

	text := `{"meta":[{"name":"s","type":"String"}],"data":[["` + strings.Repeat("x", webaccess.MaxResultBytes-100) + `"]]}`
	result, err := parseStatementBody(text, nil)
	require.NoError(t, err)
	assert.Len(t, result.rows, 1)

	row := "[" + strings.Repeat(`{"key":"value"},`, 49) + `{"key":"value"}]`
	wide := `{"meta":[],"data":[` + strings.Repeat(row+",", webaccess.MaxRows-1) + row + `]}`
	result, err = parseStatementBody(wide, nil)
	require.NoError(t, err)
	assert.Len(t, result.rows, webaccess.MaxRows)
}

func TestParseDepthIsBounded(t *testing.T) {
	_, err := parseJS(strings.Repeat("[", maxJSONDepth+1) + strings.Repeat("]", maxJSONDepth+1))
	assert.Error(t, err)
	_, err = parseJS(strings.Repeat("[", 100) + strings.Repeat("]", 100))
	assert.NoError(t, err)
}

// Expectations below are what Buffer.from(bytes).toString("utf8") gives in Node.
func TestDecodeUTF8MatchesNode(t *testing.T) {
	cases := []struct {
		in   []byte
		want []rune
	}{
		{[]byte{0x61, 0xe2, 0x82, 0x62}, []rune{0x61, 0xfffd, 0x62}},
		{[]byte{0xf0, 0x9f, 0x98}, []rune{0xfffd}},
		{[]byte{0xed, 0xa0, 0x80}, []rune{0xfffd, 0xfffd, 0xfffd}},
		{[]byte{0xc0, 0xaf}, []rune{0xfffd, 0xfffd}},
		{[]byte{0xff, 0x61}, []rune{0xfffd, 0x61}},
		{[]byte{0xe0, 0x80, 0x41}, []rune{0xfffd, 0xfffd, 0x41}},
		{[]byte{0xf4, 0x90, 0x80, 0x80}, []rune{0xfffd, 0xfffd, 0xfffd, 0xfffd}},
		{[]byte("héllo 😀"), []rune("héllo 😀")},
	}
	for _, tc := range cases {
		assert.Equal(t, string(tc.want), decodeUTF8(tc.in), fmt.Sprintf("% x", tc.in))
	}
}

// Expectations below are what @clickhouse/client's regular expression gives in Node.
func TestParseServerErrorMatchesTheClientRegex(t *testing.T) {
	type parsed struct{ message, code, errType string }
	cases := []struct {
		body string
		want *parsed
	}{
		{"Code: 60. DB::Exception: Unknown table expression identifier 'nope' in scope SELECT * FROM nope. (UNKNOWN_TABLE) (version 25.8.1.1 (official build))\n",
			&parsed{"Unknown table expression identifier 'nope' in scope SELECT * FROM nope. ", "60", "UNKNOWN_TABLE"}},
		{"Code: 497. DB::Exception: This statement is blocked by the command blocking policy on this account. (ACCESS_DENIED)\n",
			&parsed{"This statement is blocked by the command blocking policy on this account. ", "497", "ACCESS_DENIED"}},
		{"Code: 62. DB::Exception: Syntax error: failed at position 1 (SELEC) (line 1, col 1): SELEC 1. Expected one of: Query, SELECT. (SYNTAX_ERROR) (version 25.8.1.1)",
			&parsed{"Syntax error: failed at position 1 (SELEC) (line 1, col 1): SELEC 1. Expected one of: Query, SELECT. ", "62", "SYNTAX_ERROR"}},
		{"Error: 1. Exception: a (B) c (XYZ)", &parsed{"a ", "1", "B"}},
		{"Code: 1. DB::Exception: inner Exception: x (AB) tail", nil},
		{"Code: 1. DB::Exception: msg (ABC)", nil},
		{"Code: 1. DB::Exception: msg (A1)", nil},
		{"Code: 1. DB::Exception: msg (A1) ZZZ", &parsed{"msg ", "1", "A1"}},
		{"plain text failure", nil},
		{"Code: x. Code: 7. DB::Exception: m\nline2 (SOME_ERR)", &parsed{"m\nline2 ", "7", "SOME_ERR"}},
		{"Code: 394. DB::Exception: Query was cancelled. (QUERY_WAS_CANCELLED) (version 25.8.18.1 (official build))\n",
			&parsed{"Query was cancelled. ", "394", "QUERY_WAS_CANCELLED"}},
	}
	for _, tc := range cases {
		got := parseServerError(tc.body)
		if tc.want == nil {
			assert.False(t, got.parsed, tc.body)
			assert.Equal(t, tc.body, got.message)
			assert.Equal(t, "", got.detail())
			continue
		}
		assert.True(t, got.parsed, tc.body)
		assert.Equal(t, *tc.want, parsed{got.message, got.code, got.errType}, tc.body)
		assert.Equal(t, tc.want.errType+" (code "+tc.want.code+")", got.detail())
	}
}

func TestParseServerErrorMatchesBacktracking(t *testing.T) {
	tokens := []string{"Code: 1. ", "Error: 42 ", "Code: ", "Code: x", "7", "DB::Exception: ", "Exception: ", "Exception:", "msg ", "(", ")", "(B)", "(ABC)", "(A_1)", "(SOME_ERROR)", " ZZZ", "AB", "x", "\n", "(version 1.2)"}
	random := rand.New(rand.NewSource(1))
	noise := func(b *strings.Builder) {
		for range random.Intn(5) {
			b.WriteString(tokens[random.Intn(len(tokens))])
		}
	}
	for i := range 40000 {
		var b strings.Builder
		noise(&b)
		if i%2 == 0 {
			// Shaped like an error, so most of these match somewhere
			b.WriteString(tokens[random.Intn(2)])
			noise(&b)
			b.WriteString("Exception: ")
			noise(&b)
			b.WriteString(tokens[11+random.Intn(4)])
			noise(&b)
		}
		body := b.String()
		assert.Equal(t, parseServerErrorByBacktracking(body), parseServerError(body), "%q", body)
	}
}

func TestParseServerErrorIsLinear(t *testing.T) {
	body := strings.Repeat("Code: 1 Exception: (", maxErrorBodyBytes/20)
	start := time.Now()
	got := parseServerError(body)
	assert.False(t, got.parsed)
	assert.Less(t, time.Since(start), 5*time.Second)

	body = strings.Repeat("Code: 1 Exception: ", maxErrorBodyBytes/19) + "(SOME_ERROR)"
	got = parseServerError(body)
	assert.Equal(t, "1", got.code)
	assert.Equal(t, "SOME_ERROR", got.errType)
}

// parseServerErrorByBacktracking is the regular expression run step by step, as a reference for parseServerError.
func parseServerErrorByBacktracking(body string) *serverError {
	lastUpperRun := -1
	for r := len(body) - 3; r >= 0; r-- {
		if isUpper(body[r]) && isUpper(body[r+1]) && isUpper(body[r+2]) {
			lastUpperRun = r
			break
		}
	}

	typeAt := func(p int) (string, bool) {
		if lastUpperRun < p+1 {
			return "", false
		}
		q := p
		for q < len(body) && isTypeChar(body[q]) {
			q++
		}
		if q == p || q >= len(body) || body[q] != ')' {
			return "", false
		}
		return body[p:q], true
	}

	const exception = "Exception: "
	for i := 0; i < len(body); i++ {
		var after int
		switch {
		case strings.HasPrefix(body[i:], "Code: "):
			after = i + len("Code: ")
		case strings.HasPrefix(body[i:], "Error: "):
			after = i + len("Error: ")
		default:
			continue
		}
		digitsEnd := after
		for digitsEnd < len(body) && isDigit(body[digitsEnd]) {
			digitsEnd++
		}
		if digitsEnd == after {
			continue
		}
		code := body[after:digitsEnd]

		// Both quantifiers are greedy, so the last "Exception: " and then the last "(TYPE)" that fit win
		for searchEnd := len(body); searchEnd > digitsEnd; {
			e := strings.LastIndex(body[digitsEnd:searchEnd], exception)
			if e == -1 {
				break
			}
			e += digitsEnd
			messageStart := e + len(exception)
			for k := len(body) - 1; k >= messageStart+1; k-- {
				if body[k] != '(' {
					continue
				}
				if errType, ok := typeAt(k + 1); ok {
					return &serverError{message: body[messageStart:k], code: code, errType: errType, parsed: true}
				}
			}
			searchEnd = e + len(exception) - 1
		}
	}
	return &serverError{message: body}
}

func TestFormatParam(t *testing.T) {
	assert.Equal(t, `a\tb\nc\rd\'e\\f`, formatParam("a\tb\nc\rd'e\\f"))
}

func TestFormatQueryParamMatchesTheJSClient(t *testing.T) {
	assert.Equal(t, `it\'s`, formatQueryParam("it's"))
	assert.Equal(t, "10000", formatQueryParam(10000))
	assert.Equal(t, `['it\'s','a\tb','c\\d']`, formatQueryParam([]string{"it's", "a\tb", `c\d`}))
	assert.Equal(t, "[]", formatQueryParam([]string{}))
}

func TestSearchParamsOrder(t *testing.T) {
	c := newClient(nil, "analytics", "sess-1")
	got := c.searchParams("qid", []queryParam{{"schema", "it's"}}, []param{{"default_format", "JSONCompact"}})
	assert.Equal(t, "query_id=qid&param_schema=it%5C%27s&default_format=JSONCompact&database=analytics&session_id=sess-1", got)

	// The client leaves the database out when it is the default
	assert.Equal(t, "query_id=q", newClient(nil, "", "").searchParams("q", nil, nil))
	assert.Equal(t, "query_id=q", newClient(nil, "default", "").searchParams("q", nil, nil))
}
