package agentvault

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/jackc/pgx/v5/pgproto3"
)

// A Postgres server for the query tool: it logs in one account by password and answers the extended protocol from
// a fixed table, recording what the client asked for.
type fakeQueryServer struct {
	t        *testing.T
	addr     string
	user     string
	password string

	mu sync.Mutex
	// What the server answers with.
	columns []string
	rows    [][]string
	errCode string
	errMsg  string
	// The CommandComplete tag's verb, "SELECT" when empty, or with tag the whole tag.
	verb     string
	tag      string
	copyIn   bool
	copyOut  bool
	silent   bool
	delay    time.Duration
	executed chan struct{}
	// What the client did.
	accepts      int
	sentRows     int
	syncs        int
	closedPortal bool
	copyFailed   bool
	statements   []string
	held         []net.Conn
	cancels      []pgproto3.CancelRequest
}

// The BackendKeyData the fake server gives every connection.
const fakeQueryPID = 4242

var fakeQuerySecret = []byte{0xde, 0xad, 0xbe, 0xef}

func startFakeQueryServer(t *testing.T) *fakeQueryServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeQueryServer{t: t, addr: ln.Addr().String(), user: "agent", password: "secret", columns: []string{"id", "name"},
		rows: [][]string{{"1", "ada"}, {"2", "grace"}}, executed: make(chan struct{}, 16)}
	t.Cleanup(func() {
		_ = ln.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, c := range f.held {
			_ = c.Close()
		}
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.accepts++
			silent := f.silent
			f.held = append(f.held, conn)
			f.mu.Unlock()
			if silent {
				continue
			}
			go f.serve(conn)
		}
	}()
	return f
}

func (f *fakeQueryServer) set(change func(f *fakeQueryServer)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

type fakeQueryStats struct {
	accepts      int
	sentRows     int
	syncs        int
	closedPortal bool
	copyFailed   bool
	statements   []string
	cancels      []pgproto3.CancelRequest
}

func (f *fakeQueryServer) snapshot() fakeQueryStats {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fakeQueryStats{accepts: f.accepts, sentRows: f.sentRows, syncs: f.syncs, closedPortal: f.closedPortal, copyFailed: f.copyFailed,
		statements: append([]string(nil), f.statements...), cancels: append([]pgproto3.CancelRequest(nil), f.cancels...)}
}

func (f *fakeQueryServer) serve(conn net.Conn) {
	defer conn.Close()
	backend := pgproto3.NewBackend(conn, conn)
	for {
		startup, err := backend.ReceiveStartupMessage()
		if err != nil {
			return
		}
		if _, isSSL := startup.(*pgproto3.SSLRequest); isSSL {
			_, _ = conn.Write([]byte("N"))
			continue
		}
		if cancel, ok := startup.(*pgproto3.CancelRequest); ok {
			f.mu.Lock()
			f.cancels = append(f.cancels, pgproto3.CancelRequest{ProcessID: cancel.ProcessID, SecretKey: append([]byte(nil), cancel.SecretKey...)})
			f.mu.Unlock()
			return
		}
		if msg, ok := startup.(*pgproto3.StartupMessage); !ok || msg.Parameters["user"] != f.user {
			return
		}
		break
	}
	backend.Send(&pgproto3.AuthenticationCleartextPassword{})
	_ = backend.Flush()
	backend.SetAuthType(pgproto3.AuthTypeCleartextPassword)
	msg, err := backend.Receive()
	if err != nil {
		return
	}
	if pw, ok := msg.(*pgproto3.PasswordMessage); !ok || pw.Password != f.password {
		backend.Send(&pgproto3.ErrorResponse{Severity: "FATAL", Code: "28P01", Message: "password authentication failed"})
		_ = backend.Flush()
		return
	}
	backend.Send(&pgproto3.AuthenticationOk{})
	backend.Send(&pgproto3.BackendKeyData{ProcessID: fakeQueryPID, SecretKey: fakeQuerySecret})
	backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	_ = backend.Flush()

	failed, next := false, 0
	for {
		msg, err := backend.Receive()
		if err != nil {
			return
		}
		f.mu.Lock()
		columns, rows, errCode, errMsg, copyIn, copyOut, delay := f.columns, f.rows, f.errCode, f.errMsg, f.copyIn, f.copyOut, f.delay
		verb, tag := f.verb, f.tag
		if verb == "" {
			verb = "SELECT"
		}
		f.mu.Unlock()
		switch m := msg.(type) {
		case *pgproto3.Parse:
			f.mu.Lock()
			f.statements = append(f.statements, m.Query)
			f.mu.Unlock()
			next = 0
			if !failed {
				backend.Send(&pgproto3.ParseComplete{})
			}
		case *pgproto3.Bind:
			if !failed {
				backend.Send(&pgproto3.BindComplete{})
			}
		case *pgproto3.Describe:
			if failed {
				break
			}
			if len(columns) == 0 {
				backend.Send(&pgproto3.NoData{})
				break
			}
			desc := &pgproto3.RowDescription{}
			for _, c := range columns {
				desc.Fields = append(desc.Fields, pgproto3.FieldDescription{Name: []byte(c), DataTypeOID: 25, DataTypeSize: -1, TypeModifier: -1})
			}
			backend.Send(desc)
		case *pgproto3.Execute:
			if failed {
				break
			}
			select {
			case f.executed <- struct{}{}:
			default:
			}
			time.Sleep(delay)
			switch {
			case copyIn:
				backend.Send(&pgproto3.CopyInResponse{})
			case copyOut:
				backend.Send(&pgproto3.CopyOutResponse{})
				for i := 0; i < 1000; i++ {
					backend.Send(&pgproto3.CopyData{Data: []byte("row\n")})
					if backend.Flush() != nil {
						return
					}
				}
			case errCode != "":
				if errMsg == "" {
					errMsg = `relation "missing" does not exist`
				}
				backend.Send(&pgproto3.ErrorResponse{Severity: "ERROR", Code: errCode, Message: errMsg})
				failed = true
			default:
				sent := 0
				for next < len(rows) && (m.MaxRows == 0 || sent < int(m.MaxRows)) {
					values := make([][]byte, len(rows[next]))
					for i, v := range rows[next] {
						if v != "\x00" {
							values[i] = []byte(v)
						}
					}
					backend.Send(&pgproto3.DataRow{Values: values})
					next++
					sent++
				}
				f.mu.Lock()
				f.sentRows += sent
				f.mu.Unlock()
				if next < len(rows) {
					backend.Send(&pgproto3.PortalSuspended{})
				} else {
					// As Postgres does, the tag counts only the rows this Execute sent.
					if tag == "" {
						tag = fmt.Sprintf("%s %d", verb, sent)
					}
					backend.Send(&pgproto3.CommandComplete{CommandTag: []byte(tag)})
				}
			}
		case *pgproto3.CopyFail:
			f.mu.Lock()
			f.copyFailed = true
			f.mu.Unlock()
			backend.Send(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "57014", Message: "COPY from stdin failed: " + m.Message})
			failed = true
		case *pgproto3.Close:
			if !failed {
				f.mu.Lock()
				f.closedPortal = true
				f.mu.Unlock()
				backend.Send(&pgproto3.CloseComplete{})
			}
		case *pgproto3.Sync:
			failed = false
			f.mu.Lock()
			f.syncs++
			f.mu.Unlock()
			backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		case *pgproto3.Terminate:
			return
		}
		if err := backend.Flush(); err != nil {
			return
		}
	}
}

func databaseTestEndpoint(t *testing.T, extra ...*resolvedService) (*mcpTestEndpoint, *fakeQueryServer, *resolvedService, func() []sessionLogRecord) {
	t.Helper()
	return databaseTestEndpointWith(t, nil, extra...)
}

func databaseTestEndpointWith(t *testing.T, up *fakeMCPServer, extra ...*resolvedService) (*mcpTestEndpoint, *fakeQueryServer, *resolvedService, func() []sessionLogRecord) {
	t.Helper()
	db := startFakeQueryServer(t)
	svc := nativeServiceAt(serviceKindPostgres, "warehouse", db.addr)
	te := newMCPTestEndpoint(t, up, append([]*resolvedService{svc}, extra...)...)
	te.ps.usage = newUsageReporter(nil, nil)
	records := withSessionLog(te)
	t.Cleanup(func() { te.ps.mcpCache.closeNative(time.Second) })
	return te, db, svc, records
}

func callQuery(t *testing.T, te *mcpTestEndpoint, tool string, arguments any) mcpTestReply {
	t.Helper()
	params := map[string]any{"name": tool}
	if arguments != nil {
		params["arguments"] = arguments
	}
	body, header := modernCall(7, "tools/call", params)
	reply := te.post(t, te.token(), body, header)
	if reply.status != http.StatusOK {
		t.Fatalf("status %d: %s", reply.status, reply.body)
	}
	return reply
}

func toolText(t *testing.T, reply mcpTestReply) (string, bool) {
	t.Helper()
	result, _ := reply.json["result"].(map[string]any)
	content, _ := result["content"].([]any)
	if len(content) == 0 {
		t.Fatalf("no content: %s", reply.body)
	}
	first, _ := content[0].(map[string]any)
	text, _ := first["text"].(string)
	isError, _ := result["isError"].(bool)
	return text, isError
}

func structured(t *testing.T, reply mcpTestReply) map[string]any {
	t.Helper()
	result, _ := reply.json["result"].(map[string]any)
	rows, ok := result["structuredContent"].(map[string]any)
	if !ok {
		t.Fatalf("no structured content: %s", reply.body)
	}
	return rows
}

// databaseRecords waits for the session log to hold want database rows and returns every row.
func databaseRecords(t *testing.T, records func() []sessionLogRecord, want int) []sessionLogRecord {
	t.Helper()
	var all []sessionLogRecord
	deadline := time.Now().Add(3 * time.Second)
	for {
		all = append(all, records()...)
		n := 0
		for _, r := range all {
			if r.Native != nil {
				n++
			}
		}
		if n >= want || time.Now().After(deadline) {
			return all
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func assertDatabaseRow(t *testing.T, r sessionLogRecord) {
	t.Helper()
	if r.ServiceType == nil || *r.ServiceType != serviceKindPostgres || r.Native == nil || r.MCP != nil || r.Method != "POSTGRES" ||
		r.Via != viaMCPEndpoint || r.Client == nil || r.Client.Key == nil || *r.Client.Key != "claude" {
		t.Fatalf("not a database row from the MCP gateway: %+v", r)
	}
}

func TestMCPEndpointServicesKeepsOnlyDatabasesItHasAToolFor(t *testing.T) {
	pg := nativeServiceAt(serviceKindPostgres, "pg", "127.0.0.1:5432")
	crdb := nativeServiceAt(serviceKindCockroachDB, "crdb", "127.0.0.1:26257")
	mysql := nativeServiceAt(serviceKindMySQL, "mysql", "127.0.0.1:3306")
	ssh := nativeServiceAt(serviceKindSSH, "box", "127.0.0.1:22")
	broken := nativeServiceAt(serviceKindPostgres, "broken", "127.0.0.1:5432")
	broken.native = nil
	usable, notes := endpointServices([]*resolvedService{pg, crdb, mysql, ssh, broken})
	if len(usable) != 2 || usable[0] != crdb || usable[1] != pg {
		t.Fatalf("usable = %+v", usable)
	}
	if len(notes) != 1 || !strings.HasPrefix(notes[0], "broken ") {
		t.Fatalf("notes = %q", notes)
	}
}

func TestMCPDatabaseToolIsListedWithoutConnecting(t *testing.T) {
	up := newFakeMCPServer(t, true)
	pending := nativeServiceAt(serviceKindCockroachDB, "ledger", "127.0.0.1:1")
	pending.personalValuesMissing = true
	te, db, _, _ := databaseTestEndpointWith(t, up, mcpEndpointService(up), pending)

	body, header := modernCall(1, "tools/list", nil)
	reply := te.post(t, te.token(), body, header)
	result, _ := reply.json["result"].(map[string]any)
	tools, _ := result["tools"].([]any)
	var names []string
	var query map[string]any
	for _, raw := range tools {
		tool := raw.(map[string]any)
		names = append(names, tool["name"].(string))
		if tool["name"] == "warehouse__query" {
			query = tool
		}
	}
	if got := strings.Join(names, ","); got != "ledger__connect,linear__create_issue,linear__search,warehouse__query" {
		t.Fatalf("tools = %s (%s)", got, reply.body)
	}
	schema, _ := query["inputSchema"].(map[string]any)
	props, _ := schema["properties"].(map[string]any)
	sql, _ := props["sql"].(map[string]any)
	if sql["type"] != "string" || sql["maxLength"] != float64(mcpDBMaxSQLBytes) || query["title"] != "Query warehouse" {
		t.Fatalf("query tool = %+v", query)
	}
	if got := fmt.Sprint(query["annotations"]); got != "map[destructiveHint:true idempotentHint:false openWorldHint:false readOnlyHint:false]" {
		t.Fatalf("annotations = %s", got)
	}
	if got := db.snapshot().accepts; got != 0 {
		t.Fatalf("listing opened %d database connections", got)
	}
}

func TestMCPDatabaseQueryReturnsRowsAndBillsOnce(t *testing.T) {
	te, db, _, records := databaseTestEndpoint(t)
	reply := callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT id, name FROM people"})
	text, isError := toolText(t, reply)
	if isError {
		t.Fatalf("query failed: %s", text)
	}
	rows := structured(t, reply)
	if fmt.Sprint(rows["columns"]) != "[id name]" || fmt.Sprint(rows["rows"]) != "[[1 ada] [2 grace]]" || rows["rowCount"] != float64(2) ||
		rows["truncated"] != false || rows["command"] != "SELECT" {
		t.Fatalf("rows = %+v", rows)
	}
	boundary := regexp.MustCompile(`(?s)^` + regexp.QuoteMeta(mcpDBUntrustedNote) + `\n<(untrusted-data-[0-9a-f-]{36})>\n(\{.*\})\n</(untrusted-data-[0-9a-f-]{36})>$`)
	m := boundary.FindStringSubmatch(text)
	if m == nil || m[1] != m[3] || !strings.Contains(m[2], `"rows":[["1","ada"],["2","grace"]]`) {
		t.Fatalf("text = %q", text)
	}
	if got := te.ps.usage.brokered.Load(); got != 1 {
		t.Fatalf("one query billed %d times", got)
	}
	if s := db.snapshot(); s.syncs != 1 || len(s.statements) != 1 || s.statements[0] != "SELECT id, name FROM people" {
		t.Fatalf("server saw %+v", s)
	}

	all := databaseRecords(t, records, 1)
	var statement *sessionLogRecord
	for i := range all {
		if all[i].Native != nil && all[i].Native.Statement != "" {
			statement = &all[i]
		}
	}
	if statement == nil || statement.Native.Statement != "SELECT id, name FROM people" || statement.Native.Result != "SELECT 2" || statement.Decision != decisionBrokered {
		t.Fatalf("records = %+v", all)
	}
	assertDatabaseRow(t, *statement)

	callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT 1"})
	if got := te.ps.usage.brokered.Load(); got != 2 {
		t.Fatalf("two queries billed %d times", got)
	}
}

func TestMCPDatabaseRowCapClosesThePortalAndCommits(t *testing.T) {
	te, db, _, _ := databaseTestEndpoint(t)
	many := make([][]string, 1500)
	for i := range many {
		many[i] = []string{fmt.Sprint(i), "x"}
	}
	db.set(func(f *fakeQueryServer) { f.rows = many })
	reply := callQuery(t, te, "warehouse__query", map[string]any{"sql": "UPDATE t SET x = 1 RETURNING *"})
	text, isError := toolText(t, reply)
	rows := structured(t, reply)
	// The portal is closed before its CommandComplete, so there is no count or verb, as on the managed MCP gateway.
	if isError || len(rows["rows"].([]any)) != mcpDBMaxRows || rows["rowCount"] != nil || rows["command"] != "" || rows["truncated"] != true ||
		!strings.Contains(text, mcpDBTruncatedText) {
		t.Fatalf("reply = %s", reply.body)
	}
	if s := db.snapshot(); !s.closedPortal || s.syncs != 1 || s.sentRows > mcpDBMaxRows+mcpDBMaxBatch {
		t.Fatalf("the portal must be closed and synced, not read to the end: %+v", s)
	}

	exact := many[:mcpDBMaxRows]
	db.set(func(f *fakeQueryServer) { f.rows = exact })
	rows = structured(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT 1"}))
	if rows["rowCount"] != float64(mcpDBMaxRows) || rows["truncated"] != false || rows["command"] != "SELECT" {
		t.Fatalf("exactly %d rows isn't cut: %+v", mcpDBMaxRows, rows["truncated"])
	}
}

func TestMCPDatabaseReplyAndCellCaps(t *testing.T) {
	te, db, _, _ := databaseTestEndpoint(t)
	wide := make([][]string, 300)
	for i := range wide {
		wide[i] = []string{fmt.Sprint(i), strings.Repeat("w", 1000)}
	}
	db.set(func(f *fakeQueryServer) { f.rows = wide })
	reply := callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT * FROM wide"})
	rows := structured(t, reply)
	n := len(rows["rows"].([]any))
	if rows["truncated"] != true || n == 0 || n >= 300 || len(reply.body) > mcpDBMaxReplyBytes {
		t.Fatalf("%d rows, truncated %v, reply %d bytes", n, rows["truncated"], len(reply.body))
	}

	// Quotes and angle brackets grow once the text block's JSON is written as a string, and still fit.
	escaped := make([][]string, 300)
	for i := range escaped {
		escaped[i] = []string{fmt.Sprint(i), strings.Repeat(`"<\`, 300)}
	}
	db.set(func(f *fakeQueryServer) { f.rows = escaped })
	reply = callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT * FROM escaped"})
	if rows = structured(t, reply); rows["truncated"] != true || len(reply.body) > mcpDBMaxReplyBytes {
		t.Fatalf("truncated %v, reply %d bytes", rows["truncated"], len(reply.body))
	}

	// Column names count even with no rows, and those past the reply's cap are left out.
	wideNames := make([]string, 40)
	for i := range wideNames {
		wideNames[i] = fmt.Sprintf("%04d", i) + strings.Repeat("n", mcpDBMaxCellBytes)
	}
	db.set(func(f *fakeQueryServer) { f.columns, f.rows = wideNames, nil })
	reply = callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT * FROM empty"})
	rows = structured(t, reply)
	if columns := len(rows["columns"].([]any)); rows["truncated"] != true || columns == 0 || columns >= 40 || len(reply.body) > mcpDBMaxReplyBytes {
		t.Fatalf("%d columns, truncated %v, reply %d bytes", columns, rows["truncated"], len(reply.body))
	}

	long := strings.Repeat("c", mcpDBMaxCellBytes+10)
	db.set(func(f *fakeQueryServer) {
		f.columns = []string{"id", long}
		f.rows = [][]string{{"1", strings.Repeat("é", 5000)}, {"2", "\x00"}}
	})
	rows = structured(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT big"}))
	got := rows["rows"].([]any)
	cell := got[0].([]any)[1].(string)
	value := strings.TrimSuffix(cell, mcpDBCellTruncatedMarker)
	if rows["truncated"] != true || value == cell || len(value) > mcpDBMaxCellBytes || len(value) < mcpDBMaxCellBytes-1 || !utf8.ValidString(value) ||
		got[1].([]any)[1] != nil {
		t.Fatalf("cell of %d bytes, truncated %v, null %v", len(cell), rows["truncated"], got[1])
	}
	if column := rows["columns"].([]any)[1]; column != long[:mcpDBMaxCellBytes]+mcpDBCellTruncatedMarker {
		t.Fatalf("column name = %.40q...", column)
	}
}

func TestMCPDatabaseRowCountCoversEveryBatch(t *testing.T) {
	te, db, _, _ := databaseTestEndpoint(t)
	forty := make([][]string, 40)
	for i := range forty {
		forty[i] = []string{fmt.Sprint(i), "x"}
	}
	db.set(func(f *fakeQueryServer) { f.rows = forty })
	rows := structured(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT * FROM forty"}))
	if rows["rowCount"] != float64(40) || rows["command"] != "SELECT" || len(rows["rows"].([]any)) != 40 {
		t.Fatalf("select over several batches: %+v", rows)
	}

	db.set(func(f *fakeQueryServer) { f.verb = "UPDATE" })
	rows = structured(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "UPDATE t SET x = 1 RETURNING *"}))
	if rows["rowCount"] != float64(40) || rows["command"] != "UPDATE" {
		t.Fatalf("update returning over several batches: %+v", rows)
	}

	// Rows the reply cap drops still count, since the database sent them: 70 rows arrive in batches of 10, 20 and 40,
	// the cap falls inside the last, and its CommandComplete still arrives.
	wide := make([][]string, 70)
	for i := range wide {
		wide[i] = []string{fmt.Sprint(i), strings.Repeat("w", 1000)}
	}
	db.set(func(f *fakeQueryServer) { f.rows = wide })
	rows = structured(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "UPDATE wide SET x = 1 RETURNING *"}))
	if kept := len(rows["rows"].([]any)); rows["truncated"] != true || kept >= 70 || rows["rowCount"] != float64(70) {
		t.Fatalf("cut update returning: %d rows kept, rowCount %v", kept, rows["rowCount"])
	}

	db.set(func(f *fakeQueryServer) { f.columns, f.rows, f.tag = nil, nil, "UPDATE 7" })
	rows = structured(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "UPDATE t SET x = 1"}))
	if rows["rowCount"] != float64(7) || rows["command"] != "UPDATE" {
		t.Fatalf("update without rows: %+v", rows)
	}
	db.set(func(f *fakeQueryServer) { f.tag = "CREATE TABLE" })
	rows = structured(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "CREATE TABLE t (x int)"}))
	if rows["rowCount"] != nil || rows["command"] != "CREATE" {
		t.Fatalf("create table: %+v", rows)
	}
}

func TestMCPDatabaseCommandTagMatchesTheManagedGateway(t *testing.T) {
	for _, tc := range []struct {
		tag, command string
		rowCount     any
	}{
		{"SELECT 2", "SELECT", int64(2)},
		{"INSERT 0 5", "INSERT", int64(5)},
		{"UPDATE 3", "UPDATE", int64(3)},
		{"CREATE TABLE", "CREATE", nil},
		{"", "", nil},
		{strings.Repeat("A", 100) + " 1", strings.Repeat("A", mcpDBMaxCommandBytes), int64(1)},
	} {
		command, rowCount := parseCommandTag(tc.tag)
		var got any
		if rowCount != nil {
			got = *rowCount
		}
		if command != tc.command || got != tc.rowCount {
			t.Errorf("%q: command %q rowCount %v", tc.tag, command, got)
		}
	}
}

func TestMCPDatabaseRefusesCopy(t *testing.T) {
	te, db, _, _ := databaseTestEndpoint(t)
	db.set(func(f *fakeQueryServer) { f.copyIn = true })
	text, isError := toolText(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "COPY t FROM STDIN"}))
	if !isError || text != mcpDBCopyText || !db.snapshot().copyFailed {
		t.Fatalf("copy in: %q %v %+v", text, isError, db.snapshot())
	}
	db.set(func(f *fakeQueryServer) { f.copyIn, f.copyOut = false, true })
	text, isError = toolText(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "COPY t TO STDOUT"}))
	if !isError || text != mcpDBCopyText {
		t.Fatalf("copy out: %q %v", text, isError)
	}
}

func TestMCPDatabaseSQLErrorCarriesItsCode(t *testing.T) {
	te, db, _, _ := databaseTestEndpoint(t)
	db.set(func(f *fakeQueryServer) { f.errCode = "42P01" })
	text, isError := toolText(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT * FROM missing"}))
	if !isError || text != `The database returned an error: relation "missing" does not exist (SQLSTATE 42P01)` {
		t.Fatalf("error = %q %v", text, isError)
	}

	db.set(func(f *fakeQueryServer) {
		f.errMsg = "line one\nline\x07 two\u200b " + strings.Repeat("x", 2*mcpDBMaxErrorBytes)
	})
	text, _ = toolText(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT * FROM missing"}))
	message := strings.TrimSuffix(strings.TrimPrefix(text, "The database returned an error: "), " (SQLSTATE 42P01)")
	if !strings.HasPrefix(message, "line one line two x") || len(message) > mcpDBMaxErrorBytes {
		t.Fatalf("error = %q", text)
	}
}

func TestMCPDatabaseBadLocalPostgresSettingsFailAtOnce(t *testing.T) {
	old := mcpDBCallTimeout
	mcpDBCallTimeout = 5 * time.Second
	t.Cleanup(func() { mcpDBCallTimeout = old })
	t.Setenv("PGSERVICE", "nope")
	t.Setenv("PGSERVICEFILE", "/nonexistent/pg_service.conf")
	te, db, _, records := databaseTestEndpoint(t)

	start := time.Now()
	text, isError := toolText(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT 1"}))
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("the call took %s", elapsed)
	}
	want := "The MCP gateway can't prepare its database connections: failed to read service (failed to read service file: /nonexistent/pg_service.conf). Check the PG environment variables (such as PGSERVICE) on the machine running it."
	if !isError || text != want {
		t.Fatalf("reply = %q", text)
	}
	if db.snapshot().accepts != 0 || te.ps.nativeTunnels.Load() != 0 || te.ps.usage.brokered.Load() != 0 {
		t.Fatal("a query that can't be prepared connected, kept a tunnel slot or was billed")
	}
	all := databaseRecords(t, records, 1)
	if len(all) != 1 || all[0].Decision != decisionError || all[0].Native.Note != want {
		t.Fatalf("records = %+v", all)
	}

	t.Setenv("PGSERVICE", "")
	te, _, _, _ = databaseTestEndpoint(t)
	if text, isError := toolText(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT 1"})); isError {
		t.Fatalf("with the setting fixed: %q", text)
	}
}

func TestMCPDatabaseHookDenyRefusesBeforeConnecting(t *testing.T) {
	hook := newFakeHook(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"decision":"deny","message":"No queries on Fridays."}`))
	})
	te, db, svc, records := databaseTestEndpoint(t)
	svc.hook = toServiceHook(&api.AgentVaultServiceHook{ID: "h1", URL: hook.server.URL, Secret: testHookSecret})
	text, isError := toolText(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT 1"}))
	if !isError || text != "No queries on Fridays." {
		t.Fatalf("hook refusal = %q", text)
	}
	if got := db.snapshot().accepts; got != 0 {
		t.Fatalf("a denied query opened %d connections", got)
	}
	hook.mu.Lock()
	hits := append([]hookHit(nil), hook.hits...)
	hook.mu.Unlock()
	if len(hits) != 1 || hits[0].payload(t).Connection == nil || hits[0].payload(t).Session.Source != sessionSourceApp {
		t.Fatalf("hook hits = %d", len(hits))
	}
	all := databaseRecords(t, records, 1)
	if len(all) != 1 || all[0].Hook == nil || all[0].Decision != decisionBlocked {
		t.Fatalf("records = %+v", all)
	}
	assertDatabaseRow(t, all[0])
	if te.ps.nativeTunnels.Load() != 0 || te.ps.usage.brokered.Load() != 0 {
		t.Fatalf("a denied query kept a tunnel slot or was billed")
	}
}

func TestMCPDatabaseRefusalsAreDatabaseRows(t *testing.T) {
	pending := nativeServiceAt(serviceKindPostgres, "ledger", "127.0.0.1:1")
	pending.personalValuesMissing = true
	te, _, _, records := databaseTestEndpoint(t, pending)
	for _, tc := range []struct {
		tool string
		args any
		want string
	}{
		{"warehouse__drop", map[string]any{}, "Unknown tool: warehouse__drop"},
		{"warehouse__query", map[string]any{}, mcpDBSQLMissingText},
		{"warehouse__query", map[string]any{"sql": 5}, mcpDBSQLMissingText},
		{"warehouse__query", map[string]any{"sql": strings.Repeat("x", mcpDBMaxSQLBytes+1)}, mcpDBSQLTooLargeText},
		{"warehouse__query", []any{"not an object"}, mcpArgumentsNotObjectText},
		{"warehouse__connect", nil, connectedNowText(&resolvedService{name: "warehouse"})},
		{"ledger__connect", nil, connectText(pending)},
		{"ledger__query", map[string]any{"sql": "SELECT 1"}, connectText(pending)},
	} {
		reply := callQuery(t, te, tc.tool, tc.args)
		want, _ := json.Marshal(tc.want)
		if !strings.Contains(reply.body, strings.Trim(string(want), `"`)) {
			t.Fatalf("%s %v: %s", tc.tool, tc.args, reply.body)
		}
	}
	all := databaseRecords(t, records, 8)
	if len(all) != 8 {
		t.Fatalf("%d rows for 8 refusals: %+v", len(all), all)
	}
	for _, r := range all {
		assertDatabaseRow(t, r)
		if r.Decision != decisionBlocked || r.Native.Note == "" {
			t.Fatalf("refusal row = %+v", r)
		}
	}
}

func TestMCPDatabaseDeadlineFreesTheCallWhileTheHandlerIsStuck(t *testing.T) {
	old := mcpDBCallTimeout
	mcpDBCallTimeout = 300 * time.Millisecond
	t.Cleanup(func() { mcpDBCallTimeout = old })
	te, db, _, _ := databaseTestEndpoint(t)
	db.set(func(f *fakeQueryServer) { f.silent = true })

	start := time.Now()
	text, isError := toolText(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT 1"}))
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("the call took %s past its deadline", elapsed)
	}
	if !isError || text != mcpDBTimedOutText(&resolvedService{name: "warehouse"}) {
		t.Fatalf("timeout = %q", text)
	}
	te.ps.mcp.calls.mu.Lock()
	held := te.ps.mcp.calls.used[mcpTestSession]
	te.ps.mcp.calls.mu.Unlock()
	if held != 0 {
		t.Fatalf("the sign-in still holds %d call slots", held)
	}
	// The handler is still waiting on the silent server, and keeps its tunnel slot so stuck handlers stay bounded.
	if got := te.ps.nativeTunnels.Load(); got != 1 {
		t.Fatalf("tunnel slots held = %d", got)
	}

	te.ps.nativeTunnels.Store(int64(maxNativeTunnels))
	text, _ = toolText(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT 1"}))
	if text != mcpDBBusyText {
		t.Fatalf("full = %q", text)
	}
	te.ps.nativeTunnels.Store(1)

	db.mu.Lock()
	for _, c := range db.held {
		_ = c.Close()
	}
	db.mu.Unlock()
	waitForMCP(t, "the stuck handler to give back its slot", func() bool { return te.ps.nativeTunnels.Load() == 0 })
}

func TestMCPDatabaseDeadlineCancelsTheStatementOnTheServer(t *testing.T) {
	old := mcpDBCallTimeout
	mcpDBCallTimeout = 500 * time.Millisecond
	t.Cleanup(func() { mcpDBCallTimeout = old })
	te, db, _, _ := databaseTestEndpoint(t)

	text, isError := toolText(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT 1"}))
	if isError {
		t.Fatalf("query failed: %s", text)
	}
	time.Sleep(100 * time.Millisecond)
	if got := db.snapshot().cancels; len(got) != 0 {
		t.Fatalf("a query that finished sent cancels %+v", got)
	}

	db.set(func(f *fakeQueryServer) { f.delay = 3 * time.Second })
	start := time.Now()
	text, isError = toolText(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT pg_sleep(60)"}))
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("the call took %s past its deadline", elapsed)
	}
	if !isError || text != mcpDBTimedOutText(&resolvedService{name: "warehouse"}) {
		t.Fatalf("timeout = %q", text)
	}
	waitForMCP(t, "the server to get a CancelRequest", func() bool { return len(db.snapshot().cancels) > 0 })
	s := db.snapshot()
	if len(s.cancels) != 1 || s.cancels[0].ProcessID != fakeQueryPID || string(s.cancels[0].SecretKey) != string(fakeQuerySecret) {
		t.Fatalf("cancels = %+v", s.cancels)
	}
	// One connection per query, and the cancel's own.
	if s.accepts != 3 {
		t.Fatalf("accepts = %d", s.accepts)
	}
}

func TestMCPDatabaseNoCancelBeforeTheStatementIsSent(t *testing.T) {
	old := mcpDBCallTimeout
	mcpDBCallTimeout = 300 * time.Millisecond
	t.Cleanup(func() { mcpDBCallTimeout = old })
	te, db, _, _ := databaseTestEndpoint(t)
	db.set(func(f *fakeQueryServer) { f.silent = true })

	text, isError := toolText(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT 1"}))
	if !isError || text != mcpDBTimedOutText(&resolvedService{name: "warehouse"}) {
		t.Fatalf("timeout = %q", text)
	}
	time.Sleep(200 * time.Millisecond)
	if got := db.snapshot().accepts; got != 1 {
		t.Fatalf("accepts = %d, a cancel went out for a statement never sent", got)
	}
}

func TestMCPDatabaseConnectFailureIsRecorded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	_ = ln.Close()
	te, _, svc, records := databaseTestEndpoint(t)
	svc.native = nativeServiceAt(serviceKindPostgres, "warehouse", closed).native
	te.resolver.set([]*resolvedService{svc}, nil)

	text, isError := toolText(t, callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT 1"}))
	if !isError || text != mcpDBConnectFailedText(svc) {
		t.Fatalf("connect failure = %q", text)
	}
	all := databaseRecords(t, records, 1)
	if len(all) != 1 || all[0].Decision != decisionError || !strings.Contains(all[0].Native.Note, "couldn't connect") {
		t.Fatalf("records = %+v", all)
	}
	assertDatabaseRow(t, all[0])
	if te.ps.usage.brokered.Load() != 0 {
		t.Fatal("a query that never logged in was billed")
	}
}

func TestMCPDatabaseShutdownWaitsForInFlightQueries(t *testing.T) {
	te, db, _, records := databaseTestEndpoint(t)
	db.set(func(f *fakeQueryServer) { f.delay = 5 * time.Second })
	done := make(chan mcpTestReply, 1)
	go func() { done <- callQuery(t, te, "warehouse__query", map[string]any{"sql": "SELECT slow"}) }()
	select {
	case <-db.executed:
	case <-time.After(3 * time.Second):
		t.Fatal("the query never reached the server")
	}

	te.ps.mcpCache.closeNative(nativeShutdownWait)
	var statement *sessionLogRecord
	for _, r := range records() {
		if r.Native != nil && r.Native.Statement == "SELECT slow" {
			statement = &r
		}
	}
	if statement == nil {
		t.Fatal("the in-flight query's row wasn't recorded before closeNative returned")
	}
	assertDatabaseRow(t, *statement)
	reply := <-done
	if text, isError := toolText(t, reply); !isError || text != mcpDBOutcomeUnknownText(&resolvedService{name: "warehouse"}) {
		t.Fatalf("reply = %q", text)
	}
}

func TestMCPDatabaseToolDescriptionAddsTheAdminDescription(t *testing.T) {
	base := "Runs one SQL statement on the shop database and returns its result, up to 1,000 rows. The statement can read or change data."
	if got := databaseToolDescription(&resolvedService{name: "shop"}); got != base {
		t.Fatalf("without a description: got %q", got)
	}
	if got := databaseToolDescription(&resolvedService{name: "shop", description: "  Orders and payments.  "}); got != base+"\n\nOrders and payments." {
		t.Fatalf("with a description: got %q", got)
	}
	long := strings.Repeat("é", mcpDBMaxDescriptionBytes)
	got := databaseToolDescription(&resolvedService{name: "shop", description: long})
	if admin := strings.TrimPrefix(got, base+"\n\n"); len(admin) > mcpDBMaxDescriptionBytes || !utf8.ValidString(admin) {
		t.Fatalf("a long description should be cut to %d bytes on a rune boundary, got %d bytes", mcpDBMaxDescriptionBytes, len(admin))
	}
}
