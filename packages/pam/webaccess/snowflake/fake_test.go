package snowflake

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/google/uuid"
)

const fakeToken = "fake-session-token"

type fakeRequest struct {
	conn      int
	path      string
	requestID string
	auth      string
	sqlText   string
	bindings  json.RawMessage
	abortID   string
}

type fakeResult struct {
	rowtype []map[string]any
	rowset  [][]any
	fail    *fakeFailure
}

type fakeFailure struct {
	code, message, sqlState string
}

// fakeProxy answers the REST API the gateway's Snowflake proxy answers, one server per dialed connection, as the
// gateway serves each dial with a proxy of its own.
type fakeProxy struct {
	t       *testing.T
	results func(sql string) fakeResult

	mu       sync.Mutex
	dials    int
	requests []fakeRequest
	conns    []net.Conn
	refuse   bool
	inflight map[string]chan struct{}
}

func newFakeProxy(t *testing.T, results func(sql string) fakeResult) *fakeProxy {
	return &fakeProxy{t: t, results: results, inflight: map[string]chan struct{}{}}
}

func (f *fakeProxy) dial() func(ctx context.Context) (net.Conn, error) {
	return webaccesstest.DialVia(func(ctx context.Context, conn net.Conn) error {
		f.mu.Lock()
		f.dials++
		id := f.dials
		refuse := f.refuse
		f.conns = append(f.conns, conn)
		f.mu.Unlock()
		if refuse {
			return conn.Close()
		}
		server := &http.Server{Handler: f.handler(id)}
		listener := &oneConnListener{conn: conn, done: make(chan struct{})}
		go func() {
			<-ctx.Done()
			server.Close()
		}()
		_ = server.Serve(listener)
		<-listener.done
		return nil
	})
}

func (f *fakeProxy) dialCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dials
}

func (f *fakeProxy) recorded() []fakeRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeRequest(nil), f.requests...)
}

func (f *fakeProxy) statements() []string {
	var out []string
	for _, r := range f.recorded() {
		if r.path == "/queries/v1/query-request" {
			out = append(out, r.sqlText)
		}
	}
	return out
}

// killConnections is the proxy ending, as it does when the session is terminated.
func (f *fakeProxy) killConnections() {
	f.mu.Lock()
	conns := append([]net.Conn(nil), f.conns...)
	f.mu.Unlock()
	for _, conn := range conns {
		conn.Close()
	}
}

func (f *fakeProxy) handler(connID int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reader io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				f.t.Errorf("bad gzip body: %v", err)
				return
			}
			reader = gz
		}
		var body struct {
			SQLText   string          `json:"sqlText"`
			Bindings  json.RawMessage `json:"bindings"`
			RequestID string          `json:"requestId"`
		}
		_ = json.NewDecoder(reader).Decode(&body)

		req := fakeRequest{
			conn:      connID,
			path:      r.URL.Path,
			requestID: r.URL.Query().Get("requestId"),
			auth:      r.Header.Get("Authorization"),
			sqlText:   body.SQLText,
			bindings:  body.Bindings,
			abortID:   body.RequestID,
		}
		f.mu.Lock()
		f.requests = append(f.requests, req)
		f.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		authorized := req.auth == `Snowflake Token="`+fakeToken+`"`
		switch r.URL.Path {
		case "/session/v1/login-request":
			writeFake(w, true, map[string]any{
				"token":      fakeToken,
				"parameters": []map[string]any{{"name": "TIMEZONE", "value": "UTC"}},
			}, "", "")
		case "/queries/v1/abort-request":
			if !authorized {
				writeFake(w, false, map[string]any{}, "390114", "Authentication token has expired")
				return
			}
			f.mu.Lock()
			if ch, ok := f.inflight[body.RequestID]; ok {
				close(ch)
				delete(f.inflight, body.RequestID)
			}
			f.mu.Unlock()
			writeFake(w, true, map[string]any{}, "", "")
		case "/queries/v1/query-request":
			if !authorized {
				writeFake(w, false, map[string]any{}, "390114", "Authentication token has expired")
				return
			}
			if strings.HasPrefix(body.SQLText, "CALL SYSTEM$WAIT") {
				aborted := make(chan struct{})
				f.mu.Lock()
				f.inflight[req.requestID] = aborted
				f.mu.Unlock()
				select {
				case <-aborted:
					writeFake(w, false, map[string]any{"sqlState": "57014"}, "000604", "SQL execution canceled")
				case <-r.Context().Done():
				case <-time.After(20 * time.Second):
					writeFake(w, true, rowsData(fakeResult{}), "", "")
				}
				return
			}
			result := f.results(body.SQLText)
			if result.fail != nil {
				data := map[string]any{}
				if result.fail.sqlState != "" {
					data["sqlState"] = result.fail.sqlState
				}
				writeFake(w, false, data, result.fail.code, result.fail.message)
				return
			}
			writeFake(w, true, rowsData(result), "", "")
		default:
			writeFake(w, false, map[string]any{}, "000002", fmt.Sprintf("This session does not support %s.", r.URL.Path))
		}
	})
}

// fakeRowsData lists rowtype before rowset, as the gateway's queryData does
type fakeRowsData struct {
	RowType           []map[string]any `json:"rowtype"`
	RowSet            [][]any          `json:"rowset"`
	Total             int              `json:"total"`
	Returned          int              `json:"returned"`
	QueryID           string           `json:"queryId"`
	QueryResultFormat string           `json:"queryResultFormat"`
	Parameters        []any            `json:"parameters"`
}

func rowsData(result fakeResult) fakeRowsData {
	rowtype := result.rowtype
	if rowtype == nil {
		rowtype = []map[string]any{}
	}
	rowset := result.rowset
	if rowset == nil {
		rowset = [][]any{}
	}
	return fakeRowsData{
		RowType: rowtype, RowSet: rowset, Total: len(rowset), Returned: len(rowset),
		QueryID: uuid.NewString(), QueryResultFormat: "json", Parameters: []any{},
	}
}

func writeFake(w http.ResponseWriter, success bool, data any, code, message string) {
	body := map[string]any{"success": success, "data": data, "code": nil, "message": nil}
	if code != "" {
		body["code"] = code
	}
	if message != "" {
		body["message"] = message
	}
	_ = json.NewEncoder(w).Encode(body)
}

type oneConnListener struct {
	mu     sync.Mutex
	conn   net.Conn
	done   chan struct{}
	closed bool
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	conn := l.conn
	l.conn = nil
	l.mu.Unlock()
	if conn != nil {
		return &notifyConn{Conn: conn, onClose: l.finish}, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConnListener) finish() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.closed = true
		close(l.done)
	}
}

func (l *oneConnListener) Close() error {
	l.finish()
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

type notifyConn struct {
	net.Conn
	onClose func()
}

func (c *notifyConn) Close() error {
	err := c.Conn.Close()
	c.onClose()
	return err
}

func textColumn(name string) map[string]any {
	return map[string]any{"name": name, "type": "text", "nullable": true}
}

func startFake(t *testing.T, proxy *fakeProxy) *webaccesstest.Harness {
	t.Helper()
	return startFakeCapped(t, proxy, 0)
}

// startFakeCapped starts a session for an account with the given Max Rows Returned, which the fake's results
// stand in for enforcing.
func startFakeCapped(t *testing.T, proxy *fakeProxy, maxRows int) *webaccesstest.Harness {
	t.Helper()
	return webaccesstest.Start(t, webaccesstest.Config{
		ResourceType:    session.ResourceTypeSnowflake,
		Init:            webaccess.Init{ResourceName: "warehouse-prod", AccountType: session.ResourceTypeSnowflake},
		Credentials:     &session.PAMCredentials{Username: "ANALYST", Database: "SALES", Account: "acme-test"},
		MaxRowsReturned: maxRows,
		Dial:            proxy.dial(),
		Handler:         Serve,
	})
}
