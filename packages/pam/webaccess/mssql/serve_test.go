package mssql

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const step = 5 * time.Second

func TestConnect(t *testing.T) {
	t.Run("refuses a ROUTING redirect away from the session's proxy", func(t *testing.T) {
		server := &fakeServer{loginReply: concat(routingToken("10.0.0.5", 1433), loginAckToken(), doneToken(tokenDone, 0, nil))}
		_, err := connect(context.Background(), connectOptions{dial: server.dial, username: "app", database: "db", timeout: 5 * time.Second})
		require.Error(t, err)
		assert.Contains(t, err.Error(), rerouteMessage)
		assert.Equal(t, int32(1), server.dials.Load())
	})

	t.Run("reports a proxy that drops the login as a lost connection", func(t *testing.T) {
		server := &fakeServer{closeAfterLogin7: true}
		_, err := connect(context.Background(), connectOptions{dial: server.dial, username: "app", timeout: 5 * time.Second})
		require.EqualError(t, err, "Connection lost - socket hang up")
	})

	t.Run("reports a server's login error", func(t *testing.T) {
		server := &fakeServer{loginReply: concat(messageToken(tokenError, 18456, 14, "Login failed for user 'app'."), doneToken(tokenDone, doneError, nil))}
		_, err := connect(context.Background(), connectOptions{dial: server.dial, username: "app", timeout: 5 * time.Second})
		require.EqualError(t, err, "Login failed for user 'app'.")
	})

	t.Run("runs the options tedious set after login", func(t *testing.T) {
		server := &fakeServer{}
		conn, err := connect(context.Background(), connectOptions{dial: server.dial, username: "app", timeout: 5 * time.Second})
		require.NoError(t, err)
		defer conn.Close()
		require.Len(t, server.received(), 1)
		assert.Contains(t, server.received()[0], "set textsize 33554434")
		assert.Contains(t, server.received()[0], "set xact_abort off")
	})

	t.Run("times out a proxy that never answers", func(t *testing.T) {
		_, err := connect(context.Background(), connectOptions{
			dial: webaccesstest.DialVia(func(_ context.Context, conn net.Conn) error {
				_, err := io.Copy(io.Discard, conn)
				return err
			}),
			timeout: 100 * time.Millisecond,
		})
		require.EqualError(t, err, "Failed to connect to SQL Server in 100ms")
	})
}

func startSession(t *testing.T, server *fakeServer) *webaccesstest.Harness {
	h := webaccesstest.Start(t, webaccesstest.Config{
		ResourceType: session.ResourceTypeMssql,
		Init:         webaccess.Init{ResourceName: "orders-db", AccountType: session.ResourceTypeMssql},
		Credentials:  &session.PAMCredentials{Username: "app", Database: "orders"},
		Dial:         server.dial,
		Handler:      Serve,
	})
	ready := h.Expect(webaccess.TerminalReady, step)
	require.Equal(t, "Connected to orders-db (orders) as app\n\n", ready.String("data"))
	return h
}

func openConnection(t *testing.T, h *webaccesstest.Harness) string {
	id := uuid.NewString()
	h.Send(map[string]any{"type": "open-connection", "id": id})
	opened := h.Expect("connection-opened", step)
	require.Equal(t, id, opened.String("id"))
	require.Contains(t, opened, "nativeConnectionId")
	require.Nil(t, opened["nativeConnectionId"])
	return opened.String("connectionId")
}

func query(h *webaccesstest.Harness, connectionID, sql string) string {
	id := uuid.NewString()
	h.Send(map[string]any{"type": "query", "id": id, "connectionId": connectionID, "sql": sql})
	return id
}

func TestServe(t *testing.T) {
	t.Run("runs a query and tracks the transaction from the server's notices", func(t *testing.T) {
		server := &fakeServer{respond: func(sql string, _ *fakeServerConn) []byte {
			switch {
			case strings.HasPrefix(sql, "BEGIN TRAN"):
				return concat(envChangeToken(8, []byte{1, 2, 3, 4, 5, 6, 7, 8}, nil), doneToken(tokenDone, 0, nil))
			case sql == "SELECT n":
				return concat(messageToken(tokenInfo, 0, 0, "note"), intColumns("n", "n"), intRow(1, 2), doneToken(tokenDone, 0, count(1)))
			case sql == "COMMIT":
				return concat(envChangeToken(9, nil, []byte{1, 2, 3, 4, 5, 6, 7, 8}), doneToken(tokenDone, 0, nil))
			}
			return doneToken(tokenDone, 0, nil)
		}}
		h := startSession(t, server)
		conn := openConnection(t, h)

		query(h, conn, "BEGIN TRAN")
		begun := h.Expect("query-result", step)
		assert.Equal(t, true, begun["transactionOpen"])
		assert.Equal(t, "BEGIN", begun["command"])
		assert.Nil(t, begun["rowCount"])

		id := query(h, conn, "SELECT n")
		result := h.Expect("query-result", step)
		assert.Equal(t, id, result.String("id"))
		assert.Equal(t, []any{map[string]any{"n": float64(1), "n (2)": float64(2)}}, result["rows"])
		assert.Equal(t, []any{map[string]any{"name": "n"}, map[string]any{"name": "n (2)"}}, result["fields"])
		assert.Equal(t, float64(1), result["rowCount"])
		assert.Equal(t, "SELECT", result["command"])
		assert.Equal(t, []any{"note"}, result["messages"])
		assert.Equal(t, true, result["transactionOpen"])

		query(h, conn, "COMMIT")
		committed := h.Expect("query-result", step)
		assert.Equal(t, false, committed["transactionOpen"])

		h.Send(map[string]any{"type": "control", "data": "quit"})
		end := h.Expect(webaccess.TerminalSessionEnd, step)
		assert.Equal(t, string(webaccess.SessionEndUserQuit), end.String("reason"))
	})

	t.Run("cancels the running statement with an attention", func(t *testing.T) {
		server := &fakeServer{respond: func(sql string, _ *fakeServerConn) []byte {
			if strings.HasPrefix(sql, "WAITFOR") {
				return nil
			}
			return doneToken(tokenDone, 0, nil)
		}}
		h := startSession(t, server)
		conn := openConnection(t, h)
		query(h, conn, "WAITFOR DELAY '01:00'")
		time.Sleep(100 * time.Millisecond)
		h.Send(map[string]any{"type": "cancel", "connectionId": conn})
		failed := h.Expect("error", step)
		assert.Equal(t, "Canceled.", failed.String("error"))
		assert.Equal(t, "ECANCEL", failed.String("detail"))
		assert.Equal(t, false, failed["transactionOpen"])

		query(h, conn, "SELECT 1")
		h.Expect("query-result", step)
	})

	t.Run("reports server errors with their number, class and state", func(t *testing.T) {
		server := &fakeServer{respond: func(sql string, _ *fakeServerConn) []byte {
			if sql == "SELECT * FROM nope" {
				return concat(messageToken(tokenError, 208, 16, "Invalid object name 'nope'."), doneToken(tokenDone, doneError, nil))
			}
			return doneToken(tokenDone, 0, nil)
		}}
		h := startSession(t, server)
		conn := openConnection(t, h)
		query(h, conn, "SELECT * FROM nope")
		failed := h.Expect("error", step)
		assert.Equal(t, "Invalid object name 'nope'.", failed.String("error"))
		assert.Equal(t, "Msg 208, Level 16, State 1", failed.String("detail"))
		assert.NotContains(t, failed, "messages")
	})

	t.Run("a connection the server drops is reported closed", func(t *testing.T) {
		server := &fakeServer{}
		h := startSession(t, server)
		conn := openConnection(t, h)
		server.dropAll()
		closed := h.Expect("connection-closed", step)
		assert.Equal(t, conn, closed.String("connectionId"))
		assert.Equal(t, "Database connection ended", closed.String("reason"))
	})

	t.Run("an unreachable database fails the session's setup", func(t *testing.T) {
		server := &fakeServer{closeAfterLogin7: true}
		h := webaccesstest.Start(t, webaccesstest.Config{
			ResourceType: session.ResourceTypeMssql,
			Init:         webaccess.Init{ResourceName: "orders-db"},
			Dial:         server.dial,
			Handler:      Serve,
		})
		out := h.Expect(webaccess.TerminalOutput, step)
		assert.Equal(t, "Failed to connect: Connection lost - socket hang up\n", out.String("data"))
		require.Error(t, h.WaitClosed(step))
	})

	t.Run("a check the server never answers fails the session's setup", func(t *testing.T) {
		shortenMetadataTimeout(t)
		server := &fakeServer{respond: func(sql string, _ *fakeServerConn) []byte {
			if sql == "SELECT 1 AS ok" {
				return nil
			}
			return doneToken(tokenDone, 0, nil)
		}}
		h := webaccesstest.Start(t, webaccesstest.Config{
			ResourceType: session.ResourceTypeMssql,
			Init:         webaccess.Init{ResourceName: "orders-db"},
			Dial:         server.dial,
			Handler:      Serve,
		})
		out := h.Expect(webaccess.TerminalOutput, step)
		assert.Equal(t, "Failed to connect: Timeout: Request failed to complete in 200ms\n", out.String("data"))
		require.Error(t, h.WaitClosed(step))
	})

	t.Run("a schema list the server never answers times out", func(t *testing.T) {
		shortenMetadataTimeout(t)
		server := &fakeServer{respond: func(sql string, _ *fakeServerConn) []byte {
			if strings.Contains(sql, "sys.schemas") {
				return nil
			}
			return doneToken(tokenDone, 0, nil)
		}}
		h := startSession(t, server)
		id := uuid.NewString()
		h.Send(map[string]any{"type": "get-schemas", "id": id})
		failed := h.Expect("error", step)
		assert.Equal(t, id, failed.String("id"))
		assert.Equal(t, "Timeout: Request failed to complete in 200ms", failed.String("error"))
	})

	t.Run("lists schemas and tables on their own connections", func(t *testing.T) {
		server := &fakeServer{respond: func(sql string, _ *fakeServerConn) []byte {
			if strings.Contains(sql, "sys.schemas") {
				return concat(nvarcharColumns("name"), nvarcharRow("dbo"), nvarcharRow("sales"), doneToken(tokenDone, 0, count(2)))
			}
			if strings.Contains(sql, "sys.objects") {
				return concat(nvarcharColumns("name", "tableType"), nvarcharRow("orders", "table"), doneToken(tokenDone, 0, count(1)))
			}
			return doneToken(tokenDone, 0, nil)
		}}
		h := startSession(t, server)
		id := uuid.NewString()
		h.Send(map[string]any{"type": "get-schemas", "id": id})
		schemas := h.Expect("schemas", step)
		assert.Equal(t, []any{map[string]any{"name": "dbo"}, map[string]any{"name": "sales"}}, schemas["data"])

		h.Send(map[string]any{"type": "get-tables", "id": uuid.NewString(), "schema": "sales"})
		tables := h.Expect("tables", step)
		assert.Equal(t, []any{map[string]any{"name": "orders", "tableType": "table"}}, tables["data"])

		var rpc string
		for _, sql := range server.received() {
			if strings.Contains(sql, "sys.objects") {
				rpc = sql
			}
		}
		assert.Contains(t, rpc, "@schema nvarchar(5)")
		assert.Contains(t, rpc, "sales")
	})
}

func shortenMetadataTimeout(t *testing.T) {
	previous := metadataRequestTimeout
	metadataRequestTimeout = 200 * time.Millisecond
	t.Cleanup(func() { metadataRequestTimeout = previous })
}

func nvarcharColumns(names ...string) []byte {
	out := []byte{tokenColMetadata, byte(len(names)), 0}
	for _, name := range names {
		out = append(out, 0, 0, 0, 0, 1, 0, 0xE7, 0x40, 0x1F, 0x09, 0x04, 0xD0, 0x00, 0x34)
		encoded := utf16le(name)
		out = append(out, byte(len(encoded)/2))
		out = append(out, encoded...)
	}
	return out
}

func nvarcharRow(values ...string) []byte {
	out := []byte{tokenRow}
	for _, v := range values {
		encoded := utf16le(v)
		out = append(out, byte(len(encoded)), byte(len(encoded)>>8))
		out = append(out, encoded...)
	}
	return out
}

// The driver must never reach the gateway host's files, processes or network except through the session's Dial.
func TestNoHostAccess(t *testing.T) {
	forbidden := []string{`"os"`, `"os/exec"`, `"syscall"`, `"net/http"`, `"plugin"`, "net.Dial(", "net.DialTimeout(", "net.Listen(", "tls.Dial("}
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		require.NoError(t, err)
		for _, f := range forbidden {
			assert.NotContains(t, string(source), f, "%s must not use %s", file, f)
		}
	}
}
