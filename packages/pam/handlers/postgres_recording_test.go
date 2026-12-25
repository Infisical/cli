package handlers

import (
	"testing"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/stretchr/testify/require"
)

// exchange is a batch the client sends, then the server's replies to it.
type exchange struct {
	client []pgproto3.FrontendMessage
	server []pgproto3.BackendMessage
}

func recorded(exchanges ...exchange) []string {
	logger := &webaccesstest.RecordingLogger{}
	p := NewPostgresProxy(PostgresProxyConfig{SessionLogger: logger})
	for _, ex := range exchanges {
		for _, msg := range ex.client {
			p.trackClientMessage(msg)
		}
		for _, msg := range ex.server {
			p.trackServerMessage(msg)
		}
	}
	var outputs []string
	for _, entry := range logger.Entries {
		outputs = append(outputs, entry.Input+" => "+entry.Output)
	}
	return outputs
}

func TestRecordingKeepsTheOutcomeOfAStatementWhosePortalWasClosed(t *testing.T) {
	const insert = "INSERT INTO t VALUES (1)"
	const selectAll = "SELECT * FROM t"
	run := func(sql string, maxRows uint32) []pgproto3.FrontendMessage {
		return []pgproto3.FrontendMessage{
			&pgproto3.Parse{Query: sql}, &pgproto3.Bind{}, &pgproto3.Describe{ObjectType: 'P'},
			&pgproto3.Execute{MaxRows: maxRows},
		}
	}
	closeAndSync := []pgproto3.FrontendMessage{&pgproto3.Close{ObjectType: 'P'}, &pgproto3.Sync{}}
	rows := []pgproto3.BackendMessage{
		&pgproto3.ParseComplete{}, &pgproto3.BindComplete{},
		&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{{Name: []byte("id")}}},
		&pgproto3.DataRow{Values: [][]byte{[]byte("1")}}, &pgproto3.DataRow{Values: [][]byte{[]byte("2")}},
	}
	closed := []pgproto3.BackendMessage{&pgproto3.CloseComplete{}, &pgproto3.ReadyForQuery{TxStatus: 'I'}}

	t.Run("a Close sent with the Execute, as sqlx sends it", func(t *testing.T) {
		got := recorded(exchange{
			client: append(run(insert, 0), closeAndSync...),
			server: append([]pgproto3.BackendMessage{
				&pgproto3.ParseComplete{}, &pgproto3.BindComplete{}, &pgproto3.NoData{},
				&pgproto3.CommandComplete{CommandTag: []byte("INSERT 0 1")},
			}, closed...),
		})
		require.Equal(t, []string{insert + " => INSERT 0 1"}, got)
	})
	t.Run("a Close sent with an Execute that fails", func(t *testing.T) {
		got := recorded(exchange{
			client: append(run(insert, 0), closeAndSync...),
			server: []pgproto3.BackendMessage{
				&pgproto3.ParseComplete{}, &pgproto3.BindComplete{}, &pgproto3.NoData{},
				&pgproto3.ErrorResponse{Severity: "ERROR", Code: "23505", Message: "duplicate key value violates unique constraint"},
				&pgproto3.ReadyForQuery{TxStatus: 'I'},
			},
		})
		require.Equal(t, []string{insert + " => ERROR: duplicate key value violates unique constraint"}, got)
	})
	t.Run("a portal closed once it was suspended, as the Data Explorer closes one", func(t *testing.T) {
		got := recorded(
			exchange{client: append(run(selectAll, 2), &pgproto3.Flush{}), server: append(rows, &pgproto3.PortalSuspended{})},
			exchange{client: closeAndSync, server: closed},
		)
		require.Equal(t, []string{selectAll + " => Closed before all rows were read"}, got)
	})
	t.Run("a Close sent with an Execute that gets suspended", func(t *testing.T) {
		got := recorded(exchange{
			client: append(run(selectAll, 2), closeAndSync...),
			server: append(append(rows, &pgproto3.PortalSuspended{}), closed...),
		})
		require.Equal(t, []string{selectAll + " => Closed before all rows were read"}, got)
	})
	t.Run("a portal read to its end before the Close", func(t *testing.T) {
		got := recorded(
			exchange{client: append(run(selectAll, 2), &pgproto3.Flush{}), server: append(rows, &pgproto3.PortalSuspended{})},
			exchange{
				client: []pgproto3.FrontendMessage{&pgproto3.Execute{MaxRows: 2}, &pgproto3.Flush{}},
				server: []pgproto3.BackendMessage{&pgproto3.CommandComplete{CommandTag: []byte("SELECT 2")}},
			},
			exchange{client: closeAndSync, server: closed},
		)
		require.Equal(t, []string{selectAll + " => SELECT 2"}, got)
	})
}
