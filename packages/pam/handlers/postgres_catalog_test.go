package handlers

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgtype"
)

type catalogServer struct {
	conns   atomic.Int32
	queries atomic.Int32
}

// startCatalogServer counts the side catalog's connections and queries. It answers every query with no rows, as
// for a table created in an uncommitted transaction, or with refuse, closes each connection at once.
func startCatalogServer(t *testing.T, refuse bool) (*catalogServer, string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })

	server := &catalogServer{}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server.conns.Add(1)
			if refuse {
				conn.Close()
				continue
			}
			go server.serve(conn)
		}
	}()
	return server, listener.Addr().String()
}

func (s *catalogServer) serve(conn net.Conn) {
	defer conn.Close()
	backend := pgproto3.NewBackend(conn, conn)
	if _, err := backend.ReceiveStartupMessage(); err != nil {
		return
	}
	if _, err := conn.Write([]byte("N")); err != nil {
		return
	}
	if _, err := backend.ReceiveStartupMessage(); err != nil {
		return
	}
	backend.Send(&pgproto3.AuthenticationOk{})
	backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})

	columns := &pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{
		{Name: []byte("nspname"), DataTypeOID: pgtype.NameOID, DataTypeSize: 64, TypeModifier: -1},
		{Name: []byte("relname"), DataTypeOID: pgtype.NameOID, DataTypeSize: 64, TypeModifier: -1},
		{Name: []byte("attnum"), DataTypeOID: pgtype.Int2OID, DataTypeSize: 2, TypeModifier: -1},
		{Name: []byte("attname"), DataTypeOID: pgtype.NameOID, DataTypeSize: 64, TypeModifier: -1},
	}}
	for {
		if err := backend.Flush(); err != nil {
			return
		}
		msg, err := backend.Receive()
		if err != nil {
			return
		}
		switch m := msg.(type) {
		case *pgproto3.Parse:
			backend.Send(&pgproto3.ParseComplete{})
		case *pgproto3.Describe:
			if m.ObjectType == 'S' {
				backend.Send(&pgproto3.ParameterDescription{ParameterOIDs: []uint32{pgtype.OIDOID}})
			}
			backend.Send(columns)
		case *pgproto3.Bind:
			s.queries.Add(1)
			backend.Send(&pgproto3.BindComplete{})
		case *pgproto3.Execute:
			backend.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 0")})
		case *pgproto3.Sync:
			backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		case *pgproto3.Terminate:
			return
		}
	}
}

func TestCatalogConnectsNoMoreOnceTheSessionEnds(t *testing.T) {
	server, addr := startCatalogServer(t, false)
	p := NewPostgresProxy(PostgresProxyConfig{TargetAddr: addr})

	p.closeCatalog()
	if _, err := p.resolveTable(usersOID, 1); err == nil {
		t.Fatal("a lookup after the session ended succeeded")
	}
	if conns := server.conns.Load(); conns != 0 {
		t.Fatalf("a lookup after the session ended opened %d connections", conns)
	}
}
