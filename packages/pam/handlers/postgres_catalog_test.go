package handlers

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Infisical/infisical-merge/packages/pam/session/masking"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

type catalogColumn struct {
	schema, table string
	attnum        int16
	name          string
}

type catalogServer struct {
	conns   atomic.Int32
	queries atomic.Int32
	columns []catalogColumn

	mu      sync.Mutex
	startup map[string]string
}

// startCatalogServer counts the side catalog's connections and queries. It answers every query with columns, or
// with no rows as for a table created in an uncommitted transaction, or with refuse, closes each connection at once.
func startCatalogServer(t *testing.T, refuse bool, columns ...catalogColumn) (*catalogServer, string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })

	server := &catalogServer{columns: columns}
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
	startup, err := backend.ReceiveStartupMessage()
	if err != nil {
		return
	}
	if msg, ok := startup.(*pgproto3.StartupMessage); ok {
		s.mu.Lock()
		s.startup = msg.Parameters
		s.mu.Unlock()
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
			for _, column := range s.columns {
				attnum := binary.BigEndian.AppendUint16(nil, uint16(column.attnum))
				backend.Send(&pgproto3.DataRow{Values: [][]byte{
					[]byte(column.schema), []byte(column.table), attnum, []byte(column.name),
				}})
			}
			backend.Send(&pgproto3.CommandComplete{CommandTag: fmt.Appendf(nil, "SELECT %d", len(s.columns))})
		case *pgproto3.Sync:
			backend.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		case *pgproto3.Terminate:
			return
		}
	}
}

func (s *catalogServer) startupParam(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.startup[name]
}

func TestCatalogConnectsNoMoreOnceTheSessionEnds(t *testing.T) {
	server, addr := startCatalogServer(t, false)
	p := NewPostgresProxy(PostgresProxyConfig{TargetAddr: addr})

	p.closeCatalog()
	if _, err := p.resolveTable(usersOID); err == nil {
		t.Fatal("a lookup after the session ended succeeded")
	}
	if conns := server.conns.Load(); conns != 0 {
		t.Fatalf("a lookup after the session ended opened %d connections", conns)
	}
}

func TestCatalogQueriesForATableOncePerStatement(t *testing.T) {
	server, addr := startCatalogServer(t, false)
	p := NewPostgresProxy(PostgresProxyConfig{TargetAddr: addr})
	defer p.closeCatalog()

	for range 3 {
		if table, err := p.resolveTable(usersOID); table != nil || err != nil {
			t.Fatalf("got %v, %v, want no table", table, err)
		}
	}
	if queries := server.queries.Load(); queries != 1 {
		t.Fatalf("a table that isn't visible was queried %d times in one statement, want once", queries)
	}

	p.forgetCatalog()
	_, _ = p.resolveTable(usersOID)
	if queries := server.queries.Load(); queries != 2 {
		t.Fatalf("queried %d times in all, want once more for the next statement", queries)
	}
}

func TestCatalogTriesToConnectOncePerStatement(t *testing.T) {
	server, addr := startCatalogServer(t, true)
	p := NewPostgresProxy(PostgresProxyConfig{TargetAddr: addr})

	for _, oid := range []uint32{usersOID, pgStatsOID, pgClassOID} {
		if _, err := p.resolveTable(oid); err == nil {
			t.Fatal("a lookup succeeded with no connection")
		}
	}
	if conns := server.conns.Load(); conns != 1 {
		t.Fatalf("one statement tried to connect %d times, want once", conns)
	}

	p.forgetCatalog()
	_, _ = p.resolveTable(usersOID)
	if conns := server.conns.Load(); conns != 2 {
		t.Fatalf("tried to connect %d times in all, want once more for the next statement", conns)
	}
}

func TestCatalogReadsNamesAsUTF8AndMasksOnesThatArent(t *testing.T) {
	server, addr := startCatalogServer(t, false, catalogColumn{"public", "clientes", 1, "n\xfamero_fiscal"})
	rules, err := masking.NewColumnRules(masking.ColumnModeMaskListed, []string{"public.clientes.número_fiscal"})
	if err != nil {
		t.Fatal(err)
	}
	p := NewPostgresProxy(PostgresProxyConfig{TargetAddr: addr, ColumnRules: rules})
	defer p.closeCatalog()

	if !p.columnMasked(sourcedField("n", usersOID, 1, pgtype.TextOID), nil) {
		t.Fatal("a column whose name came back in another encoding was shown")
	}
	if encoding := server.startupParam("client_encoding"); encoding != "UTF8" {
		t.Fatalf("the catalog connection asked for client_encoding %q, want UTF8", encoding)
	}
}

func TestCatalogResolvesOperatorsOnlyInPgCatalog(t *testing.T) {
	server, addr := startCatalogServer(t, false)
	p := NewPostgresProxy(PostgresProxyConfig{TargetAddr: addr})
	defer p.closeCatalog()

	if _, err := p.resolveTable(usersOID); err != nil {
		t.Fatal(err)
	}
	if path := server.startupParam("search_path"); path != "pg_catalog" {
		t.Fatalf("the catalog connection asked for search_path %q, want pg_catalog", path)
	}
}

func TestCatalogLogsAFailedLookupOncePerStatement(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&logs)
	defer func() { log.Logger = previous }()

	_, addr := startCatalogServer(t, true)
	rules, err := masking.NewColumnRules(masking.ColumnModeMaskListed, []string{"public.users.ssn"})
	if err != nil {
		t.Fatal(err)
	}
	p := NewPostgresProxy(PostgresProxyConfig{TargetAddr: addr, ColumnRules: rules})

	for attnum := uint16(1); attnum <= 3; attnum++ {
		if !p.columnMasked(sourcedField("c", usersOID, attnum, pgtype.TextOID), nil) {
			t.Fatal("a column was shown without its source table")
		}
	}
	if lines := strings.Count(logs.String(), "\n"); lines != 1 {
		t.Fatalf("logged %d lines for one failed statement, want 1:\n%s", lines, logs.String())
	}
}
