package handlers

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"github.com/Infisical/infisical-merge/packages/pam/session/masking"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgtype"
)

func newMaskingProxy() *PostgresProxy {
	return NewPostgresProxy(PostgresProxyConfig{
		OutputMasker: masking.New([]*regexp.Regexp{regexp.MustCompile(`secret`), regexp.MustCompile(`\b\d{16}\b`)}, false, nil, "test"),
	})
}

func relay(p *PostgresProxy, client []pgproto3.FrontendMessage, server []pgproto3.BackendMessage) (int, []pgproto3.BackendMessage) {
	injected := 0
	for _, msg := range client {
		if p.trackDescribe(msg) != nil {
			injected++
		}
	}
	var forwarded []pgproto3.BackendMessage
	for _, msg := range server {
		forwarded = append(forwarded, p.filterServerMessage(msg)...)
	}
	return injected, forwarded
}

func rowDescription(format int16, oids ...uint32) *pgproto3.RowDescription {
	desc := &pgproto3.RowDescription{}
	for _, oid := range oids {
		desc.Fields = append(desc.Fields, pgproto3.FieldDescription{Name: []byte("c"), DataTypeOID: oid, Format: format})
	}
	return desc
}

func dataRow(values ...[]byte) *pgproto3.DataRow {
	return &pgproto3.DataRow{Values: values}
}

func messageTypes(msgs []pgproto3.BackendMessage) []string {
	var types []string
	for _, msg := range msgs {
		switch msg.(type) {
		case *pgproto3.ParameterDescription:
			types = append(types, "ParameterDescription")
		case *pgproto3.RowDescription:
			types = append(types, "RowDescription")
		case *pgproto3.DataRow:
			types = append(types, "DataRow")
		case *pgproto3.PortalSuspended:
			types = append(types, "PortalSuspended")
		case *pgproto3.CommandComplete:
			types = append(types, "CommandComplete")
		case *pgproto3.ErrorResponse:
			types = append(types, "ErrorResponse")
		case *pgproto3.ReadyForQuery:
			types = append(types, "ReadyForQuery")
		case *pgproto3.NoticeResponse:
			types = append(types, "NoticeResponse")
		default:
			types = append(types, strings.TrimPrefix(fmt.Sprintf("%T", msg), "*pgproto3."))
		}
	}
	return types
}

func assertTypes(t *testing.T, got []pgproto3.BackendMessage, want ...string) {
	t.Helper()
	gotTypes := messageTypes(got)
	if len(gotTypes) != len(want) {
		t.Fatalf("forwarded %v, want %v", gotTypes, want)
	}
	for i := range want {
		if gotTypes[i] != want[i] {
			t.Fatalf("forwarded %v, want %v", gotTypes, want)
		}
	}
}

func TestMaskingDropsOnlyTheInsertedDescribe(t *testing.T) {
	p := newMaskingProxy()
	injected, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Describe{ObjectType: 'S'}, &pgproto3.Execute{}, &pgproto3.Sync{}},
		[]pgproto3.BackendMessage{
			&pgproto3.ParameterDescription{},
			rowDescription(0, pgtype.TextOID),
			rowDescription(0, pgtype.TextOID),
			dataRow([]byte("a secret")),
			&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")},
			&pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	if injected != 1 {
		t.Fatalf("injected %d Describes, want 1", injected)
	}
	assertTypes(t, forwarded, "ParameterDescription", "RowDescription", "DataRow", "CommandComplete", "ReadyForQuery")
	if got := string(forwarded[2].(*pgproto3.DataRow).Values[0]); got != "a [MASKED]" {
		t.Fatalf("row value %q, want %q", got, "a [MASKED]")
	}
}

func TestMaskingClearsABatchThatFailedBeforeItsReply(t *testing.T) {
	p := newMaskingProxy()
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{
			&pgproto3.Parse{}, &pgproto3.Bind{}, &pgproto3.Describe{ObjectType: 'P'}, &pgproto3.Execute{}, &pgproto3.Sync{},
			&pgproto3.Bind{}, &pgproto3.Execute{}, &pgproto3.Sync{},
		},
		[]pgproto3.BackendMessage{
			&pgproto3.ErrorResponse{Severity: "ERROR", Message: "syntax error"},
			&pgproto3.ReadyForQuery{TxStatus: 'I'},
			rowDescription(0, pgtype.TextOID),
			dataRow([]byte("secret")),
			&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")},
			&pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	assertTypes(t, forwarded, "ErrorResponse", "ReadyForQuery", "DataRow", "CommandComplete", "ReadyForQuery")
}

func TestMaskingDescribesAResumedPortalAgain(t *testing.T) {
	p := newMaskingProxy()
	injected, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Execute{MaxRows: 1}, &pgproto3.Execute{MaxRows: 1}, &pgproto3.Sync{}},
		[]pgproto3.BackendMessage{
			rowDescription(0, pgtype.TextOID),
			dataRow([]byte("one secret")),
			&pgproto3.PortalSuspended{},
			rowDescription(0, pgtype.TextOID),
			dataRow([]byte("two secret")),
			&pgproto3.CommandComplete{CommandTag: []byte("SELECT 2")},
			&pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	if injected != 2 {
		t.Fatalf("injected %d Describes, want 2", injected)
	}
	assertTypes(t, forwarded, "DataRow", "PortalSuspended", "DataRow", "CommandComplete", "ReadyForQuery")
}

func TestMaskingForwardsASimpleQueryRowDescription(t *testing.T) {
	p := newMaskingProxy()
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Query{String: "SELECT note FROM notes"}},
		[]pgproto3.BackendMessage{
			rowDescription(0, pgtype.TextOID),
			dataRow([]byte("secret")),
			&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")},
			&pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	assertTypes(t, forwarded, "RowDescription", "DataRow", "CommandComplete", "ReadyForQuery")
}

func TestMaskingMatchesBinaryValuesAsText(t *testing.T) {
	typeMap := pgtype.NewMap()
	var card pgtype.Numeric
	if err := card.Scan("4111111111111111"); err != nil {
		t.Fatal(err)
	}
	binaryCard, err := typeMap.Encode(pgtype.NumericOID, pgtype.BinaryFormatCode, card, nil)
	if err != nil {
		t.Fatal(err)
	}

	p := newMaskingProxy()
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Execute{}, &pgproto3.Sync{}},
		[]pgproto3.BackendMessage{rowDescription(1, pgtype.NumericOID), dataRow(binaryCard)})
	if value := forwarded[0].(*pgproto3.DataRow).Values[0]; value != nil {
		t.Fatalf("binary numeric card number was forwarded as %v, want NULL", value)
	}
}

func TestMaskingKeepsJSONParseable(t *testing.T) {
	p := newMaskingProxy()
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Query{String: "SELECT doc FROM docs"}},
		[]pgproto3.BackendMessage{
			rowDescription(0, pgtype.JSONOID, pgtype.JSONOID),
			dataRow([]byte(`{"note":"secret"}`), []byte(`{"card":4111111111111111}`)),
		})
	row := forwarded[1].(*pgproto3.DataRow)
	if got := string(row.Values[0]); got != `{"note":"[MASKED]"}` {
		t.Fatalf("string match gave %q", got)
	}
	if row.Values[1] != nil {
		t.Fatalf("number match gave %q, want NULL", row.Values[1])
	}
}

func TestMaskingRefusesCopyAndReplication(t *testing.T) {
	p := newMaskingProxy()
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Query{String: "COPY notes TO STDOUT"}},
		[]pgproto3.BackendMessage{
			&pgproto3.CopyOutResponse{},
			&pgproto3.CopyData{Data: []byte("secret\n")},
			&pgproto3.CopyDone{},
			&pgproto3.CommandComplete{CommandTag: []byte("COPY 1")},
			&pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	assertTypes(t, forwarded, "ErrorResponse", "ReadyForQuery")

	_, forwarded = relay(p, nil, []pgproto3.BackendMessage{&pgproto3.CopyBothResponse{}})
	if err, ok := forwarded[0].(*pgproto3.ErrorResponse); !ok || err.Severity != "FATAL" || p.closeAfter == nil {
		t.Fatalf("replication reply %+v, closeAfter %v", forwarded[0], p.closeAfter)
	}
}

func TestMaskingCoversProtocolMetadata(t *testing.T) {
	p := newMaskingProxy()
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Query{String: "SELECT set_config('application_name', card::text, false) FROM cards"}},
		[]pgproto3.BackendMessage{
			&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{{Name: []byte("4111111111111111"), DataTypeOID: pgtype.TextOID}}},
			&pgproto3.ParameterStatus{Name: "application_name", Value: "4111111111111111"},
			&pgproto3.ParameterStatus{Name: "server_version", Value: "16.4"},
			&pgproto3.ErrorResponse{Severity: "ERROR", Code: "P0001", Message: "raised", ColumnName: "secret", ConstraintName: "secret"},
			&pgproto3.NotificationResponse{Channel: "secret", Payload: "secret"},
		})
	if name := string(forwarded[0].(*pgproto3.RowDescription).Fields[0].Name); name != "[MASKED]" {
		t.Fatalf("column name %q", name)
	}
	if value := forwarded[1].(*pgproto3.ParameterStatus).Value; value != "[MASKED]" {
		t.Fatalf("application_name %q", value)
	}
	if value := forwarded[2].(*pgproto3.ParameterStatus).Value; value != "16.4" {
		t.Fatalf("server_version %q", value)
	}
	if e := forwarded[3].(*pgproto3.ErrorResponse); e.ColumnName != "[MASKED]" || e.ConstraintName != "[MASKED]" || e.Code != "P0001" {
		t.Fatalf("error fields %+v", e)
	}
	if n := forwarded[4].(*pgproto3.NotificationResponse); n.Channel != "[MASKED]" || n.Payload != "[MASKED]" {
		t.Fatalf("notification %+v", n)
	}
}

func TestMaskingMatchesByteaContent(t *testing.T) {
	typeMap := pgtype.NewMap()
	encode := func(oid uint32, format int16, value any) []byte {
		encoded, err := typeMap.Encode(oid, format, value, nil)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}

	for _, c := range []struct {
		name   string
		oid    uint32
		format int16
		value  []byte
	}{
		{"binary bytea", pgtype.ByteaOID, 1, encode(pgtype.ByteaOID, 1, []byte("a secret"))},
		{"hex bytea", pgtype.ByteaOID, 0, encode(pgtype.ByteaOID, 0, []byte("a secret"))},
		{"binary bytea array", pgtype.ByteaArrayOID, 1, encode(pgtype.ByteaArrayOID, 1, [][]byte{[]byte("x"), []byte("secret")})},
		{"text bytea array", pgtype.ByteaArrayOID, 0, encode(pgtype.ByteaArrayOID, 0, [][]byte{[]byte("secret")})},
		{"binary text array", pgtype.TextArrayOID, 1, encode(pgtype.TextArrayOID, 1, []string{"x", "secret"})},
		{"binary bigint array", pgtype.Int8ArrayOID, 1, encode(pgtype.Int8ArrayOID, 1, []int64{4111111111111111})},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newMaskingProxy()
			_, forwarded := relay(p,
				[]pgproto3.FrontendMessage{&pgproto3.Execute{}, &pgproto3.Sync{}},
				[]pgproto3.BackendMessage{rowDescription(c.format, c.oid), dataRow(c.value)})
			if value := forwarded[0].(*pgproto3.DataRow).Values[0]; value != nil {
				t.Fatalf("forwarded %q, want NULL", value)
			}
		})
	}

	p := newMaskingProxy()
	plain := encode(pgtype.ByteaOID, 0, []byte("nothing to hide"))
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Execute{}, &pgproto3.Sync{}},
		[]pgproto3.BackendMessage{rowDescription(0, pgtype.ByteaOID), dataRow(plain)})
	if value := forwarded[0].(*pgproto3.DataRow).Values[0]; string(value) != string(plain) {
		t.Fatalf("unmatched bytea forwarded as %q, want %q", value, plain)
	}
}

func TestMaskingChecksFunctionCallResults(t *testing.T) {
	p := newMaskingProxy()
	for _, result := range [][]byte{[]byte("a secret"), []byte("card 4111111111111111")} {
		_, forwarded := relay(p, nil, []pgproto3.BackendMessage{&pgproto3.FunctionCallResponse{Result: result}})
		if got := forwarded[0].(*pgproto3.FunctionCallResponse).Result; got != nil {
			t.Fatalf("function result %q forwarded as %q, want NULL", result, got)
		}
	}
}

func TestMaskingSurvivesAMalformedBinaryArray(t *testing.T) {
	header := make([]byte, 20)
	binary.BigEndian.PutUint32(header[0:], 1)
	binary.BigEndian.PutUint32(header[8:], pgtype.Int4OID)
	binary.BigEndian.PutUint32(header[12:], 1)
	binary.BigEndian.PutUint32(header[16:], 1)

	p := newMaskingProxy()
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Execute{}, &pgproto3.Sync{}},
		[]pgproto3.BackendMessage{rowDescription(1, pgtype.Int4ArrayOID), dataRow(header)})
	if len(forwarded) != 1 {
		t.Fatalf("forwarded %d messages, want the row", len(forwarded))
	}
}

type stubCatalog struct {
	tables  map[uint32]*pgTable
	err     error
	forgets int
	// lookups counts relationsNamed calls.
	lookups int
}

func (c *stubCatalog) lookupTable(oid uint32) (*pgTable, error) {
	if c.err != nil {
		return nil, c.err
	}
	return c.tables[oid], nil
}

func (c *stubCatalog) relationsNamed(names []string) ([]pgRelation, error) {
	if c.err != nil {
		return nil, c.err
	}
	c.lookups++
	var relations []pgRelation
	for oid, table := range c.tables {
		if slices.Contains(names, table.name) {
			relations = append(relations, pgRelation{oid: oid, schema: table.schema, name: table.name})
		}
	}
	return relations, nil
}

func (c *stubCatalog) forget() { c.forgets++ }

func (c *stubCatalog) close() {}

const (
	usersOID   = 16400
	pgStatsOID = 12000
	pgClassOID = 1259
)

func newColumnProxy(t *testing.T, mode string, maxRows int, rules ...string) *PostgresProxy {
	t.Helper()
	columnRules, err := masking.NewColumnRules(mode, rules)
	if err != nil {
		t.Fatal(err)
	}
	p := NewPostgresProxy(PostgresProxyConfig{ColumnRules: columnRules, MaxRows: maxRows})
	p.started = true
	p.catalog = &stubCatalog{tables: map[uint32]*pgTable{
		usersOID:   {schema: "public", name: "users", columns: map[int16]string{1: "id", 2: "ssn", 3: "email"}},
		pgStatsOID: {schema: "pg_catalog", name: "pg_stats", columns: map[int16]string{1: "most_common_vals", 2: "null_frac"}},
		pgClassOID: {schema: "pg_catalog", name: "pg_class", columns: map[int16]string{1: "relname"}},
	}}
	return p
}

func sourcedField(name string, tableOID uint32, attnum uint16, typeOID uint32) pgproto3.FieldDescription {
	return pgproto3.FieldDescription{Name: []byte(name), TableOID: tableOID, TableAttributeNumber: attnum, DataTypeOID: typeOID}
}

func simpleQuery(p *PostgresProxy, desc *pgproto3.RowDescription, rows ...*pgproto3.DataRow) []pgproto3.BackendMessage {
	server := []pgproto3.BackendMessage{desc}
	for _, row := range rows {
		server = append(server, row)
	}
	_, forwarded := relay(p, []pgproto3.FrontendMessage{&pgproto3.Query{String: "SELECT"}}, server)
	return forwarded
}

func TestColumnMaskingFollowsTheSourceThroughAnAlias(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeMaskListed, 0, "public.users.ssn")
	forwarded := simpleQuery(p,
		&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{
			sourcedField("id", usersOID, 1, pgtype.Int4OID),
			sourcedField("tax_id", usersOID, 2, pgtype.TextOID),
			sourcedField("shout", 0, 0, pgtype.TextOID),
		}},
		dataRow([]byte("1"), []byte("123-45-6789"), []byte("123-45-6789")))
	row := forwarded[1].(*pgproto3.DataRow)
	if string(row.Values[0]) != "1" || string(row.Values[1]) != masking.Placeholder || string(row.Values[2]) != "123-45-6789" {
		t.Fatalf("row %q", row.Values)
	}
}

func TestColumnMaskingNullsMaskedNonTextValues(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeMaskListed, 0, "public.users.id")
	forwarded := simpleQuery(p,
		&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{sourcedField("id", usersOID, 1, pgtype.Int4OID)}},
		dataRow([]byte("1")))
	if value := forwarded[1].(*pgproto3.DataRow).Values[0]; value != nil {
		t.Fatalf("masked integer forwarded as %q, want NULL", value)
	}
}

func TestColumnMaskingShowOnlyMasksComputedValues(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.id")
	forwarded := simpleQuery(p,
		&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{
			sourcedField("id", usersOID, 1, pgtype.Int4OID),
			sourcedField("email", usersOID, 3, pgtype.TextOID),
			sourcedField("upper", 0, 0, pgtype.TextOID),
		}},
		dataRow([]byte("1"), []byte("a@b.c"), []byte("123-45-6789")))
	row := forwarded[1].(*pgproto3.DataRow)
	if string(row.Values[0]) != "1" || string(row.Values[1]) != masking.Placeholder || string(row.Values[2]) != masking.Placeholder {
		t.Fatalf("row %q", row.Values)
	}

	_, forwarded = relay(p, nil, []pgproto3.BackendMessage{&pgproto3.FunctionCallResponse{Result: []byte("large object")}})
	if got := forwarded[0].(*pgproto3.FunctionCallResponse).Result; got != nil {
		t.Fatalf("fastpath result %q, want NULL", got)
	}
}

func TestColumnMaskingSaysWhichColumnsShowAsNull(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.id")
	query := func(desc *pgproto3.RowDescription, rows ...*pgproto3.DataRow) []pgproto3.BackendMessage {
		server := []pgproto3.BackendMessage{desc}
		for _, row := range rows {
			server = append(server, row)
		}
		server = append(server, &pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")}, &pgproto3.ReadyForQuery{TxStatus: 'I'})
		_, forwarded := relay(p, []pgproto3.FrontendMessage{&pgproto3.Query{String: "SELECT"}}, server)
		return forwarded
	}
	computed := func(names ...string) *pgproto3.RowDescription {
		desc := &pgproto3.RowDescription{}
		for _, name := range names {
			desc.Fields = append(desc.Fields, sourcedField(name, 0, 0, pgtype.Int8OID))
		}
		return desc
	}

	forwarded := query(computed("count"), dataRow([]byte("42")))
	assertTypes(t, forwarded, "RowDescription", "DataRow", "NoticeResponse", "CommandComplete", "ReadyForQuery")
	if notice := forwarded[2].(*pgproto3.NoticeResponse).Message; notice != `Infisical: masked values in column "count" show as NULL (Output Masking)` {
		t.Fatalf("notice %q", notice)
	}

	forwarded = query(computed("a", "b", "a"), dataRow([]byte("1"), []byte("2"), []byte("3")))
	if notice := forwarded[2].(*pgproto3.NoticeResponse).Message; notice != `Infisical: masked values in columns "a" and "b" show as NULL (Output Masking)` {
		t.Fatalf("notice %q", notice)
	}

	forwarded = query(computed("a", "b", "c", "d", "e"), dataRow([]byte("1"), []byte("2"), []byte("3"), []byte("4"), []byte("5")))
	if notice := forwarded[2].(*pgproto3.NoticeResponse).Message; notice != `Infisical: masked values in columns "a", "b", "c" and 2 more show as NULL (Output Masking)` {
		t.Fatalf("notice %q", notice)
	}

	// Text shows the placeholder and a stored NULL was never masked, so neither needs a notice.
	forwarded = query(&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{
		sourcedField("email", usersOID, 3, pgtype.TextOID),
		sourcedField("count", 0, 0, pgtype.Int8OID),
	}}, dataRow([]byte("a@b.c"), nil))
	assertTypes(t, forwarded, "RowDescription", "DataRow", "CommandComplete", "ReadyForQuery")
}

func TestColumnMaskingSaysNothingAboutComputedNullsWhileDescribingATable(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.id")
	query := func(fields ...pgproto3.FieldDescription) []pgproto3.BackendMessage {
		row := &pgproto3.DataRow{}
		for range fields {
			row.Values = append(row.Values, []byte("1"))
		}
		_, forwarded := relay(p, []pgproto3.FrontendMessage{&pgproto3.Query{String: "SELECT"}}, []pgproto3.BackendMessage{
			&pgproto3.RowDescription{Fields: fields}, row,
			&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")}, &pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
		return forwarded
	}

	// psql's \d reads pg_class next to a computed false AS relhasoids.
	forwarded := query(sourcedField("relname", pgClassOID, 1, pgtype.NameOID), sourcedField("relhasoids", 0, 0, pgtype.BoolOID))
	assertTypes(t, forwarded, "RowDescription", "DataRow", "CommandComplete", "ReadyForQuery")
	if value := forwarded[1].(*pgproto3.DataRow).Values[1]; value != nil {
		t.Fatalf("computed value forwarded as %q, want NULL", value)
	}

	forwarded = query(sourcedField("null_frac", pgStatsOID, 2, pgtype.Float4OID))
	assertTypes(t, forwarded, "RowDescription", "DataRow", "NoticeResponse", "CommandComplete", "ReadyForQuery")

	forwarded = query(sourcedField("id", usersOID, 1, pgtype.Int4OID), sourcedField("flag", 0, 0, pgtype.BoolOID))
	assertTypes(t, forwarded, "RowDescription", "DataRow", "NoticeResponse", "CommandComplete", "ReadyForQuery")
}

func TestColumnMaskingLeavesEmptyValuesEmpty(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.id")
	forwarded := simpleQuery(p,
		&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{sourcedField("reloftype", 0, 0, pgtype.TextOID)}},
		dataRow([]byte{}))
	if value := forwarded[1].(*pgproto3.DataRow).Values[0]; value == nil || len(value) != 0 {
		t.Fatalf("empty value forwarded as %q, want it left empty", value)
	}
}

func TestColumnMaskingKeepsCatalogsButNotStatistics(t *testing.T) {
	for _, mode := range []string{masking.ColumnModeShowOnlyListed, masking.ColumnModeMaskListed} {
		p := newColumnProxy(t, mode, 0, "public.users.id")
		forwarded := simpleQuery(p,
			&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{
				sourcedField("relname", pgClassOID, 1, pgtype.NameOID),
				sourcedField("most_common_vals", pgStatsOID, 1, pgtype.TextOID),
			}},
			dataRow([]byte("users"), []byte("{123-45-6789}")))
		row := forwarded[1].(*pgproto3.DataRow)
		if string(row.Values[0]) != "users" || string(row.Values[1]) != masking.Placeholder {
			t.Errorf("%s mode: row %q", mode, row.Values)
		}
	}
}

func TestColumnMaskingFailsClosedWhenTheCatalogErrors(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeMaskListed, 0, "public.users.ssn")
	p.catalog = &stubCatalog{err: errors.New("connection refused")}
	forwarded := simpleQuery(p,
		&pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{sourcedField("email", usersOID, 3, pgtype.TextOID)}},
		dataRow([]byte("a@b.c")))
	if got := string(forwarded[1].(*pgproto3.DataRow).Values[0]); got != masking.Placeholder {
		t.Fatalf("value %q, want it masked", got)
	}
}

func TestColumnMaskingUnknownTableFollowsTheMode(t *testing.T) {
	desc := func() *pgproto3.RowDescription {
		return &pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{sourcedField("x", 99999, 1, pgtype.TextOID)}}
	}
	deny := newColumnProxy(t, masking.ColumnModeMaskListed, 0, "public.users.ssn")
	if got := string(simpleQuery(deny, desc(), dataRow([]byte("v")))[1].(*pgproto3.DataRow).Values[0]); got != "v" {
		t.Fatalf("mask-listed hid an untraceable value: %q", got)
	}
	allow := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.ssn")
	if got := string(simpleQuery(allow, desc(), dataRow([]byte("v")))[1].(*pgproto3.DataRow).Values[0]); got != masking.Placeholder {
		t.Fatalf("show-only passed an untraceable value: %q", got)
	}
}

func TestMaxRowsDropsTheRestAndSaysSo(t *testing.T) {
	p := NewPostgresProxy(PostgresProxyConfig{MaxRows: 2})
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Query{String: "SELECT n FROM t"}},
		[]pgproto3.BackendMessage{
			rowDescription(0, pgtype.TextOID),
			dataRow([]byte("1")), dataRow([]byte("2")), dataRow([]byte("3")), dataRow([]byte("4")),
			&pgproto3.CommandComplete{CommandTag: []byte("SELECT 4")},
			&pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	assertTypes(t, forwarded, "RowDescription", "DataRow", "DataRow", "NoticeResponse", "CommandComplete", "ReadyForQuery")
	if notice := forwarded[3].(*pgproto3.NoticeResponse); notice.Message != "Infisical: returned 2 of 4 rows (Max Rows Returned)" {
		t.Fatalf("notice %q", notice.Message)
	}
	if tag := string(forwarded[4].(*pgproto3.CommandComplete).CommandTag); tag != "SELECT 2" {
		t.Fatalf("tag %q", tag)
	}

	_, forwarded = relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Query{String: "SELECT n FROM t LIMIT 2"}},
		[]pgproto3.BackendMessage{
			rowDescription(0, pgtype.TextOID),
			dataRow([]byte("1")), dataRow([]byte("2")),
			&pgproto3.CommandComplete{CommandTag: []byte("SELECT 2")},
			&pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	assertTypes(t, forwarded, "RowDescription", "DataRow", "DataRow", "CommandComplete", "ReadyForQuery")
}

func TestMaxRowsCountsAcrossASuspendedPortal(t *testing.T) {
	p := NewPostgresProxy(PostgresProxyConfig{MaxRows: 2})
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Execute{MaxRows: 2}, &pgproto3.Execute{MaxRows: 2}, &pgproto3.Sync{}},
		[]pgproto3.BackendMessage{
			rowDescription(0, pgtype.TextOID),
			dataRow([]byte("1")), dataRow([]byte("2")),
			&pgproto3.PortalSuspended{},
			rowDescription(0, pgtype.TextOID),
			dataRow([]byte("3")),
			&pgproto3.CommandComplete{CommandTag: []byte("SELECT 3")},
			&pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	assertTypes(t, forwarded, "DataRow", "DataRow", "PortalSuspended", "NoticeResponse", "CommandComplete", "ReadyForQuery")
}

func TestMaxRowsNoticesOnceWhenACursorStopsEarly(t *testing.T) {
	p := NewPostgresProxy(PostgresProxyConfig{MaxRows: 1})
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Execute{MaxRows: 2}, &pgproto3.Execute{MaxRows: 2}, &pgproto3.Sync{}},
		[]pgproto3.BackendMessage{
			rowDescription(0, pgtype.TextOID),
			dataRow([]byte("1")), dataRow([]byte("2")),
			&pgproto3.PortalSuspended{},
			rowDescription(0, pgtype.TextOID),
			dataRow([]byte("3")),
			&pgproto3.CommandComplete{CommandTag: []byte("SELECT 3")},
			&pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	assertTypes(t, forwarded, "DataRow", "NoticeResponse", "PortalSuspended", "CommandComplete", "ReadyForQuery")
	if notice := forwarded[1].(*pgproto3.NoticeResponse).Message; notice != "Infisical: returned 1 row and held back the rest (Max Rows Returned)" {
		t.Fatalf("notice reads %q", notice)
	}
}

func TestMaxRowsAloneBlocksCopy(t *testing.T) {
	p := NewPostgresProxy(PostgresProxyConfig{MaxRows: 10})
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Query{String: "COPY t TO STDOUT"}},
		[]pgproto3.BackendMessage{&pgproto3.CopyOutResponse{}, &pgproto3.CopyData{Data: []byte("1\n")}, &pgproto3.ReadyForQuery{TxStatus: 'I'}})
	assertTypes(t, forwarded, "ErrorResponse", "ReadyForQuery")
}

func TestColumnMaskingForgetsCatalogNamesAfterEachStatement(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.email")
	relay(p, []pgproto3.FrontendMessage{&pgproto3.Query{String: "SELECT 1"}},
		[]pgproto3.BackendMessage{&pgproto3.ReadyForQuery{TxStatus: 'I'}})
	if forgets := p.catalog.(*stubCatalog).forgets; forgets != 1 {
		t.Fatalf("catalog forgotten %d times, want once", forgets)
	}
}

func TestMaxRowsKeepsCountingAPortalResumedAfterSync(t *testing.T) {
	p := NewPostgresProxy(PostgresProxyConfig{MaxRows: 2})
	batch := func(client []pgproto3.FrontendMessage, rows ...string) []pgproto3.BackendMessage {
		server := []pgproto3.BackendMessage{rowDescription(0, pgtype.TextOID)}
		for _, row := range rows {
			server = append(server, dataRow([]byte(row)))
		}
		server = append(server, &pgproto3.PortalSuspended{}, &pgproto3.ReadyForQuery{TxStatus: 'T'})
		_, forwarded := relay(p, client, server)
		return forwarded
	}

	bind := &pgproto3.Bind{DestinationPortal: "c"}
	assertTypes(t, batch([]pgproto3.FrontendMessage{bind, &pgproto3.Execute{Portal: "c", MaxRows: 2}, &pgproto3.Sync{}}, "1", "2"),
		"DataRow", "DataRow", "PortalSuspended", "ReadyForQuery")
	assertTypes(t, batch([]pgproto3.FrontendMessage{&pgproto3.Execute{Portal: "c", MaxRows: 2}, &pgproto3.Sync{}}, "3", "4"),
		"NoticeResponse", "PortalSuspended", "ReadyForQuery")
	// Binding the name again starts a new query.
	assertTypes(t, batch([]pgproto3.FrontendMessage{bind, &pgproto3.Execute{Portal: "c", MaxRows: 2}, &pgproto3.Sync{}}, "1"),
		"DataRow", "PortalSuspended", "ReadyForQuery")
}

func TestMaskingForgetsPortalsThatNeverRan(t *testing.T) {
	p := newMaskingProxy()

	relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Bind{DestinationPortal: "p1", PreparedStatement: "missing"}, &pgproto3.Sync{}},
		[]pgproto3.BackendMessage{&pgproto3.ErrorResponse{Severity: "ERROR", Code: "26000"}, &pgproto3.ReadyForQuery{TxStatus: 'I'}})
	if len(p.boundPortals) != 0 {
		t.Fatalf("a rejected bind left %d portals tracked", len(p.boundPortals))
	}

	relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Bind{DestinationPortal: "p2"}, &pgproto3.Sync{}},
		[]pgproto3.BackendMessage{&pgproto3.BindComplete{}, &pgproto3.ReadyForQuery{TxStatus: 'I'}})
	if len(p.boundPortals) != 0 {
		t.Fatalf("a finished transaction left %d portals tracked", len(p.boundPortals))
	}
}

func TestSyncSentDuringCopyInKeepsDescribesInStep(t *testing.T) {
	p := NewPostgresProxy(PostgresProxyConfig{MaxRows: 1})
	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Bind{}, &pgproto3.Execute{}, &pgproto3.Sync{}},
		[]pgproto3.BackendMessage{&pgproto3.BindComplete{}, &pgproto3.NoData{}, &pgproto3.CopyInResponse{}})
	assertTypes(t, forwarded, "BindComplete", "CopyInResponse")

	_, forwarded = relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.CopyData{Data: []byte("1\n")}, &pgproto3.CopyDone{}, &pgproto3.Sync{}},
		[]pgproto3.BackendMessage{&pgproto3.CommandComplete{CommandTag: []byte("COPY 1")}, &pgproto3.ReadyForQuery{TxStatus: 'I'}})
	assertTypes(t, forwarded, "CommandComplete", "ReadyForQuery")

	_, forwarded = relay(p,
		[]pgproto3.FrontendMessage{&pgproto3.Bind{}, &pgproto3.Execute{}, &pgproto3.Sync{}},
		[]pgproto3.BackendMessage{
			&pgproto3.BindComplete{},
			rowDescription(0, pgtype.TextOID),
			dataRow([]byte("1")), dataRow([]byte("2")),
			&pgproto3.CommandComplete{CommandTag: []byte("SELECT 2")},
			&pgproto3.ReadyForQuery{TxStatus: 'I'},
		})
	assertTypes(t, forwarded, "BindComplete", "DataRow", "NoticeResponse", "CommandComplete", "ReadyForQuery")
}

func TestColumnMaskingMasksNotificationPayloadsAndFastpathResults(t *testing.T) {
	for _, mode := range []string{masking.ColumnModeShowOnlyListed, masking.ColumnModeMaskListed} {
		p := newColumnProxy(t, mode, 0, "public.users.email")
		_, forwarded := relay(p, nil, []pgproto3.BackendMessage{
			&pgproto3.NotificationResponse{Channel: "rows", Payload: `{"ssn":"123-45-6789"}`},
			&pgproto3.FunctionCallResponse{Result: []byte("123-45-6789")},
		})
		if payload := forwarded[0].(*pgproto3.NotificationResponse).Payload; payload != masking.Placeholder {
			t.Errorf("%s mode: payload came through as %s", mode, payload)
		}
		if result := forwarded[1].(*pgproto3.FunctionCallResponse).Result; result != nil {
			t.Errorf("%s mode: fastpath result came through as %s", mode, result)
		}
	}
}

func TestMaxRowsForgetsClosedPortals(t *testing.T) {
	p := NewPostgresProxy(PostgresProxyConfig{MaxRows: 2})
	relay(p,
		[]pgproto3.FrontendMessage{
			&pgproto3.Bind{DestinationPortal: "read"}, &pgproto3.Execute{Portal: "read", MaxRows: 1},
			&pgproto3.Bind{DestinationPortal: "unread"}, &pgproto3.Sync{},
		},
		[]pgproto3.BackendMessage{
			&pgproto3.BindComplete{}, rowDescription(0, pgtype.TextOID), dataRow([]byte("1")), &pgproto3.PortalSuspended{},
			&pgproto3.BindComplete{}, &pgproto3.ReadyForQuery{TxStatus: 'T'},
		})

	_, forwarded := relay(p,
		[]pgproto3.FrontendMessage{
			&pgproto3.Close{ObjectType: 'S', Name: "statement"},
			&pgproto3.Close{ObjectType: 'P', Name: "read"},
			&pgproto3.Close{ObjectType: 'P', Name: "unread"},
			&pgproto3.Describe{ObjectType: 'S', Name: "statement"},
			&pgproto3.Sync{},
		},
		[]pgproto3.BackendMessage{
			&pgproto3.CloseComplete{}, &pgproto3.CloseComplete{}, &pgproto3.CloseComplete{},
			&pgproto3.ParameterDescription{}, rowDescription(0, pgtype.TextOID), &pgproto3.ReadyForQuery{TxStatus: 'T'},
		})
	assertTypes(t, forwarded,
		"CloseComplete", "CloseComplete", "CloseComplete", "ParameterDescription", "RowDescription", "ReadyForQuery")
	if len(p.portalRows) != 0 || len(p.boundPortals) != 0 {
		t.Fatalf("closed portals left %d row counts and %d bindings tracked", len(p.portalRows), len(p.boundPortals))
	}
}

func TestColumnMaskingCoversWholeRowReferences(t *testing.T) {
	const usersRowOID = 16402
	wholeRow := sourcedField("u", usersOID, 0, usersRowOID)

	if !newColumnProxy(t, masking.ColumnModeMaskListed, 0, "public.users.ssn").columnMasked(wholeRow, nil) {
		t.Fatal("a whole row was shown with a masked column in it")
	}
	if newColumnProxy(t, masking.ColumnModeMaskListed, 0, "public.orders.total").columnMasked(wholeRow, nil) {
		t.Fatal("a whole row with no masked column in it was masked")
	}
	if !newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.id").columnMasked(wholeRow, nil) {
		t.Fatal("a whole row was shown with unlisted columns in it")
	}
	if newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.*").columnMasked(wholeRow, nil) {
		t.Fatal("a whole row of listed columns was masked")
	}
}

func TestColumnMaskingChecksAWholeRowOnceForARepeatedReference(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeMaskListed, 0, "public.users.ssn")
	wholeRow := sourcedField("u", usersOID, 0, 16402)
	if !p.columnMasked(wholeRow, nil) {
		t.Fatal("a whole row was shown with a masked column in it")
	}

	// Checking the columns again would now find nothing to mask.
	table, _ := p.resolveTable(usersOID)
	delete(table.columns, 2)
	if !p.columnMasked(wholeRow, nil) {
		t.Fatal("a repeated whole-row reference checked every column again")
	}
}

func TestColumnMaskingShowOnlyMasksCatalogsThatHoldDataOrPasswords(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0)
	catalog := p.catalog.(*stubCatalog)
	sensitive := map[uint32]*pgTable{
		12001: {schema: "pg_catalog", name: "pg_user_mappings", columns: map[int16]string{1: "umoptions"}},
		12002: {schema: "pg_catalog", name: "pg_stat_activity", columns: map[int16]string{1: "query"}},
		12003: {schema: "information_schema", name: "user_mapping_options", columns: map[int16]string{1: "option_value"}},
	}
	for oid, table := range sensitive {
		catalog.tables[oid] = table
		if !p.columnMasked(sourcedField("c", oid, 1, pgtype.TextOID), nil) {
			t.Errorf("%s.%s was shown with no columns listed", table.schema, table.name)
		}
	}
	if p.columnMasked(sourcedField("relname", pgClassOID, 1, pgtype.NameOID), nil) {
		t.Error("pg_class was masked, which client tools read to list tables")
	}
}

func TestColumnMaskingShowOnlyMasksForeignDataWrapperOptions(t *testing.T) {
	const foreignServerOID, serverOptionsOID = 12010, 12011
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0)
	catalog := p.catalog.(*stubCatalog)
	catalog.tables[foreignServerOID] = &pgTable{schema: "pg_catalog", name: "pg_foreign_server",
		columns: map[int16]string{1: "srvname", 2: "srvoptions"}}
	catalog.tables[serverOptionsOID] = &pgTable{schema: "information_schema", name: "foreign_server_options",
		columns: map[int16]string{1: "option_name", 2: "option_value"}}

	if !p.columnMasked(sourcedField("srvoptions", foreignServerOID, 2, pgtype.TextArrayOID), nil) {
		t.Error("pg_foreign_server.srvoptions was shown with no columns listed")
	}
	if !p.columnMasked(sourcedField("option_value", serverOptionsOID, 2, pgtype.TextOID), nil) {
		t.Error("information_schema.foreign_server_options.option_value was shown with no columns listed")
	}
	if !p.columnMasked(sourcedField("s", foreignServerOID, 0, 12012), nil) {
		t.Error("a whole pg_foreign_server row was shown with the server's options in it")
	}
	if p.columnMasked(sourcedField("srvname", foreignServerOID, 1, pgtype.NameOID), nil) ||
		p.columnMasked(sourcedField("option_name", serverOptionsOID, 1, pgtype.NameOID), nil) {
		t.Error("a foreign server's name was masked, which client tools read to list servers")
	}
}

func TestColumnMaskingShowOnlyMasksStoredSettingsAndFunctionBodies(t *testing.T) {
	const rolesOID, procOID = 12020, 12021
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0)
	catalog := p.catalog.(*stubCatalog)
	catalog.tables[rolesOID] = &pgTable{schema: "pg_catalog", name: "pg_roles",
		columns: map[int16]string{1: "rolname", 2: "rolconfig"}}
	catalog.tables[procOID] = &pgTable{schema: "pg_catalog", name: "pg_proc",
		columns: map[int16]string{1: "proname", 2: "prosrc"}}

	if !p.columnMasked(sourcedField("rolconfig", rolesOID, 2, pgtype.TextArrayOID), nil) {
		t.Error("pg_roles.rolconfig was shown with no columns listed")
	}
	if !p.columnMasked(sourcedField("prosrc", procOID, 2, pgtype.TextOID), nil) {
		t.Error("pg_proc.prosrc was shown with no columns listed")
	}
	if p.columnMasked(sourcedField("rolname", rolesOID, 1, pgtype.NameOID), nil) ||
		p.columnMasked(sourcedField("proname", procOID, 1, pgtype.NameOID), nil) {
		t.Error("a role or function name was masked, which client tools read to list them")
	}
}

// answer has the client send each message and the server reply, returning what reaches the client.
func answer(p *PostgresProxy, client []pgproto3.FrontendMessage, server ...pgproto3.BackendMessage) []pgproto3.BackendMessage {
	for _, msg := range client {
		p.trackClientMessage(msg)
	}
	_, forwarded := relay(p, client, server)
	return forwarded
}

func TestColumnMaskingHidesValuesInErrorsButNotWhatTheClientSent(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.id")
	cases := []struct {
		client        []pgproto3.FrontendMessage
		code          string
		position      int32
		where         string
		message, want string
	}{
		{
			client:  []pgproto3.FrontendMessage{&pgproto3.Query{String: "SELECT * FROM payroll"}},
			code:    "42501",
			message: "permission denied for table payroll",
			want:    "permission denied for table payroll",
		},
		{
			client:  []pgproto3.FrontendMessage{&pgproto3.Query{String: "SELECT ssn::int FROM users"}},
			message: `invalid input syntax for type integer: "123-45-6789"`,
			want:    `invalid input syntax for type integer: "[MASKED]"`,
		},
		{
			// The server read the value from a row, which guesses sent along with the statement can't reveal.
			client:  []pgproto3.FrontendMessage{&pgproto3.Query{String: "/* 123 45 6789 */ SELECT ssn::int FROM users"}},
			message: `invalid input syntax for type integer: "123-45-6789"`,
			want:    `invalid input syntax for type integer: "[MASKED]"`,
		},
		{
			client:   []pgproto3.FrontendMessage{&pgproto3.Query{String: "SELECT * FROM NoSuchTable"}},
			position: 15,
			message:  `relation "nosuchtable" does not exist`,
			want:     `relation "nosuchtable" does not exist`,
		},
		{
			client: []pgproto3.FrontendMessage{
				&pgproto3.Parse{Name: "find", Query: "SELECT * FROM users WHERE id = $1"},
				&pgproto3.Bind{PreparedStatement: "find", Parameters: [][]byte{[]byte("abc")}},
				&pgproto3.Execute{},
				&pgproto3.Sync{},
			},
			where:   "unnamed portal parameter $1 = '...'",
			message: `invalid input syntax for type integer: "abc"`,
			want:    `invalid input syntax for type integer: "abc"`,
		},
	}
	for _, c := range cases {
		code := c.code
		if code == "" {
			code = "22P02"
		}
		forwarded := answer(p, c.client,
			&pgproto3.ErrorResponse{Severity: "ERROR", Code: code, Message: c.message, Position: c.position, Where: c.where},
			&pgproto3.ReadyForQuery{TxStatus: 'I'})
		if got := forwarded[0].(*pgproto3.ErrorResponse).Message; got != c.want {
			t.Fatalf("message %q, want %q", got, c.want)
		}
	}
}

func TestColumnMaskingKeepsWhatTheClientSentInAnErrorBeforeTheSessionStarts(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.id")
	p.started = false
	p.startupWords = masking.NewKnownWords("prod_db")
	const refused = `database "prod_db" does not exist`
	_, forwarded := relay(p, nil, []pgproto3.BackendMessage{&pgproto3.ErrorResponse{Severity: "FATAL", Code: "3D000", Message: refused}})
	if got := forwarded[0].(*pgproto3.ErrorResponse).Message; got != refused {
		t.Fatalf("message %q before the session started", got)
	}

	_, forwarded = relay(p, nil, []pgproto3.BackendMessage{
		&pgproto3.ReadyForQuery{TxStatus: 'I'},
		&pgproto3.ErrorResponse{Severity: "ERROR", Code: "22P02", Message: `invalid input syntax for type integer: "prod_db"`},
	})
	if got := forwarded[1].(*pgproto3.ErrorResponse).Message; got != `invalid input syntax for type integer: "[MASKED]"` {
		t.Fatalf("message %q once the session started", got)
	}
}

func TestColumnMaskingKeepsTheObjectsAnErrorNames(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.id")
	forwarded := answer(p,
		[]pgproto3.FrontendMessage{&pgproto3.Query{String: "INSERT INTO users (id, ssn) SELECT id, ssn FROM staging"}},
		&pgproto3.ErrorResponse{
			Severity:       "ERROR",
			Code:           "23505",
			Message:        `duplicate key value violates unique constraint "users_ssn_key"`,
			Detail:         "Key (ssn)=(123-45-6789) already exists.",
			SchemaName:     "public",
			TableName:      "users",
			ConstraintName: "users_ssn_key",
		})
	e := forwarded[0].(*pgproto3.ErrorResponse)
	if e.Message != `duplicate key value violates unique constraint "users_ssn_key"` ||
		e.Detail != "Key (ssn)=([MASKED]) already exists." || e.ConstraintName != "users_ssn_key" {
		t.Fatalf("error %+v", e)
	}
}

func TestColumnMaskingKeepsOnlyServerWordsInAMessageRaisedInsideAFunction(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.id")
	// A statement can list every value it expects a RAISE to print, so its words don't count here.
	forwarded := answer(p,
		[]pgproto3.FrontendMessage{&pgproto3.Query{String: "DO $$ DECLARE r record; BEGIN FOR r IN SELECT ssn FROM users " +
			"LOOP RAISE NOTICE '%', r.ssn USING COLUMN = r.ssn; END LOOP; END $$ -- 123 45 6789"}},
		&pgproto3.NoticeResponse{
			Severity:   "NOTICE",
			Code:       "00000",
			Message:    "123-45-6789",
			Where:      "PL/pgSQL function inline_code_block line 1 at RAISE",
			ColumnName: "123-45-6789",
		})
	notice := forwarded[0].(*pgproto3.NoticeResponse)
	if notice.Message != masking.Placeholder || notice.ColumnName != masking.Placeholder ||
		notice.Where != "PL/pgSQL function inline_code_block line [MASKED] at RAISE" {
		t.Fatalf("notice %+v", notice)
	}
}

func TestColumnMaskingKeepsWhatTheClientSentInAValueThatFailsToParse(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.id")
	bind := []pgproto3.FrontendMessage{
		&pgproto3.Parse{Query: "SELECT $1::int"},
		&pgproto3.Bind{Parameters: [][]byte{[]byte("xqzv42")}},
		&pgproto3.Execute{},
		&pgproto3.Sync{},
	}
	cases := []struct {
		client                 []pgproto3.FrontendMessage
		position               int32
		message, detail, where string
		want, wantDetail       string
	}{
		{
			client:  bind,
			message: `invalid input syntax for type integer: "xqzv42"`,
			where:   "unnamed portal parameter $1 = '...'",
			want:    `invalid input syntax for type integer: "xqzv42"`,
		},
		{
			client:     []pgproto3.FrontendMessage{&pgproto3.Query{String: `SELECT '{"k": qzork}'::jsonb`}},
			position:   8,
			message:    "invalid input syntax for type json",
			detail:     `Token "qzork" is invalid.`,
			where:      `JSON data, line 1: {"k": qzork...`,
			want:       "invalid input syntax for type json",
			wantDetail: `Token "qzork" is invalid.`,
		},
		{
			// The same error about a row's value has no position in the statement.
			client:     []pgproto3.FrontendMessage{&pgproto3.Query{String: `SELECT note::jsonb FROM users -- qzork`}},
			message:    "invalid input syntax for type json",
			detail:     `Token "qzork" is invalid.`,
			where:      `JSON data, line 1: {"k": qzork...`,
			want:       "invalid input syntax for type json",
			wantDetail: `Token "[MASKED]" is invalid.`,
		},
		{
			// A domain's check can run a function on the parameter.
			client:  bind,
			message: "xqzv42",
			where:   "PL/pgSQL function check_code(text) line 3 at RAISE\nunnamed portal parameter $1 = '...'",
			want:    masking.Placeholder,
		},
	}
	for _, c := range cases {
		forwarded := answer(p, c.client,
			&pgproto3.ErrorResponse{Severity: "ERROR", Code: "22P02", Message: c.message, Detail: c.detail, Where: c.where,
				Position: c.position},
			&pgproto3.ReadyForQuery{TxStatus: 'I'})
		e := forwarded[0].(*pgproto3.ErrorResponse)
		if e.Message != c.want || e.Detail != c.wantDetail {
			t.Fatalf("message %q detail %q with context %q, want %q and %q", e.Message, e.Detail, c.where, c.want, c.wantDetail)
		}
	}
}

func TestColumnMaskingKeepsOnlyTheStartOfALargeStatementInMemory(t *testing.T) {
	var sent pgSentText
	statement := strings.Repeat("x", 2*sentTextMaxSize)
	sent.add(statement)
	if len(sent.texts[0]) != sentTextMaxSize || unsafe.StringData(sent.texts[0]) == unsafe.StringData(statement) {
		t.Fatal("the kept text shares the statement's memory, which keeps all of it alive")
	}
}

func TestColumnMaskingHidesValuesInReportedParameters(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.id")
	p.startupWords = masking.NewKnownWords("psql")
	cases := []struct {
		query, value, want string
	}{
		{query: "", value: "psql", want: "psql"},
		{query: "SELECT set_config('application_name', ssn, false) FROM users", value: "123-45-6789", want: masking.Placeholder},
		{query: "SET application_name = 'reports'", value: "reports", want: "reports"},
	}
	for _, c := range cases {
		var client []pgproto3.FrontendMessage
		if c.query != "" {
			client = append(client, &pgproto3.Query{String: c.query})
		}
		forwarded := answer(p, client, &pgproto3.ParameterStatus{Name: "application_name", Value: c.value})
		if got := forwarded[0].(*pgproto3.ParameterStatus).Value; got != c.want {
			t.Fatalf("application_name %q after %q, want %q", got, c.query, c.want)
		}
	}
}

func TestColumnMaskingRefusesASuperuser(t *testing.T) {
	p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.id")
	_, forwarded := relay(p, nil, []pgproto3.BackendMessage{&pgproto3.ParameterStatus{Name: "is_superuser", Value: "on"}})
	if e, ok := forwarded[0].(*pgproto3.ErrorResponse); !ok || e.Severity != "FATAL" || p.closeAfter == nil {
		t.Fatalf("superuser reply %+v, closeAfter %v", forwarded[0], p.closeAfter)
	}

	limited := NewPostgresProxy(PostgresProxyConfig{MaxRows: 10})
	_, forwarded = relay(limited, nil, []pgproto3.BackendMessage{&pgproto3.ParameterStatus{Name: "is_superuser", Value: "on"}})
	if _, ok := forwarded[0].(*pgproto3.ParameterStatus); !ok || limited.closeAfter != nil {
		t.Fatalf("a row limit alone refused a superuser: %+v", forwarded[0])
	}
}

func TestColumnMaskingChecksForASuperuserBeforeTheClientCanSendAStatement(t *testing.T) {
	for _, superuser := range []string{"on", "off"} {
		p := newColumnProxy(t, masking.ColumnModeShowOnlyListed, 0, "public.users.id")
		serverConn, serverPeer := net.Pipe()
		clientConn, clientPeer := net.Pipe()
		go func() {
			server := pgproto3.NewBackend(serverPeer, serverPeer)
			server.Send(&pgproto3.ParameterStatus{Name: "is_superuser", Value: superuser})
			server.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
			_ = server.Flush()
		}()
		received := make(chan []string, 1)
		go func() {
			client := pgproto3.NewFrontend(clientPeer, clientPeer)
			var got []string
			for {
				msg, err := client.Receive()
				if err != nil {
					break
				}
				if e, ok := msg.(*pgproto3.ErrorResponse); ok {
					got = append(got, "ErrorResponse "+e.Severity)
					continue
				}
				got = append(got, strings.TrimPrefix(fmt.Sprintf("%T", msg), "*pgproto3."))
			}
			received <- got
		}()

		err := p.awaitReady(pgproto3.NewBackend(clientConn, clientConn), pgproto3.NewFrontend(serverConn, serverConn))
		clientConn.Close()
		serverConn.Close()
		got := <-received

		want := []string{"ParameterStatus", "ReadyForQuery"}
		if superuser == "on" {
			want = []string{"ErrorResponse FATAL"}
			if err == nil {
				t.Fatal("startup went through for a superuser")
			}
		} else if err != nil {
			t.Fatalf("startup failed: %v", err)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("is_superuser %s: client got %v, want %v", superuser, got, want)
		}
	}
}
