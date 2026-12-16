package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Infisical/infisical-merge/packages/pam/session/masking"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgtype"
)

var pgTextTypes = map[uint32]bool{
	pgtype.TextOID:    true,
	pgtype.VarcharOID: true,
	pgtype.BPCharOID:  true,
	pgtype.NameOID:    true,
	pgtype.JSONOID:    true,
	pgtype.JSONBOID:   true,
	pgtype.XMLOID:     true,
	pgtype.UnknownOID: true,
}

type pgColumnFormat struct {
	name     string
	typeOID  uint32
	binary   bool
	masked   bool
	computed bool
	// Whether a value of this column went out as NULL in place of the placeholder, since the current result began.
	nulled bool
}

// The server answers Parses, Binds, Describes and Closes in request order, so a queue of these says whose answer each
// one is.
type describeSource int

const (
	describeForClient describeSource = iota
	describeForMasking
	closePortal
	closeStatement
	syncPoint
	parseStatement
	bindPortal
)

type describeEntry struct {
	source describeSource
	// For describeForMasking, the portal the following Execute reads and whether it was bound since its last
	// Execute, which makes it a new query rather than a resumed one. For closePortal and bindPortal, the portal.
	portal string
	fresh  bool
	// For syncPoint, whether a Sync set it rather than a simple query or function call.
	fromSync bool
	// For parseStatement, bindPortal and closeStatement, the prepared statement.
	statement string
	// For parseStatement and a simple query's syncPoint, what its SQL reads.
	reads *pgReads
}

// A portal read in batches keeps its count across Syncs inside a transaction, so a client can't reset it by
// resuming the same portal.
type portalRowCount struct {
	rows    int
	noticed bool
}

func (p *PostgresProxy) filtering() bool {
	return p.config.OutputMasker != nil || p.config.ColumnRules != nil || p.config.MaxRows > 0
}

func (p *PostgresProxy) maskBytes(b []byte) []byte {
	if p.config.OutputMasker == nil {
		return b
	}
	return p.config.OutputMasker.Mask(b)
}

func (p *PostgresProxy) maskString(s string) string {
	if p.config.OutputMasker == nil {
		return s
	}
	return p.config.OutputMasker.MaskString(s)
}

// Each Execute gets a portal Describe sent ahead of it, so its rows always follow a RowDescription.
func (p *PostgresProxy) trackDescribe(msg pgproto3.FrontendMessage) *pgproto3.Describe {
	// Read before taking the lock, which the reply side waits on.
	reads := p.readsOfMessage(msg)

	p.mutex.Lock()
	defer p.mutex.Unlock()

	switch m := msg.(type) {
	case *pgproto3.Parse:
		if reads != nil {
			p.describes = append(p.describes, describeEntry{source: parseStatement, statement: m.Name, reads: reads})
		}
	case *pgproto3.Bind:
		if p.boundPortals == nil {
			p.boundPortals = map[string]bool{}
		}
		p.boundPortals[m.DestinationPortal] = true
		if p.readsStatements() {
			p.describes = append(p.describes, describeEntry{
				source: bindPortal, portal: m.DestinationPortal, statement: m.PreparedStatement,
			})
		}
	case *pgproto3.Describe:
		p.describes = append(p.describes, describeEntry{source: describeForClient})
	case *pgproto3.Close:
		if m.ObjectType == 'P' {
			delete(p.boundPortals, m.Name)
			p.describes = append(p.describes, describeEntry{source: closePortal, portal: m.Name})
		} else {
			p.describes = append(p.describes, describeEntry{source: closeStatement, statement: m.Name})
		}
	case *pgproto3.Execute:
		fresh := p.boundPortals[m.Portal]
		delete(p.boundPortals, m.Portal)
		p.describes = append(p.describes, describeEntry{source: describeForMasking, portal: m.Portal, fresh: fresh})
		return &pgproto3.Describe{ObjectType: 'P', Name: m.Portal}
	case *pgproto3.Sync:
		// The server ignores a Sync that arrives while it reads COPY data, so that Sync gets no ReadyForQuery.
		if !p.copyIn {
			p.describes = append(p.describes, describeEntry{source: syncPoint, fromSync: true})
		}
	case *pgproto3.Query:
		p.describes = append(p.describes, describeEntry{source: syncPoint, reads: reads})
	case *pgproto3.FunctionCall:
		p.describes = append(p.describes, describeEntry{source: syncPoint})
	case *pgproto3.CopyDone, *pgproto3.CopyFail:
		p.copyIn = false
	}
	return nil
}

// startCopyIn drops the Syncs a client sent right after a COPY FROM STDIN's Execute, as tokio-postgres does,
// since the server ignores them, and keeps further ones out of the queue until the COPY data ends.
func (p *PostgresProxy) startCopyIn() {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.copyIn = true
	for len(p.describes) > 0 && p.describes[0].fromSync {
		p.describes = p.describes[1:]
	}
}

func (p *PostgresProxy) endCopyIn() {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	p.copyIn = false
}

// forgetBoundPortals drops the portals bound but never executed, so a client that keeps binding portals the
// server rejects or never runs doesn't grow the map.
func (p *PostgresProxy) forgetBoundPortals() {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	clear(p.boundPortals)
}

// filterServerMessage returns what to forward for one server message, which can be nothing, the message, or
// a notice followed by it.
func (p *PostgresProxy) filterServerMessage(msg pgproto3.BackendMessage) []pgproto3.BackendMessage {
	out := p.maskServerMessage(msg)
	if out == nil {
		return nil
	}
	if len(p.pendingNotices) > 0 {
		forwarded := append(p.pendingNotices, out)
		p.pendingNotices = nil
		return forwarded
	}
	return []pgproto3.BackendMessage{out}
}

func (p *PostgresProxy) resetRowCount() {
	p.rowsSeen = 0
	p.capNoticeSent = false
}

// startRowCount begins counting the rows that follow a RowDescription, picking up a resumed portal's count.
func (p *PostgresProxy) startRowCount(entry describeEntry, ok bool) {
	p.resetRowCount()
	p.countedPortal = nil
	if !ok || entry.source != describeForMasking {
		return
	}
	portal := entry.portal
	p.countedPortal = &portal
	if entry.fresh {
		delete(p.portalRows, portal)
		return
	}
	count := p.portalRows[portal]
	p.rowsSeen, p.capNoticeSent = count.rows, count.noticed
}

func (p *PostgresProxy) saveRowCount() {
	if p.countedPortal == nil {
		return
	}
	if p.portalRows == nil {
		p.portalRows = map[string]portalRowCount{}
	}
	p.portalRows[*p.countedPortal] = portalRowCount{rows: p.rowsSeen, noticed: p.capNoticeSent}
}

func (p *PostgresProxy) endRowCount() {
	if p.countedPortal != nil {
		delete(p.portalRows, *p.countedPortal)
		p.countedPortal = nil
	}
	p.resetRowCount()
}

func (p *PostgresProxy) rowCapNotice(message string) *pgproto3.NoticeResponse {
	p.capNoticeSent = true
	return &pgproto3.NoticeResponse{Severity: "NOTICE", Code: "01000", Message: message}
}

func (p *PostgresProxy) markNulled(column int) {
	if column < len(p.rowColumns) {
		p.rowColumns[column].nulled = true
	}
}

func (p *PostgresProxy) forgetNulledValues() {
	for i := range p.rowColumns {
		p.rowColumns[i].nulled = false
	}
}

// noticeNulledValues names the columns whose masked values went out as NULL, which a client can't tell apart from
// a stored NULL.
func (p *PostgresProxy) noticeNulledValues() {
	var names []string
	for _, column := range p.rowColumns {
		if column.computed && p.catalogResult {
			continue
		}
		if name := `"` + column.name + `"`; column.nulled && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	p.forgetNulledValues()
	if len(names) == 0 {
		return
	}

	const listed = 3
	var list string
	switch {
	case len(names) == 1:
		list = "column " + names[0]
	case len(names) <= listed:
		list = "columns " + strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
	default:
		list = fmt.Sprintf("columns %s and %d more", strings.Join(names[:listed], ", "), len(names)-listed)
	}
	p.pendingNotices = append(p.pendingNotices, &pgproto3.NoticeResponse{
		Severity: "NOTICE",
		Code:     "01000",
		Message:  fmt.Sprintf("Infisical: masked values in %s show as NULL (Output Masking)", list),
	})
}

func (p *PostgresProxy) maskServerMessage(msg pgproto3.BackendMessage) pgproto3.BackendMessage {
	if ready, ok := msg.(*pgproto3.ReadyForQuery); ok {
		p.started = true
		p.discarding = false
		p.resetRowCount()
		p.countedPortal = nil
		// A simple query's statements and cursors change before the end of its transaction drops the cursors.
		if sync, ok := p.popThroughSync(); ok {
			p.applyChanges(sync.reads, !p.statementReads.failed)
		}
		p.statementReads.running, p.statementReads.failed = nil, false
		// Portals end with their transaction.
		if ready.TxStatus == 'I' {
			clear(p.portalRows)
			p.forgetBoundPortals()
			p.forgetPortals()
		}
		p.forgetCatalog()
		return msg
	}
	// The queue keeps step while a blocked COPY's output is dropped, since the server goes on with the batch.
	entry, answered := p.popAnswered(msg)
	p.followStatements(msg, entry, answered)
	if p.discarding {
		return nil
	}

	switch m := msg.(type) {
	case *pgproto3.RowDescription:
		untraced := p.untracedMasked(entry, answered)
		p.rowColumns = p.rowColumns[:0]
		for i, field := range m.Fields {
			// Dynamic SQL behind a cursor can name a column after a value.
			m.Fields[i].Name = p.maskBytes(field.Name)
			p.rowColumns = append(p.rowColumns, pgColumnFormat{
				name:     string(m.Fields[i].Name),
				typeOID:  field.DataTypeOID,
				binary:   field.Format == pgtype.BinaryFormatCode,
				masked:   p.columnMasked(field, untraced),
				computed: field.TableOID == 0,
			})
		}
		p.catalogResult = p.config.ColumnRules.ShowOnly() && p.readsOnlyCatalogs(m.Fields)
		p.startRowCount(entry, answered)
		return answerFor(entry, answered, msg)
	case *pgproto3.NoData:
		p.rowColumns = p.rowColumns[:0]
		p.startRowCount(entry, answered)
		return answerFor(entry, answered, msg)
	case *pgproto3.DataRow:
		if p.config.MaxRows > 0 {
			p.rowsSeen++
			if p.rowsSeen > p.config.MaxRows {
				return nil
			}
		}
		for i, value := range m.Values {
			if value == nil {
				continue
			}
			var column pgColumnFormat
			if i < len(p.rowColumns) {
				column = p.rowColumns[i]
			}
			isText := pgTextTypes[column.typeOID]
			if column.masked {
				if len(value) == 0 {
					// An empty value holds nothing, and psql's \d reads one as "not a typed table".
					continue
				}
				if isText && keepsValidJSON(column, []byte(masking.Placeholder)) {
					m.Values[i] = []byte(masking.Placeholder)
				} else {
					m.Values[i] = nil
					p.markNulled(i)
				}
				continue
			}
			if p.config.OutputMasker == nil {
				continue
			}
			text := p.matchText(column, value)
			masked := p.config.OutputMasker.Mask(text)
			if bytes.Equal(masked, text) {
				continue
			}
			if isText && keepsValidJSON(column, masked) {
				m.Values[i] = masked
			} else {
				// A placeholder would not decode as this column's type.
				m.Values[i] = nil
				p.markNulled(i)
			}
		}
	case *pgproto3.PortalSuspended:
		// A client reading through a cursor, like the Data Explorer, can close the portal before the statement
		// completes, so it would never see the notice sent with CommandComplete.
		if p.config.MaxRows > 0 && p.rowsSeen > p.config.MaxRows && !p.capNoticeSent {
			noun := "rows"
			if p.config.MaxRows == 1 {
				noun = "row"
			}
			p.pendingNotices = append(p.pendingNotices, p.rowCapNotice(fmt.Sprintf(
				"Infisical: returned %d %s and held back the rest (Max Rows Returned)", p.config.MaxRows, noun)))
		}
		p.noticeNulledValues()
		p.saveRowCount()
	case *pgproto3.CommandComplete:
		if p.config.MaxRows > 0 && p.rowsSeen > p.config.MaxRows {
			m.CommandTag = rewriteRowCount(m.CommandTag, p.config.MaxRows)
			if !p.capNoticeSent {
				p.pendingNotices = append(p.pendingNotices, p.rowCapNotice(fmt.Sprintf(
					"Infisical: returned %d of %d rows (Max Rows Returned)", p.config.MaxRows, p.rowsSeen)))
			}
		}
		p.noticeNulledValues()
		p.endRowCount()
	case *pgproto3.CloseComplete:
		// A client can keep a transaction open for as long as it likes, so a closed portal's count goes now.
		if answered && entry.source == closePortal {
			delete(p.portalRows, entry.portal)
		}
	case *pgproto3.CopyInResponse:
		p.startCopyIn()
	case *pgproto3.CopyOutResponse:
		// COPY escapes its fields, so patterns can miss values in it, and its rows skip the row limit.
		p.discarding = true
		return &pgproto3.ErrorResponse{
			Severity: "ERROR",
			Code:     "42501",
			Message:  "COPY TO STDOUT is blocked because this account masks or limits query output, use SELECT instead",
		}
	case *pgproto3.CopyBothResponse:
		// A replication stream never reaches ReadyForQuery, so only ending the connection stops it.
		p.closeAfter = errors.New("replication refused because the account masks output")
		return &pgproto3.ErrorResponse{
			Severity: "FATAL",
			Code:     "42501",
			Message:  "Replication is blocked because this account masks or limits query output",
		}
	case *pgproto3.FunctionCallResponse:
		// A fastpath call, such as a large object read, has no source column, and no statement says what it read.
		if p.config.ColumnRules != nil {
			m.Result = nil
		} else if masked := p.maskBytes(m.Result); !bytes.Equal(masked, m.Result) {
			m.Result = nil
		}
	case *pgproto3.NotificationResponse:
		// A payload has no source column, and any statement can send one, as SELECT pg_notify('c', ssn) FROM users does.
		if p.config.ColumnRules != nil && m.Payload != "" {
			m.Payload = masking.Placeholder
		}
		p.maskStrings(&m.Channel, &m.Payload)
	case *pgproto3.ParameterStatus:
		// A superuser can get around column masking, such as by copying a table to a program on the database host,
		// where nothing passes through here. The server reports it at startup and after a SET ROLE.
		if m.Name == "is_superuser" && m.Value == "on" && p.config.ColumnRules != nil {
			p.closeAfter = errors.New("superuser refused because the account masks columns")
			return &pgproto3.ErrorResponse{
				Severity: "FATAL",
				Code:     "42501",
				Message:  "Superuser connections are blocked because this account masks columns",
				Hint:     "Use a database user without superuser rights for this account.",
			}
		}
		// The reported parameters a query can set to arbitrary text, through set_config.
		if m.Name == "application_name" || m.Name == "search_path" {
			if p.config.ColumnRules != nil {
				m.Value = masking.MaskMessage(m.Value, p.sent.knownWords(), p.startupWords)
			}
			m.Value = p.maskString(m.Value)
		}
	case *pgproto3.ErrorResponse:
		// An error also ends a COPY, after which the server answers the next Sync.
		p.endCopyIn()
		// An error aborts the transaction, and its portals with it.
		p.forgetNulledValues()
		p.resetRowCount()
		p.countedPortal = nil
		clear(p.portalRows)
		p.forgetBoundPortals()
		p.maskErrorFields(m)
	case *pgproto3.NoticeResponse:
		p.maskErrorFields((*pgproto3.ErrorResponse)(m))
	}
	return msg
}

// Only SELECT and FETCH tags count the rows sent; INSERT ... RETURNING counts rows written, which stays true.
func rewriteRowCount(tag []byte, sent int) []byte {
	fields := strings.Fields(string(tag))
	if len(fields) != 2 || (fields[0] != "SELECT" && fields[0] != "FETCH") {
		return tag
	}
	return []byte(fmt.Sprintf("%s %d", fields[0], sent))
}

// Matches the content a client reads out of a value, so binary encoding or bytea's hex can't hide a match.
func (p *PostgresProxy) matchText(column pgColumnFormat, value []byte) (text []byte) {
	// pgx panics on some malformed values, and a panic here would take down the whole gateway.
	defer func() {
		if recover() != nil {
			text = value
		}
	}()

	isBytea := column.typeOID == pgtype.ByteaOID || column.typeOID == pgtype.ByteaArrayOID
	if pgTextTypes[column.typeOID] || (!column.binary && !isBytea) {
		return value
	}
	if p.typeMap == nil {
		p.typeMap = pgtype.NewMap()
	}
	dataType, ok := p.typeMap.TypeForOID(column.typeOID)
	if !ok {
		return value
	}
	format := int16(pgtype.TextFormatCode)
	if column.binary {
		format = pgtype.BinaryFormatCode
	}
	decoded, err := dataType.Codec.DecodeValue(p.typeMap, column.typeOID, format, value)
	if err != nil || decoded == nil {
		return value
	}
	if content, ok := appendContent(nil, decoded); ok {
		return content
	}
	if encoded, err := p.typeMap.Encode(column.typeOID, pgtype.TextFormatCode, decoded, nil); err == nil {
		return encoded
	}
	return value
}

func appendContent(buf []byte, value any) ([]byte, bool) {
	switch v := value.(type) {
	case []byte:
		return append(buf, v...), true
	case string:
		return append(buf, v...), true
	case []any:
		for i, element := range v {
			if i > 0 {
				buf = append(buf, '\n')
			}
			if element == nil {
				continue
			}
			var ok bool
			if buf, ok = appendContent(buf, element); !ok {
				return nil, false
			}
		}
		return buf, true
	}
	return nil, false
}

func keepsValidJSON(column pgColumnFormat, masked []byte) bool {
	switch column.typeOID {
	case pgtype.JSONOID:
		return json.Valid(masked)
	case pgtype.JSONBOID:
		if column.binary && len(masked) > 0 {
			masked = masked[1:] // binary jsonb leads with a version byte
		}
		return json.Valid(masked)
	}
	return true
}

// Severity, code and source location come from the server, and clients act on them.
func (p *PostgresProxy) maskErrorFields(e *pgproto3.ErrorResponse) {
	if p.config.ColumnRules != nil {
		p.maskMessageWords(e)
	}
	if p.config.OutputMasker == nil {
		return
	}
	p.maskStrings(&e.Message, &e.Detail, &e.Hint, &e.Where, &e.InternalQuery, &e.SchemaName, &e.TableName,
		&e.ColumnName, &e.DataTypeName, &e.ConstraintName)
	for key, value := range e.UnknownFields {
		e.UnknownFields[key] = p.maskString(value)
	}
}

// maskMessageWords hides the values a message quotes, keeping the server's own words and the names of the objects
// it's about. The client's words count only when the message can't quote a row: the server points at a position in a
// statement it couldn't make sense of, it couldn't read a bind parameter, it refused access to an object that exists,
// or the session hasn't started. Any other message can quote a row, and a client could send guesses at the row's
// values to have them shown. A message raised inside a function says where it ran, and its text and object names can
// be anything the function built, such as a RAISE of each row it read, so it keeps only the server's words.
func (p *PostgresProxy) maskMessageWords(e *pgproto3.ErrorResponse) {
	text := []*string{&e.Message, &e.Detail, &e.Hint, &e.Where, &e.InternalQuery}
	names := []*string{&e.SchemaName, &e.TableName, &e.ColumnName, &e.DataTypeName, &e.ConstraintName}
	var known []masking.KnownWords
	if !raisedInsideFunction(e.Where) {
		// The objects the error is about, such as a violated constraint and its key's columns, which the catalogs
		// show anyway.
		objects := masking.KnownWords{}
		for _, name := range names {
			objects.Add(*name)
		}
		if key := keyColumns.FindStringSubmatch(e.Detail); key != nil {
			objects.Add(key[1])
		}
		known = []masking.KnownWords{objects}
		if e.Position != 0 || readingParameter(e.Where) || e.Code == "42501" || !p.started {
			known = append(known, p.sent.knownWords(), p.startupWords)
		}
	} else {
		text = append(text, names...)
	}
	for _, field := range text {
		*field = masking.MaskMessage(*field, known...)
	}
	for key, value := range e.UnknownFields {
		e.UnknownFields[key] = masking.MaskMessage(value, known...)
	}
}

// Reading a bind parameter or JSON text adds a line to where a message came from, as each function it ran in does.
// Any other line counts as a function's.
var (
	parameterContextLine = regexp.MustCompile(`^(?:unnamed portal|portal ".*") parameter \$\d+(?: = .*)?$`)
	jsonContextLine      = regexp.MustCompile(`^JSON data, line \d+: .*$`)
)

// An integrity error's detail starts with the columns of the violated key, as in "Key (ssn)=(...) already exists.",
// which come from the constraint rather than a row.
var keyColumns = regexp.MustCompile(`^Key \((.+?)\)=\(`)

func raisedInsideFunction(where string) bool {
	if where == "" {
		return false
	}
	for _, line := range strings.Split(where, "\n") {
		if !parameterContextLine.MatchString(line) && !jsonContextLine.MatchString(line) {
			return true
		}
	}
	return false
}

func readingParameter(where string) bool {
	for _, line := range strings.Split(where, "\n") {
		if parameterContextLine.MatchString(line) {
			return true
		}
	}
	return false
}

func (p *PostgresProxy) rememberSent(text string) {
	if p.config.ColumnRules != nil {
		p.sent.add(text)
	}
}

const (
	// A server message quotes the statement it answers, which is among the last few the client sent.
	sentTextsKept   = 8
	sentTextMaxSize = 64 << 10
)

// pgSentText keeps the latest statements and values the client sent, which a server message can quote back. The
// client side adds them and the reply side reads their words, built only when a message needs them.
type pgSentText struct {
	mu      sync.Mutex
	texts   []string
	version int
	words   masking.KnownWords
	built   int
}

func (s *pgSentText) add(text string) {
	if len(text) > sentTextMaxSize {
		// A slice of the statement would keep all of it in memory.
		text = strings.Clone(text[:sentTextMaxSize])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.texts) == sentTextsKept {
		s.texts = s.texts[1:]
	}
	s.texts = append(s.texts, text)
	s.version++
}

func (s *pgSentText) knownWords() masking.KnownWords {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.words == nil || s.built != s.version {
		s.words = masking.NewKnownWords(s.texts...)
		s.built = s.version
	}
	return s.words
}

func (p *PostgresProxy) maskStrings(fields ...*string) {
	for _, field := range fields {
		*field = p.maskString(*field)
	}
}

// popAnswered takes the queue entry a server message answers. Outside an extended batch a RowDescription answers a
// simple query, so it takes nothing and returns the query's sync point, and the message goes to the client.
func (p *PostgresProxy) popAnswered(msg pgproto3.BackendMessage) (describeEntry, bool) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	if len(p.describes) == 0 {
		return describeEntry{}, false
	}
	head := p.describes[0]
	switch msg.(type) {
	case *pgproto3.RowDescription, *pgproto3.NoData, *pgproto3.CloseComplete:
		if head.source == syncPoint {
			return head, false
		}
	case *pgproto3.ParseComplete:
		if head.source != parseStatement {
			return describeEntry{}, false
		}
	case *pgproto3.BindComplete:
		if head.source != bindPortal {
			return describeEntry{}, false
		}
	default:
		return describeEntry{}, false
	}
	p.describes = p.describes[1:]
	return head, true
}

func answerFor(entry describeEntry, ok bool, msg pgproto3.BackendMessage) pgproto3.BackendMessage {
	if ok && entry.source == describeForMasking {
		return nil
	}
	return msg
}

// After an error the server skips the rest of the batch, so its pending answers never arrive. It returns the sync
// point the ReadyForQuery answers.
func (p *PostgresProxy) popThroughSync() (describeEntry, bool) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	for len(p.describes) > 0 {
		entry := p.describes[0]
		p.describes = p.describes[1:]
		if entry.source == syncPoint {
			return entry, true
		}
	}
	return describeEntry{}, false
}
