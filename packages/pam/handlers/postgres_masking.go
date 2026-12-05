package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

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
	typeOID uint32
	binary  bool
	masked  bool
}

// The server answers Describes in request order, so a queue of these says whose answer each one is.
type describeSource int

const (
	describeForClient describeSource = iota
	describeForMasking
	syncPoint
)

type describeEntry struct {
	source describeSource
	// For describeForMasking, the portal the following Execute reads and whether it was bound since its last
	// Execute, which makes it a new query rather than a resumed one.
	portal string
	fresh  bool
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
	p.mutex.Lock()
	defer p.mutex.Unlock()

	switch m := msg.(type) {
	case *pgproto3.Bind:
		if p.boundPortals == nil {
			p.boundPortals = map[string]bool{}
		}
		p.boundPortals[m.DestinationPortal] = true
	case *pgproto3.Describe:
		p.describes = append(p.describes, describeEntry{source: describeForClient})
	case *pgproto3.Execute:
		fresh := p.boundPortals[m.Portal]
		delete(p.boundPortals, m.Portal)
		p.describes = append(p.describes, describeEntry{source: describeForMasking, portal: m.Portal, fresh: fresh})
		return &pgproto3.Describe{ObjectType: 'P', Name: m.Portal}
	case *pgproto3.Sync, *pgproto3.Query, *pgproto3.FunctionCall:
		p.describes = append(p.describes, describeEntry{source: syncPoint})
	}
	return nil
}

// filterServerMessage returns what to forward for one server message, which can be nothing, the message, or
// a notice followed by it.
func (p *PostgresProxy) filterServerMessage(msg pgproto3.BackendMessage) []pgproto3.BackendMessage {
	out := p.maskServerMessage(msg)
	if out == nil {
		return nil
	}
	if notice := p.pendingNotice; notice != nil {
		p.pendingNotice = nil
		return []pgproto3.BackendMessage{notice, out}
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

func (p *PostgresProxy) maskServerMessage(msg pgproto3.BackendMessage) pgproto3.BackendMessage {
	if ready, ok := msg.(*pgproto3.ReadyForQuery); ok {
		p.discarding = false
		p.resetRowCount()
		p.countedPortal = nil
		// Portals end with their transaction.
		if ready.TxStatus == 'I' {
			clear(p.portalRows)
		}
		p.forgetCatalog()
		p.popThroughSync()
		return msg
	}
	if p.discarding {
		return nil
	}

	switch m := msg.(type) {
	case *pgproto3.RowDescription:
		p.rowColumns = p.rowColumns[:0]
		for i, field := range m.Fields {
			p.rowColumns = append(p.rowColumns, pgColumnFormat{
				typeOID: field.DataTypeOID,
				binary:  field.Format == pgtype.BinaryFormatCode,
				masked:  p.columnMasked(field),
			})
			// Dynamic SQL behind a cursor can name a column after a value.
			m.Fields[i].Name = p.maskBytes(field.Name)
		}
		entry, ok := p.popDescribe()
		p.startRowCount(entry, ok)
		return answerFor(entry, ok, msg)
	case *pgproto3.NoData:
		p.rowColumns = p.rowColumns[:0]
		entry, ok := p.popDescribe()
		p.startRowCount(entry, ok)
		return answerFor(entry, ok, msg)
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
				if isText && keepsValidJSON(column, []byte(masking.Placeholder)) {
					m.Values[i] = []byte(masking.Placeholder)
				} else {
					m.Values[i] = nil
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
			}
		}
	case *pgproto3.PortalSuspended:
		// A client reading through a cursor, like the Data Explorer, can close the portal before the statement
		// completes, so it would never see the notice sent with CommandComplete.
		if p.config.MaxRows > 0 && p.rowsSeen > p.config.MaxRows && !p.capNoticeSent {
			p.pendingNotice = p.rowCapNotice(fmt.Sprintf(
				"Infisical: returned %d rows and held back the rest (Max Rows Returned)", p.config.MaxRows))
		}
		p.saveRowCount()
	case *pgproto3.CommandComplete:
		if p.config.MaxRows > 0 && p.rowsSeen > p.config.MaxRows {
			m.CommandTag = rewriteRowCount(m.CommandTag, p.config.MaxRows)
			if !p.capNoticeSent {
				p.pendingNotice = p.rowCapNotice(fmt.Sprintf(
					"Infisical: returned %d of %d rows (Max Rows Returned)", p.config.MaxRows, p.rowsSeen))
			}
		}
		p.endRowCount()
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
		p.closeAfterReply = true
		return &pgproto3.ErrorResponse{
			Severity: "FATAL",
			Code:     "42501",
			Message:  "Replication is blocked because this account masks or limits query output",
		}
	case *pgproto3.FunctionCallResponse:
		// A fastpath call, such as a large object read, has no source column.
		if p.config.ColumnRules.ShowOnly() {
			m.Result = nil
		} else if masked := p.maskBytes(m.Result); !bytes.Equal(masked, m.Result) {
			m.Result = nil
		}
	case *pgproto3.NotificationResponse:
		p.maskStrings(&m.Channel, &m.Payload)
		if p.config.ColumnRules != nil && m.Payload != "" {
			m.Payload = masking.Placeholder
		}
	case *pgproto3.ParameterStatus:
		// The one reported parameter a query can set to arbitrary text, through set_config.
		if m.Name == "application_name" {
			m.Value = p.maskString(m.Value)
			if p.config.ColumnRules != nil && m.Value != "" {
				m.Value = masking.Placeholder
			}
		}
	case *pgproto3.ErrorResponse:
		// An error aborts the transaction, and its portals with it.
		p.resetRowCount()
		p.countedPortal = nil
		clear(p.portalRows)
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
		hideErrorText(e)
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

// SQLSTATE classes whose messages name objects and settings but never quote a stored value.
var pgValueFreeErrorClasses = map[string]bool{
	"08": true, "0A": true, "25": true, "26": true, "28": true, "2D": true, "34": true, "3D": true, "3F": true,
	"40": true, "42": true, "53": true, "54": true, "55": true, "57": true, "58": true,
}

const pgHiddenErrorText = "The database's message is hidden because this account masks columns"

// Column rules can't trace a value into error text: a failed cast or a duplicate key quotes the value, and
// RAISE can print anything. An error raised inside a function or dynamic SQL (it has a Where or an internal
// query) can quote SQL built from values, so only errors in the client's own statement keep their message.
// The code stays, so clients still know what went wrong.
func hideErrorText(e *pgproto3.ErrorResponse) {
	ownStatement := e.Where == "" && e.InternalQuery == ""
	if !ownStatement || len(e.Code) < 2 || !pgValueFreeErrorClasses[e.Code[:2]] {
		e.Message = pgHiddenErrorText
	}
	e.Detail, e.Hint, e.Where, e.InternalQuery = "", "", "", ""
	clear(e.UnknownFields)
}

func (p *PostgresProxy) maskStrings(fields ...*string) {
	for _, field := range fields {
		*field = p.maskString(*field)
	}
}

// Outside an extended batch a RowDescription answers a simple query, so there is no entry and it goes to
// the client.
func (p *PostgresProxy) popDescribe() (describeEntry, bool) {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	if len(p.describes) == 0 || p.describes[0].source == syncPoint {
		return describeEntry{}, false
	}
	entry := p.describes[0]
	p.describes = p.describes[1:]
	return entry, true
}

func answerFor(entry describeEntry, ok bool, msg pgproto3.BackendMessage) pgproto3.BackendMessage {
	if ok && entry.source == describeForMasking {
		return nil
	}
	return msg
}

// After an error the server skips the rest of the batch, so its pending answers never arrive.
func (p *PostgresProxy) popThroughSync() {
	p.mutex.Lock()
	defer p.mutex.Unlock()

	for len(p.describes) > 0 {
		source := p.describes[0].source
		p.describes = p.describes[1:]
		if source == syncPoint {
			return
		}
	}
}
