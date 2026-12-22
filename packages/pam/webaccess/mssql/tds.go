package mssql

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf16"

	tds "github.com/Infisical/infisical-merge/packages/pam/handlers/mssql"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
)

// A small TDS client, written instead of using a database/sql driver because the data explorer needs what tedious
// exposed and database/sql hides: DONE, DONEINPROC and DONEPROC apart, rows and server messages as they stream, the
// server's own transaction notices, and attention-based cancel of the running request.

const (
	packetSQLBatch  = 0x01
	packetRPC       = 0x03
	packetReply     = 0x04
	packetAttention = 0x06
	packetLogin7    = 0x10
	packetPrelogin  = 0x12

	tokenReturnStatus  = 0x79
	tokenColMetadata   = 0x81
	tokenOrder         = 0xA9
	tokenError         = 0xAA
	tokenInfo          = 0xAB
	tokenReturnValue   = 0xAC
	tokenLoginAck      = 0xAD
	tokenFeatureExtAck = 0xAE
	tokenRow           = 0xD1
	tokenNbcRow        = 0xD2
	tokenEnvChange     = 0xE3
	tokenSSPI          = 0xED
	tokenFedAuthInfo   = 0xEE
	tokenDone          = 0xFD
	tokenDoneProc      = 0xFE
	tokenDoneInProc    = 0xFF
	tokenTabName       = 0xA4
	tokenColInfo       = 0xA5

	doneMore     = 0x0001
	doneError    = 0x0002
	doneCount    = 0x0010
	doneAttn     = 0x0020
	doneSrvError = 0x0100

	defaultPacketSize = 4096
	cancelTimeout     = 5 * time.Second
	spExecuteSQL      = 10
	plpNull           = 0xFFFFFFFFFFFFFFFF
	maxUShortLen      = 0xFFFF
)

// textSize is what tedious sent as SET TEXTSIZE: a larger value is cut off by the server rather than read whole, and
// still exceeds the result limit.
var textSize = 16*1024*1024*2 + 2

const rerouteMessage = "SQL Server tried to redirect this connection to another server, which browser access doesn't support"

// initialSQL is what tedious ran after login with its default options, so statements behave as they did.
func initialSQL() string {
	return strings.Join([]string{
		"set ansi_nulls on",
		"set ansi_null_dflt_on on",
		"set ansi_padding on",
		"set ansi_warnings on",
		"set arithabort on",
		"set concat_null_yields_null on",
		"set datefirst 7",
		"set dateformat mdy",
		"set implicit_transactions off",
		"set language us_english",
		"set numeric_roundabort off",
		"set quoted_identifier on",
		"set textsize " + strconv.Itoa(textSize),
		"set transaction isolation level read committed",
		"set xact_abort off",
	}, "\n")
}

type column struct {
	name       string
	typeID     byte
	typeName   string
	dataLength int
	precision  int
	// -1 where tedious left it undefined
	scale int
	coll  collation
}

func (c *column) isPLP() bool {
	switch c.typeName {
	case "VarChar", "NVarChar", "VarBinary":
		return c.dataLength == maxUShortLen
	case "Xml", "UDT":
		return true
	}
	return false
}

// requestHandler receives one request's tokens, in order, on the goroutine running the request.
type requestHandler interface {
	columnMetadata(cols []*column)
	// rowBudget is how many raw bytes the next row may hold, or -1 when its rows are not kept
	rowBudget() int
	row(values []any, oversized bool)
	done(rowCount *int64)
	doneInProc(rowCount *int64)
	doneProc()
}

// listeners receive the server's messages, which keep arriving after a cancel, as tedious's connection events did.
type listeners struct {
	info  func(serverMessage)
	error func(serverMessage)
}

type packet struct {
	typ     byte
	status  byte
	payload []byte
}

// socketError is a connection that failed or closed mid-request; the connection cannot be used again.
type socketError struct {
	err error
}

func (e *socketError) Error() string {
	return e.err.Error()
}

func (e *socketError) Unwrap() error {
	return e.err
}

type protocolError struct {
	err error
}

type request struct {
	canceled atomic.Bool
	// set by a request timeout before it cancels, so the request fails with it rather than as cancelled
	timeoutErr atomic.Pointer[requestError]
	acked      bool
	// set under tdsConn.mu once the response ended without a cancel, after which no attention may be sent
	finished bool
	errs     []*requestError
	err      error
}

type tdsConn struct {
	nc         net.Conn
	packets    chan packet
	readerDone chan struct{}
	readErr    error

	writeMu    sync.Mutex
	packetSize int

	mu            sync.Mutex
	active        *request
	closed        bool
	inTransaction bool
	txDescriptor  [8]byte
	dbCollation   []byte
	cancelTimer   *time.Timer
	// why the connection was closed, when that is what a request should report
	closeReason error

	requestMu sync.Mutex
}

type connectOptions struct {
	dial     func(ctx context.Context) (net.Conn, error)
	username string
	database string
	timeout  time.Duration
}

// connect logs in through the gateway's proxy, which injects the account's credentials and answers PRELOGIN
// unencrypted, so no password or TLS here.
func connect(ctx context.Context, opts connectOptions) (*tdsConn, error) {
	timeoutErr := &requestError{message: fmt.Sprintf("Failed to connect to SQL Server in %dms", opts.timeout.Milliseconds()), code: codeTimeout}

	dialCtx, cancel := context.WithTimeout(ctx, opts.timeout)
	defer cancel()
	nc, err := opts.dial(dialCtx)
	if err != nil {
		if dialCtx.Err() != nil && ctx.Err() == nil {
			return nil, timeoutErr
		}
		return nil, &requestError{message: fmt.Sprintf("Failed to connect to SQL Server - %s", err.Error()), code: codeSocket}
	}

	c := &tdsConn{
		nc:         nc,
		packets:    make(chan packet, 16),
		readerDone: make(chan struct{}),
		packetSize: defaultPacketSize,
	}
	webaccess.Go(c.Close, c.readLoop)

	var timedOut atomic.Bool
	timer := time.AfterFunc(opts.timeout, func() {
		timedOut.Store(true)
		c.Close()
	})
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()

	err = c.login(opts)
	if err == nil {
		err = c.execBatch(initialSQL(), nil, listeners{}, 0)
	}
	timer.Stop()
	if err != nil {
		c.Close()
		if timedOut.Load() {
			return nil, timeoutErr
		}
		return nil, err
	}
	return c, nil
}

func (c *tdsConn) readLoop() {
	defer close(c.readerDone)
	defer close(c.packets)
	for {
		p, err := tds.ReadPacket(c.nc)
		if err != nil {
			c.readErr = err
			return
		}
		c.packets <- packet{typ: p.Type, status: p.Status, payload: p.Payload}
	}
}

// Dead closes once the connection can no longer be read.
func (c *tdsConn) Dead() <-chan struct{} {
	return c.readerDone
}

func (c *tdsConn) Close() {
	c.mu.Lock()
	already := c.closed
	c.closed = true
	if c.cancelTimer != nil {
		c.cancelTimer.Stop()
	}
	c.mu.Unlock()
	if already {
		return
	}
	_ = c.nc.Close()
	webaccess.Go(nil, func() {
		for range c.packets {
		}
	})
}

func (c *tdsConn) InTransaction() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inTransaction
}

func (c *tdsConn) writeMessage(typ byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	size := c.packetSize - tds.TDSHeaderSize
	id := uint8(1)
	for {
		chunk := payload
		status := uint8(0)
		if len(chunk) > size {
			chunk = chunk[:size]
		} else {
			status = tds.StatusEOM
		}
		pkt := &tds.TDSPacket{Type: typ, Status: status, PacketID: id, Payload: chunk}
		if err := pkt.Write(c.nc); err != nil {
			return &socketError{err: err}
		}
		payload = payload[len(chunk):]
		id++
		if status == tds.StatusEOM {
			return nil
		}
	}
}

func (c *tdsConn) socketErr() error {
	<-c.readerDone
	c.mu.Lock()
	reason := c.closeReason
	c.mu.Unlock()
	if reason != nil {
		return &socketError{err: reason}
	}
	err := c.readErr
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		err = errors.New("socket hang up")
	}
	return &socketError{err: &requestError{message: "Connection lost - " + err.Error(), code: codeSocket}}
}

func (c *tdsConn) prelogin() error {
	if err := c.writeMessage(packetPrelogin, tds.BuildPreloginRequest(tds.EncryptOff)); err != nil {
		return err
	}
	var payload []byte
	for {
		p, ok := <-c.packets
		if !ok {
			return c.socketErr()
		}
		payload = append(payload, p.payload...)
		if p.status&tds.StatusEOM != 0 {
			break
		}
	}
	switch tds.GetPreloginEncryption(payload) {
	case tds.EncryptOff, tds.EncryptNotSup:
		return nil
	}
	return &requestError{message: "SQL Server requires an encrypted connection, which browser access doesn't support", code: codeSocket}
}

func (c *tdsConn) login(opts connectOptions) error {
	if err := c.prelogin(); err != nil {
		return err
	}
	login := &tds.Login7Message{Username: opts.username, AppName: "Infisical PAM", Database: opts.database}
	if err := c.writeMessage(packetLogin7, login.Encode()); err != nil {
		return err
	}
	l := &loginHandler{}
	if err := c.readResponse(&request{}, l, listeners{error: func(m serverMessage) { l.errs = append(l.errs, m) }}); err != nil {
		return err
	}
	if l.routed {
		return &requestError{message: rerouteMessage, code: codeSocket}
	}
	if len(l.errs) > 0 {
		return &requestError{message: l.errs[len(l.errs)-1].Message, code: codeLogin}
	}
	if !l.acked {
		return &requestError{message: "Login failed.", code: codeLogin}
	}
	return nil
}

type loginHandler struct {
	acked  bool
	routed bool
	errs   []serverMessage
}

func (*loginHandler) columnMetadata([]*column) {}
func (*loginHandler) rowBudget() int           { return -1 }
func (*loginHandler) row([]any, bool)          {}
func (*loginHandler) done(*int64)              {}
func (*loginHandler) doneInProc(*int64)        {}
func (*loginHandler) doneProc()                {}

func (c *tdsConn) allHeaders() []byte {
	c.mu.Lock()
	descriptor := c.txDescriptor
	c.mu.Unlock()
	b := make([]byte, 22)
	binary.LittleEndian.PutUint32(b[0:], 22)
	binary.LittleEndian.PutUint32(b[4:], 18)
	binary.LittleEndian.PutUint16(b[8:], 2)
	copy(b[10:18], descriptor[:])
	binary.LittleEndian.PutUint32(b[18:], 1)
	return b
}

func ucs2(s string) []byte {
	units := utf16.Encode([]rune(s))
	b := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(b[2*i:], u)
	}
	return b
}

// execBatch runs a SQL batch, as tedious's execSqlBatch did.
func (c *tdsConn) execBatch(sql string, h requestHandler, l listeners, timeout time.Duration) error {
	payload := append(c.allHeaders(), ucs2(sql)...)
	return c.exec(packetSQLBatch, payload, h, l, timeout)
}

// execSQL runs a statement with nvarchar parameters through sp_executesql, as tedious's execSql did.
func (c *tdsConn) execSQL(sql string, params [][2]string, h requestHandler, l listeners, timeout time.Duration) error {
	c.mu.Lock()
	coll := c.dbCollation
	c.mu.Unlock()
	if len(coll) != 5 {
		coll = make([]byte, 5)
	}

	payload := c.allHeaders()
	payload = binary.LittleEndian.AppendUint16(payload, 0xFFFF)
	payload = binary.LittleEndian.AppendUint16(payload, spExecuteSQL)
	payload = binary.LittleEndian.AppendUint16(payload, 0)

	appendParam := func(name, value string) {
		encodedName := ucs2(name)
		payload = append(payload, byte(len(encodedName)/2))
		payload = append(payload, encodedName...)
		payload = append(payload, 0)
		data := ucs2(value)
		length := max(len(data)/2, 1)
		payload = append(payload, 0xE7)
		if length <= 4000 {
			payload = binary.LittleEndian.AppendUint16(payload, uint16(length*2))
			payload = append(payload, coll...)
			payload = binary.LittleEndian.AppendUint16(payload, uint16(len(data)))
			payload = append(payload, data...)
			return
		}
		payload = binary.LittleEndian.AppendUint16(payload, maxUShortLen)
		payload = append(payload, coll...)
		payload = binary.LittleEndian.AppendUint64(payload, uint64(len(data)))
		payload = binary.LittleEndian.AppendUint32(payload, uint32(len(data)))
		payload = append(payload, data...)
		payload = binary.LittleEndian.AppendUint32(payload, 0)
	}

	declarations := make([]string, len(params))
	for i, p := range params {
		length := max(jsLength(p[1]), 1)
		declaration := "nvarchar(max)"
		if length <= 4000 {
			declaration = fmt.Sprintf("nvarchar(%d)", length)
		}
		declarations[i] = "@" + p[0] + " " + declaration
	}
	appendParam("@statement", sql)
	if len(params) > 0 {
		appendParam("@params", strings.Join(declarations, ", "))
		for _, p := range params {
			appendParam("@"+p[0], p[1])
		}
	}
	return c.exec(packetRPC, payload, h, l, timeout)
}

func (c *tdsConn) exec(typ byte, payload []byte, h requestHandler, l listeners, timeout time.Duration) error {
	c.requestMu.Lock()
	defer c.requestMu.Unlock()

	req := &request{}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return c.socketErr()
	}
	c.active = req
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.active = nil
		if c.cancelTimer != nil {
			c.cancelTimer.Stop()
			c.cancelTimer = nil
		}
		c.mu.Unlock()
	}()

	if err := c.writeMessage(typ, payload); err != nil {
		c.Close()
		return c.socketErr()
	}

	var requestTimer *time.Timer
	if timeout > 0 {
		requestTimer = time.AfterFunc(timeout, func() {
			req.timeoutErr.Store(&requestError{message: fmt.Sprintf("Timeout: Request failed to complete in %dms", timeout.Milliseconds()), code: codeTimeout})
			c.cancelRequest(req)
		})
	}
	if h == nil {
		h = &loginHandler{}
	}
	err := c.readResponse(req, &firstPacketHandler{requestHandler: h, onFirst: func() {
		if requestTimer != nil {
			requestTimer.Stop()
		}
	}}, l)
	if requestTimer != nil {
		requestTimer.Stop()
	}
	if err != nil {
		var se *socketError
		if errors.As(err, &se) {
			c.Close()
		}
		return err
	}
	if req.canceled.Load() {
		if timeoutErr := req.timeoutErr.Load(); timeoutErr != nil {
			return timeoutErr
		}
		return errCanceled
	}
	return req.err
}

type firstPacketHandler struct {
	requestHandler
	onFirst func()
}

// Cancel stops the running request, if any, with an attention, as tedious's cancel() did.
func (c *tdsConn) Cancel() {
	c.mu.Lock()
	req := c.active
	c.mu.Unlock()
	if req != nil {
		c.cancelRequest(req)
	}
}

// cancelRequest sends the attention under mu, so it cannot race the response's end and leave an acknowledgement
// that the next request would read as its own response.
func (c *tdsConn) cancelRequest(req *request) {
	c.mu.Lock()
	if req.finished || c.closed || !req.canceled.CompareAndSwap(false, true) {
		c.mu.Unlock()
		return
	}
	err := c.writeMessage(packetAttention, nil)
	c.mu.Unlock()
	if err != nil {
		c.Close()
		return
	}
	c.mu.Lock()
	if c.active == req && !c.closed {
		c.cancelTimer = time.AfterFunc(cancelTimeout, func() {
			c.mu.Lock()
			stillActive := c.active == req
			c.mu.Unlock()
			if stillActive {
				c.mu.Lock()
				c.closeReason = &requestError{message: fmt.Sprintf("Failed to cancel request in %dms", cancelTimeout.Milliseconds()), code: codeTimeout}
				c.mu.Unlock()
				c.Close()
			}
		})
	}
	c.mu.Unlock()
}

// readResponse reads tokens until the response ends: the end of the message, and after a cancel also the
// server's acknowledgement of the attention, which may arrive in a later message.
func (c *tdsConn) readResponse(req *request, h requestHandler, l listeners) (err error) {
	r := &tokenReader{c: c}
	defer func() {
		if rec := recover(); rec != nil {
			switch e := rec.(type) {
			case *socketError:
				err = e
			case protocolError:
				c.Close()
				err = &socketError{err: e.err}
			default:
				panic(rec)
			}
		}
	}()

	if fp, ok := h.(*firstPacketHandler); ok {
		r.onFirstPacket = fp.onFirst
		h = fp.requestHandler
	}

	var columns []*column
	for {
		if r.atEndOfMessage() {
			c.mu.Lock()
			if !req.canceled.Load() {
				req.finished = true
			}
			c.mu.Unlock()
			if req.finished || req.acked {
				return nil
			}
			r.nextMessage()
			continue
		}
		token := r.byte()
		switch token {
		case tokenColMetadata:
			columns = r.colMetadata()
			if !req.canceled.Load() {
				h.columnMetadata(columns)
			}
		case tokenRow, tokenNbcRow:
			budget := -1
			canceled := req.canceled.Load()
			if !canceled {
				budget = h.rowBudget()
			}
			values, oversized, kept := r.row(columns, token == tokenNbcRow, budget)
			if !canceled && kept && !req.canceled.Load() {
				h.row(values, oversized)
			}
		case tokenDone, tokenDoneProc, tokenDoneInProc:
			status := r.uint16()
			_ = r.uint16()
			count := r.uint64()
			if status&doneAttn != 0 {
				req.acked = true
			}
			if req.canceled.Load() {
				continue
			}
			var rowCount *int64
			if status&doneCount != 0 {
				n := int64(count)
				rowCount = &n
			}
			if token != tokenDoneInProc && status&doneError != 0 && req.err == nil {
				req.err = errUnknown
			}
			switch token {
			case tokenDone:
				h.done(rowCount)
			case tokenDoneInProc:
				h.doneInProc(rowCount)
			default:
				h.doneProc()
			}
		case tokenError, tokenInfo:
			msg := r.serverMessage()
			if token == tokenInfo {
				if l.info != nil {
					l.info(msg)
				}
				continue
			}
			if l.error != nil {
				l.error(msg)
			}
			if !req.canceled.Load() {
				req.errs = append(req.errs, newServerError(msg))
				if len(req.errs) > 1 {
					req.err = &aggregateError{errs: append([]*requestError(nil), req.errs...)}
				} else {
					req.err = req.errs[0]
				}
			}
		case tokenEnvChange:
			c.envChange(r, h)
		case tokenLoginAck:
			r.skip(int(r.uint16()))
			if lh, ok := h.(*loginHandler); ok {
				lh.acked = true
			}
		case tokenReturnStatus:
			r.skip(4)
		case tokenOrder, tokenTabName, tokenColInfo, tokenSSPI, tokenFedAuthInfo:
			if token == tokenFedAuthInfo {
				r.skip(int(r.uint32()))
			} else {
				r.skip(int(r.uint16()))
			}
		case tokenFeatureExtAck:
			for {
				id := r.byte()
				if id == 0xFF {
					break
				}
				r.skip(int(r.uint32()))
			}
		case tokenReturnValue:
			r.returnValue()
		default:
			panic(protocolError{err: fmt.Errorf("unexpected token 0x%02X from SQL Server", token)})
		}
	}
}

func (c *tdsConn) envChange(r *tokenReader, h requestHandler) {
	body := r.bytes(int(r.uint16()))
	if len(body) == 0 {
		return
	}
	value := func(at, unit int) ([]byte, int) {
		if at >= len(body) {
			return nil, at
		}
		n := int(body[at]) * unit
		if at+1+n > len(body) {
			return nil, len(body)
		}
		return body[at+1 : at+1+n], at + 1 + n
	}
	switch body[0] {
	case 4:
		v, _ := value(1, 2)
		if size, err := strconv.Atoi(decodeUCS2(v)); err == nil && size > tds.TDSHeaderSize && size <= tds.MaxPacketSize {
			c.writeMu.Lock()
			c.packetSize = size
			c.writeMu.Unlock()
		}
	case 7:
		v, _ := value(1, 1)
		c.mu.Lock()
		c.dbCollation = append([]byte(nil), v...)
		c.mu.Unlock()
	case 8:
		v, _ := value(1, 1)
		c.mu.Lock()
		c.inTransaction = true
		c.txDescriptor = [8]byte{}
		copy(c.txDescriptor[:], v)
		c.mu.Unlock()
	case 9, 10:
		c.mu.Lock()
		c.inTransaction = false
		c.txDescriptor = [8]byte{}
		c.mu.Unlock()
	case 20:
		if lh, ok := h.(*loginHandler); ok {
			lh.routed = true
		}
	}
}

// tokenReader reads one response's token stream across its packets.
type tokenReader struct {
	c             *tdsConn
	buf           []byte
	eom           bool
	started       bool
	onFirstPacket func()
}

func (r *tokenReader) fill() {
	for len(r.buf) == 0 {
		if r.eom {
			panic(protocolError{err: errors.New("the response from SQL Server ended mid-token")})
		}
		r.readPacket()
	}
}

func (r *tokenReader) readPacket() {
	p, ok := <-r.c.packets
	if !ok {
		panic(r.c.socketErr())
	}
	if !r.started {
		r.started = true
		if r.onFirstPacket != nil {
			r.onFirstPacket()
		}
	}
	if p.typ != packetReply {
		panic(protocolError{err: fmt.Errorf("unexpected packet type 0x%02X from SQL Server", p.typ)})
	}
	r.buf = p.payload
	r.eom = p.status&tds.StatusEOM != 0
}

func (r *tokenReader) atEndOfMessage() bool {
	for len(r.buf) == 0 {
		if r.eom {
			return true
		}
		r.readPacket()
	}
	return false
}

func (r *tokenReader) nextMessage() {
	r.eom = false
	r.buf = nil
}

func (r *tokenReader) byte() byte {
	r.fill()
	b := r.buf[0]
	r.buf = r.buf[1:]
	return b
}

func (r *tokenReader) read(dst []byte) {
	for len(dst) > 0 {
		r.fill()
		n := copy(dst, r.buf)
		r.buf = r.buf[n:]
		dst = dst[n:]
	}
}

func (r *tokenReader) skip(n int) {
	for n > 0 {
		r.fill()
		k := min(n, len(r.buf))
		r.buf = r.buf[k:]
		n -= k
	}
}

// bytes reads n bytes without trusting n for the allocation, since it comes off the wire.
func (r *tokenReader) bytes(n int) []byte {
	out := make([]byte, 0, min(n, 1<<20))
	for len(out) < n {
		r.fill()
		k := min(n-len(out), len(r.buf))
		out = append(out, r.buf[:k]...)
		r.buf = r.buf[k:]
	}
	return out
}

func (r *tokenReader) uint16() uint16 {
	var b [2]byte
	r.read(b[:])
	return binary.LittleEndian.Uint16(b[:])
}

func (r *tokenReader) uint32() uint32 {
	var b [4]byte
	r.read(b[:])
	return binary.LittleEndian.Uint32(b[:])
}

func (r *tokenReader) uint64() uint64 {
	var b [8]byte
	r.read(b[:])
	return binary.LittleEndian.Uint64(b[:])
}

func (r *tokenReader) bVarChar() string {
	return decodeUCS2(r.bytes(int(r.byte()) * 2))
}

func (r *tokenReader) usVarChar() string {
	return decodeUCS2(r.bytes(int(r.uint16()) * 2))
}

func (r *tokenReader) serverMessage() serverMessage {
	_ = r.uint16()
	var m serverMessage
	m.Number = int32(r.uint32())
	m.State = r.byte()
	m.Class = r.byte()
	m.Message = r.usVarChar()
	m.ServerName = r.bVarChar()
	m.ProcName = r.bVarChar()
	m.LineNumber = int32(r.uint32())
	return m
}

var typeNames = map[byte]string{
	0x1F: "Null", 0x30: "TinyInt", 0x32: "Bit", 0x34: "SmallInt", 0x38: "Int", 0x3A: "SmallDateTime", 0x3B: "Real",
	0x3C: "Money", 0x3D: "DateTime", 0x3E: "Float", 0x37: "Decimal", 0x3F: "Numeric", 0x7A: "SmallMoney",
	0x7F: "BigInt", 0x22: "Image", 0x23: "Text", 0x24: "UniqueIdentifier", 0x26: "IntN", 0x63: "NText", 0x68: "BitN",
	0x6A: "DecimalN", 0x6C: "NumericN", 0x6D: "FloatN", 0x6E: "MoneyN", 0x6F: "DateTimeN", 0xA5: "VarBinary",
	0xA7: "VarChar", 0xAD: "Binary", 0xAF: "Char", 0xE7: "NVarChar", 0xEF: "NChar", 0xF1: "Xml", 0x29: "Time",
	0x28: "Date", 0x2A: "DateTime2", 0x2B: "DateTimeOffset", 0xF0: "UDT", 0x62: "Variant",
}

// typeInfo reads a column's TYPE_INFO the way tedious's metadata parser did.
func (r *tokenReader) typeInfo() *column {
	typeID := r.byte()
	name, ok := typeNames[typeID]
	if !ok {
		panic(protocolError{err: fmt.Errorf("Unrecognised data type 0x%02X", typeID)})
	}
	col := &column{typeID: typeID, typeName: name, dataLength: -1, precision: -1, scale: -1}
	switch name {
	case "IntN", "FloatN", "MoneyN", "BitN", "UniqueIdentifier", "DateTimeN":
		col.dataLength = int(r.byte())
	case "Variant":
		col.dataLength = int(r.uint32())
	case "VarChar", "Char", "NVarChar", "NChar":
		col.dataLength = int(r.uint16())
		col.coll = parseCollation(r.bytes(5))
	case "Text", "NText":
		col.dataLength = int(r.uint32())
		col.coll = parseCollation(r.bytes(5))
	case "VarBinary", "Binary":
		col.dataLength = int(r.uint16())
	case "Image":
		col.dataLength = int(r.uint32())
	case "Xml":
		if r.byte() == 0x01 {
			r.bVarChar()
			r.bVarChar()
			r.usVarChar()
		}
	case "Time", "DateTime2", "DateTimeOffset":
		col.scale = int(r.byte())
	case "DecimalN", "NumericN":
		col.dataLength = int(r.byte())
		col.precision = int(r.byte())
		col.scale = int(r.byte())
	case "UDT":
		col.dataLength = int(r.uint16())
		r.bVarChar()
		r.bVarChar()
		r.bVarChar()
		r.usVarChar()
	}
	return col
}

func (r *tokenReader) colMetadata() []*column {
	count := int(r.uint16())
	if count == 0xFFFF {
		return nil
	}
	cols := make([]*column, 0, min(count, 4096))
	for i := 0; i < count; i++ {
		_ = r.uint32()
		_ = r.uint16()
		col := r.typeInfo()
		if col.typeName == "Text" || col.typeName == "NText" || col.typeName == "Image" {
			parts := int(r.byte())
			for j := 0; j < parts; j++ {
				r.usVarChar()
			}
		}
		col.name = r.bVarChar()
		cols = append(cols, col)
	}
	return cols
}

func (r *tokenReader) returnValue() {
	_ = r.uint16()
	r.bVarChar()
	_ = r.byte()
	_ = r.uint32()
	_ = r.uint16()
	col := r.typeInfo()
	r.value(col, -1)
}

// row reads a ROW or NBCROW. Once the row's raw size passes budget, the remaining values are skipped instead of
// decoded, and the row comes back oversized; with a negative budget nothing is decoded and kept is false.
func (r *tokenReader) row(cols []*column, nbc bool, budget int) (values []any, oversized, kept bool) {
	var nulls []byte
	if nbc {
		nulls = r.bytes((len(cols) + 7) / 8)
	}
	keep := budget >= 0
	if keep {
		values = make([]any, len(cols))
	}
	used := 0
	for i, col := range cols {
		if nbc && nulls[i/8]&(1<<(i%8)) != 0 {
			continue
		}
		if !keep || oversized {
			r.value(col, -2)
			continue
		}
		v := r.value(col, budget-used)
		if v == errOversized {
			oversized = true
			continue
		}
		values[i] = v
		used += rawBytes(v)
		if used > budget {
			oversized = true
		}
	}
	return values, oversized, keep
}

type oversizedMarker struct{}

var errOversized = &oversizedMarker{}

// rawBytes is the row size estimate taken before formatting: a string's length, and twice a buffer's.
func rawBytes(v any) int {
	switch value := v.(type) {
	case string:
		return jsLength(value)
	case []byte:
		return len(value) * 2
	}
	return 0
}

// value decodes one value as tedious did. A budget of -2 skips it; a non-negative budget lets a large PLP value stop
// being read into memory once it certainly passes the budget, returning errOversized.
func (r *tokenReader) value(col *column, budget int) any {
	if col.isPLP() {
		return r.plp(col, budget)
	}
	skip := budget == -2
	readN := func(n int) []byte {
		if skip {
			r.skip(n)
			return nil
		}
		return r.bytes(n)
	}

	switch col.typeName {
	case "Null":
		return nil
	case "TinyInt", "Bit", "SmallInt", "Int", "BigInt", "Real", "Float", "SmallMoney", "Money", "SmallDateTime", "DateTime":
		return decodeFixed(col.typeName, readN(fixedLength(col.typeName)), skip)
	case "IntN", "FloatN", "MoneyN", "BitN", "DateTimeN":
		n := int(r.byte())
		if n == 0 {
			return nil
		}
		return decodeFixed(nullableBase(col.typeName, n), readN(n), skip)
	case "UniqueIdentifier":
		n := int(r.byte())
		if n == 0 {
			return nil
		}
		b := readN(n)
		if skip {
			return nil
		}
		if n != 16 {
			panic(protocolError{err: fmt.Errorf("Unsupported guid size %d", n-1)})
		}
		return guidString(b)
	case "VarChar", "Char", "NVarChar", "NChar", "VarBinary", "Binary":
		n := int(r.uint16())
		if n == maxUShortLen {
			return nil
		}
		b := readN(n)
		if skip {
			return nil
		}
		return decodeBytes(col, b)
	case "Text", "NText", "Image":
		ptr := int(r.byte())
		if ptr == 0 {
			return nil
		}
		r.skip(ptr + 8)
		b := readN(int(r.uint32()))
		if skip {
			return nil
		}
		return decodeBytes(col, b)
	case "Date", "Time", "DateTime2", "DateTimeOffset":
		n := int(r.byte())
		if n == 0 {
			return nil
		}
		b := readN(n)
		if skip {
			return nil
		}
		return decodeTemporal(col.typeName, b, col.scale)
	case "DecimalN", "NumericN":
		n := int(r.byte())
		if n == 0 {
			return nil
		}
		b := readN(n)
		if skip {
			return nil
		}
		return decodeNumeric(b, col.scale)
	case "Variant":
		n := int(r.uint32())
		if n == 0 {
			return nil
		}
		b := readN(n)
		if skip {
			return nil
		}
		return decodeVariant(b)
	}
	panic(protocolError{err: fmt.Errorf("Invalid type %s", col.typeName)})
}

func (r *tokenReader) plp(col *column, budget int) any {
	total := r.uint64()
	if total == plpNull {
		return nil
	}
	skip := budget == -2
	var data []byte
	read := 0
	for {
		chunk := int(r.uint32())
		if chunk == 0 {
			break
		}
		read += chunk
		if !skip && budget >= 0 && plpLowerBound(col, read) > budget {
			skip = true
			data = nil
		}
		if skip {
			r.skip(chunk)
			continue
		}
		data = append(data, r.bytes(chunk)...)
	}
	if skip {
		if budget == -2 {
			return nil
		}
		return errOversized
	}
	if data == nil {
		data = []byte{}
	}
	return decodeBytes(col, data)
}

// plpLowerBound is the least raw size n bytes of a column's data can decode to.
func plpLowerBound(col *column, n int) int {
	switch col.typeName {
	case "NVarChar", "Xml":
		return n / 2
	case "VarChar":
		return n / 3
	}
	return n * 2
}

func decodeBytes(col *column, b []byte) any {
	switch col.typeName {
	case "VarChar", "Char", "Text":
		return col.coll.decode(b)
	case "NVarChar", "NChar", "NText", "Xml":
		return decodeUCS2(b)
	}
	return b
}

func fixedLength(typeName string) int {
	switch typeName {
	case "TinyInt", "Bit":
		return 1
	case "SmallInt":
		return 2
	case "Int", "Real", "SmallMoney", "SmallDateTime":
		return 4
	}
	return 8
}

func nullableBase(typeName string, n int) string {
	switch typeName {
	case "IntN":
		switch n {
		case 1:
			return "TinyInt"
		case 2:
			return "SmallInt"
		case 4:
			return "Int"
		case 8:
			return "BigInt"
		}
	case "FloatN":
		switch n {
		case 4:
			return "Real"
		case 8:
			return "Float"
		}
	case "MoneyN":
		switch n {
		case 4:
			return "SmallMoney"
		case 8:
			return "Money"
		}
	case "BitN":
		if n == 1 {
			return "Bit"
		}
	case "DateTimeN":
		switch n {
		case 4:
			return "SmallDateTime"
		case 8:
			return "DateTime"
		}
	}
	panic(protocolError{err: fmt.Errorf("Unsupported dataLength %d for %s", n, typeName)})
}
