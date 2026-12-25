package mssql

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"

	tds "github.com/Infisical/infisical-merge/packages/pam/handlers/mssql"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess"
)

// fakeServer speaks just enough TDS to stand in for the gateway's proxy and a server behind it.
type fakeServer struct {
	// loginReply is the token stream answering LOGIN7; nil sends a plain LOGINACK
	loginReply []byte
	// closeAfterLogin7 drops the connection instead of answering LOGIN7
	closeAfterLogin7 bool
	// respond answers a request; returning nil waits for an attention instead
	respond func(sql string, conn *fakeServerConn) []byte

	dials atomic.Int32
	mu    sync.Mutex
	conns []*fakeServerConn
	sqls  []string
}

type fakeServerConn struct {
	net.Conn
	attention chan struct{}
}

func (s *fakeServer) dial(ctx context.Context) (net.Conn, error) {
	s.dials.Add(1)
	return webaccess.PipeDial(context.Background(), func(_ context.Context, conn net.Conn) error {
		s.serve(conn)
		return nil
	}, nil)(ctx)
}

func (s *fakeServer) received() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.sqls...)
}

func (s *fakeServer) dropAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		c.Close()
	}
}

func readMessage(conn net.Conn) (byte, []byte, error) {
	var payload []byte
	for {
		p, err := tds.ReadPacket(conn)
		if err != nil {
			return 0, nil, err
		}
		payload = append(payload, p.Payload...)
		if p.IsEOM() {
			return p.Type, payload, nil
		}
	}
}

func writeReply(conn net.Conn, payload []byte) {
	pkt := &tds.TDSPacket{Type: packetReply, Status: tds.StatusEOM, PacketID: 1, Payload: payload}
	_ = pkt.Write(conn)
}

func (s *fakeServer) serve(conn net.Conn) {
	c := &fakeServerConn{Conn: conn, attention: make(chan struct{}, 1)}
	s.mu.Lock()
	s.conns = append(s.conns, c)
	s.mu.Unlock()
	defer conn.Close()

	if _, _, err := readMessage(conn); err != nil {
		return
	}
	writeReply(conn, tds.BuildPreloginResponse(tds.EncryptNotSup))
	if _, _, err := readMessage(conn); err != nil {
		return
	}
	if s.closeAfterLogin7 {
		return
	}
	reply := s.loginReply
	if reply == nil {
		reply = append(loginAckToken(), doneToken(tokenDone, 0, nil)...)
	}
	writeReply(conn, reply)

	requests := make(chan string, 16)
	go func() {
		defer close(requests)
		for {
			typ, payload, err := readMessage(conn)
			if err != nil {
				return
			}
			switch typ {
			case packetAttention:
				c.attention <- struct{}{}
			case packetSQLBatch:
				requests <- tds.ExtractSQL(payload)
			case packetRPC:
				requests <- tds.ExtractRPCText(payload)
			}
		}
	}()
	for sql := range requests {
		s.mu.Lock()
		s.sqls = append(s.sqls, sql)
		s.mu.Unlock()
		var reply []byte
		if s.respond != nil {
			reply = s.respond(sql, c)
		} else {
			reply = doneToken(tokenDone, 0, nil)
		}
		if reply == nil {
			<-c.attention
			reply = doneToken(tokenDone, doneAttn, nil)
		}
		writeReply(conn, reply)
	}
}

func utf16le(s string) []byte {
	return ucs2(s)
}

func loginAckToken() []byte {
	name := utf16le("fake")
	body := append([]byte{1, 0x74, 0x00, 0x00, 0x04, byte(len(name) / 2)}, name...)
	body = append(body, 16, 0, 0, 0)
	out := []byte{tokenLoginAck}
	out = binary.LittleEndian.AppendUint16(out, uint16(len(body)))
	return append(out, body...)
}

func doneToken(token byte, status uint16, rowCount *int64) []byte {
	out := []byte{token}
	if rowCount != nil {
		status |= doneCount
	}
	out = binary.LittleEndian.AppendUint16(out, status)
	out = binary.LittleEndian.AppendUint16(out, 0xC1)
	var n uint64
	if rowCount != nil {
		n = uint64(*rowCount)
	}
	return binary.LittleEndian.AppendUint64(out, n)
}

func envChangeToken(typ byte, newValue, oldValue []byte) []byte {
	body := []byte{typ, byte(len(newValue))}
	body = append(body, newValue...)
	body = append(body, byte(len(oldValue)))
	body = append(body, oldValue...)
	out := []byte{tokenEnvChange}
	out = binary.LittleEndian.AppendUint16(out, uint16(len(body)))
	return append(out, body...)
}

func routingToken(host string, port uint16) []byte {
	server := utf16le(host)
	route := []byte{0}
	route = binary.LittleEndian.AppendUint16(route, port)
	route = binary.LittleEndian.AppendUint16(route, uint16(len(server)/2))
	route = append(route, server...)
	body := []byte{20}
	body = binary.LittleEndian.AppendUint16(body, uint16(len(route)))
	body = append(body, route...)
	body = append(body, 0, 0)
	out := []byte{tokenEnvChange}
	out = binary.LittleEndian.AppendUint16(out, uint16(len(body)))
	return append(out, body...)
}

func messageToken(token byte, number int32, class uint8, message string) []byte {
	body := binary.LittleEndian.AppendUint32(nil, uint32(number))
	body = append(body, 1, class)
	text := utf16le(message)
	body = binary.LittleEndian.AppendUint16(body, uint16(len(text)/2))
	body = append(body, text...)
	body = append(body, 0, 0)
	body = binary.LittleEndian.AppendUint32(body, 1)
	out := []byte{token}
	out = binary.LittleEndian.AppendUint16(out, uint16(len(body)))
	return append(out, body...)
}

// intColumns is a COLMETADATA of nullable int columns.
func intColumns(names ...string) []byte {
	out := []byte{tokenColMetadata}
	out = binary.LittleEndian.AppendUint16(out, uint16(len(names)))
	for _, name := range names {
		out = binary.LittleEndian.AppendUint32(out, 0)
		out = binary.LittleEndian.AppendUint16(out, 1)
		out = append(out, 0x26, 4)
		encoded := utf16le(name)
		out = append(out, byte(len(encoded)/2))
		out = append(out, encoded...)
	}
	return out
}

func intRow(values ...int32) []byte {
	out := []byte{tokenRow}
	for _, v := range values {
		out = append(out, 4)
		out = binary.LittleEndian.AppendUint32(out, uint32(v))
	}
	return out
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
