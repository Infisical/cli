package broker

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
)

const (
	dnsTimeout = 5 * time.Second
	// Short, so that clients find the real addresses again soon after their resolver is set back.
	dnsTTL = 60
)

// dnsServer answers every name with the broker's own address, so a client that uses it as its resolver
// connects to the broker for every host. It never asks another server, so a name can't carry data out.
type dnsServer struct{ address [4]byte }

func (d *dnsServer) serveUDP(pc net.PacketConn) error {
	// On a socket for every address, the reply must leave from the address the query came to, or the client
	// drops it. A system that can't tell which address that was sends from the socket's own address.
	conn := ipv4.NewPacketConn(pc)
	knowsDst := conn.SetControlMessage(ipv4.FlagDst, true) == nil
	buf := make([]byte, 4096)
	for {
		n, received, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		response := d.answer(buf[:n])
		if response == nil {
			continue
		}
		if knowsDst && received != nil {
			if _, err := conn.WriteTo(response, &ipv4.ControlMessage{Src: received.Dst}, addr); err == nil {
				continue
			}
		}
		_, _ = conn.WriteTo(response, nil, addr)
	}
}

func (d *dnsServer) serveTCP(l net.Listener) error {
	return acceptLoop(l, func(conn net.Conn) {
		defer conn.Close()
		for {
			_ = conn.SetDeadline(time.Now().Add(dnsTimeout))
			query, err := readDNSFrame(conn)
			if err != nil {
				return
			}
			response := d.answer(query)
			if response == nil || writeDNSFrame(conn, response) != nil {
				return
			}
		}
	})
}

func (d *dnsServer) answer(query []byte) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil || header.Response {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return nil
	}
	code := dnsmessage.RCodeSuccess
	if _, err := parser.Question(); err != dnsmessage.ErrSectionDone {
		code = dnsmessage.RCodeFormatError
	} else if header.OpCode != 0 {
		code = dnsmessage.RCodeNotImplemented
	}

	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID: header.ID, Response: true, OpCode: header.OpCode,
		RecursionDesired: header.RecursionDesired, RecursionAvailable: true, RCode: code,
	})
	builder.EnableCompression()
	if builder.StartQuestions() != nil || builder.Question(question) != nil {
		return nil
	}
	// Only A has an answer. An AAAA answer would be an address the broker does not listen on, and an HTTPS
	// record could turn on Encrypted Client Hello, which hides the server name. Every other type gets an
	// empty answer with no error: a refusal makes some resolvers fail the lookup of the A record too.
	if code == dnsmessage.RCodeSuccess && question.Type == dnsmessage.TypeA && question.Class == dnsmessage.ClassINET {
		record := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: dnsTTL}
		if builder.StartAnswers() != nil || builder.AResource(record, dnsmessage.AResource{A: d.address}) != nil {
			return nil
		}
	}
	response, err := builder.Finish()
	if err != nil {
		return nil
	}
	return response
}

func readDNSFrame(r io.Reader) ([]byte, error) {
	var length uint16
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	frame := make([]byte, length)
	_, err := io.ReadFull(r, frame)
	return frame, err
}

func writeDNSFrame(w io.Writer, message []byte) error {
	frame := make([]byte, 2+len(message))
	binary.BigEndian.PutUint16(frame, uint16(len(message)))
	copy(frame[2:], message)
	_, err := w.Write(frame)
	return err
}
