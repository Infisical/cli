package broker

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/ipv4"
)

const dnsTimeout = 5 * time.Second

// dnsFilter answers only for open hosts, so a closed name never reaches a resolver. That closes DNS as a
// way to send data out.
type dnsFilter struct {
	open     func(host string) bool
	warn     bool
	upstream string
	log      *eventLog
}

func (d *dnsFilter) serveUDP(pc net.PacketConn) error {
	// A redirected query came to an address of this machine. The reply must leave from that same address,
	// or the kernel can't map it back to the resolver the client asked and the client drops it.
	conn := ipv4.NewPacketConn(pc)
	if err := conn.SetControlMessage(ipv4.FlagDst, true); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for {
		n, received, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}
		var from *ipv4.ControlMessage
		if received != nil {
			from = &ipv4.ControlMessage{Src: received.Dst}
		}
		query := append([]byte(nil), buf[:n]...)
		go func() {
			if response := d.answer(query, "udp"); response != nil {
				_, _ = conn.WriteTo(response, from, addr)
			}
		}()
	}
}

func (d *dnsFilter) serveTCP(l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer conn.Close()
			for {
				_ = conn.SetDeadline(time.Now().Add(dnsTimeout))
				query, err := readDNSFrame(conn)
				if err != nil {
					return
				}
				response := d.answer(query, "tcp")
				if response == nil || writeDNSFrame(conn, response) != nil {
					return
				}
			}
		}()
	}
}

func (d *dnsFilter) answer(query []byte, network string) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil || header.Response {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return nil
	}
	if _, err := parser.Question(); err != dnsmessage.ErrSectionDone {
		return dnsReply(header, question, dnsmessage.RCodeFormatError)
	}

	host := normalizeHost(question.Name.String())
	if !d.open(host) {
		if !d.warn {
			d.log.write(event{Action: actionDeny, Host: host, Port: "53"})
			return dnsReply(header, question, dnsmessage.RCodeRefused)
		}
		d.log.write(event{Action: actionWarn, Host: host, Port: "53"})
	}
	// Only A is relayed. IPv6 egress is closed, so an AAAA answer would give the client an address that
	// can't work, and an HTTPS record could turn on Encrypted Client Hello, which hides the server name.
	if question.Type != dnsmessage.TypeA || question.Class != dnsmessage.ClassINET {
		return dnsReply(header, question, dnsmessage.RCodeSuccess)
	}
	response, err := d.relay(query, network)
	if err != nil {
		d.log.write(event{Action: actionError, Host: host, Port: "53", Reason: err.Error()})
		return dnsReply(header, question, dnsmessage.RCodeServerFailure)
	}
	return response
}

func (d *dnsFilter) relay(query []byte, network string) ([]byte, error) {
	conn, err := net.DialTimeout(network, d.upstream, dnsTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dnsTimeout))
	if network == "tcp" {
		if err := writeDNSFrame(conn, query); err != nil {
			return nil, err
		}
		return readDNSFrame(conn)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func dnsReply(query dnsmessage.Header, question dnsmessage.Question, code dnsmessage.RCode) []byte {
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID: query.ID, Response: true, OpCode: query.OpCode,
		RecursionDesired: query.RecursionDesired, RecursionAvailable: true, RCode: code,
	})
	if builder.StartQuestions() != nil || builder.Question(question) != nil {
		return nil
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

// parseResolvConf returns the first nameserver that is not on loopback, as host:53.
func parseResolvConf(data string) string {
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if ip := net.ParseIP(fields[1]); ip != nil && !ip.IsLoopback() && ip.To4() != nil {
			return net.JoinHostPort(fields[1], "53")
		}
	}
	return ""
}
