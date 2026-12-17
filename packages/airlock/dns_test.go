package airlock

import (
	"context"
	"net"
	"runtime"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var testAnswer = [4]byte{10, 9, 8, 7}

func dnsQuery(t *testing.T, name string, qtype dnsmessage.Type, edit func(*dnsmessage.Header, *dnsmessage.Question)) []byte {
	t.Helper()
	header := dnsmessage.Header{ID: 7, RecursionDesired: true}
	question := dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET}
	if edit != nil {
		edit(&header, &question)
	}
	builder := dnsmessage.NewBuilder(nil, header)
	_ = builder.StartQuestions()
	_ = builder.Question(question)
	query, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return query
}

func parseAnswer(t *testing.T, response []byte) (dnsmessage.Header, []dnsmessage.Resource) {
	t.Helper()
	var parser dnsmessage.Parser
	header, err := parser.Start(response)
	if err != nil {
		t.Fatal(err)
	}
	if err := parser.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	answers, err := parser.AllAnswers()
	if err != nil {
		t.Fatal(err)
	}
	return header, answers
}

func TestDNSAnswersEveryNameWithAirlock(t *testing.T) {
	server := &dnsServer{address: testAnswer}
	// A host on the allowlist and one that is not get the same answer: the proxy decides, not the DNS server.
	for _, name := range []string{"example.com.", "closed.example.org.", "_dmarc.example.com.", "a.very.deep.name.example.net."} {
		header, answers := parseAnswer(t, server.answer(dnsQuery(t, name, dnsmessage.TypeA, nil)))
		if header.ID != 7 || !header.Response || header.RCode != dnsmessage.RCodeSuccess || len(answers) != 1 {
			t.Fatalf("%s: header %+v, %d answers", name, header, len(answers))
		}
		record, ok := answers[0].Body.(*dnsmessage.AResource)
		if !ok || record.A != testAnswer || answers[0].Header.Name.String() != name || answers[0].Header.TTL != dnsTTL {
			t.Errorf("%s: answer %+v", name, answers[0])
		}
	}
}

// A resolver that gets an error for the AAAA question fails the whole lookup, also when the A question had an
// answer. So every other type gets an empty answer, never a refusal.
func TestDNSOtherTypesGetAnEmptyAnswer(t *testing.T) {
	server := &dnsServer{address: testAnswer}
	for name, qtype := range map[string]dnsmessage.Type{"AAAA": dnsmessage.TypeAAAA, "HTTPS": dnsmessage.Type(65), "TXT": dnsmessage.TypeTXT, "MX": dnsmessage.TypeMX, "PTR": dnsmessage.TypePTR} {
		header, answers := parseAnswer(t, server.answer(dnsQuery(t, "example.com.", qtype, nil)))
		if header.RCode != dnsmessage.RCodeSuccess || len(answers) != 0 {
			t.Errorf("%s: code %v, %d answers, want success and none", name, header.RCode, len(answers))
		}
	}
	chaos := dnsQuery(t, "example.com.", dnsmessage.TypeA, func(_ *dnsmessage.Header, q *dnsmessage.Question) { q.Class = dnsmessage.ClassCHAOS })
	if header, answers := parseAnswer(t, server.answer(chaos)); header.RCode != dnsmessage.RCodeSuccess || len(answers) != 0 {
		t.Errorf("an A question in another class: code %v, %d answers", header.RCode, len(answers))
	}
}

func TestDNSRefusesWhatIsNotOneQuestion(t *testing.T) {
	server := &dnsServer{address: testAnswer}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7})
	_ = builder.StartQuestions()
	for _, name := range []string{"one.example.com.", "two.example.com."} {
		_ = builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	}
	two, _ := builder.Finish()
	if header, answers := parseAnswer(t, server.answer(two)); header.RCode != dnsmessage.RCodeFormatError || len(answers) != 0 {
		t.Errorf("two questions: code %v, %d answers", header.RCode, len(answers))
	}
	update := dnsQuery(t, "example.com.", dnsmessage.TypeA, func(h *dnsmessage.Header, _ *dnsmessage.Question) { h.OpCode = 5 })
	if header, answers := parseAnswer(t, server.answer(update)); header.RCode != dnsmessage.RCodeNotImplemented || len(answers) != 0 {
		t.Errorf("another operation: code %v, %d answers", header.RCode, len(answers))
	}
	// No reply at all: an answer to a response would let two servers send packets to each other with no end.
	response := dnsQuery(t, "example.com.", dnsmessage.TypeA, func(h *dnsmessage.Header, _ *dnsmessage.Question) { h.Response = true })
	for name, packet := range map[string][]byte{"a response": response, "not DNS": []byte("GET / HTTP/1.1\r\n"), "empty": nil, "a header only": dnsQuery(t, "example.com.", dnsmessage.TypeA, nil)[:12]} {
		if reply := server.answer(packet); reply != nil {
			t.Errorf("%s got a reply", name)
		}
	}
}

// serveDNS starts the server on real sockets, with UDP and TCP on the same port, as Airlock does. It
// returns the port.
func serveDNS(t *testing.T, address string) string {
	t.Helper()
	host, _, _ := net.SplitHostPort(address)
	// Another program can hold the port that UDP got for TCP, so try another port then.
	for range 50 {
		packets, err := net.ListenPacket("udp4", address)
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(packets.LocalAddr().String())
		// A listener on every address can share its port with another program's listener on 127.0.0.1,
		// which then gets the test's connections. So the port must be free there too.
		probe, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
		if err != nil {
			packets.Close()
			continue
		}
		probe.Close()
		listener, err := net.Listen("tcp4", net.JoinHostPort(host, port))
		if err != nil {
			packets.Close()
			continue
		}
		t.Cleanup(func() { packets.Close(); listener.Close() })
		server := &dnsServer{address: testAnswer}
		go server.serveUDP(packets)
		go server.serveTCP(listener)
		return port
	}
	t.Fatal("found no port that is free for UDP and for TCP")
	return ""
}

func resolverAt(network, server string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server)
	}}
}

// A real resolver asks for A and AAAA, over UDP or TCP.
func TestDNSServesARealResolver(t *testing.T) {
	cases := [][2]string{{"127.0.0.1:0", "127.0.0.1"}, {"0.0.0.0:0", "127.0.0.1"}}
	// On a socket for every address, the reply must leave from the address the client asked, or the client
	// drops it. Linux has every 127.x.x.x address, and would send this reply from 127.0.0.1.
	if runtime.GOOS == "linux" {
		cases = append(cases, [2]string{"0.0.0.0:0", "127.0.0.2"})
	}
	for _, c := range cases {
		server := net.JoinHostPort(c[1], serveDNS(t, c[0]))
		for _, network := range []string{"udp", "tcp"} {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			addresses, err := resolverAt(network, server).LookupHost(ctx, "registry.example.com")
			cancel()
			if err != nil || len(addresses) != 1 || addresses[0] != "10.9.8.7" {
				t.Errorf("listen %s, asked at %s over %s: %v, %v, want only 10.9.8.7", c[0], server, network, addresses, err)
			}
		}
	}
}

// One TCP connection carries several questions, and a client that sends nothing is let go.
func TestDNSOverOneTCPConnection(t *testing.T) {
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", serveDNS(t, "127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	for _, name := range []string{"one.example.com.", "two.example.com."} {
		if err := writeDNSFrame(conn, dnsQuery(t, name, dnsmessage.TypeA, nil)); err != nil {
			t.Fatal(err)
		}
		response, err := readDNSFrame(conn)
		if err != nil {
			t.Fatal(err)
		}
		if _, answers := parseAnswer(t, response); len(answers) != 1 || answers[0].Header.Name.String() != name {
			t.Errorf("%s: %d answers", name, len(answers))
		}
	}
}
