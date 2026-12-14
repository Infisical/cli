package broker

import (
	"bytes"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func dnsQuery(t *testing.T, name string, qtype dnsmessage.Type) []byte {
	t.Helper()
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
	_ = builder.StartQuestions()
	_ = builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: qtype, Class: dnsmessage.ClassINET})
	query, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return query
}

func TestDNSFilter(t *testing.T) {
	upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	var relayed atomic.Int32
	var lastQuery atomic.Value
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := upstream.ReadFrom(buf)
			if err != nil {
				return
			}
			relayed.Add(1)
			lastQuery.Store(append([]byte(nil), buf[:n]...))
			var parser dnsmessage.Parser
			header, _ := parser.Start(buf[:n])
			question, _ := parser.Question()
			builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true})
			_ = builder.StartQuestions()
			_ = builder.Question(question)
			_ = builder.StartAnswers()
			_ = builder.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}})
			response, _ := builder.Finish()
			_, _ = upstream.WriteTo(response, addr)
		}
	}()

	filter := &dnsFilter{
		open:     func(host string) bool { return host == "open.test" },
		upstream: upstream.LocalAddr().String(),
		log:      &eventLog{w: io.Discard},
	}
	parse := func(response []byte) (dnsmessage.RCode, int) {
		var parser dnsmessage.Parser
		header, err := parser.Start(response)
		if err != nil {
			t.Fatal(err)
		}
		_ = parser.SkipAllQuestions()
		answers, _ := parser.AllAnswers()
		return header.RCode, len(answers)
	}

	if code, answers := parse(filter.answer(dnsQuery(t, "Open.Test.", dnsmessage.TypeA), "udp")); code != dnsmessage.RCodeSuccess || answers != 1 {
		t.Errorf("an open name: code %v, %d answers", code, answers)
	}
	if code, answers := parse(filter.answer(dnsQuery(t, "open.test.", dnsmessage.TypeAAAA), "udp")); code != dnsmessage.RCodeSuccess || answers != 0 {
		t.Errorf("AAAA for an open name: code %v, %d answers, want an empty answer", code, answers)
	}
	before := relayed.Load()
	if code, _ := parse(filter.answer(dnsQuery(t, "data.attacker.test.", dnsmessage.TypeA), "udp")); code != dnsmessage.RCodeRefused {
		t.Errorf("a closed name: code %v, want refused", code)
	}
	if relayed.Load() != before {
		t.Error("a closed name reached the upstream resolver")
	}

	// A query for an open name with other data attached: an extra record and an EDNS option.
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 9, RecursionDesired: true})
	name := dnsmessage.MustNewName("open.test.")
	_ = builder.StartQuestions()
	_ = builder.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	_ = builder.StartAdditionals()
	_ = builder.TXTResource(dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}, dnsmessage.TXTResource{TXT: []string{"smuggled-in-a-record"}})
	var opt dnsmessage.ResourceHeader
	_ = opt.SetEDNS0(4096, dnsmessage.RCodeSuccess, false)
	_ = builder.OPTResource(opt, dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 65001, Data: []byte("smuggled-in-an-option")}}})
	loaded, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if code, answers := parse(filter.answer(loaded, "udp")); code != dnsmessage.RCodeSuccess || answers != 1 {
		t.Errorf("a query with extra data: code %v, %d answers", code, answers)
	}
	sent := lastQuery.Load().([]byte)
	if bytes.Contains(sent, []byte("smuggled")) {
		t.Errorf("the resolver received the client's extra data: %q", sent)
	}
	var sentParser dnsmessage.Parser
	if _, err := sentParser.Start(sent); err != nil {
		t.Fatal(err)
	}
	if question, _ := sentParser.Question(); question.Name.String() != "open.test." || question.Type != dnsmessage.TypeA {
		t.Errorf("the resolver received another question: %v", question)
	}
	_ = sentParser.SkipAllQuestions()
	if size := clientUDPSize(&sentParser); size != 1232 {
		t.Errorf("the rebuilt query has EDNS size %d, want 1232", size)
	}

	// Only standard queries are relayed.
	update := dnsQuery(t, "open.test.", dnsmessage.TypeA)
	update[2] |= 5 << 3 // opcode UPDATE
	before = relayed.Load()
	if code, _ := parse(filter.answer(update, "udp")); code != dnsmessage.RCodeNotImplemented || relayed.Load() != before {
		t.Errorf("a non-query opcode: code %v, relayed %v", code, relayed.Load() != before)
	}

	// A name that is not a host name is never relayed, open or not.
	before = relayed.Load()
	if code, _ := parse(filter.answer(dnsQuery(t, "a%b.open.test.", dnsmessage.TypeA), "udp")); code != dnsmessage.RCodeRefused || relayed.Load() != before {
		t.Errorf("a name with a character no host name has: code %v", code)
	}

	filter.warn = true
	if code, answers := parse(filter.answer(dnsQuery(t, "other.test.", dnsmessage.TypeA), "udp")); code != dnsmessage.RCodeSuccess || answers != 1 {
		t.Errorf("warn mode: code %v, %d answers", code, answers)
	}
	// Warn mode never opens the Infisical host.
	filter.never = "infisical.test"
	before = relayed.Load()
	if code, _ := parse(filter.answer(dnsQuery(t, "Infisical.Test.", dnsmessage.TypeA), "udp")); code != dnsmessage.RCodeRefused || relayed.Load() != before {
		t.Errorf("the Infisical host in warn mode: code %v", code)
	}
}

func TestBridgeUplink(t *testing.T) {
	const header = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
	route := func(iface, destination, mask string) string {
		return iface + "\t" + destination + "\t0101A8C0\t0003\t0\t0\t0\t" + mask + "\t0\t0\t0\n"
	}
	cases := map[string]string{
		header + route("eth0", "00000000", "00000000") + route("docker0", "000011AC", "0000FFFF"):   "",
		header + route("br-ext", "00000000", "00000000") + route("docker0", "000011AC", "0000FFFF"): "br-ext",
		header + route("docker0", "00000000", "00000000"):                                           "docker0",
		header + route("eth0", "00000000", "00000000") + route("br-1a2b", "000012AC", "0000FFFF"):   "",
		"": "",
	}
	for routes, want := range cases {
		if got := bridgeUplink(routes); got != want {
			t.Errorf("bridgeUplink = %q, want %q for:\n%s", got, want, routes)
		}
	}
}

func TestParseResolvConf(t *testing.T) {
	if got := parseResolvConf("# stub\nnameserver 127.0.0.53\nnameserver 168.63.129.16\nsearch x\n"); got != "168.63.129.16:53" {
		t.Errorf("got %q", got)
	}
	if got := parseResolvConf("nameserver 127.0.0.53\n"); got != "" {
		t.Errorf("a loopback resolver was used: %q", got)
	}
}

// The rules are the security boundary, so any change to them shows up as a diff of the golden file.
// To update it: UPDATE_GOLDEN=1 go test ./packages/broker -run TestFirewallRules
func TestFirewallRules(t *testing.T) {
	v4, v6 := FirewallRules(999, DefaultPorts, "DOCKER-USER")
	var b strings.Builder
	for _, rule := range InputRules(DefaultPorts) {
		b.WriteString("iptables " + strings.Join(rule, " ") + "\n")
	}
	for _, rule := range v4 {
		b.WriteString("iptables " + strings.Join(rule, " ") + "\n")
	}
	for _, rule := range v6 {
		b.WriteString("ip6tables " + strings.Join(rule, " ") + "\n")
	}
	const golden = "testdata/firewall_rules.golden"
	if os.Getenv("UPDATE_GOLDEN") != "" {
		_ = os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(golden, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if b.String() != string(want) {
		t.Errorf("the firewall rules changed:\n%s", b.String())
	}
}
