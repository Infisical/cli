package broker

import (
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
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := upstream.ReadFrom(buf)
			if err != nil {
				return
			}
			relayed.Add(1)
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

	filter.warn = true
	if code, answers := parse(filter.answer(dnsQuery(t, "other.test.", dnsmessage.TypeA), "udp")); code != dnsmessage.RCodeSuccess || answers != 1 {
		t.Errorf("warn mode: code %v, %d answers", code, answers)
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
