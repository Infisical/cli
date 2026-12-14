package broker

import (
	"strconv"
	"strings"
)

type Ports struct{ TLS, HTTP, DNS int }

var DefaultPorts = Ports{TLS: 15443, HTTP: 15080, DNS: 15053}

// The ranges that hold containers and the runner's own network. A bridge interface is only trusted for these.
const privateRanges = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

// InputRules closes the daemon's ports to other machines. They are applied before the daemon starts: once it
// listens, anyone who can reach a port can make requests that carry the secrets.
func InputRules(ports Ports) [][]string {
	tls, http, dns := strconv.Itoa(ports.TLS), strconv.Itoa(ports.HTTP), strconv.Itoa(ports.DNS)
	return [][]string{
		{"-N", "INFISICAL_IN"},
		{"-A", "INFISICAL_IN", "-i", "lo", "-j", "RETURN"},
		// Containers reach the daemon through their bridge. The source range keeps this to containers when
		// some other interface has a bridge-like name.
		{"-A", "INFISICAL_IN", "-i", "docker0", "-s", privateRanges, "-j", "RETURN"},
		{"-A", "INFISICAL_IN", "-i", "br-+", "-s", privateRanges, "-j", "RETURN"},
		{"-A", "INFISICAL_IN", "-p", "tcp", "--dport", tls, "-j", "REJECT"},
		{"-A", "INFISICAL_IN", "-p", "tcp", "--dport", http, "-j", "REJECT"},
		{"-A", "INFISICAL_IN", "-p", "tcp", "--dport", dns, "-j", "REJECT"},
		{"-A", "INFISICAL_IN", "-p", "udp", "--dport", dns, "-j", "REJECT"},
		{"-I", "INPUT", "1", "-j", "INFISICAL_IN"},
	}
}

// FirewallRules returns the iptables and ip6tables argument lists, in the order to apply them. Only the
// broker's own user is exempt, so root processes such as the Docker daemon are filtered too. forwardChain is
// DOCKER-USER when Docker manages FORWARD, because Docker evaluates that chain before its own accepts.
func FirewallRules(brokerUID int, ports Ports, forwardChain string) (v4, v6 [][]string) {
	uid := strconv.Itoa(brokerUID)
	tls, http, dns := strconv.Itoa(ports.TLS), strconv.Itoa(ports.HTTP), strconv.Itoa(ports.DNS)

	// A connection to this machine, or to a private range (a container, a service on the runner's network),
	// is not internet egress: it skips the redirect and the filter chains decide it.
	redirect := func(chain string) [][]string {
		rules := [][]string{
			{"-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", dns},
			{"-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", dns},
			{"-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN"},
			{"-d", privateRanges, "-j", "RETURN"},
			{"-p", "tcp", "--dport", "443", "-j", "REDIRECT", "--to-ports", tls},
			{"-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", http},
		}
		for i, rule := range rules {
			rules[i] = append([]string{"-t", "nat", "-A", chain}, rule...)
		}
		return rules
	}

	// An established flow is accepted only for TCP and only in the direction it was opened in.
	//  - Not UDP: a broker lookup leaves a flow entry in the kernel for 30 seconds after its socket is closed.
	//    A job socket on the same local port matches that entry, so its packet would skip the redirect and
	//    reach the real resolver with any question.
	//  - Not the reply direction: a peer that connects in from outside would otherwise get data back.
	// What is left is what this rule is for: connections that this machine opened before the rules existed,
	// such as the runner agent's.
	established := []string{"-p", "tcp", "-m", "conntrack", "--ctstate", "ESTABLISHED", "--ctdir", "ORIGINAL"}

	v4 = [][]string{
		{"-t", "nat", "-N", "INFISICAL_OUT"},
		{"-t", "nat", "-A", "INFISICAL_OUT", "-m", "owner", "--uid-owner", uid, "-j", "RETURN"},
	}
	v4 = append(v4, redirect("INFISICAL_OUT")...)
	v4 = append(v4, []string{"-t", "nat", "-I", "OUTPUT", "1", "-j", "INFISICAL_OUT"})

	// The owner match is not valid in PREROUTING, so container traffic has a chain of its own.
	v4 = append(v4, []string{"-t", "nat", "-N", "INFISICAL_PRE"})
	v4 = append(v4, redirect("INFISICAL_PRE")...)
	v4 = append(v4,
		[]string{"-t", "nat", "-I", "PREROUTING", "1", "-i", "docker0", "-j", "INFISICAL_PRE"},
		[]string{"-t", "nat", "-I", "PREROUTING", "1", "-i", "br-+", "-j", "INFISICAL_PRE"},

		[]string{"-N", "INFISICAL_FWD"},
		append(append([]string{"-A", "INFISICAL_FWD"}, established...), "-j", "RETURN"),
		[]string{"-A", "INFISICAL_FWD", "-o", "docker0", "-d", privateRanges, "-j", "RETURN"},
		[]string{"-A", "INFISICAL_FWD", "-o", "br-+", "-d", privateRanges, "-j", "RETURN"},
		[]string{"-A", "INFISICAL_FWD", "-j", "REJECT"},
		[]string{"-I", forwardChain, "1", "-j", "INFISICAL_FWD"},

		// Only the broker may answer from its ports. If the daemon stops, another process can bind them, and
		// it would then get the redirected traffic of every process, root's included. With this, a dead
		// daemon closes the network and nothing can stand in for it.
		[]string{"-N", "INFISICAL_SRC"},
		[]string{"-A", "INFISICAL_SRC", "-m", "owner", "--uid-owner", uid, "-j", "RETURN"},
		[]string{"-A", "INFISICAL_SRC", "-j", "REJECT"},

		// REJECT, not DROP: a closed host fails at once and the job does not wait for a timeout.
		[]string{"-N", "INFISICAL_FOUT"},
		[]string{"-A", "INFISICAL_FOUT", "-p", "tcp", "--sport", tls, "-j", "INFISICAL_SRC"},
		[]string{"-A", "INFISICAL_FOUT", "-p", "tcp", "--sport", http, "-j", "INFISICAL_SRC"},
		[]string{"-A", "INFISICAL_FOUT", "-p", "tcp", "--sport", dns, "-j", "INFISICAL_SRC"},
		[]string{"-A", "INFISICAL_FOUT", "-p", "udp", "--sport", dns, "-j", "INFISICAL_SRC"},
		[]string{"-A", "INFISICAL_FOUT", "-o", "lo", "-j", "ACCEPT"},
		// A redirected packet keeps its first output interface here, so `-o lo` misses it; its new
		// destination is this machine.
		[]string{"-A", "INFISICAL_FOUT", "-m", "addrtype", "--dst-type", "LOCAL", "-j", "ACCEPT"},
		[]string{"-A", "INFISICAL_FOUT", "-m", "owner", "--uid-owner", uid, "-j", "ACCEPT"},
		append(append([]string{"-A", "INFISICAL_FOUT"}, established...), "-j", "ACCEPT"),
		// A bridge is trusted by its name, so it is only trusted for the ranges that containers use. If the
		// machine's own uplink has such a name, this still opens nothing on the internet.
		[]string{"-A", "INFISICAL_FOUT", "-o", "docker0", "-d", privateRanges, "-j", "ACCEPT"},
		[]string{"-A", "INFISICAL_FOUT", "-o", "br-+", "-d", privateRanges, "-j", "ACCEPT"},
		[]string{"-A", "INFISICAL_FOUT", "-j", "REJECT"},
		[]string{"-I", "OUTPUT", "1", "-j", "INFISICAL_FOUT"},
	)

	// shortcut: IPv6 egress is closed, not filtered; add an IPv6 redirect when a runner has only IPv6.
	v6 = [][]string{
		{"-N", "INFISICAL_FOUT"},
		{"-A", "INFISICAL_FOUT", "-o", "lo", "-j", "ACCEPT"},
		{"-A", "INFISICAL_FOUT", "-j", "REJECT"},
		{"-I", "OUTPUT", "1", "-j", "INFISICAL_FOUT"},
		{"-I", "FORWARD", "1", "-j", "REJECT"},
	}
	return v4, v6
}

// bridgeUplink returns the interface of a default route when its name is one the rules treat as a container
// bridge. The rules send container traffic by those names, so on such a machine they would treat the
// internet uplink as a bridge. routes is the content of /proc/net/route.
func bridgeUplink(routes string) string {
	for _, line := range strings.Split(routes, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		if iface := fields[0]; iface == "docker0" || strings.HasPrefix(iface, "br-") {
			return iface
		}
	}
	return ""
}
