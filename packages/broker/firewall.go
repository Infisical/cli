package broker

import "strconv"

type Ports struct{ TLS, HTTP, DNS int }

var DefaultPorts = Ports{TLS: 15443, HTTP: 15080, DNS: 15053}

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
			{"-d", "10.0.0.0/8", "-j", "RETURN"},
			{"-d", "172.16.0.0/12", "-j", "RETURN"},
			{"-d", "192.168.0.0/16", "-j", "RETURN"},
			{"-p", "tcp", "--dport", "443", "-j", "REDIRECT", "--to-ports", tls},
			{"-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", http},
		}
		for i, rule := range rules {
			rules[i] = append([]string{"-t", "nat", "-A", chain}, rule...)
		}
		return rules
	}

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

		[]string{"-N", "INFISICAL_IN"},
		[]string{"-A", "INFISICAL_IN", "-i", "lo", "-j", "RETURN"},
		[]string{"-A", "INFISICAL_IN", "-i", "docker0", "-j", "RETURN"},
		[]string{"-A", "INFISICAL_IN", "-i", "br-+", "-j", "RETURN"},
		[]string{"-A", "INFISICAL_IN", "-p", "tcp", "--dport", tls, "-j", "REJECT"},
		[]string{"-A", "INFISICAL_IN", "-p", "tcp", "--dport", http, "-j", "REJECT"},
		[]string{"-A", "INFISICAL_IN", "-p", "tcp", "--dport", dns, "-j", "REJECT"},
		[]string{"-A", "INFISICAL_IN", "-p", "udp", "--dport", dns, "-j", "REJECT"},
		[]string{"-I", "INPUT", "1", "-j", "INFISICAL_IN"},

		[]string{"-N", "INFISICAL_FWD"},
		[]string{"-A", "INFISICAL_FWD", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"},
		[]string{"-A", "INFISICAL_FWD", "-o", "docker0", "-j", "RETURN"},
		[]string{"-A", "INFISICAL_FWD", "-o", "br-+", "-j", "RETURN"},
		[]string{"-A", "INFISICAL_FWD", "-j", "REJECT"},
		[]string{"-I", forwardChain, "1", "-j", "INFISICAL_FWD"},

		// REJECT, not DROP: a closed host fails at once and the job does not wait for a timeout.
		[]string{"-N", "INFISICAL_FOUT"},
		[]string{"-A", "INFISICAL_FOUT", "-o", "lo", "-j", "ACCEPT"},
		// A redirected packet keeps its first output interface here, so `-o lo` misses it; its new
		// destination is this machine.
		[]string{"-A", "INFISICAL_FOUT", "-m", "addrtype", "--dst-type", "LOCAL", "-j", "ACCEPT"},
		[]string{"-A", "INFISICAL_FOUT", "-m", "owner", "--uid-owner", uid, "-j", "ACCEPT"},
		[]string{"-A", "INFISICAL_FOUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
		[]string{"-A", "INFISICAL_FOUT", "-o", "docker0", "-j", "ACCEPT"},
		[]string{"-A", "INFISICAL_FOUT", "-o", "br-+", "-j", "ACCEPT"},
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
