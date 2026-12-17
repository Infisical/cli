package agentproxy

// HostPattern is one `host[:port][/path*]` rule.
type HostPattern struct{ p hostPattern }

func ParseHostPattern(raw string) (HostPattern, bool) {
	patterns := parseHostPatterns(raw)
	if len(patterns) != 1 || patterns[0].host == "" {
		return HostPattern{}, false
	}
	return HostPattern{p: patterns[0]}, true
}

// MatchHost ignores the pattern's path.
func (h HostPattern) MatchHost(host, port string) bool {
	matched, _ := hostPattern{host: h.p.host, port: h.p.port}.match(host, port, "")
	return matched
}
