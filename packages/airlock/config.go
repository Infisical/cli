// Package airlock is Airlock: a DNS server that answers every name with Airlock's own address, and a
// proxy that checks each request against an allowlist and sets secrets from Infisical on it, so the workload
// never holds them. It changes nothing on the machine. What makes a workload use it, and what stops traffic
// that goes around it, is set up outside this package.
package airlock

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/template"

	"github.com/Infisical/infisical-merge/packages/agentproxy"
	"github.com/Infisical/infisical-merge/packages/agentvault"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/idna"
	"gopkg.in/yaml.v3"
)

const AuthMethodOIDC = "oidc"

const defaultDomain = "https://app.infisical.com"

type Config struct {
	Version      int          `yaml:"version"`
	DNS          DNS          `yaml:"dns"`
	TLS          TLS          `yaml:"tls"`
	AllowedHosts AllowedHosts `yaml:"allowedHosts"`
	// Without this block Airlock only applies the allowlist: no login, no secret.
	Secrets *Secrets `yaml:"secrets"`
}

type DNS struct {
	// Listen is the address and port of the DNS server. The default is port 53 on ProxyIP.
	Listen string `yaml:"listen"`
	// ProxyIP is the answer to every lookup: the address that clients reach Airlock on. The proxy
	// listens on ports 80 and 443 of this address.
	ProxyIP string `yaml:"proxyIp"`
	// Upstream is the DNS server for Airlock's own lookups. Without it Airlock uses the resolver of
	// its machine, so a machine that uses Airlock as its resolver needs this key.
	Upstream string `yaml:"upstream"`
}

// TLS names the CA that signs the certificates of the hosts Airlock decrypts. Clients must trust it.
type TLS struct {
	CACert string `yaml:"caCert"`
	CAKey  string `yaml:"caKey"`
}

// Addresses are where Airlock listens.
type Addresses struct{ DNS, HTTP, HTTPS string }

func (c *Config) Addresses() Addresses {
	dns := c.DNS.Listen
	if dns == "" {
		dns = net.JoinHostPort(c.DNS.ProxyIP, "53")
	}
	return Addresses{DNS: dns, HTTP: net.JoinHostPort(c.DNS.ProxyIP, "80"), HTTPS: net.JoinHostPort(c.DNS.ProxyIP, "443")}
}

type AllowedHosts struct {
	Warn bool `yaml:"warn"`
	// Domains are open on every path, and decrypted: only then can Airlock see that the request is for the
	// host that the TLS server name names.
	Domains []string `yaml:"domains"`
	// Passthrough hosts are open and not decrypted, for a client that can't use Airlock's CA. On a server
	// that holds many sites, such a connection can carry a request for another site of that server.
	Passthrough []string      `yaml:"passthrough"`
	Rules       []RequestRule `yaml:"rules"`
}

// RequestRule is the one match shape of the config. allowedHosts.rules and a mapping's rules both use it,
// so a new limit is a new key here and works in both places.
type RequestRule struct {
	Domain  string   `yaml:"domain"`
	Methods []string `yaml:"methods"`
	Paths   []string `yaml:"paths"`
}

type Secrets struct {
	Infisical InfisicalConfig `yaml:"infisical"`
	Mappings  []Mapping       `yaml:"mappings"`
}

type InfisicalConfig struct {
	Domain      string     `yaml:"domain"`
	ProjectID   string     `yaml:"projectId"`
	Environment string     `yaml:"environment"`
	Auth        AuthConfig `yaml:"auth"`
}

// Each method has its own block, so a new method adds a block and changes nothing here.
type AuthConfig struct {
	Method string    `yaml:"method"`
	OIDC   *OIDCAuth `yaml:"oidc"`
}

type OIDCAuth struct {
	IdentityID string     `yaml:"identityId"`
	JWT        *JWTSource `yaml:"jwt"`
}

// JWTSource says where Airlock reads the OIDC token. Each source is a key of its own, so a new source
// adds a key and changes nothing here.
type JWTSource struct {
	Env string `yaml:"env"`
}

// Mapping has one block per question: which secrets (source), what Airlock does with them (replace),
// and on which requests (rules). A new action is a new block beside replace.
type Mapping struct {
	Source  Sources       `yaml:"source"`
	Replace *Replace      `yaml:"replace"`
	Rules   []RequestRule `yaml:"rules"`
}

type Replace struct {
	Headers []string `yaml:"headers"`
	Format  string   `yaml:"format"`
}

// Source is one `name: /path/KEY` line. The name is the user's own text, and a secret swapped with its name
// is an easy mistake, so errors point at the line and never print the name.
type Source struct {
	Name string
	Ref  string
	Line int
}

type Sources []Source

// UnmarshalYAML keeps the order and the line of each entry, which a map would lose.
func (s *Sources) UnmarshalYAML(node *yaml.Node) error {
	invalid := func(n *yaml.Node) error {
		return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: not a name and a reference", n.Line)}}
	}
	if node.Kind != yaml.MappingNode {
		return invalid(node)
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		name, ref := node.Content[i], node.Content[i+1]
		if name.Kind != yaml.ScalarNode || ref.Kind != yaml.ScalarNode {
			return invalid(name)
		}
		*s = append(*s, Source{Name: name.Value, Ref: ref.Value, Line: name.Line})
	}
	return nil
}

type namedRef struct{ field, ref string }

const maxConfigBytes = 1 << 20

// ReadConfig refuses a config over the size limit. Reading only the start of it could drop later rules and
// still parse.
func ReadConfig(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxConfigBytes+1))
	if err != nil {
		return nil, errors.New("the config can't be read")
	}
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("the config is larger than %d bytes", maxConfigBytes)
	}
	return data, nil
}

// Config errors name the field and the problem, never the content: a secret that someone put in the wrong
// field must not reach a log. That includes the YAML library's own errors, which quote the value.
var (
	yamlUnknownKey = regexp.MustCompile(`^line (\d+): field .* not found in type`)
	yamlLine       = regexp.MustCompile(`line (\d+)`)
	envName        = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

func safeYAMLError(err error) error {
	var typeErr *yaml.TypeError
	if !errors.As(err, &typeErr) {
		if m := yamlLine.FindStringSubmatch(err.Error()); m != nil {
			return fmt.Errorf("line %s is not valid YAML", m[1])
		}
		return errors.New("the config is not valid YAML")
	}
	problems := make([]string, 0, len(typeErr.Errors))
	for _, problem := range typeErr.Errors {
		if m := yamlUnknownKey.FindStringSubmatch(problem); m != nil {
			// Not the key: it is arbitrary text, and a secret can look like an identifier.
			problems = append(problems, fmt.Sprintf("line %s: unknown key", m[1]))
		} else if m := yamlLine.FindStringSubmatch(problem); m != nil {
			problems = append(problems, fmt.Sprintf("line %s: a key or a value is not valid here", m[1]))
		} else {
			problems = append(problems, "a key or a value is not valid")
		}
	}
	return errors.New(strings.Join(problems, "; "))
}

// ParseConfig rejects unknown keys: a misspelled key must stop Airlock, not change what it enforces.
func ParseConfig(data []byte) (*Config, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var cfg Config
	if err := decoder.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the config is empty")
		}
		return nil, safeYAMLError(err)
	}
	if err := decoder.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("the config has more than one YAML document")
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if cfg.Secrets != nil && cfg.Secrets.Infisical.Domain == "" {
		cfg.Secrets.Infisical.Domain = defaultDomain
	}
	return &cfg, nil
}

func (c *Config) validate() error {
	if c.Version != 1 {
		return fmt.Errorf("version must be 1")
	}
	// Not an IPv4-mapped IPv6 address: the DNS answer is an A record.
	if ip, err := netip.ParseAddr(c.DNS.ProxyIP); err != nil || !ip.Is4() || ip.IsUnspecified() {
		return errors.New("dns.proxyIp must be the IPv4 address that clients reach Airlock on")
	}
	if listen := c.DNS.Listen; listen != "" {
		host, port, err := net.SplitHostPort(listen)
		ip, ipErr := netip.ParseAddr(host)
		if n, portErr := strconv.Atoi(port); err != nil || portErr != nil || n < 1 || n > 65535 || (host != "" && (ipErr != nil || !ip.Is4())) {
			return errors.New("dns.listen must be an IPv4 address and a port, such as 127.0.0.1:53, or a port on every address, such as :53")
		}
	}
	if upstream := c.DNS.Upstream; upstream != "" {
		if server, err := netip.ParseAddrPort(upstream); err != nil || server.Port() == 0 {
			return errors.New("dns.upstream must be the IP address and the port of a DNS server, such as 10.0.0.2:53")
		}
	}
	if (c.TLS.CACert == "") != (c.TLS.CAKey == "") {
		return errors.New("tls.caCert and tls.caKey must be set together")
	}
	if c.intercepts() && c.TLS.CACert == "" {
		return errors.New("tls.caCert and tls.caKey are required: Airlock decrypts every allowed host that is not in allowedHosts.passthrough")
	}
	for i, domain := range c.AllowedHosts.Passthrough {
		if err := validateDomain(domain); err != nil {
			return fmt.Errorf("allowedHosts.passthrough[%d] %w", i, err)
		}
	}
	plain := map[string]bool{}
	for i, domain := range c.AllowedHosts.Domains {
		if err := validateDomain(domain); err != nil {
			return fmt.Errorf("allowedHosts.domains[%d] %w", i, err)
		}
		// A passthrough line wins over a line here, so this host would not be decrypted. Someone who wrote
		// both expects that it is.
		if c.passesThrough(domain) {
			return fmt.Errorf("allowedHosts.domains[%d] is also covered by allowedHosts.passthrough, where it would not be decrypted; remove one of the two", i)
		}
		plain[strings.ToLower(domain)] = true
	}
	for i, rule := range c.AllowedHosts.Rules {
		field := fmt.Sprintf("allowedHosts.rules[%d]", i)
		if err := rule.validate(); err != nil {
			return fmt.Errorf("%s.%w", field, err)
		}
		if rule.Methods == nil && rule.Paths == nil {
			return fmt.Errorf("%s needs methods or paths; a domain with no limit belongs in allowedHosts.domains", field)
		}
		// The rule decides for its domain, so the line in domains would do nothing. Someone who wrote both
		// expects one of them to do something else.
		if plain[strings.ToLower(rule.Domain)] {
			return fmt.Errorf("%s.domain is also in allowedHosts.domains, where it would open every request; remove one of the two", field)
		}
		if c.namedInPassthrough(rule.Domain) || c.coversPassthrough(rule.Domain) {
			return fmt.Errorf("%s.domain is also in allowedHosts.passthrough, but a rule needs the host decrypted; remove one of the two", field)
		}
	}
	if c.Secrets == nil {
		return nil
	}
	return c.validateSecrets()
}

func (c *Config) validateSecrets() error {
	infisical := c.Secrets.Infisical
	switch infisical.Auth.Method {
	case "":
		// With no auth block, Airlock needs an access token in INFISICAL_TOKEN.
		if infisical.Auth.OIDC != nil {
			return fmt.Errorf("secrets.infisical.auth.method is required (supported: %s)", AuthMethodOIDC)
		}
	case AuthMethodOIDC:
		if infisical.Auth.OIDC == nil || infisical.Auth.OIDC.IdentityID == "" {
			return errors.New("secrets.infisical.auth.oidc.identityId is required")
		}
		// A token pasted here in place of the name has dots and dashes, so it is refused and never printed.
		if jwt := infisical.Auth.OIDC.JWT; jwt == nil || !envName.MatchString(jwt.Env) {
			return errors.New("secrets.infisical.auth.oidc.jwt.env must be the name of the environment variable that holds the OIDC token")
		}
	default:
		return fmt.Errorf("secrets.infisical.auth.method is not a supported method (supported: %s)", AuthMethodOIDC)
	}
	if infisical.ProjectID == "" || infisical.Environment == "" {
		return errors.New("secrets.infisical.projectId and secrets.infisical.environment are required")
	}
	if d := infisical.Domain; d != "" {
		u, err := url.Parse(d)
		// The login sends the OIDC token, so plain HTTP is only for an instance on this machine.
		local := err == nil && u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback())
		if err != nil || u.Host == "" || (u.Scheme != "https" && !local) {
			return errors.New("secrets.infisical.domain must be an https:// URL (http:// only for localhost)")
		}
	}
	// A workload that can get an OIDC token of its own can log in with it. That token is only worth
	// something at Infisical, so Airlock never sends a request of the workload there.
	infisicalHosts, err := c.infisicalHosts()
	if err != nil {
		return err
	}
	opensInfisical := func(domain string) bool {
		pattern, ok := agentproxy.ParseHostPattern(domain)
		return ok && slices.ContainsFunc(infisicalHosts, func(host string) bool { return pattern.MatchHost(host, "") })
	}
	const reachesItself = "opens the Infisical host; remove it, Airlock reaches Infisical itself"
	for i, domain := range c.AllowedHosts.Domains {
		if opensInfisical(domain) {
			return fmt.Errorf("allowedHosts.domains[%d] %s", i, reachesItself)
		}
	}
	for i, domain := range c.AllowedHosts.Passthrough {
		if opensInfisical(domain) {
			return fmt.Errorf("allowedHosts.passthrough[%d] %s", i, reachesItself)
		}
	}
	for i, rule := range c.AllowedHosts.Rules {
		if opensInfisical(rule.Domain) {
			return fmt.Errorf("allowedHosts.rules[%d].domain %s", i, reachesItself)
		}
	}
	if len(c.Secrets.Mappings) == 0 {
		return errors.New("secrets.mappings is required; remove the secrets block to use Airlock with the allowlist only")
	}
	sameHeader := map[string]int{}
	for i, mapping := range c.Secrets.Mappings {
		field := fmt.Sprintf("secrets.mappings[%d]", i)
		if err := mapping.validate(); err != nil {
			return fmt.Errorf("%s.%w", field, err)
		}
		for j, rule := range mapping.Rules {
			if opensInfisical(rule.Domain) {
				return fmt.Errorf("%s.rules[%d].domain %s", field, j, reachesItself)
			}
			if c.namedInPassthrough(rule.Domain) || c.coversPassthrough(rule.Domain) {
				return fmt.Errorf("%s.rules[%d].domain is also in allowedHosts.passthrough, but a secret is only set on a decrypted request; remove one of the two", field, j)
			}
			// Several mappings can set different headers on one request. Two that set the same header on the
			// same requests can't both apply, so that is a mistake in the config.
			for _, key := range rule.headerKeys(mapping.Replace.Headers) {
				if first, found := sameHeader[key]; found && first != i {
					return fmt.Errorf("%s sets the same header on the same requests as secrets.mappings[%d]", field, first)
				}
				sameHeader[key] = i
			}
		}
	}
	return nil
}

// infisicalHost is the host of secrets.infisical.domain in the form the proxy compares: lower case, no
// trailing dot, ASCII. Any other form would let a rule pass the check in validate and still open the host at
// run time. It is empty when the config has no secrets block: then there is no login to keep from the workload.
func (c *Config) infisicalHost() (string, error) {
	if c.Secrets == nil {
		return "", nil
	}
	host := "app.infisical.com"
	if u, err := url.Parse(c.Secrets.Infisical.Domain); err == nil && u.Hostname() != "" {
		host = normalizeHost(u.Hostname())
		if !isASCII(host) {
			if host, err = idna.Lookup.ToASCII(host); err != nil {
				return "", errors.New("secrets.infisical.domain has a host name that is not valid")
			}
		}
	}
	return host, nil
}

// The names of one Infisical instance. A line that opens one of them opens the login behind the other too.
var sameInfisicalInstance = []string{"app.infisical.com", "us.infisical.com"}

// infisicalHosts are the names that must stay closed: the host of secrets.infisical.domain, and every other
// name of that instance.
func (c *Config) infisicalHosts() ([]string, error) {
	host, err := c.infisicalHost()
	if err != nil || host == "" {
		return nil, err
	}
	if slices.Contains(sameInfisicalInstance, host) {
		return sameInfisicalInstance, nil
	}
	return []string{host}, nil
}

// intercepts reports whether Airlock decrypts any connection, which makes clients need its CA.
func (c *Config) intercepts() bool {
	return c.Secrets != nil || len(c.AllowedHosts.Rules) > 0 || len(c.AllowedHosts.Domains) > 0
}

func (c *Config) namedInPassthrough(domain string) bool {
	for _, line := range c.AllowedHosts.Passthrough {
		if strings.EqualFold(line, domain) {
			return true
		}
	}
	return false
}

// coversPassthrough reports whether the wildcard domain of a rule or a mapping covers a name in
// allowedHosts.passthrough. The rule or the mapping wins, so that host would be decrypted. Someone who wrote
// the passthrough line expects that it is not.
func (c *Config) coversPassthrough(domain string) bool {
	pattern, ok := agentproxy.ParseHostPattern(domain)
	if !ok || !strings.HasPrefix(domain, "*") {
		return false
	}
	for _, line := range c.AllowedHosts.Passthrough {
		if !strings.HasPrefix(line, "*") && pattern.MatchHost(strings.ToLower(line), "") {
			return true
		}
	}
	return false
}

// passesThrough reports whether allowedHosts.passthrough covers a line of allowedHosts.domains: the same
// line, or a wildcard over a name.
func (c *Config) passesThrough(domain string) bool {
	if c.namedInPassthrough(domain) {
		return true
	}
	for _, line := range c.AllowedHosts.Passthrough {
		if pattern, ok := agentproxy.ParseHostPattern(line); ok && !strings.HasPrefix(domain, "*") && pattern.MatchHost(strings.ToLower(domain), "") {
			return true
		}
	}
	return false
}

// validHostName accepts what a DNS name or an IPv4 address can hold. A server name comes from the workload, and
// a string such as "::ffff:101:101%a.example.com" is an address in disguise: it matches *.example.com, and a
// dialer reads it as 1.1.1.1.
func validHostName(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func validateDomain(host string) error {
	switch {
	case host == "" || strings.ContainsAny(host, " ,\t"):
		return errors.New("is not a host")
	case strings.Contains(host, ":"):
		return errors.New("has a scheme or a port; write only the host")
	case strings.Contains(host, "/"):
		return errors.New("has a path; write only the host, and put the path in the paths of a rule")
	// The proxy compares a name without a trailing dot and in ASCII, so a rule in another form would never
	// match: it would be dead, and the check that keeps the Infisical host closed could not see it.
	case strings.HasSuffix(host, "."):
		return errors.New("ends with a dot; write the host without it")
	case !isASCII(host):
		return errors.New("has characters outside ASCII; write the host in its punycode form (xn--...)")
	case strings.Contains(strings.TrimPrefix(host, "*."), "*"):
		return errors.New("has a wildcard that is not the first label (*.example.com)")
	}
	if _, ok := agentproxy.ParseHostPattern(host); !ok || !validHostName(strings.TrimPrefix(host, "*.")) {
		return errors.New("is not a host")
	}
	return nil
}

// cleanPath turns a path of a rule into the prefix that the proxy compares. The prefix ends on a segment
// boundary: /v1/users matches /v1/users and /v1/users/7, and never /v1/users-export. The final "*" and a
// final "/" are optional and change nothing. "/" alone gives the empty prefix, which is every path.
func cleanPath(raw string) (string, error) {
	if !strings.HasPrefix(raw, "/") {
		return "", errors.New("must start with /")
	}
	prefix := strings.TrimRight(strings.TrimSuffix(raw, "*"), "/")
	// The proxy compares the path of a request in its escaped form, byte for byte. So the rule's path must be
	// in that form too, and must not be one that servers read in different ways.
	if prefix != "" {
		if u, err := url.Parse("http://host" + prefix); err != nil || u.EscapedPath() != prefix || agentvault.IsAmbiguousPath(prefix) || strings.ContainsAny(prefix, "?#*") {
			return "", errors.New("is not in the plain form a URL shows it in (no dot segments, no ';', no '*' except at the end)")
		}
	}
	return prefix, nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func (r RequestRule) validate() error {
	if err := validateDomain(r.Domain); err != nil {
		return fmt.Errorf("domain %w", err)
	}
	// An empty list could mean "none" as easily as "all", so the config has to say which.
	if r.Methods != nil && len(r.Methods) == 0 {
		return errors.New("methods is empty; remove the key to match every method")
	}
	if r.Paths != nil && len(r.Paths) == 0 {
		return errors.New("paths is empty; remove the key to match every path")
	}
	for i, method := range r.Methods {
		// A method is a token, the same grammar as a header name.
		if !httpguts.ValidHeaderFieldName(method) {
			return fmt.Errorf("methods[%d] is not an HTTP method", i)
		}
		if method == "*" {
			return fmt.Errorf("methods[%d] is not an HTTP method; remove the key to match every method", i)
		}
		if upper := strings.ToUpper(method); upper == http.MethodTrace || upper == "TRACK" {
			return fmt.Errorf("methods[%d] is a method Airlock never forwards", i)
		}
	}
	for i, raw := range r.Paths {
		if _, err := cleanPath(raw); err != nil {
			return fmt.Errorf("paths[%d] %w", i, err)
		}
	}
	return nil
}

// headerKeys gives one key per request shape and header that the rule covers, to find two mappings that set
// the same header on the same requests. Only the domain and the method compare without case: the proxy
// matches the path with exact case, so /API and /api are two rules.
func (r RequestRule) headerKeys(headers []string) []string {
	methods, paths := r.Methods, r.Paths
	if methods == nil {
		methods = []string{""}
	}
	if paths == nil {
		paths = []string{"/"}
	}
	var keys []string
	for _, method := range methods {
		for _, raw := range paths {
			prefix, _ := cleanPath(raw)
			for _, header := range headers {
				keys = append(keys, strings.Join([]string{strings.ToLower(r.Domain), strings.ToUpper(method), prefix, http.CanonicalHeaderKey(header)}, "\n"))
			}
		}
	}
	return keys
}

var sourceName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func (m Mapping) validate() error {
	if len(m.Source) == 0 {
		return errors.New("source is required: name each secret, as <name>: /<path>/<KEY>")
	}
	names := map[string]bool{}
	for _, source := range m.Source {
		field := fmt.Sprintf("source (line %d)", source.Line)
		if !sourceName.MatchString(source.Name) {
			return fmt.Errorf("%s has a name with characters other than letters, digits and _", field)
		}
		if names[source.Name] {
			return fmt.Errorf("%s has a name that another line of this source uses", field)
		}
		names[source.Name] = true
		if _, _, err := splitRef(source.Ref); err != nil {
			return fmt.Errorf("%s %w", field, err)
		}
	}
	if m.Replace == nil || len(m.Replace.Headers) == 0 {
		return errors.New("replace.headers is required: name the headers that get the secret")
	}
	headers := map[string]bool{}
	for i, name := range m.Replace.Headers {
		if !httpguts.ValidHeaderFieldName(name) {
			return fmt.Errorf("replace.headers[%d] is not a header name", i)
		}
		canonical := http.CanonicalHeaderKey(name)
		if headers[canonical] {
			return fmt.Errorf("replace.headers[%d] is in the list twice", i)
		}
		headers[canonical] = true
	}
	if err := m.checkFormat(); err != nil {
		return fmt.Errorf("replace.format %w", err)
	}
	if len(m.Rules) == 0 {
		return errors.New("rules is required: name the requests that get the secret")
	}
	for i, rule := range m.Rules {
		if err := rule.validate(); err != nil {
			return fmt.Errorf("rules[%d].%w", i, err)
		}
	}
	return nil
}

var formatFuncs = template.FuncMap{
	"base64": func(parts ...string) string {
		return base64.StdEncoding.EncodeToString([]byte(strings.Join(parts, "")))
	},
	// In place of the built-in index, which gives an empty string for a name that is not a source.
	// missingkey=error does not cover it.
	"index": func(values map[string]string, name string) (string, error) {
		value, found := values[name]
		if !found {
			return "", errors.New("not a source")
		}
		return value, nil
	},
}

// render builds the header value from the values of the sources, by name. Its errors never hold the
// template engine's own text, which quotes the format and can quote a value.
func (m Mapping) render(values map[string]string) (string, error) {
	if m.Replace.Format == "" {
		return values[m.Source[0].Name], nil
	}
	// missingkey=error: a name that is not a source must stop Airlock. The default would send the
	// text "<no value>" as the credential.
	format, err := template.New("").Funcs(formatFuncs).Option("missingkey=error").Parse(m.Replace.Format)
	if err != nil {
		return "", errors.New("is not a template Airlock can read; a source is {{ .name }}, and the only function is base64")
	}
	var out strings.Builder
	if err := format.Execute(&out, values); err != nil {
		return "", errors.New("can't be filled in; it uses a name that is not in source, or a function in a way that does not work")
	}
	return out.String(), nil
}

// checkFormat renders the format with stand-in values, so a mistake stops the start and not the first request.
func (m Mapping) checkFormat() error {
	if m.Replace.Format == "" {
		if len(m.Source) > 1 {
			return errors.New("is required when source has more than one secret")
		}
		return nil
	}
	sample := func(changed int) (string, error) {
		values := map[string]string{}
		for i, source := range m.Source {
			values[source.Name] = "a"
			if i == changed {
				values[source.Name] = "b"
			}
		}
		return m.render(values)
	}
	base, err := sample(-1)
	if err != nil {
		return err
	}
	if !httpguts.ValidHeaderFieldValue(base) {
		return errors.New("has a character a header can't hold, such as a line break")
	}
	// A format that gives the same text for another value does not carry that secret. With one source that
	// is a format with no secret in it, which is how a real token ends up written in the config.
	for i := range m.Source {
		if out, err := sample(i); err != nil || out == base {
			return errors.New("does not use every secret in source; a format must be built from the sources, never from a value written in the config")
		}
	}
	return nil
}

// splitRef splits "/services/ci/DOCKER_TOKEN" into the folder "/services/ci" and the key "DOCKER_TOKEN".
func splitRef(ref string) (folder, key string, err error) {
	if !strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") {
		return "", "", errors.New("must be a reference to a secret in Infisical, like /<path>/<KEY>, not the secret itself")
	}
	return path.Dir(ref), path.Base(ref), nil
}

// secretRefs returns each reference once, with the config field that names it first.
func (c *Config) secretRefs() []namedRef {
	if c.Secrets == nil {
		return nil
	}
	seen := map[string]bool{}
	var refs []namedRef
	for i, mapping := range c.Secrets.Mappings {
		for _, source := range mapping.Source {
			if !seen[source.Ref] {
				seen[source.Ref] = true
				refs = append(refs, namedRef{field: fmt.Sprintf("secrets.mappings[%d].source (line %d)", i, source.Line), ref: source.Ref})
			}
		}
	}
	return refs
}
