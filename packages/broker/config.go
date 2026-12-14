// Package broker is the CI secrets broker: an egress filter for a CI runner that sets secrets from
// Infisical on outbound requests, so the job never holds them.
package broker

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/Infisical/infisical-merge/packages/agentproxy"
	"github.com/Infisical/infisical-merge/packages/agentvault"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/idna"
	"gopkg.in/yaml.v3"
)

const AuthMethodOIDC = "oidc"

const defaultDomain = "https://app.infisical.com"

type Config struct {
	Version      int             `yaml:"version"`
	Auth         AuthConfig      `yaml:"auth"`
	Infisical    InfisicalConfig `yaml:"infisical"`
	Warn         bool            `yaml:"warn"`
	Hardening    Hardening       `yaml:"hardening"`
	AllowedHosts []string        `yaml:"allowedHosts"`
	SecretMap    []SecretRule    `yaml:"secretMap"`
}

// Each method has its own block, so a new method adds a block and changes nothing here.
type AuthConfig struct {
	Method string    `yaml:"method"`
	OIDC   *OIDCAuth `yaml:"oidc"`
}

type OIDCAuth struct {
	IdentityID string `yaml:"identityId"`
	Audience   string `yaml:"audience"`
}

type InfisicalConfig struct {
	Domain      string `yaml:"domain"`
	ProjectID   string `yaml:"projectId"`
	Environment string `yaml:"environment"`
}

type Hardening struct {
	DisableSudo   *bool `yaml:"disableSudo"`
	DisableDocker *bool `yaml:"disableDocker"`
}

func (h Hardening) SudoDisabled() bool   { return h.DisableSudo == nil || *h.DisableSudo }
func (h Hardening) DockerDisabled() bool { return h.DisableDocker == nil || *h.DisableDocker }

// A rule has exactly one action block. `header` is the only action today.
type SecretRule struct {
	Host   string        `yaml:"host"`
	Header *HeaderAction `yaml:"header"`
}

type HeaderAction struct {
	Name   string     `yaml:"name"`
	Value  string     `yaml:"value"`
	Bearer string     `yaml:"bearer"`
	Basic  *BasicAuth `yaml:"basic"`
}

type BasicAuth struct {
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

type namedRef struct{ field, ref string }

func (h *HeaderAction) refs() []namedRef {
	switch {
	case h.Basic != nil:
		return []namedRef{{"basic.username", h.Basic.Username}, {"basic.password", h.Basic.Password}}
	case h.Bearer != "":
		return []namedRef{{"bearer", h.Bearer}}
	default:
		return []namedRef{{"value", h.Value}}
	}
}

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
// field must not reach the CI log. That includes the YAML library's own errors, which quote the value.
var (
	yamlUnknownKey = regexp.MustCompile(`^line (\d+): field .* not found in type`)
	yamlLine       = regexp.MustCompile(`line (\d+)`)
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

// ParseConfig rejects unknown keys: a misspelled key must stop the broker, not change what it enforces.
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
	if cfg.Infisical.Domain == "" {
		cfg.Infisical.Domain = defaultDomain
	}
	return &cfg, nil
}

func (c *Config) validate() error {
	if c.Version != 1 {
		return fmt.Errorf("version must be 1")
	}
	switch c.Auth.Method {
	case "":
		return fmt.Errorf("auth.method is required (supported: %s)", AuthMethodOIDC)
	case AuthMethodOIDC:
		if c.Auth.OIDC == nil || c.Auth.OIDC.IdentityID == "" {
			return errors.New("auth.oidc.identityId is required")
		}
	default:
		return fmt.Errorf("auth.method is not a supported method (supported: %s)", AuthMethodOIDC)
	}
	if c.Infisical.ProjectID == "" || c.Infisical.Environment == "" {
		return errors.New("infisical.projectId and infisical.environment are required")
	}
	if d := c.Infisical.Domain; d != "" {
		u, err := url.Parse(d)
		// The login sends the job's OIDC token, so plain HTTP is only for an instance on this machine.
		local := err == nil && u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback())
		if err != nil || u.Host == "" || (u.Scheme != "https" && !local) {
			return errors.New("infisical.domain must be an https:// URL (http:// only for localhost)")
		}
	}
	// Every step of the job can ask GitHub for an OIDC token of its own. That token is only worth something
	// at Infisical, so the job must never reach Infisical. The broker reaches it as its own user.
	infisicalHost, err := c.infisicalHost()
	if err != nil {
		return err
	}
	opensInfisical := func(raw string) bool {
		host, _, _ := splitRule(raw)
		pattern, ok := agentproxy.ParseHostPattern(host)
		return ok && pattern.MatchHost(infisicalHost, "")
	}
	for i, host := range c.AllowedHosts {
		if err := validateHostPattern(host); err != nil {
			return fmt.Errorf("allowedHosts[%d] %w", i, err)
		}
		if opensInfisical(host) {
			return fmt.Errorf("allowedHosts[%d] opens the Infisical host to the job; remove it, the broker reaches Infisical itself", i)
		}
	}
	sameHeader := map[string]int{}
	for i, rule := range c.SecretMap {
		if err := rule.validate(); err != nil {
			return fmt.Errorf("secretMap[%d].%w", i, err)
		}
		if opensInfisical(rule.Host) {
			return fmt.Errorf("secretMap[%d].host opens the Infisical host to the job; remove the rule, the broker reaches Infisical itself", i)
		}
		// Several rules can set different headers on one host. Two that set the same header on the same
		// host and path can't both apply, so that is a mistake in the config. Only the host is compared
		// without case: the proxy matches the path with exact case, so /API and /api are two rules.
		host, path, _ := splitRule(rule.Host)
		key := strings.ToLower(host) + path + "\n" + http.CanonicalHeaderKey(rule.Header.Name)
		if first, found := sameHeader[key]; found {
			return fmt.Errorf("secretMap[%d] sets the same header on the same host as secretMap[%d]", i, first)
		}
		sameHeader[key] = i
	}
	return nil
}

// infisicalHost is the host of infisical.domain in the form the proxy compares: lower case, no trailing dot,
// ASCII. Any other form would let a rule pass the check in validate and still open the host at run time.
func (c *Config) infisicalHost() (string, error) {
	host := "app.infisical.com"
	if u, err := url.Parse(c.Infisical.Domain); err == nil && u.Hostname() != "" {
		host = normalizeHost(u.Hostname())
		if !isASCII(host) {
			if host, err = idna.Lookup.ToASCII(host); err != nil {
				return "", errors.New("infisical.domain has a host name that is not valid")
			}
		}
	}
	return host, nil
}

// splitRule splits a rule such as "example.com/v1/users*" into its host and its path. The path is a prefix
// that ends on a segment boundary: /v1/users matches /v1/users and /v1/users/7, and never /v1/users-export.
// The final "*" and a final "/" are optional and change nothing. An empty path means every path.
func splitRule(raw string) (host, path string, hasPath bool) {
	host, rest, found := strings.Cut(raw, "/")
	if !found {
		return host, "", false
	}
	return host, strings.TrimRight(strings.TrimSuffix("/"+rest, "*"), "/"), true
}

// validHostName accepts what a DNS name or an IPv4 address can hold. A server name comes from the job, and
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

func validateHostPattern(raw string) error {
	host, path, hasPath := splitRule(raw)
	switch {
	case host == "" || strings.ContainsAny(raw, " ,\t"):
		return errors.New("is not a host")
	// The proxy compares a name without a trailing dot and in ASCII, so a rule in another form would never
	// match: it would be dead, and the check that keeps the Infisical host closed could not see it.
	case strings.HasSuffix(host, "."):
		return errors.New("ends with a dot; write the host without it")
	case !isASCII(host):
		return errors.New("has characters outside ASCII; write the host in its punycode form (xn--...)")
	case strings.Contains(host, ":"):
		return errors.New("has a scheme or a port; write only the host, and a path if you need one")
	case strings.Contains(strings.TrimPrefix(host, "*."), "*"):
		return errors.New("has a wildcard that is not the first label (*.example.com)")
	}
	if _, ok := agentproxy.ParseHostPattern(host); !ok || !validHostName(strings.TrimPrefix(host, "*.")) {
		return errors.New("is not a host")
	}
	// The proxy compares the path of a request in its escaped form, byte for byte. So the rule's path must be
	// in that form too, and must not be one that servers read in different ways.
	if hasPath && path != "" {
		if u, err := url.Parse("http://host" + path); err != nil || u.EscapedPath() != path || agentvault.IsAmbiguousPath(path) || strings.ContainsAny(path, "?#*") {
			return errors.New("has a path that is not in the plain form a URL shows it in (no dot segments, no ';', no '*' except at the end)")
		}
	}
	return nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func (r SecretRule) validate() error {
	if err := validateHostPattern(r.Host); err != nil {
		return fmt.Errorf("host %w", err)
	}
	h := r.Header
	if h == nil {
		return errors.New("header is required: a rule needs a header block")
	}
	if !httpguts.ValidHeaderFieldName(h.Name) {
		return errors.New("header.name is not a header name")
	}
	set := 0
	for _, present := range []bool{h.Value != "", h.Bearer != "", h.Basic != nil} {
		if present {
			set++
		}
	}
	if set != 1 {
		return errors.New("header needs exactly one of value, bearer or basic")
	}
	for _, named := range h.refs() {
		if _, _, err := splitRef(named.ref); err != nil {
			return fmt.Errorf("header.%s %w", named.field, err)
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
	seen := map[string]bool{}
	var refs []namedRef
	for i, rule := range c.SecretMap {
		for _, named := range rule.Header.refs() {
			if !seen[named.ref] {
				seen[named.ref] = true
				refs = append(refs, namedRef{field: fmt.Sprintf("secretMap[%d].header.%s", i, named.field), ref: named.ref})
			}
		}
	}
	return refs
}

// CheckSource refuses a config file on events where the workflow is trusted but the working tree can hold
// files from an untrusted pull request. An inline config comes from the workflow file itself.
func CheckSource(fromFile bool, githubEvent string) error {
	if !fromFile || fileConfigEvents[githubEvent] {
		return nil
	}
	if githubEvent == "" {
		return errors.New("GITHUB_EVENT_NAME is not set, so the broker can't tell if the checked-out files are trusted; keep the environment with sudo -E, or pass the config on stdin with --config -")
	}
	return errors.New("a config file is only read on push, pull_request, workflow_dispatch, schedule, merge_group and release events; on any other event the checked-out files can come from an untrusted source, so pass the config on stdin with --config -")
}

// The events on which the checked-out tree is the commit the workflow itself came from. A list of bad events
// would miss the next one: issue_comment, for example, runs the default branch's workflow for anyone's comment.
var fileConfigEvents = map[string]bool{
	"push": true, "pull_request": true, "workflow_dispatch": true, "schedule": true, "merge_group": true, "release": true,
}
