package airlock

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Infisical/infisical-merge/packages/config"
	"golang.org/x/net/idna"
)

// The tests name lines of this config, so a new line moves the numbers below it.
const validConfig = `
version: 1
dns:
  proxyIp: 127.0.0.1
tls:
  caCert: /etc/airlock/ca.crt
  caKey: /etc/airlock/ca.key
allowedHosts:
  domains:
    - "*.actions.githubusercontent.com"
  rules:
    - domain: github.com
      paths: ["/Infisical/*"]
secrets:
  infisical:
    projectId: proj
    environment: prod
    auth:
      method: oidc
      oidc:
        identityId: 3f1c2a3e-0000-4000-8000-000000000000
        jwt:
          env: INFISICAL_JWT
  mappings:
    - source:
        username: /services/ci/DOCKER_USERNAME
        password: /services/ci/DOCKER_PASSWORD
      replace:
        headers: [Authorization]
        format: 'Basic {{ base64 .username ":" .password }}'
      rules:
        - domain: auth.docker.io
          paths: [/token]
`

const (
	validFormat  = `'Basic {{ base64 .username ":" .password }}'`
	validSource  = "    - source:\n        username: /services/ci/DOCKER_USERNAME\n        password: /services/ci/DOCKER_PASSWORD\n"
	validReplace = "      replace:\n        headers: [Authorization]\n        format: " + validFormat + "\n"
	validRules   = "      rules:\n        - domain: auth.docker.io\n          paths: [/token]\n"
)

// change replaces one part of the valid config, and fails when that part is not there: a test that changes
// nothing would pass for the wrong reason.
func change(t *testing.T, from, to string) string {
	t.Helper()
	if !strings.Contains(validConfig, from) {
		t.Fatalf("the base config has no %q", from)
	}
	return strings.Replace(validConfig, from, to, 1)
}

func TestParseConfig(t *testing.T) {
	cfg, err := ParseConfig([]byte(validConfig))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Secrets.Infisical.Domain != defaultDomain || cfg.AllowedHosts.Warn {
		t.Errorf("defaults not applied: %+v", cfg)
	}
	// The DNS server and the proxy listen on the address that the DNS server answers with.
	if got, want := cfg.Addresses(), (Addresses{DNS: "127.0.0.1:53", HTTP: "127.0.0.1:80", HTTPS: "127.0.0.1:443"}); got != want {
		t.Errorf("addresses = %+v, want %+v", got, want)
	}
	// A passthrough line under a wider domain line is the stated exception, not a conflict.
	exception := change(t, "  domains:\n", "  passthrough: [pipelines.actions.githubusercontent.com]\n  domains:\n")
	if cfg, err := ParseConfig([]byte(exception)); err != nil || len(cfg.AllowedHosts.Passthrough) != 1 {
		t.Errorf("a passthrough host under a domain wildcard: %v", err)
	}
	for _, upstream := range []string{"10.0.0.2:53", "127.0.0.53:5353", `"[fd00::2]:53"`} {
		if _, err := ParseConfig([]byte(change(t, "  proxyIp: 127.0.0.1\n", "  proxyIp: 127.0.0.1\n  upstream: "+upstream+"\n"))); err != nil {
			t.Errorf("dns.upstream %s: %v", upstream, err)
		}
	}
	for _, listen := range []string{`":53"`, "0.0.0.0:5353", "10.0.0.5:53"} {
		cfg, err := ParseConfig([]byte(change(t, "  proxyIp: 127.0.0.1\n", "  proxyIp: 127.0.0.1\n  listen: "+listen+"\n")))
		if err != nil || cfg.Addresses().DNS != strings.Trim(listen, `"`) || cfg.Addresses().HTTPS != "127.0.0.1:443" {
			t.Errorf("dns.listen %s: %v", listen, err)
		}
	}
	if refs := cfg.secretRefs(); len(refs) != 2 || refs[0].ref != "/services/ci/DOCKER_USERNAME" || refs[1].field != "secrets.mappings[0].source (line 27)" {
		t.Errorf("secret refs = %v", refs)
	}
	if source := cfg.Secrets.Mappings[0].Source; len(source) != 2 || source[0].Name != "username" || source[1].Name != "password" {
		t.Errorf("the sources are not in the order of the file: %+v", source)
	}
	if folder, key, _ := splitRef("/services/ci/DOCKER_TOKEN"); folder != "/services/ci" || key != "DOCKER_TOKEN" {
		t.Errorf("splitRef = %q, %q", folder, key)
	}
	if folder, key, _ := splitRef("/TOKEN"); folder != "/" || key != "TOKEN" {
		t.Errorf("splitRef at the root = %q, %q", folder, key)
	}
}

// A config with no secrets block only applies the allowlist. It has no login, so it names no Infisical host
// to keep closed, and the cloud host is an ordinary host. With only passthrough hosts, it decrypts nothing and
// needs no CA.
func TestParseConfigWithoutSecrets(t *testing.T) {
	const head = "version: 1\ndns:\n  proxyIp: 127.0.0.1\n"
	cfg, err := ParseConfig([]byte(head + "allowedHosts:\n  warn: true\n  passthrough: [example.com, app.infisical.com]\n"))
	if err != nil {
		t.Fatal(err)
	}
	// An open domain is decrypted, so it needs the CA.
	if _, err := ParseConfig([]byte(head + "allowedHosts:\n  domains: [example.com]\n")); err == nil || !strings.Contains(err.Error(), "tls.caCert and tls.caKey are required") {
		t.Errorf("a domain with no CA: error = %v", err)
	}
	if cfg.Secrets != nil || len(cfg.secretRefs()) != 0 || cfg.intercepts() || !cfg.AllowedHosts.Warn {
		t.Errorf("config = %+v", cfg)
	}
	if host, err := cfg.infisicalHost(); host != "" || err != nil {
		t.Errorf("infisicalHost = %q, %v", host, err)
	}
	const rule = "allowedHosts:\n  rules:\n    - domain: example.com\n      methods: [GET]\n"
	if cfg, err := ParseConfig([]byte(head + "tls:\n  caCert: ca.crt\n  caKey: ca.key\n" + rule)); err != nil || !cfg.intercepts() {
		t.Errorf("a config with only a rule: %v", err)
	}
	// A rule judges the method and the path, so its host is decrypted, also with no secret.
	if _, err := ParseConfig([]byte(head + rule)); err == nil || !strings.Contains(err.Error(), "tls.caCert and tls.caKey are required") {
		t.Errorf("a rule with no CA: error = %v", err)
	}
	// With no auth block, Airlock takes an access token from INFISICAL_TOKEN.
	auth := validConfig[strings.Index(validConfig, "    auth:\n"):strings.Index(validConfig, "  mappings:\n")]
	if cfg, err := ParseConfig([]byte(strings.Replace(validConfig, auth, "", 1))); err != nil || cfg.Secrets.Infisical.Auth.OIDC != nil {
		t.Errorf("a secrets block with no auth block: %v", err)
	}
	// The secrets block is all or nothing: a login with nothing to fetch is a mistake.
	if _, err := ParseConfig([]byte(strings.SplitAfter(validConfig, "          env: INFISICAL_JWT\n")[0])); err == nil || !strings.Contains(err.Error(), "secrets.mappings is required") {
		t.Errorf("a secrets block with no mapping: error = %v", err)
	}
}

func TestParseConfigRejects(t *testing.T) {
	cases := map[string]struct{ from, to, want string }{
		"unknown key":          {"allowedHosts:", "alowedHosts:", "line 8: unknown key"},
		"the old format":       {"secrets:", "secretMap:", "line 14: unknown key"},
		"wrong version":        {"version: 1", "version: 2", "version"},
		"missing auth method":  {"      method: oidc\n", "", "secrets.infisical.auth.method is required"},
		"unsupported method":   {"method: oidc", "method: universal-auth", "not a supported method"},
		"missing identity":     {"        identityId: 3f1c2a3e-0000-4000-8000-000000000000\n", "", "identityId"},
		"no token variable":    {"        jwt:\n          env: INFISICAL_JWT\n", "", "secrets.infisical.auth.oidc.jwt.env must be"},
		"a removed key":        {"        jwt:\n", "        audience: x\n        jwt:\n", "line 22: unknown key"},
		"a removed block":      {"allowedHosts:", "hardening: {}\nallowedHosts:", "line 8: unknown key"},
		"missing project":      {"    projectId: proj\n", "", "secrets.infisical.projectId"},
		"plain http domain":    {"    projectId: proj", "    projectId: proj\n    domain: http://infisical.internal", "https://"},
		"host with a scheme":   {"domain: github.com", "domain: https://github.com", "allowedHosts.rules[0].domain has a scheme or a port"},
		"host with a path":     {"domain: github.com", "domain: github.com/Infisical", "allowedHosts.rules[0].domain has a path"},
		"wildcard in the host": {`"*.actions.githubusercontent.com"`, `"api.*.com"`, "allowedHosts.domains[0] has a wildcard"},
		"host with a last dot": {"domain: github.com", "domain: github.com.", "allowedHosts.rules[0].domain ends with a dot"},
		"host not in ASCII":    {"domain: github.com", "domain: gíthub.com", "allowedHosts.rules[0].domain has characters outside ASCII"},
		"every host":           {`"*.actions.githubusercontent.com"`, `"*"`, "allowedHosts.domains[0] has a wildcard"},
		"mapping host dot":     {"domain: auth.docker.io", "domain: auth.docker.io.", "secrets.mappings[0].rules[0].domain ends with a dot"},

		"no proxy address":        {"  proxyIp: 127.0.0.1\n", "  listen: \":53\"\n", "dns.proxyIp must be"},
		"a name as proxy address": {"proxyIp: 127.0.0.1", "proxyIp: airlock.internal", "dns.proxyIp must be"},
		"an IPv6 proxy address":   {"proxyIp: 127.0.0.1", `proxyIp: "::1"`, "dns.proxyIp must be"},
		"an IPv4 address in IPv6": {"proxyIp: 127.0.0.1", `proxyIp: "::ffff:127.0.0.1"`, "dns.proxyIp must be"},
		"every address as answer": {"proxyIp: 127.0.0.1", "proxyIp: 0.0.0.0", "dns.proxyIp must be"},
		"a DNS address, no port":  {"  proxyIp: 127.0.0.1\n", "  proxyIp: 127.0.0.1\n  listen: 127.0.0.1\n", "dns.listen must be"},
		"a DNS address by name":   {"  proxyIp: 127.0.0.1\n", "  proxyIp: 127.0.0.1\n  listen: localhost:53\n", "dns.listen must be"},
		"a DNS port out of range": {"  proxyIp: 127.0.0.1\n", "  proxyIp: 127.0.0.1\n  listen: \":70000\"\n", "dns.listen must be"},
		"a DNS port of zero":      {"  proxyIp: 127.0.0.1\n", "  proxyIp: 127.0.0.1\n  listen: \":0\"\n", "dns.listen must be"},
		"an IPv6 DNS address":     {"  proxyIp: 127.0.0.1\n", "  proxyIp: 127.0.0.1\n  listen: \"[::1]:53\"\n", "dns.listen must be"},
		"a DNS server by name":    {"  proxyIp: 127.0.0.1\n", "  proxyIp: 127.0.0.1\n  upstream: dns.example.com:53\n", "dns.upstream must be"},
		"a DNS server, no port":   {"  proxyIp: 127.0.0.1\n", "  proxyIp: 127.0.0.1\n  upstream: 10.0.0.2\n", "dns.upstream must be"},
		"a DNS server, port zero": {"  proxyIp: 127.0.0.1\n", "  proxyIp: 127.0.0.1\n  upstream: 10.0.0.2:0\n", "dns.upstream must be"},
		"a CA with no key":        {"  caKey: /etc/airlock/ca.key\n", "", "tls.caCert and tls.caKey must be set together"},
		"a CA key with no CA":     {"  caCert: /etc/airlock/ca.crt\n", "", "tls.caCert and tls.caKey must be set together"},
		"a mapping and no CA":     {"tls:\n  caCert: /etc/airlock/ca.crt\n  caKey: /etc/airlock/ca.key\n", "", "tls.caCert and tls.caKey are required"},
		"a token as its variable": {"env: INFISICAL_JWT", "env: eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl", "secrets.infisical.auth.oidc.jwt.env must be"},

		"a domain in passthrough too": {"  domains:\n", "  passthrough: [\"*.actions.githubusercontent.com\"]\n  domains:\n", "allowedHosts.domains[0] is also covered by allowedHosts.passthrough"},
		"a domain under passthrough":  {"  domains:\n    - \"*.actions.githubusercontent.com\"\n", "  passthrough: [\"*.githubusercontent.com\"]\n  domains:\n    - objects.githubusercontent.com\n", "allowedHosts.domains[0] is also covered by allowedHosts.passthrough"},
		"a rule host in passthrough":  {"  domains:\n", "  passthrough: [GitHub.com]\n  domains:\n", "allowedHosts.rules[0].domain is also in allowedHosts.passthrough"},
		"a mapping in passthrough":    {"  domains:\n", "  passthrough: [auth.docker.io]\n  domains:\n", "secrets.mappings[0].rules[0].domain is also in allowedHosts.passthrough"},
		"a passthrough with a path":   {"  domains:\n", "  passthrough: [example.com/x]\n  domains:\n", "allowedHosts.passthrough[0] has a path"},

		"a rule with no limit":        {"      paths: [\"/Infisical/*\"]\n", "", "allowedHosts.rules[0] needs methods or paths"},
		"a domain with a rule":        {`"*.actions.githubusercontent.com"`, "github.com", "allowedHosts.rules[0].domain is also in allowedHosts.domains"},
		"the same in another case":    {`"*.actions.githubusercontent.com"`, "GitHub.com", "allowedHosts.rules[0].domain is also in allowedHosts.domains"},
		"an empty method list":        {"      paths: [\"/Infisical/*\"]\n", "      methods: []\n", "allowedHosts.rules[0].methods is empty"},
		"an empty path list":          {`paths: ["/Infisical/*"]`, "paths: []", "allowedHosts.rules[0].paths is empty"},
		"a method that is no token":   {`paths: ["/Infisical/*"]`, `methods: ["GE T"]`, "allowedHosts.rules[0].methods[0] is not an HTTP method"},
		"a star as a method":          {`paths: ["/Infisical/*"]`, `methods: ["*"]`, "allowedHosts.rules[0].methods[0] is not an HTTP method; remove the key"},
		"a method never forwarded":    {`paths: ["/Infisical/*"]`, "methods: [GET, trace]", "allowedHosts.rules[0].methods[1] is a method Airlock never forwards"},
		"methods as one string":       {`paths: ["/Infisical/*"]`, "methods: POST", "line 13: a key or a value is not valid here"},
		"a path with no first slash":  {`paths: ["/Infisical/*"]`, "paths: [Infisical]", "allowedHosts.rules[0].paths[0] must start with /"},
		"a path with a dot segment":   {"paths: [/token]", "paths: [/a/../token]", "secrets.mappings[0].rules[0].paths[0] is not in the plain form"},
		"a method on a mapping rule":  {"paths: [/token]", "methods: [TRACK]", "secrets.mappings[0].rules[0].methods[0] is a method Airlock never forwards"},
		"no source":                   {validSource, "    - source:\n", "secrets.mappings[0].source is required"},
		"a source list":               {validSource, "    - source: [/services/ci/A]\n", "line 25: a key or a value is not valid here"},
		"bad secret reference":        {"/services/ci/DOCKER_USERNAME", "DOCKER_USERNAME", "secrets.mappings[0].source (line 26) must be a reference"},
		"a source name with a dash":   {"        username: /", "        user-name: /", "secrets.mappings[0].source (line 26) has a name with characters"},
		"a source name twice":         {"        password: /", "        username: /", "secrets.mappings[0].source (line 27) has a name that another line"},
		"no replace block":            {validReplace, "", "secrets.mappings[0].replace.headers is required"},
		"no headers":                  {"        headers: [Authorization]\n", "", "secrets.mappings[0].replace.headers is required"},
		"a header twice":              {"headers: [Authorization]", "headers: [Authorization, authorization]", "secrets.mappings[0].replace.headers[1] is in the list twice"},
		"a header that is no name":    {"headers: [Authorization]", `headers: ["Authorization: x"]`, "secrets.mappings[0].replace.headers[0] is not a header name"},
		"no rules":                    {validRules, "", "secrets.mappings[0].rules is required"},
		"two sources and no format":   {"        format: " + validFormat + "\n", "", "secrets.mappings[0].replace.format is required when source has more than one secret"},
		"a format that does not end":  {validFormat, `'Basic {{ base64 .username'`, "secrets.mappings[0].replace.format is not a template"},
		"a format with no dot":        {validFormat, `'{{ username }}:{{ password }}'`, "secrets.mappings[0].replace.format is not a template"},
		"a function that is not ours": {validFormat, `'{{ sha256 .username }}{{ .password }}'`, "secrets.mappings[0].replace.format is not a template"},
		"a name that is no source":    {validFormat, `'Basic {{ base64 .usernme ":" .password }}'`, "secrets.mappings[0].replace.format can't be filled in"},
		"a name for index, no source": {validFormat, `'Basic {{ base64 (index . "usernme") .username ":" .password }}'`, "secrets.mappings[0].replace.format can't be filled in"},
		"a format with a line break":  {validFormat, `"{{ .username }}\n{{ .password }}"`, "secrets.mappings[0].replace.format has a character a header can't hold"},
		"a source the format drops":   {validFormat, `'Basic {{ base64 .username ":" .username }}'`, "secrets.mappings[0].replace.format does not use every secret"},
		"a format with no source":     {validFormat, `"Basic dXNlcjpwYXNz"`, "secrets.mappings[0].replace.format does not use every secret"},
		"a format that hides a value": {validFormat, `'{{ len .username }}{{ len .password }}'`, "secrets.mappings[0].replace.format does not use every secret"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseConfig([]byte(change(t, tc.from, tc.to)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
	if _, err := ParseConfig([]byte(change(t, "    projectId: proj", "    projectId: proj\n    domain: http://localhost:8080"))); err != nil {
		t.Errorf("an http:// domain on localhost was refused: %v", err)
	}
	if _, err := ParseConfig(nil); err == nil {
		t.Error("an empty config was accepted")
	}
}

func TestFormatsThatAreAccepted(t *testing.T) {
	one := strings.NewReplacer("        password: /services/ci/DOCKER_PASSWORD\n", "", validFormat, "%s").Replace(validConfig)
	for _, format := range []string{`"Bearer {{ .username }}"`, `"token {{.username}}"`, `'{{ base64 .username }}'`, `'{{ index . "username" }}'`, `'{{ printf "%%s" .username }}'`} {
		if _, err := ParseConfig([]byte(fmt.Sprintf(one, format))); err != nil {
			t.Errorf("the format %s was refused: %v", format, err)
		}
	}
	// One source needs no format.
	if _, err := ParseConfig([]byte(strings.Replace(fmt.Sprintf(one, "x"), "        format: x\n", "", 1))); err != nil {
		t.Errorf("one source with no format was refused: %v", err)
	}
}

// Someone can put a secret in the wrong field. The error goes to a log, so it must name the field and
// never repeat what the field holds. That includes the YAML library's errors and the template engine's, which
// quote the value. Each case runs with several forms of secret, because a secret can look like an identifier.
func TestConfigErrorsNeverRepeatContent(t *testing.T) {
	passwords := map[string]string{
		"with punctuation":   "hunter2!",
		"letters and digits": "hunter2",
		"a UUID":             "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
	}
	type leak struct {
		from string
		to   func(password string) string
		want string
	}
	cases := map[string]leak{
		"a literal as a secret reference": {"username: /services/ci/DOCKER_USERNAME", func(p string) string { return "username: " + p }, "secrets.mappings[0].source (line 26)"},
		// The name and the reference swapped. A token is often a valid name, so the name is never printed.
		"a literal as a source name":     {"username: /services/ci/DOCKER_USERNAME", func(p string) string { return `"` + p + `": username` }, "secrets.mappings[0].source (line 26)"},
		"a scalar where a block belongs": {validSource, func(p string) string { return "    - source: " + p + "\n" }, "line 25"},
		"credentials in a host URL":      {"domain: auth.docker.io", func(p string) string { return "domain: https://deploy:" + p + "@auth.docker.io" }, "secrets.mappings[0].rules[0].domain"},
		"a header line as the name":      {"headers: [Authorization]", func(p string) string { return `headers: ["Authorization: Bearer ` + p + `"]` }, "secrets.mappings[0].replace.headers[0]"},
		"a token written in the format":  {validFormat, func(p string) string { return `"Bearer ` + p + `"` }, "secrets.mappings[0].replace.format"},
		"a token beside a wrong name":    {validFormat, func(p string) string { return `"Bearer ` + p + ` {{ .nope }}"` }, "secrets.mappings[0].replace.format"},
		"a token inside the braces":      {validFormat, func(p string) string { return `"{{ ` + p + ` }}"` }, "secrets.mappings[0].replace.format"},
		"a token as a name in a format":  {validFormat, func(p string) string { return `"{{ .` + p + ` }}"` }, "secrets.mappings[0].replace.format"},
		"a token as a name for index":    {validFormat, func(p string) string { return `'{{ index . "` + p + `" }}'` }, "secrets.mappings[0].replace.format"},
		"a literal as a path":            {"paths: [/token]", func(p string) string { return `paths: ["` + p + `"]` }, "secrets.mappings[0].rules[0].paths[0]"},
		"a literal in a typed field":     {"version: 1", func(p string) string { return "version: " + p }, "line 2"},
		"a literal as the auth method":   {"method: oidc", func(p string) string { return "method: " + p }, "secrets.infisical.auth.method"},
		"a literal as an open host":      {`"*.actions.githubusercontent.com"`, func(p string) string { return `"user:` + p + `@github.com"` }, "allowedHosts.domains[0]"},
		"a literal as the proxy address": {"proxyIp: 127.0.0.1", func(p string) string { return `proxyIp: "` + p + `"` }, "dns.proxyIp"},
		"a literal as the DNS address":   {"  proxyIp: 127.0.0.1\n", func(p string) string { return "  proxyIp: 127.0.0.1\n  listen: \"" + p + "\"\n" }, "dns.listen"},
		"a literal as the DNS server":    {"  proxyIp: 127.0.0.1\n", func(p string) string { return "  proxyIp: 127.0.0.1\n  upstream: \"" + p + "\"\n" }, "dns.upstream"},
		"a literal after the token name": {"env: INFISICAL_JWT", func(p string) string { return `env: "INFISICAL_JWT ` + p + `"` }, "secrets.infisical.auth.oidc.jwt.env"},
		"a literal as a passthrough":     {"  domains:\n", func(p string) string { return "  passthrough: [\"user:" + p + "@github.com\"]\n  domains:\n" }, "allowedHosts.passthrough[0]"},
		"a literal as a key":             {"allowedHosts:", func(p string) string { return `"` + p + `":` }, "line 8: unknown key"},
		"broken YAML":                    {"version: 1", func(p string) string { return "version: [" + p }, "not valid YAML"},
	}
	for name, tc := range cases {
		for form, password := range passwords {
			t.Run(name+"/"+form, func(t *testing.T) {
				_, err := ParseConfig([]byte(change(t, tc.from, tc.to(password))))
				if err == nil {
					t.Fatal("the config was accepted")
				}
				if strings.Contains(err.Error(), strings.TrimSuffix(password, "!")) {
					t.Errorf("the error repeats the content: %v", err)
				}
				if !strings.Contains(err.Error(), tc.want) {
					t.Errorf("error = %v, want it to name %q", err, tc.want)
				}
			})
		}
	}
}

// A secret that starts with a slash passes as a reference, so Airlock asks Infisical for it. Neither the
// Airlock's message nor the API error, which holds the request URL, may bring it into the log.
func TestUnreadableSecretIsNamedByItsField(t *testing.T) {
	const literal = "/x8Abc123def"
	infisical := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, `{"statusCode":404,"error":"NotFound","message":"Secret with name '%s' not found"}`, r.URL.Path)
	}))
	defer infisical.Close()
	previous := config.INFISICAL_URL
	config.INFISICAL_URL = infisical.URL + "/api"
	defer func() { config.INFISICAL_URL = previous }()

	cfg, err := ParseConfig([]byte(change(t, "password: /services/ci/DOCKER_PASSWORD", "password: "+literal)))
	if err != nil {
		t.Fatal(err)
	}
	_, err = fetchSecrets("token", cfg)
	if err == nil {
		t.Fatal("the fetch succeeded")
	}
	for _, part := range []string{literal, "x8Abc123def", "DOCKER_USERNAME", "username"} {
		if strings.Contains(err.Error(), part) {
			t.Errorf("the error repeats a reference or a name: %v", err)
		}
	}
	if !strings.Contains(err.Error(), "secrets.mappings[0].source (line 26)") || !strings.Contains(err.Error(), "status 404") {
		t.Errorf("error = %v, want the field and the status", err)
	}
}

func TestMappingsForOneHost(t *testing.T) {
	second := `    - source:
        other: /services/ci/OTHER
      replace:
        headers: [%s]
      rules:
        - domain: auth.docker.io
          paths: [/token]
`
	if cfg, err := ParseConfig([]byte(validConfig + fmt.Sprintf(second, "X-App-Key"))); err != nil || len(cfg.Secrets.Mappings) != 2 {
		t.Errorf("two mappings that set different headers on one host were refused: %v", err)
	}
	if _, err := ParseConfig([]byte(validConfig + fmt.Sprintf(second, "X-App-Key, authorization"))); err == nil || !strings.Contains(err.Error(), "secrets.mappings[1] sets the same header on the same requests as secrets.mappings[0]") {
		t.Errorf("two mappings that set the same header on one host: error = %v", err)
	}
	// The proxy matches the host without case and the path with exact case, and so does this check.
	otherHostCase := strings.Replace(fmt.Sprintf(second, "Authorization"), "auth.docker.io", "AUTH.Docker.io", 1)
	if _, err := ParseConfig([]byte(validConfig + otherHostCase)); err == nil || !strings.Contains(err.Error(), "sets the same header") {
		t.Errorf("the same mapping with the host in another case: error = %v", err)
	}
	otherPathCase := strings.Replace(fmt.Sprintf(second, "Authorization"), "/token", "/TOKEN", 1)
	if cfg, err := ParseConfig([]byte(validConfig + otherPathCase)); err != nil || len(cfg.Secrets.Mappings) != 2 {
		t.Errorf("two mappings whose paths differ only in case were refused: %v", err)
	}
	// The same path in two forms is the same rule.
	otherPathForm := strings.Replace(fmt.Sprintf(second, "Authorization"), "[/token]", `["/token/*"]`, 1)
	if _, err := ParseConfig([]byte(validConfig + otherPathForm)); err == nil || !strings.Contains(err.Error(), "sets the same header") {
		t.Errorf("/token and /token/* with the same header: error = %v", err)
	}
	// One mapping can name a request twice. That is not two mappings in conflict.
	twice := strings.Replace(validConfig, validRules, validRules+"        - domain: auth.docker.io\n          paths: [/token]\n", 1)
	if _, err := ParseConfig([]byte(twice)); err != nil {
		t.Errorf("one mapping with the same rule twice was refused: %v", err)
	}
}

// A workload can get an OIDC token of its own, so it must not be able to reach Infisical with it.
func TestConfigNeverOpensTheInfisicalHost(t *testing.T) {
	const wildcard, project = `"*.actions.githubusercontent.com"`, "    projectId: proj\n"
	selfHosted := func(domain, opened string) []string {
		return []string{project, project + "    domain: " + domain + "\n", wildcard, opened}
	}
	punycode, err := idna.Lookup.ToASCII("sécrets.example.com")
	if err != nil || !strings.HasPrefix(punycode, "xn--") {
		t.Fatalf("punycode = %q, err %v", punycode, err)
	}
	cases := map[string][]string{
		"the default domain":     {wildcard, "app.infisical.com"},
		"a wildcard over it":     {wildcard, `"*.infisical.com"`},
		"in another letter case": {wildcard, "APP.Infisical.com"},
		"as a rule":              {"domain: github.com", "domain: app.infisical.com"},
		"by its other name":      {wildcard, "us.infisical.com"},
		"the other name, as set": selfHosted("https://us.infisical.com", "app.infisical.com"),
		"as a passthrough host":  {"  domains:\n", "  passthrough: [\"*.infisical.com\"]\n  domains:\n"},
		"as a rule of a mapping": {"domain: auth.docker.io", "domain: app.infisical.com"},
		"a self-hosted domain":   selfHosted("https://secrets.example.com", "secrets.example.com"),
		// The same host written in another form: the proxy compares names in lower case, with no trailing
		// dot and in ASCII, so the check must do the same.
		"a trailing dot on the domain": selfHosted("https://secrets.example.com.", "secrets.example.com"),
		"a unicode domain":             selfHosted("https://sécrets.example.com", punycode),
		"an upper case domain":         selfHosted("https://Secrets.Example.COM.", "secrets.example.com"),
	}
	for name, pairs := range cases {
		t.Run(name, func(t *testing.T) {
			for i := 0; i < len(pairs); i += 2 {
				if !strings.Contains(validConfig, pairs[i]) {
					t.Fatalf("the base config has no %q", pairs[i])
				}
			}
			_, err := ParseConfig([]byte(strings.NewReplacer(pairs...).Replace(validConfig)))
			if err == nil || !strings.Contains(err.Error(), "opens the Infisical host") {
				t.Errorf("error = %v, want the config refused", err)
			}
		})
	}
	// With a self-hosted domain, the cloud host is an ordinary host.
	ordinary := strings.NewReplacer(selfHosted("https://secrets.example.com", "app.infisical.com")...).Replace(validConfig)
	if _, err := ParseConfig([]byte(ordinary)); err != nil {
		t.Errorf("another host was refused: %v", err)
	}
}

// A rule or a mapping wins over a passthrough line, so a passthrough host under their wildcard would be
// decrypted. Someone who wrote that line expects that it is not.
func TestPassthroughUnderAWildcardIsRefused(t *testing.T) {
	passthrough := []string{"  domains:\n", "  passthrough: [api.example.com]\n  domains:\n"}
	for name, pairs := range map[string][]string{
		"a rule":    append([]string{"domain: github.com", `domain: "*.example.com"`}, passthrough...),
		"a mapping": append([]string{"domain: auth.docker.io", `domain: "*.EXAMPLE.com"`}, passthrough...),
	} {
		_, err := ParseConfig([]byte(strings.NewReplacer(pairs...).Replace(validConfig)))
		if err == nil || !strings.Contains(err.Error(), "is also in allowedHosts.passthrough") {
			t.Errorf("a passthrough host under the wildcard of %s: error = %v", name, err)
		}
	}
	// The other way is the stated exception: a wide passthrough line, and one host of it with a rule.
	exception := strings.NewReplacer("  domains:\n", "  passthrough: [\"*.github.com\"]\n  domains:\n", "domain: github.com", "domain: api.github.com").Replace(validConfig)
	if _, err := ParseConfig([]byte(exception)); err != nil {
		t.Errorf("a rule for one host under a passthrough wildcard was refused: %v", err)
	}
}

// A 200 answer is not always a secret: the page of another server, or a secret with no value. As a
// credential it would be an empty header in place of the workload's own, so it stops the start.
func TestAnswerThatIsNoSecretStopsTheStart(t *testing.T) {
	for name, body := range map[string]string{"other JSON": `{"hello":"world"}`, "an empty value": `{"secret":{"secretKey":"X","secretValue":""}}`, "a page": "<html>sign in</html>"} {
		infisical := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if name != "a page" {
				w.Header().Set("Content-Type", "application/json")
			}
			fmt.Fprint(w, body)
		}))
		previous := config.INFISICAL_URL
		config.INFISICAL_URL = infisical.URL + "/api"
		cfg, err := ParseConfig([]byte(validConfig))
		if err != nil {
			t.Fatal(err)
		}
		_, err = fetchSecrets("token", cfg)
		config.INFISICAL_URL = previous
		infisical.Close()
		if err == nil || !strings.Contains(err.Error(), "the secret that secrets.mappings[0].source (line 26) names is empty") {
			t.Errorf("%s: error = %v, want the start stopped", name, err)
		}
	}
}

func TestReadConfigRefusesAnOversizedConfig(t *testing.T) {
	// The start of this config parses on its own, so a cut at the limit would drop its last rule in silence.
	padding := strings.Repeat("# padding\n", maxConfigBytes/10)
	if _, err := ReadConfig(strings.NewReader(validConfig + padding + "    - domain: example.com\n")); err == nil {
		t.Error("a config over the size limit was read")
	}
	if data, err := ReadConfig(strings.NewReader(validConfig)); err != nil || string(data) != validConfig {
		t.Errorf("a normal config was not read whole: %v", err)
	}
}

func TestRulePaths(t *testing.T) {
	// The final "*" and "/" are optional. All four forms are one rule: /v1/users and everything below it.
	for _, raw := range []string{"/v1/users", "/v1/users/", "/v1/users*", "/v1/users/*"} {
		if prefix, err := cleanPath(raw); err != nil || prefix != "/v1/users" {
			t.Errorf("cleanPath(%q) = %q, %v", raw, prefix, err)
		}
	}
	for _, raw := range []string{"/", "/*"} {
		if prefix, err := cleanPath(raw); err != nil || prefix != "" {
			t.Errorf("%q must mean every path, got %q, %v", raw, prefix, err)
		}
	}
	// A path that servers read in different ways, or that is not in the form a URL shows, can't be a rule.
	for _, raw := range []string{"", "a", "*", "/a b", "/a/../b", "/a;b", "/a*b/c", "/a//b", "/a%2Fb", "/a?x=1", "/a#b"} {
		if _, err := cleanPath(raw); err == nil {
			t.Errorf("the path %q was accepted", raw)
		}
	}
}

// A server name comes from the workload. Only what a DNS name can hold may reach the rules and the dialer.
func TestValidHostName(t *testing.T) {
	for _, host := range []string{"example.com", "a-b.example.com", "_dmarc.example.com", "localhost", "1.2.3.4", "xn--bcher-kva.example"} {
		if !validHostName(host) {
			t.Errorf("%q was refused", host)
		}
	}
	for _, host := range []string{"", "::ffff:101:101%a.example.com", "[::1]", "a..b", ".example.com", "example.com.", "a b.com", "exa/mple.com", "user@example.com", "*.example.com", "gíthub.com", strings.Repeat("a", 254)} {
		if validHostName(host) {
			t.Errorf("%q was accepted", host)
		}
	}
	for _, raw := range []string{"::ffff:101:101%a.example.com", "exa_mple.com/x", "example.com:443", "*", "*.*.example.com", ""} {
		if validateDomain(raw) == nil {
			t.Errorf("the domain %q was accepted", raw)
		}
	}
	for _, raw := range []string{"example.com", "*.example.com", "EXAMPLE.com", "1.2.3.4"} {
		if err := validateDomain(raw); err != nil {
			t.Errorf("the domain %q was refused: %v", raw, err)
		}
	}
}
