package broker

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Infisical/infisical-merge/packages/config"
	"golang.org/x/net/idna"
)

const validConfig = `
version: 1
auth:
  method: oidc
  oidc:
    identityId: 3f1c2a3e-0000-4000-8000-000000000000
infisical:
  projectId: proj
  environment: prod
allowedHosts:
  - "*.actions.githubusercontent.com"
  - github.com/Infisical/*
secretMap:
  - host: auth.docker.io/token*
    header:
      name: Authorization
      basic:
        username: /services/ci/DOCKER_USERNAME
        password: /services/ci/DOCKER_PASSWORD
`

func TestParseConfig(t *testing.T) {
	cfg, err := ParseConfig([]byte(validConfig))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Infisical.Domain != defaultDomain || !cfg.Hardening.SudoDisabled() || !cfg.Hardening.DockerDisabled() {
		t.Errorf("defaults not applied: %+v", cfg)
	}
	if refs := cfg.secretRefs(); len(refs) != 2 || refs[0].ref != "/services/ci/DOCKER_USERNAME" || refs[1].field != "secretMap[0].header.basic.password" {
		t.Errorf("secret refs = %v", refs)
	}
	if folder, key, _ := splitRef("/services/ci/DOCKER_TOKEN"); folder != "/services/ci" || key != "DOCKER_TOKEN" {
		t.Errorf("splitRef = %q, %q", folder, key)
	}
	if folder, key, _ := splitRef("/TOKEN"); folder != "/" || key != "TOKEN" {
		t.Errorf("splitRef at the root = %q, %q", folder, key)
	}
}

func TestParseConfigRejects(t *testing.T) {
	cases := map[string]struct{ from, to, want string }{
		"unknown key":          {"allowedHosts:", "alowedHosts:", "line 10: unknown key"},
		"missing auth method":  {"  method: oidc\n", "", "auth.method is required"},
		"unsupported method":   {"method: oidc", "method: universal-auth", "not a supported method"},
		"missing identity":     {"    identityId: 3f1c2a3e-0000-4000-8000-000000000000\n", "    audience: x\n", "identityId"},
		"two header values":    {"      name: Authorization\n", "      name: Authorization\n      bearer: /ci/TOKEN\n", "exactly one"},
		"no action block":      {"    header:\n      name: Authorization\n      basic:\n        username: /services/ci/DOCKER_USERNAME\n        password: /services/ci/DOCKER_PASSWORD\n", "", "needs a header block"},
		"host with a scheme":   {"github.com/Infisical/*", "https://github.com", "scheme or a port"},
		"wildcard in the host": {`"*.actions.githubusercontent.com"`, `"api.*.com"`, "wildcard"},
		"bad secret reference": {"/services/ci/DOCKER_USERNAME", "DOCKER_USERNAME", "secretMap[0].header.basic.username must be a reference"},
		"plain http domain":    {"  projectId: proj", "  projectId: proj\n  domain: http://infisical.internal", "https://"},
		"wrong version":        {"version: 1", "version: 2", "version"},
		"host with a last dot": {"github.com/Infisical/*", "github.com./Infisical/*", "allowedHosts[1] ends with a dot"},
		"host not in ASCII":    {"github.com/Infisical/*", "gíthub.com", "allowedHosts[1] has characters outside ASCII"},
		"secret host last dot": {"host: auth.docker.io/token*", "host: auth.docker.io.", "secretMap[0].host ends with a dot"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(validConfig, tc.from) {
				t.Fatalf("the base config has no %q", tc.from)
			}
			_, err := ParseConfig([]byte(strings.Replace(validConfig, tc.from, tc.to, 1)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to mention %q", err, tc.want)
			}
		})
	}
	local := strings.Replace(validConfig, "  projectId: proj", "  projectId: proj\n  domain: http://localhost:8080", 1)
	if _, err := ParseConfig([]byte(local)); err != nil {
		t.Errorf("an http:// domain on localhost was refused: %v", err)
	}
	if _, err := ParseConfig(nil); err == nil {
		t.Error("an empty config was accepted")
	}
}

// Someone can put a secret in the wrong field. The error goes to the CI log, so it must name the field and
// never repeat what the field holds. That includes the YAML library's errors, which quote the value. Each case
// runs with several forms of secret, because a secret can look like an identifier.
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
		"a literal as a secret reference": {"username: /services/ci/DOCKER_USERNAME", func(p string) string { return "username: " + p }, "secretMap[0].header.basic.username"},
		"a scalar where a block belongs": {"      basic:\n        username: /services/ci/DOCKER_USERNAME\n        password: /services/ci/DOCKER_PASSWORD\n",
			func(p string) string { return "      basic: " + p + "\n" }, "line 17"},
		"credentials in a host URL":    {"host: auth.docker.io/token*", func(p string) string { return "host: https://deploy:" + p + "@auth.docker.io" }, "secretMap[0].host"},
		"a header line as the name":    {"name: Authorization", func(p string) string { return `name: "Authorization: Bearer ` + p + `"` }, "secretMap[0].header.name"},
		"a literal in a typed field":   {"version: 1", func(p string) string { return "version: " + p }, "line 2"},
		"a literal as the auth method": {"method: oidc", func(p string) string { return "method: " + p }, "auth.method"},
		"a literal as an open host":    {"github.com/Infisical/*", func(p string) string { return "user:" + p + "@github.com" }, "allowedHosts[1]"},
		"a literal as a key":           {"allowedHosts:", func(p string) string { return `"` + p + `":` }, "line 10: unknown key"},
		"broken YAML":                  {"version: 1", func(p string) string { return "version: [" + p }, "not valid YAML"},
	}
	for name, tc := range cases {
		for form, password := range passwords {
			t.Run(name+"/"+form, func(t *testing.T) {
				if !strings.Contains(validConfig, tc.from) {
					t.Fatalf("the base config has no %q", tc.from)
				}
				_, err := ParseConfig([]byte(strings.Replace(validConfig, tc.from, tc.to(password), 1)))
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

// A secret that starts with a slash passes as a reference, so the broker asks Infisical for it. Neither the
// broker's message nor the API error, which holds the request URL, may bring it into the log.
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

	cfg, err := ParseConfig([]byte(strings.Replace(validConfig, "password: /services/ci/DOCKER_PASSWORD", "password: "+literal, 1)))
	if err != nil {
		t.Fatal(err)
	}
	_, err = fetchSecrets("token", cfg)
	if err == nil {
		t.Fatal("the fetch succeeded")
	}
	for _, part := range []string{literal, "x8Abc123def", "DOCKER_USERNAME"} {
		if strings.Contains(err.Error(), part) {
			t.Errorf("the error repeats a reference: %v", err)
		}
	}
	if !strings.Contains(err.Error(), "secretMap[0].header.basic.username") || !strings.Contains(err.Error(), "status 404") {
		t.Errorf("error = %v, want the field and the status", err)
	}
}

func TestSecretRulesForOneHost(t *testing.T) {
	second := `  - host: auth.docker.io/token*
    header:
      name: %s
      value: /services/ci/OTHER
`
	if cfg, err := ParseConfig([]byte(validConfig + fmt.Sprintf(second, "X-App-Key"))); err != nil || len(cfg.SecretMap) != 2 {
		t.Errorf("two rules that set different headers on one host were refused: %v", err)
	}
	if _, err := ParseConfig([]byte(validConfig + fmt.Sprintf(second, "authorization"))); err == nil || !strings.Contains(err.Error(), "secretMap[1] sets the same header") {
		t.Errorf("two rules that set the same header on one host: error = %v", err)
	}
	// The proxy matches the host without case and the path with exact case, and so does this check.
	otherHostCase := strings.Replace(fmt.Sprintf(second, "Authorization"), "auth.docker.io", "AUTH.Docker.io", 1)
	if _, err := ParseConfig([]byte(validConfig + otherHostCase)); err == nil || !strings.Contains(err.Error(), "sets the same header") {
		t.Errorf("the same rule with the host in another case: error = %v", err)
	}
	otherPathCase := strings.Replace(fmt.Sprintf(second, "Authorization"), "/token*", "/TOKEN*", 1)
	if cfg, err := ParseConfig([]byte(validConfig + otherPathCase)); err != nil || len(cfg.SecretMap) != 2 {
		t.Errorf("two rules whose paths differ only in case were refused: %v", err)
	}
}

// A step can get an OIDC token of its own from GitHub, so the job must not be able to reach Infisical with it.
func TestConfigNeverOpensTheInfisicalHost(t *testing.T) {
	cases := map[string][2]string{
		"the default domain":     {"github.com/Infisical/*", "app.infisical.com"},
		"a wildcard over it":     {"github.com/Infisical/*", `"*.infisical.com"`},
		"with a path":            {"github.com/Infisical/*", "app.infisical.com/api/v1/auth/*"},
		"in another letter case": {"github.com/Infisical/*", "APP.Infisical.com"},
		"a self-hosted domain":   {"  projectId: proj\n  environment: prod\nallowedHosts:\n", "  projectId: proj\n  environment: prod\n  domain: https://secrets.example.com\nallowedHosts:\n  - secrets.example.com\n"},
		"as a secret rule":       {"host: auth.docker.io/token*", "host: app.infisical.com"},
	}
	// The same host written in another form: the proxy compares names in lower case, with no trailing dot and
	// in ASCII, so the check must do the same.
	const scope = "  projectId: proj\n  environment: prod\nallowedHosts:\n"
	punycode, err := idna.Lookup.ToASCII("sécrets.example.com")
	if err != nil || !strings.HasPrefix(punycode, "xn--") {
		t.Fatalf("punycode = %q, err %v", punycode, err)
	}
	cases["a trailing dot on the domain"] = [2]string{scope, "  projectId: proj\n  environment: prod\n  domain: https://secrets.example.com.\nallowedHosts:\n  - secrets.example.com\n"}
	cases["a unicode domain"] = [2]string{scope, "  projectId: proj\n  environment: prod\n  domain: https://sécrets.example.com\nallowedHosts:\n  - " + punycode + "\n"}
	cases["an upper case domain"] = [2]string{scope, "  projectId: proj\n  environment: prod\n  domain: https://Secrets.Example.COM.\nallowedHosts:\n  - secrets.example.com\n"}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(validConfig, tc[0]) {
				t.Fatalf("the base config has no %q", tc[0])
			}
			_, err := ParseConfig([]byte(strings.Replace(validConfig, tc[0], tc[1], 1)))
			if err == nil || !strings.Contains(err.Error(), "opens the Infisical host") {
				t.Errorf("error = %v, want the config refused", err)
			}
		})
	}
	// With a self-hosted domain, the cloud host is an ordinary host.
	selfHosted := strings.Replace(validConfig, "  projectId: proj", "  projectId: proj\n  domain: https://secrets.example.com", 1)
	if _, err := ParseConfig([]byte(strings.Replace(selfHosted, "github.com/Infisical/*", "app.infisical.com", 1))); err != nil {
		t.Errorf("another host was refused: %v", err)
	}
}

func TestReadConfigRefusesAnOversizedConfig(t *testing.T) {
	// The cut would land between two rules, so the start of this config parses on its own.
	padding := strings.Repeat("# padding\n", maxConfigBytes/10)
	if _, err := ReadConfig(strings.NewReader(validConfig + padding + "warn: true\n")); err == nil {
		t.Error("a config over the size limit was read")
	}
	if data, err := ReadConfig(strings.NewReader(validConfig)); err != nil || string(data) != validConfig {
		t.Errorf("a normal config was not read whole: %v", err)
	}
}

func TestCheckSource(t *testing.T) {
	// A file is only read on events where the checked-out tree is the workflow's own commit. An event that
	// is missing from the list, or not set at all, is refused: the guard must not depend on a list of bad ones.
	for _, event := range []string{"pull_request_target", "workflow_run", "issue_comment", "discussion_comment", ""} {
		if CheckSource(true, event) == nil {
			t.Errorf("a config file was accepted on the event %q", event)
		}
		if err := CheckSource(false, event); err != nil {
			t.Errorf("an inline config was refused on the event %q: %v", event, err)
		}
	}
	for _, event := range []string{"push", "pull_request", "workflow_dispatch", "schedule", "merge_group", "release"} {
		if err := CheckSource(true, event); err != nil {
			t.Errorf("a config file was refused on %s: %v", event, err)
		}
	}
}

func TestRulePaths(t *testing.T) {
	// The final "*" and "/" are optional. All four forms are one rule: /v1/users and everything below it.
	for _, raw := range []string{"example.com/v1/users", "example.com/v1/users/", "example.com/v1/users*", "example.com/v1/users/*"} {
		host, path, hasPath := splitRule(raw)
		if host != "example.com" || path != "/v1/users" || !hasPath {
			t.Errorf("splitRule(%q) = %q, %q, %v", raw, host, path, hasPath)
		}
		if err := validateHostPattern(raw); err != nil {
			t.Errorf("%q was refused: %v", raw, err)
		}
	}
	if _, path, hasPath := splitRule("example.com/*"); path != "" || !hasPath {
		t.Errorf("example.com/* must mean every path, got %q", path)
	}
	// A path that servers read in different ways, or that is not in the form a URL shows, can't be a rule.
	for _, raw := range []string{"example.com/a b", "example.com/a/../b", "example.com/a;b", "example.com/a*b/c", "example.com/a//b", "example.com/a%2Fb", "example.com/a?x=1"} {
		if err := validateHostPattern(raw); err == nil {
			t.Errorf("the rule %q was accepted", raw)
		}
	}
	// The same path in two forms is the same rule, so the same header twice is a mistake.
	second := "  - host: auth.docker.io/token/\n    header:\n      name: Authorization\n      value: /services/ci/OTHER\n"
	if _, err := ParseConfig([]byte(validConfig + second)); err == nil || !strings.Contains(err.Error(), "sets the same header") {
		t.Errorf("/token* and /token/ with the same header: error = %v", err)
	}
}

// A server name comes from the job. Only what a DNS name can hold may reach the rules and the dialer.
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
	for _, raw := range []string{"::ffff:101:101%a.example.com", "exa_mple.com/x y"} {
		if validateHostPattern(raw) == nil {
			t.Errorf("the rule %q was accepted", raw)
		}
	}
}
