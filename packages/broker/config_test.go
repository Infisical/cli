package broker

import (
	"fmt"
	"strings"
	"testing"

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
	if refs := cfg.secretRefs(); len(refs) != 2 || refs[0] != "/services/ci/DOCKER_USERNAME" {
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
		"unknown key":          {"allowedHosts:", "alowedHosts:", "alowedHosts"},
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
// never repeat what the field holds. That includes the YAML library's errors, which quote the value.
func TestConfigErrorsNeverRepeatContent(t *testing.T) {
	const password = "hunter2!"
	cases := map[string]struct{ from, to, want string }{
		"a literal as a secret reference": {"username: /services/ci/DOCKER_USERNAME", "username: " + password, "secretMap[0].header.basic.username"},
		"a scalar where a block belongs":  {"      basic:\n        username: /services/ci/DOCKER_USERNAME\n        password: /services/ci/DOCKER_PASSWORD\n", "      basic: " + password + "\n", "line 17"},
		"credentials in a host URL":       {"host: auth.docker.io/token*", "host: https://deploy:" + password + "@auth.docker.io", "secretMap[0].host"},
		"a header line as the name":       {"name: Authorization", `name: "Authorization: Bearer ` + password + `"`, "secretMap[0].header.name"},
		"a literal in a typed field":      {"version: 1", "version: " + password, "line 2"},
		"a literal as the auth method":    {"method: oidc", "method: " + password, "auth.method"},
		"a literal as an open host":       {"github.com/Infisical/*", "user:" + password + "@github.com", "allowedHosts[1]"},
		"a literal as a key":              {"allowedHosts:", `"` + password + `":`, "unknown key <key>"},
		"broken YAML":                     {"version: 1", "version: [" + password, "not valid YAML"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(validConfig, tc.from) {
				t.Fatalf("the base config has no %q", tc.from)
			}
			_, err := ParseConfig([]byte(strings.Replace(validConfig, tc.from, tc.to, 1)))
			if err == nil {
				t.Fatal("the config was accepted")
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Errorf("the error repeats the content: %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to name %q", err, tc.want)
			}
		})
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
	for _, event := range []string{"pull_request_target", "workflow_run"} {
		if CheckSource(true, event) == nil {
			t.Errorf("a config file was accepted on %s", event)
		}
		if err := CheckSource(false, event); err != nil {
			t.Errorf("an inline config was refused on %s: %v", event, err)
		}
	}
	if err := CheckSource(true, "push"); err != nil {
		t.Errorf("a config file was refused on push: %v", err)
	}
}
