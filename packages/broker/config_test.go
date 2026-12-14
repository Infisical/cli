package broker

import (
	"strings"
	"testing"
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
		"unsupported method":   {"method: oidc", "method: universal-auth", "not supported"},
		"missing identity":     {"    identityId: 3f1c2a3e-0000-4000-8000-000000000000\n", "    audience: x\n", "identityId"},
		"two header values":    {"      name: Authorization\n", "      name: Authorization\n      bearer: /ci/TOKEN\n", "exactly one"},
		"no action block":      {"    header:\n      name: Authorization\n      basic:\n        username: /services/ci/DOCKER_USERNAME\n        password: /services/ci/DOCKER_PASSWORD\n", "", "needs a header block"},
		"host with a scheme":   {"github.com/Infisical/*", "https://github.com", "scheme or a port"},
		"wildcard in the host": {`"*.actions.githubusercontent.com"`, `"api.*.com"`, "wildcard"},
		"bad secret reference": {"/services/ci/DOCKER_USERNAME", "DOCKER_USERNAME", "must look like"},
		"plain http domain":    {"  projectId: proj", "  projectId: proj\n  domain: http://infisical.internal", "https://"},
		"wrong version":        {"version: 1", "version: 2", "version"},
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
