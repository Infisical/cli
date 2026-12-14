// Package broker is the CI secrets broker: an egress filter for a CI runner that sets secrets from
// Infisical on outbound requests, so the job never holds them.
package broker

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path"
	"strings"

	"github.com/Infisical/infisical-merge/packages/agentproxy"
	"golang.org/x/net/http/httpguts"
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

func (h *HeaderAction) refs() []string {
	switch {
	case h.Basic != nil:
		return []string{h.Basic.Username, h.Basic.Password}
	case h.Bearer != "":
		return []string{h.Bearer}
	default:
		return []string{h.Value}
	}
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
		return nil, err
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
		return fmt.Errorf("auth.method %q is not supported (supported: %s)", c.Auth.Method, AuthMethodOIDC)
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
	for i, host := range c.AllowedHosts {
		if err := validateHostPattern(host); err != nil {
			return fmt.Errorf("allowedHosts[%d]: %w", i, err)
		}
	}
	for i, rule := range c.SecretMap {
		if err := rule.validate(); err != nil {
			return fmt.Errorf("secretMap[%d]: %w", i, err)
		}
	}
	return nil
}

func validateHostPattern(raw string) error {
	host, _, _ := strings.Cut(raw, "/")
	switch {
	case host == "" || strings.ContainsAny(raw, " ,\t"):
		return fmt.Errorf("%q is not a host", raw)
	case strings.Contains(host, ":"):
		return fmt.Errorf("%q has a scheme or a port; write only the host, and a path if you need one", raw)
	case strings.Contains(strings.TrimPrefix(host, "*."), "*"):
		return fmt.Errorf("%q: a wildcard is only valid as the first label (*.example.com)", raw)
	}
	if _, ok := agentproxy.ParseHostPattern(raw); !ok {
		return fmt.Errorf("%q is not a host", raw)
	}
	return nil
}

func (r SecretRule) validate() error {
	if err := validateHostPattern(r.Host); err != nil {
		return err
	}
	h := r.Header
	if h == nil {
		return errors.New("a rule needs a header block")
	}
	if !httpguts.ValidHeaderFieldName(h.Name) {
		return fmt.Errorf("header.name %q is not a header name", h.Name)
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
	for _, ref := range h.refs() {
		if _, _, err := splitRef(ref); err != nil {
			return err
		}
	}
	return nil
}

// splitRef splits "/services/ci/DOCKER_TOKEN" into the folder "/services/ci" and the key "DOCKER_TOKEN".
func splitRef(ref string) (folder, key string, err error) {
	if !strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") {
		return "", "", fmt.Errorf("secret reference %q must look like /<path>/<KEY>", ref)
	}
	return path.Dir(ref), path.Base(ref), nil
}

func (c *Config) secretRefs() []string {
	seen := map[string]bool{}
	var refs []string
	for _, rule := range c.SecretMap {
		for _, ref := range rule.Header.refs() {
			if !seen[ref] {
				seen[ref] = true
				refs = append(refs, ref)
			}
		}
	}
	return refs
}

// CheckSource refuses a config file on events where the workflow is trusted but the working tree can hold
// files from an untrusted pull request. An inline config comes from the workflow file itself.
func CheckSource(fromFile bool, githubEvent string) error {
	if fromFile && (githubEvent == "pull_request_target" || githubEvent == "workflow_run") {
		return fmt.Errorf("a config file is not read on a %s event, because the checked-out files can come from an untrusted pull request", githubEvent)
	}
	return nil
}
