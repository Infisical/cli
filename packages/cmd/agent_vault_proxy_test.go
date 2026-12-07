package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

// Cleared so a value set in the developer's shell can't reach the test.
var agentVaultProxyEnv = []string{
	"INFISICAL_AGENT_VAULT_PROXY_TOKEN",
	"INFISICAL_AGENT_VAULT_DATA_DIR",
	"INFISICAL_AGENT_VAULT_PORT",
	"INFISICAL_AGENT_VAULT_CA_CERT",
	"INFISICAL_AGENT_VAULT_CA_KEY",
	"INFISICAL_AGENT_VAULT_ENROLLMENT_TOKEN",
	"INFISICAL_AGENT_VAULT_LISTEN_HOST",
	"INFISICAL_AGENT_VAULT_SOCKS5_PORT",
	"INFISICAL_AGENT_VAULT_SOCKS5_TLS_NAME",
	"INFISICAL_AGENT_VAULT_SOCKS5_TLS_CERT",
	"INFISICAL_AGENT_VAULT_SOCKS5_TLS_KEY",
	"INFISICAL_AGENT_VAULT_SOCKS5_ALLOW_PRIVATE_DESTINATIONS",
	"INFISICAL_AGENT_VAULT_MCP_PORT",
	"INFISICAL_AGENT_VAULT_MCP_LISTEN_HOST",
	"INFISICAL_AGENT_VAULT_MCP_TLS_CERT",
	"INFISICAL_AGENT_VAULT_MCP_TLS_KEY",
	"INFISICAL_AGENT_VAULT_MCP_TLS_ENABLED",
}

func readProxyInputs(t *testing.T, env map[string]string, args ...string) (agentVaultProxyInputs, error) {
	t.Helper()
	for _, k := range agentVaultProxyEnv {
		t.Setenv(k, env[k])
	}
	cmd := &cobra.Command{Use: "proxy"}
	addAgentVaultProxyFlags(cmd)
	if err := cmd.Flags().Parse(args); err != nil {
		t.Fatal(err)
	}
	return readAgentVaultProxyInputs(cmd)
}

func caPair(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ca"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
}

func TestAgentVaultProxyNeedsBothHalvesOfACa(t *testing.T) {
	certPEM, keyPEM := caPair(t)
	if _, err := readProxyInputs(t, nil, "--ca-cert", certPEM); err == nil || err.Error() != "--ca-cert and --ca-key go together" {
		t.Fatalf("cert alone: got %v", err)
	}
	if _, err := readProxyInputs(t, map[string]string{"INFISICAL_AGENT_VAULT_CA_KEY": keyPEM}); err == nil || err.Error() != "--ca-cert and --ca-key go together" {
		t.Fatalf("key alone: got %v", err)
	}
}

func TestAgentVaultProxyNamesTheCaFlagItCouldNotRead(t *testing.T) {
	_, keyPEM := caPair(t)
	_, err := readProxyInputs(t, map[string]string{"INFISICAL_AGENT_VAULT_CA_KEY": keyPEM}, "--ca-cert", "/nowhere/ca.crt")
	if err == nil || err.Error() != "--ca-cert is not a PEM, base64 PEM or readable file: /nowhere/ca.crt" {
		t.Fatalf("got %v", err)
	}
}

func TestAgentVaultProxyWarnsAboutAKeyInAFlagOnly(t *testing.T) {
	certPEM, keyPEM := caPair(t)
	in, err := readProxyInputs(t, nil, "--ca-cert", certPEM, "--ca-key", keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if in.ownCa == nil {
		t.Fatal("the CA was not loaded")
	}
	if len(in.warnings) != 1 || !strings.Contains(in.warnings[0], "process list") {
		t.Fatalf("an inline key in a flag must warn, got %v", in.warnings)
	}

	in, err = readProxyInputs(t, map[string]string{"INFISICAL_AGENT_VAULT_CA_CERT": certPEM, "INFISICAL_AGENT_VAULT_CA_KEY": keyPEM})
	if err != nil {
		t.Fatal(err)
	}
	if in.ownCa == nil || len(in.warnings) != 0 {
		t.Fatalf("a key in the env must load without a warning, got %v", in.warnings)
	}
}

func TestAgentVaultProxyKeepsTheDataDirWithAProxyToken(t *testing.T) {
	in, err := readProxyInputs(t, map[string]string{"INFISICAL_AGENT_VAULT_PROXY_TOKEN": "pxt"}, "--data-dir", "/var/lib/av")
	if err != nil {
		t.Fatal(err)
	}
	if in.proxyToken != "pxt" || in.dataDir != "/var/lib/av" {
		t.Fatalf("got token %q and data dir %q", in.proxyToken, in.dataDir)
	}
	if len(in.warnings) != 0 {
		t.Fatalf("got warnings %v", in.warnings)
	}
}

func TestAgentVaultProxyIgnoresADeprecatedEnrollmentToken(t *testing.T) {
	in, err := readProxyInputs(t, nil, "--enrollment-token", "avp_old")
	if err != nil {
		t.Fatalf("an enrollment token from an old unit file failed the start: %v", err)
	}
	if len(in.warnings) != 0 {
		t.Fatalf("got warnings %v", in.warnings)
	}

	cmd := &cobra.Command{Use: "proxy"}
	addAgentVaultProxyFlags(cmd)
	if flag := cmd.Flags().Lookup("enrollment-token"); flag == nil || !flag.Hidden || flag.Deprecated == "" {
		t.Fatal("--enrollment-token should be registered, hidden and deprecated")
	}
}

func TestAgentVaultProxyPortFromEnvLosesToTheFlag(t *testing.T) {
	env := map[string]string{"INFISICAL_AGENT_VAULT_PORT": "18000"}
	in, err := readProxyInputs(t, env)
	if err != nil || in.port != 18000 {
		t.Fatalf("env port: got %d, %v", in.port, err)
	}
	in, err = readProxyInputs(t, env, "--port", "19000")
	if err != nil || in.port != 19000 {
		t.Fatalf("flag must win over env: got %d, %v", in.port, err)
	}
	if _, err := readProxyInputs(t, map[string]string{"INFISICAL_AGENT_VAULT_PORT": "http"}); err == nil {
		t.Fatal("a port that is not a number was accepted")
	}
	if _, err := readProxyInputs(t, map[string]string{"INFISICAL_AGENT_VAULT_PORT": "70000"}); err == nil {
		t.Fatal("a port out of range was accepted")
	}
}

func TestAgentVaultProxyNamesTheEnvVarAValueCameFrom(t *testing.T) {
	_, keyPEM := caPair(t)
	_, err := readProxyInputs(t, map[string]string{
		"INFISICAL_AGENT_VAULT_CA_CERT": "/nowhere/ca.crt",
		"INFISICAL_AGENT_VAULT_CA_KEY":  keyPEM,
	})
	if err == nil || err.Error() != "INFISICAL_AGENT_VAULT_CA_CERT is not a PEM, base64 PEM or readable file: /nowhere/ca.crt" {
		t.Fatalf("cert from env: got %v", err)
	}

	certPEM, _ := caPair(t)
	_, err = readProxyInputs(t, map[string]string{"INFISICAL_AGENT_VAULT_CA_KEY": "s3cret"}, "--ca-cert", certPEM)
	if err == nil || err.Error() != "INFISICAL_AGENT_VAULT_CA_KEY is not a PEM, base64 PEM or readable file (value hidden)" {
		t.Fatalf("key from env: got %v", err)
	}

	_, err = readProxyInputs(t, map[string]string{"INFISICAL_AGENT_VAULT_PORT": "70000"})
	if err == nil || !strings.HasPrefix(err.Error(), "INFISICAL_AGENT_VAULT_PORT must be between") {
		t.Fatalf("port from env: got %v", err)
	}
	_, err = readProxyInputs(t, nil, "--port", "70000")
	if err == nil || !strings.HasPrefix(err.Error(), "--port must be between") {
		t.Fatalf("port from flag: got %v", err)
	}
}

func TestAgentVaultProxyListenHostTakesAHostOnly(t *testing.T) {
	for _, tc := range []struct {
		value   string
		want    string
		wantErr bool
	}{
		{"127.0.0.1", "127.0.0.1", false},
		{"localhost", "localhost", false},
		{"::1", "::1", false},
		{"[::1]", "::1", false},
		{"127.0.0.1:17323", "", true},
		{"[::1]:17323", "", true},
		{"localhost:80", "", true},
		{"http://127.0.0.1", "", true},
	} {
		t.Run(tc.value, func(t *testing.T) {
			in, err := readProxyInputs(t, nil, "--listen-host", tc.value)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "takes a host only") {
					t.Fatalf("got %v, want a host-only error", err)
				}
				return
			}
			if err != nil || in.listenHost != tc.want {
				t.Fatalf("got %q err=%v, want %q", in.listenHost, err, tc.want)
			}
		})
	}
}

func TestAgentVaultProxyRefusesAnEmptyListenHost(t *testing.T) {
	for _, value := range []string{"", "[]", "  ", "[ ]"} {
		t.Run(fmt.Sprintf("flag %q", value), func(t *testing.T) {
			_, err := readProxyInputs(t, nil, "--listen-host", value)
			if err == nil || !strings.Contains(err.Error(), "--listen-host is empty") {
				t.Fatalf("got %v, want an empty --listen-host error", err)
			}
		})
	}
	t.Run("env", func(t *testing.T) {
		_, err := readProxyInputs(t, map[string]string{"INFISICAL_AGENT_VAULT_LISTEN_HOST": "[]"})
		if err == nil || !strings.Contains(err.Error(), "INFISICAL_AGENT_VAULT_LISTEN_HOST is empty") {
			t.Fatalf("got %v, want an empty env error", err)
		}
	})
	t.Run("left out", func(t *testing.T) {
		in, err := readProxyInputs(t, nil)
		if err != nil || in.listenHost != "" {
			t.Fatalf("got %q err=%v, want all interfaces", in.listenHost, err)
		}
	})
}

func TestAgentVaultProxyListenHostFromEnv(t *testing.T) {
	in, err := readProxyInputs(t, map[string]string{"INFISICAL_AGENT_VAULT_LISTEN_HOST": "127.0.0.1"})
	if err != nil || in.listenHost != "127.0.0.1" {
		t.Fatalf("got %q err=%v", in.listenHost, err)
	}
}

func TestAgentVaultProxySocks5IsOffByDefault(t *testing.T) {
	in, err := readProxyInputs(t, nil)
	if err != nil || in.socks5 != nil {
		t.Fatalf("got %+v err=%v, want SOCKS5 off", in.socks5, err)
	}
}

func TestAgentVaultProxySocks5FromFlagsAndEnv(t *testing.T) {
	in, err := readProxyInputs(t, nil, "--socks5-port", "1080", "--socks5-tls-name", "Proxy.Example.com.")
	if err != nil {
		t.Fatal(err)
	}
	if in.socks5 == nil || in.socks5.Port != 1080 || in.socks5.TLSName != "proxy.example.com" || in.socks5.AllowPrivateDestinations {
		t.Fatalf("got %+v", in.socks5)
	}

	in, err = readProxyInputs(t, nil, "--socks5-port", "1080", "--socks5-tls-name", "fe80::1%eth0")
	if err != nil {
		t.Fatal(err)
	}
	if in.socks5.TLSName != "fe80::1" {
		t.Fatalf("the zone should come off the certificate's address, got %q", in.socks5.TLSName)
	}

	in, err = readProxyInputs(t, map[string]string{
		"INFISICAL_AGENT_VAULT_SOCKS5_PORT":                       "1080",
		"INFISICAL_AGENT_VAULT_SOCKS5_TLS_NAME":                   "10.0.0.5",
		"INFISICAL_AGENT_VAULT_SOCKS5_ALLOW_PRIVATE_DESTINATIONS": "TRUE",
	})
	if err != nil {
		t.Fatal(err)
	}
	if in.socks5 == nil || in.socks5.TLSName != "10.0.0.5" || !in.socks5.AllowPrivateDestinations {
		t.Fatalf("env should turn SOCKS5 on: got %+v", in.socks5)
	}
}

func TestAgentVaultProxySocks5Validation(t *testing.T) {
	certPEM, keyPEM := caPair(t)
	for _, tc := range []struct {
		name string
		env  map[string]string
		args []string
		want string
	}{
		{"port 0", nil, []string{"--socks5-port", "0", "--socks5-tls-name", "p.example.com"}, "must be between 1 and 65535"},
		{"port out of range", nil, []string{"--socks5-port", "70000", "--socks5-tls-name", "p.example.com"}, "must be between 1 and 65535"},
		{"port from env not a number", map[string]string{"INFISICAL_AGENT_VAULT_SOCKS5_PORT": "x"}, nil, "must be a whole number"},
		{"same port as HTTP", nil, []string{"--socks5-port", "17323", "--socks5-tls-name", "p.example.com"}, "--socks5-port and --port can't be the same port"},
		{"same port as HTTP from env", map[string]string{"INFISICAL_AGENT_VAULT_PORT": "1080"}, []string{"--socks5-port", "1080", "--socks5-tls-name", "p.example.com"}, "--socks5-port and INFISICAL_AGENT_VAULT_PORT can't be the same port"},
		{"TLS name with a scheme", nil, []string{"--socks5-port", "1080", "--socks5-tls-name", "https://p.example.com"}, "without a scheme such as https://"},
		{"TLS name and own certificate", nil, []string{"--socks5-port", "1080", "--socks5-tls-name", "p.example.com", "--socks5-tls-cert", certPEM, "--socks5-tls-key", keyPEM}, "pass --socks5-tls-name or --socks5-tls-cert and --socks5-tls-key, not both"},
		{"no TLS name and no certificate", nil, []string{"--socks5-port", "1080"}, "needs --socks5-tls-name"},
		{"TLS name with a port", nil, []string{"--socks5-port", "1080", "--socks5-tls-name", "p.example.com:1080"}, "takes a host only"},
		{"wildcard TLS name", nil, []string{"--socks5-port", "1080", "--socks5-tls-name", "*.example.com"}, "must be a DNS name or an IP address"},
		{"certificate without key", nil, []string{"--socks5-port", "1080", "--socks5-tls-cert", certPEM}, "go together"},
		{"TLS name without port", nil, []string{"--socks5-tls-name", "p.example.com"}, "--socks5-tls-name only applies with --socks5-port"},
		{"certificate without port", nil, []string{"--socks5-tls-cert", certPEM, "--socks5-tls-key", keyPEM}, "--socks5-tls-cert only applies with --socks5-port"},
		{"allow-private without port", nil, []string{"--socks5-allow-private-destinations"}, "only applies with --socks5-port"},
		{"allow-private env not a boolean", map[string]string{"INFISICAL_AGENT_VAULT_SOCKS5_ALLOW_PRIVATE_DESTINATIONS": "yes"}, nil, "must be true, false, 1 or 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := readProxyInputs(t, tc.env, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestAgentVaultProxySocks5OwnCertificate(t *testing.T) {
	certPEM, keyPEM := caPair(t)
	in, err := readProxyInputs(t, map[string]string{"INFISICAL_AGENT_VAULT_SOCKS5_TLS_KEY": keyPEM},
		"--socks5-port", "1080", "--socks5-tls-cert", certPEM)
	if err != nil {
		t.Fatal(err)
	}
	if in.socks5 == nil || in.socks5.Cert == nil || in.socks5.TLSName != "" {
		t.Fatalf("got %+v", in.socks5)
	}
	if len(in.warnings) != 0 {
		t.Fatalf("a key from the env var should not warn: %v", in.warnings)
	}

	in, err = readProxyInputs(t, nil, "--socks5-port", "1080", "--socks5-tls-cert", certPEM, "--socks5-tls-key", keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.warnings) != 1 || !strings.Contains(in.warnings[0], "--socks5-tls-key is visible in the process list") {
		t.Fatalf("a key on the command line should warn: %v", in.warnings)
	}
}

func TestAgentVaultProxyMCPEndpointIsOffByDefault(t *testing.T) {
	in, err := readProxyInputs(t, nil)
	if err != nil || in.mcp != nil {
		t.Fatalf("got %+v, %v", in.mcp, err)
	}
}

func TestAgentVaultProxyMCPEndpointFlags(t *testing.T) {
	in, err := readProxyInputs(t, nil, "--mcp-port", "8443", "--mcp-listen-host", "[::1]", "--mcp-tls-enabled=false")
	if err != nil {
		t.Fatal(err)
	}
	if in.mcp == nil || in.mcp.Port != 8443 || in.mcp.ListenHost != "::1" || in.mcp.Cert != nil {
		t.Fatalf("got %+v", in.mcp)
	}

	in, err = readProxyInputs(t, map[string]string{"INFISICAL_AGENT_VAULT_MCP_PORT": "9443", "INFISICAL_AGENT_VAULT_MCP_LISTEN_HOST": "127.0.0.1", "INFISICAL_AGENT_VAULT_MCP_TLS_ENABLED": "false"}, "--listen-host", "10.0.0.1")
	if err != nil || in.mcp == nil || in.mcp.Port != 9443 || in.mcp.ListenHost != "127.0.0.1" {
		t.Fatalf("from env: got %+v, %v", in.mcp, err)
	}

	in, err = readProxyInputs(t, nil, "--mcp-port", "8443", "--listen-host", "127.0.0.1", "--mcp-tls-enabled=false")
	if err != nil || in.mcp.ListenHost != "" {
		t.Fatalf("the MCP endpoint must not inherit --listen-host: got %+v, %v", in.mcp, err)
	}
}

func TestAgentVaultProxyMCPEndpointValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		args []string
		want string
	}{
		{"port 0", nil, []string{"--mcp-port", "0"}, "--mcp-port must be between 1 and 65535, got 0"},
		{"port 0 from env", map[string]string{"INFISICAL_AGENT_VAULT_MCP_PORT": "0"}, nil, "INFISICAL_AGENT_VAULT_MCP_PORT must be between 1 and 65535, got 0"},
		{"too high", nil, []string{"--mcp-port", "70000"}, "--mcp-port must be between 1 and 65535, got 70000"},
		{"clash with --port", nil, []string{"--mcp-port", "17323"}, "--mcp-port and --port can't be the same port (17323)"},
		{"clash with socks5", nil, []string{"--mcp-port", "1080", "--socks5-port", "1080", "--socks5-tls-name", "p.example.com"}, "--mcp-port and --socks5-port can't be the same port (1080)"},
		{"host without port", nil, []string{"--mcp-listen-host", "127.0.0.1"}, "--mcp-listen-host only applies with --mcp-port"},
		{"cert without port", map[string]string{"INFISICAL_AGENT_VAULT_MCP_TLS_CERT": "x"}, nil, "INFISICAL_AGENT_VAULT_MCP_TLS_CERT only applies with --mcp-port"},
		{"empty host", nil, []string{"--mcp-port", "8443", "--mcp-listen-host", ""}, "--mcp-listen-host is empty; pass an address such as 127.0.0.1, or leave it out to listen on all interfaces"},
		{"host with port", nil, []string{"--mcp-port", "8443", "--mcp-listen-host", "127.0.0.1:1"}, `--mcp-listen-host takes a host only, got "127.0.0.1:1". Set the port with its own flag`},
		{"cert without key", nil, []string{"--mcp-port", "8443", "--mcp-tls-cert", "x"}, "--mcp-tls-cert and --mcp-tls-key go together"},
		{"cert without key and tls off", nil, []string{"--mcp-port", "8443", "--mcp-tls-key", "x", "--mcp-tls-enabled=false"}, "--mcp-tls-cert and --mcp-tls-key go together"},
		{"no certificate", nil, []string{"--mcp-port", "8443"}, "--mcp-tls-cert and --mcp-tls-key are required for --mcp-port, or pass --mcp-tls-enabled=false to serve plain HTTP behind a TLS terminator"},
		{"no certificate, tls on from env", map[string]string{"INFISICAL_AGENT_VAULT_MCP_TLS_ENABLED": "true"}, []string{"--mcp-port", "8443"}, "--mcp-tls-cert and --mcp-tls-key are required for --mcp-port, or pass --mcp-tls-enabled=false to serve plain HTTP behind a TLS terminator"},
		{"certificate with tls off", nil, []string{"--mcp-port", "8443", "--mcp-tls-cert", "x", "--mcp-tls-key", "y", "--mcp-tls-enabled=false"}, "--mcp-tls-cert and --mcp-tls-key don't apply with --mcp-tls-enabled=false; leave them out to serve plain HTTP, or drop --mcp-tls-enabled to serve TLS"},
		{"tls switch without port", nil, []string{"--mcp-tls-enabled=false"}, "--mcp-tls-enabled only applies with --mcp-port"},
		{"tls switch from env without port", map[string]string{"INFISICAL_AGENT_VAULT_MCP_TLS_ENABLED": "false"}, nil, "INFISICAL_AGENT_VAULT_MCP_TLS_ENABLED only applies with --mcp-port"},
		{"unreadable tls switch", map[string]string{"INFISICAL_AGENT_VAULT_MCP_TLS_ENABLED": "no"}, []string{"--mcp-port", "8443"}, `INFISICAL_AGENT_VAULT_MCP_TLS_ENABLED must be true, false, 1 or 0, got "no"`},
	} {
		_, err := readProxyInputs(t, tc.env, tc.args...)
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: got %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestAgentVaultProxyMCPEndpointOwnCertificate(t *testing.T) {
	certPEM, keyPEM := caPair(t)
	in, err := readProxyInputs(t, map[string]string{"INFISICAL_AGENT_VAULT_MCP_TLS_KEY": keyPEM}, "--mcp-port", "8443", "--mcp-tls-cert", certPEM)
	if err != nil {
		t.Fatal(err)
	}
	if in.mcp == nil || in.mcp.Cert == nil || len(in.warnings) != 0 {
		t.Fatalf("got %+v, warnings %v", in.mcp, in.warnings)
	}
	in, err = readProxyInputs(t, nil, "--mcp-port", "8443", "--mcp-tls-cert", certPEM, "--mcp-tls-key", keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.warnings) != 1 || !strings.Contains(in.warnings[0], "--mcp-tls-key is visible in the process list") {
		t.Fatalf("a key on the command line should warn: %v", in.warnings)
	}
}
