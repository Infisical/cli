package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Infisical/infisical-merge/packages/gateway-v2/diagnostics"
)

func TestChooseDoctorDomain(t *testing.T) {
	running := &diagnostics.StatusResponse{Gateway: diagnostics.GatewayInfo{Domain: "https://running.example.com/api"}}
	stored := func() string { return "https://stored.example.com" }
	none := func() string { return "" }
	cases := []struct {
		name       string
		flagSet    bool
		running    *diagnostics.StatusResponse
		envDomain  string
		envName    string
		stored     func() string
		wantURL    string
		wantSource string
	}{
		{"--domain wins over the running gateway", true, running, "https://env.example.com", "INFISICAL_DOMAIN", stored, "https://cli.example.com/api", "--domain"},
		{"the running gateway wins over the env var", false, running, "https://env.example.com", "INFISICAL_DOMAIN", stored, "https://running.example.com/api", "the running gateway"},
		{"the env var is named when it is the source", false, nil, "https://env.example.com", "INFISICAL_API_URL", stored, "https://env.example.com", "INFISICAL_API_URL"},
		{"a stopped gateway uses its stored domain", false, nil, "", "", stored, "https://stored.example.com", "the gateway's stored configuration"},
		{"nothing else falls back to the CLI default", false, nil, "", "", none, "https://cli.example.com/api", "the CLI default; pass --domain to check your instance"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := chooseDoctorDomain(tc.flagSet, "https://cli.example.com/api", tc.running, tc.envDomain, tc.envName, tc.stored)
			if got.url != tc.wantURL || got.source != tc.wantSource {
				t.Fatalf("got %+v, want %s from %s", got, tc.wantURL, tc.wantSource)
			}
		})
	}
}

func TestValidateRelayHost(t *testing.T) {
	for _, ok := range []string{"", "relay.example.com", "relay.example.com:2222", "10.0.0.5", "[::1]:2222"} {
		if err := validateRelayHost(ok); err != nil {
			t.Errorf("validateRelayHost(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"https://relay.example.com", "relay.example.com/path", "user@relay.example.com"} {
		if err := validateRelayHost(bad); err == nil {
			t.Errorf("validateRelayHost(%q) should fail", bad)
		}
	}
}

func TestCollectGatewayLogsSkipsAStoppedLogFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".infisical", "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "gateway-gw-stale.jsonl"), []byte(`{"level":"info","message":"old"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	running := &diagnostics.StatusResponse{Gateway: diagnostics.GatewayInfo{Name: "gw-stale"}, LogFileError: "no space left on device"}
	_, source, reason := collectGatewayLogs("gw-stale", running)
	if strings.Contains(source, "gateway-gw-stale.jsonl") {
		t.Fatal("a log file the gateway stopped writing should not be used")
	}
	if !strings.Contains(reason, "stopped writing its log file") {
		t.Fatalf("the reason should say the log file stopped, got %q", reason)
	}
}
