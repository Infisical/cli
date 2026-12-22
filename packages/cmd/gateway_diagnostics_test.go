package cmd

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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

func TestCollectGatewayLogsMergesTheFileAndTheRunningGateway(t *testing.T) {
	// A short HOME keeps the socket path under the Unix limit.
	home, err := os.MkdirTemp("/tmp", "gwlogs")
	if err != nil {
		t.Skip("no /tmp on this host")
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	t.Setenv("HOME", home)
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		t.Skip("needs a per-user socket folder")
	}
	dir := filepath.Join(home, ".infisical", "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "gateway-gw-stale.jsonl"), []byte(`{"message":"old"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	running := &diagnostics.StatusResponse{Gateway: diagnostics.GatewayInfo{Name: "gw-stale"}, LogFileError: "no space left on device"}
	buffer := diagnostics.NewLogBuffer(10)
	_, _ = buffer.Write([]byte(`{"message":"live"}`))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go diagnostics.ServeSocket(ctx, "gw-stale", func() diagnostics.StatusResponse { return *running }, buffer)

	want := `{"message":"old"}` + "\n" + `{"message":"live"}` + "\n"
	var logs []byte
	var source string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if logs, source, _ = collectGatewayLogs("gw-stale", running); string(logs) == want {
			break
		}
	}
	if string(logs) != want || !strings.HasSuffix(source, "and the running gateway") {
		t.Fatalf("got %q from %q", logs, source)
	}
}
