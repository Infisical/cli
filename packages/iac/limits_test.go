package iac

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseResourceLimitsAcceptsDockerSizesAndCPUCounts(t *testing.T) {
	for _, input := range [][2]string{{"4g", "2"}, {"2048M", "1.5"}, {"536870912", "0.5"}} {
		limits, err := ParseResourceLimits(input[0], input[1])
		if err != nil {
			t.Errorf("%v: %v", input, err)
			continue
		}
		if limits.Memory != strings.ToLower(input[0]) || limits.CPUs != input[1] {
			t.Errorf("%v: got %+v", input, limits)
		}
	}
}

func TestParseResourceLimitsRefusesValuesDockerWouldMisreadOrThatCannotRunAPlan(t *testing.T) {
	for _, input := range [][2]string{
		{"", "2"}, {"4gb", "2"}, {"-1g", "2"}, {"--privileged", "2"}, {"100m", "2"}, {"99999999999999999999g", "2"},
		{"4g", ""}, {"4g", "0"}, {"4g", "0.05"}, {"4g", "-1"}, {"4g", "1e3"}, {"4g", "two"}, {"4g", "99999999"},
	} {
		_, err := ParseResourceLimits(input[0], input[1])
		if err == nil {
			t.Errorf("%v: expected a refusal", input)
			continue
		}
		// A credential pasted into the wrong flag must not reach the gateway's logs.
		for _, value := range input {
			if len(value) > 1 && strings.Contains(err.Error(), value) {
				t.Errorf("%v: the refusal echoes the value: %v", input, err)
			}
		}
	}
}

func TestDockerRuntimeStartsRunsWithTheirResourceLimits(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	docker := filepath.Join(dir, "docker")
	script := "#!/bin/sh\necho \"$@\" >> " + calls + "\nif [ \"$1\" = create ]; then echo container-id; fi\nif [ \"$1 $2\" = \"network inspect\" ]; then echo '" + loopbackBridgeNetwork + "'; fi\n"
	if err := os.WriteFile(docker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	runtime := &DockerRuntime{
		GatewayName: "gw",
		BinaryPath:  "/bin/true",
		Limits:      ResourceLimits{Memory: "3g", CPUs: "1.5"},
		// The network and firewall are covered by their own tests.
		AllowMetadataAccess: true,
		command:             docker,
	}

	if _, err := runtime.Start(context.Background(), RunSpec{JobID: jid("limited"), Image: "alpine", Token: "iacjob.limited.secret"}); err != nil {
		t.Fatal(err)
	}

	recorded, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	var create string
	for _, line := range strings.Split(string(recorded), "\n") {
		if strings.HasPrefix(line, "create ") {
			create = line
		}
	}
	for _, want := range []string{
		"--memory 3g", "--memory-swap 3g", "--cpu-period 100000 --cpu-quota 150000", "--pids-limit 4096",
		"--ulimit nofile=8192:8192", "--init=false", "--no-healthcheck",
		"--oom-score-adj 1000", "--log-driver json-file", "--log-opt max-size=32m", "--log-opt max-file=3",
	} {
		if !strings.Contains(create, want) {
			t.Errorf("docker create is missing %q: %s", want, create)
		}
	}
}

func TestExtractTarGzRefusesARepositoryWithTooManyEntries(t *testing.T) {
	var buffer bytes.Buffer
	gz := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(gz)
	// Links are skipped without touching the disk, so this checks the count alone.
	for index := 0; index <= maxSourceEntries; index++ {
		_ = writer.WriteHeader(&tar.Header{Name: "top/link", Typeflag: tar.TypeSymlink, Linkname: "x"})
	}
	_ = writer.Close()
	_ = gz.Close()

	err := extractTarGz(&buffer, t.TempDir())

	if err == nil || !strings.Contains(err.Error(), "more than") {
		t.Fatalf("expected an entry-count refusal, got %v", err)
	}
}

func TestCappedBufferStopsACommandThatWritesPastItsLimit(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	out := &cappedBuffer{limit: 64 * 1024, onExceeded: stop}
	// Ignores SIGPIPE, as a process can, so only the limit stops it.
	cmd := exec.CommandContext(ctx, "sh", "-c", "trap '' PIPE; while :; do printf '%01024d' 0; done")
	cmd.Stdout = out

	done := make(chan struct{})
	go func() {
		_ = cmd.Run()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("the command kept running after its output passed the limit")
	}
	if !out.exceeded || out.Len() > 64*1024 {
		t.Fatalf("exceeded=%v, kept %d bytes", out.exceeded, out.Len())
	}
}

func TestPlanFileRefusesAPlanLargerThanInfisicalAccepts(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(make([]byte, maxPlanBytes+1))
	}))
	defer server.Close()

	_, err := NewJobClient(server.URL, "token").PlanFile(context.Background())

	if err == nil || !strings.Contains(err.Error(), "larger than a run accepts") {
		t.Fatalf("got %v", err)
	}
	var status *statusError
	if errors.As(err, &status) {
		t.Fatalf("refused as a status, not by size: %v", err)
	}
}
