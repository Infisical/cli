package iac

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		{"4g", ""}, {"4g", "0"}, {"4g", "0.05"}, {"4g", "-1"}, {"4g", "1e3"}, {"4g", "two"},
	} {
		if _, err := ParseResourceLimits(input[0], input[1]); err == nil {
			t.Errorf("%v: expected a refusal", input)
		}
	}
}

func TestDockerRuntimeStartsRunsWithTheirResourceLimits(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	docker := filepath.Join(dir, "docker")
	script := "#!/bin/sh\necho \"$@\" >> " + calls + "\nif [ \"$1\" = create ]; then echo container-id; fi\n"
	if err := os.WriteFile(docker, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	runtime := &DockerRuntime{
		GatewayName: "gw",
		BinaryPath:  "/bin/true",
		Limits:      ResourceLimits{Memory: "3g", CPUs: "1.5"},
		command:     docker,
	}

	if _, err := runtime.Start(context.Background(), RunSpec{JobID: jid("limited"), Image: "alpine"}); err != nil {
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
		"--memory 3g", "--memory-swap 3g", "--cpus 1.5", "--pids-limit 4096", "--ulimit nofile=8192:8192",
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
