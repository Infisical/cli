package iac

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type tarEntry struct {
	name     string
	body     string
	typeflag byte
	linkname string
	mode     int64
}

func buildArchive(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	gz := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(gz)
	for _, entry := range entries {
		header := &tar.Header{Name: entry.name, Typeflag: entry.typeflag, Linkname: entry.linkname, Mode: entry.mode, Size: int64(len(entry.body))}
		if header.Mode == 0 {
			header.Mode = 0o644
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(entry.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestExtractTarGzDropsTheTopLevelDirectory(t *testing.T) {
	dest := t.TempDir()
	archive := buildArchive(t, []tarEntry{
		{name: "acme-infra-abc123/", typeflag: tar.TypeDir},
		{name: "acme-infra-abc123/main.tf", body: "resource {}", typeflag: tar.TypeReg},
		{name: "acme-infra-abc123/scripts/run.sh", body: "#!/bin/sh", typeflag: tar.TypeReg, mode: 0o755},
	})

	if err := extractTarGz(bytes.NewReader(archive), dest); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(filepath.Join(dest, "main.tf"))
	if err != nil || string(content) != "resource {}" {
		t.Fatalf("main.tf = %q, %v", content, err)
	}
	info, err := os.Stat(filepath.Join(dest, "scripts", "run.sh"))
	if err != nil || info.Mode().Perm()&0o100 == 0 {
		t.Fatalf("run.sh should be executable: %v, %v", info, err)
	}
}

func TestExtractTarGzWritesNothingOutsideTheDestination(t *testing.T) {
	parent := t.TempDir()
	dest := filepath.Join(parent, "source")
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "outside.txt")
	archive := buildArchive(t, []tarEntry{
		{name: "top/../../outside.txt", body: "escaped", typeflag: tar.TypeReg},
		{name: "top/link", typeflag: tar.TypeSymlink, linkname: parent},
		{name: "top/link/outside.txt", body: "through-link", typeflag: tar.TypeReg},
		{name: "top/hard", typeflag: tar.TypeLink, linkname: "../outside.txt"},
		{name: "top/kept.tf", body: "ok", typeflag: tar.TypeReg},
	})

	if err := extractTarGz(bytes.NewReader(archive), dest); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(outside); !os.IsNotExist(err) {
		t.Fatalf("a file was written outside the destination: %v", err)
	}
	if info, err := os.Lstat(filepath.Join(dest, "link")); err != nil || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("the symlink entry must not become a link: %v, %v", info, err)
	}
	if _, err := os.Lstat(filepath.Join(dest, "hard")); !os.IsNotExist(err) {
		t.Fatalf("the hard link entry must be skipped: %v", err)
	}
	if content, _ := os.ReadFile(filepath.Join(dest, "kept.tf")); string(content) != "ok" {
		t.Fatalf("ordinary files should still be extracted, got %q", content)
	}
}

func TestExtractTarGzRefusesAnOversizedFile(t *testing.T) {
	var buffer bytes.Buffer
	gz := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(gz)
	// Only the header matters: the size is refused before any content is read.
	_ = writer.WriteHeader(&tar.Header{Name: "top/huge.bin", Typeflag: tar.TypeReg, Mode: 0o644, Size: maxExtractedFileBytes + 1})
	_ = writer.Flush()
	_ = gz.Close()
	dest := t.TempDir()

	err := extractTarGz(&buffer, dest)

	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected a size refusal, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dest, "huge.bin")); !os.IsNotExist(statErr) {
		t.Fatal("the oversized file must not be created")
	}
}

func TestResolveInsideRefusesPathsThatLeaveTheRoot(t *testing.T) {
	root := filepath.Join(string(os.PathSeparator), "work", "source")
	for _, relative := range []string{"..", "../other", "envs/../../other", "../source-evil"} {
		if path, err := resolveInside(root, relative); err == nil {
			t.Errorf("%q resolved to %q, expected a refusal", relative, path)
		}
	}
	if path, err := resolveInside(root, "envs/dev"); err != nil || path != filepath.Join(root, "envs", "dev") {
		t.Errorf("envs/dev = %q, %v", path, err)
	}
}

func TestMaskingWriterHidesSensitiveValuesSplitAcrossWrites(t *testing.T) {
	var out bytes.Buffer
	writer := newMaskingWriter(&out, []Variable{
		{Key: "db_password", Value: "hunter2-secret", IsSensitive: true},
		{Key: "db_password_long", Value: "hunter2-secret-extended", IsSensitive: true},
		{Key: "region", Value: "us-east-1"},
		{Key: "pin", Value: "12", IsSensitive: true},
	})

	for _, part := range []string{"password = hunt", "er2-secret\nlong = hunter2-secret-extended in us-east-1\npin 12 ", "tail hunter2-secret"} {
		if _, err := writer.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
	}
	writer.Flush()

	want := "password = ***\nlong = *** in us-east-1\npin 12 tail ***"
	if out.String() != want {
		t.Fatalf("got  %q\nwant %q", out.String(), want)
	}
}

func TestWriteVariablesKeepsEnvironmentAndTerraformVariablesApart(t *testing.T) {
	dir := t.TempDir()

	env, err := writeVariables(dir, []Variable{
		{Key: "AWS_REGION", Value: "us-east-1", Category: "env"},
		{Key: "instance_count", Value: "3", Category: "terraform"},
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(env) != 1 || env[0] != "AWS_REGION=us-east-1" {
		t.Fatalf("env = %v", env)
	}
	data, err := os.ReadFile(filepath.Join(dir, "infisical.auto.tfvars.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"instance_count"`) || strings.Contains(string(data), "AWS_REGION") {
		t.Fatalf("tfvars = %s", data)
	}
	info, _ := os.Stat(filepath.Join(dir, "infisical.auto.tfvars.json"))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("the variables file is readable by others: %v", info.Mode().Perm())
	}
}

func TestMaskingWriterHidesValuesHoweverTheyAreSplit(t *testing.T) {
	variables := []Variable{
		{Key: "key", Value: "-----BEGIN KEY-----\nabcdef\n-----END KEY-----", IsSensitive: true},
		{Key: "short", Value: "hunter2-secret", IsSensitive: true},
		{Key: "long", Value: "hunter2-secret-extended", IsSensitive: true},
		{Key: "left", Value: "abcd", IsSensitive: true},
		{Key: "right", Value: "cdef", IsSensitive: true},
	}
	input := "key:\n-----BEGIN KEY-----\nabcdef\n-----END KEY-----\nlong hunter2-secret-extended short hunter2-secret abcd x cdef -----BEGIN KEY----- end\n"
	want := "key:\n***\nlong *** short *** *** x *** -----BEGIN KEY----- end\n"

	for size := 1; size <= len(input); size++ {
		var out bytes.Buffer
		writer := newMaskingWriter(&out, variables)
		for start := 0; start < len(input); start += size {
			if _, err := writer.Write([]byte(input[start:min(start+size, len(input))])); err != nil {
				t.Fatal(err)
			}
		}
		writer.Flush()
		if out.String() != want {
			t.Fatalf("in writes of %d bytes:\ngot  %q\nwant %q", size, out.String(), want)
		}
	}
}

func TestMaskingWriterHidesTheJobToken(t *testing.T) {
	var out bytes.Buffer
	writer := newMaskingWriter(&out, nil, "iacjob.job-1.s3cr3t")

	_, _ = writer.Write([]byte("token=iacjob.job-1."))
	_, _ = writer.Write([]byte("s3cr3t\n"))
	writer.Flush()

	if out.String() != "token=***\n" {
		t.Fatalf("got %q", out.String())
	}
}

func TestMaskingWriterDoesNotHoldBackOutputThatCannotBeAValue(t *testing.T) {
	var out bytes.Buffer
	writer := newMaskingWriter(&out, []Variable{{Key: "short", Value: "hunter2-secret", IsSensitive: true}})

	_, _ = writer.Write([]byte("Enter a value: "))

	if out.String() != "Enter a value: " {
		t.Fatalf("got %q before any line break", out.String())
	}
}

func TestBackendOverrideSortsAfterEveryFileTheRepositoryHas(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"main.tf", "zzzz_override.tf", "~~~_override.tf.json", "infisical_backend_override.tf"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := writeBackendOverride(dir); err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	last := entries[len(entries)-1].Name()
	if len(entries) != 5 || !strings.HasSuffix(last, "_override.tf") {
		t.Fatalf("%d files, the last is %q", len(entries), last)
	}
	content, _ := os.ReadFile(filepath.Join(dir, last))
	if !strings.Contains(string(content), `backend "http"`) {
		t.Fatalf("the last override is %q", content)
	}
}

func TestStateProxyOnlyAnswersAtItsSecretAddress(t *testing.T) {
	var seen []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get(jobTokenHeader)+" "+r.Header.Get("Content-Type"))
		_, _ = w.Write([]byte(`{"version":4}`))
	}))
	defer upstream.Close()
	proxy, err := startStateProxy(upstream.URL+"/api", "iacjob.a.secret")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	address, _ := url.Parse(proxy.URL)

	for _, path := range []string{"/state", "/state/lock", "/" + strings.Repeat("0", 64) + "/state"} {
		response, err := http.Get("http://" + address.Host + path)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("%s answered %d without the secret", path, response.StatusCode)
		}
	}
	if len(seen) != 0 {
		t.Fatalf("requests without the secret reached Infisical: %v", seen)
	}

	response, err := http.Post(proxy.URL+"/state", "application/json", strings.NewReader(`{"version":4}`))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	want := "POST /api/v1/iac/executor/job/state iacjob.a.secret application/octet-stream"
	if response.StatusCode != http.StatusOK || len(seen) != 1 || seen[0] != want {
		t.Fatalf("status %d, Infisical saw %v", response.StatusCode, seen)
	}
}

func TestMaskingWriterPassesOutputThatKeepsRepeatingAValue(t *testing.T) {
	var out bytes.Buffer
	writer := newMaskingWriter(&out, []Variable{{Key: "banner", Value: "a\na\n", IsSensitive: true}})

	for i := 0; i < 1000; i++ {
		_, _ = writer.Write([]byte("a\n"))
	}

	held := len(writer.pending)
	writer.Flush()

	if out.String() != "***" || held >= len("a\na\n") {
		t.Fatalf("wrote %q, %d bytes held back", out.String(), held)
	}
}

func TestBackendOverrideFitsAFileNameNextToAVeryLongOne(t *testing.T) {
	dir := t.TempDir()
	long := strings.Repeat("z", 240) + ".tf"
	if err := os.WriteFile(filepath.Join(dir, long), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := writeBackendOverride(dir); err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	last := entries[len(entries)-1].Name()
	if len(entries) != 2 || last == long || !strings.HasSuffix(last, "_override.tf") {
		t.Fatalf("%d files, the last is %q", len(entries), last)
	}
}

func TestMaskingWriterMasksAValueThatStartsInsideAnother(t *testing.T) {
	var out bytes.Buffer
	writer := newMaskingWriter(&out, []Variable{
		{Key: "first", Value: "abcd", IsSensitive: true},
		{Key: "second", Value: "cdef", IsSensitive: true},
	})

	_, _ = writer.Write([]byte("x abc"))
	_, _ = writer.Write([]byte("def y"))
	writer.Flush()

	if out.String() != "x *** y" {
		t.Fatalf("wrote %q", out.String())
	}
}

func TestHasConfiguration(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "modules.tf"), 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		terraform bool
		opentofu  bool
	}{
		{"terraform.tfvars", false, false},
		{".hidden.tf", false, false},
		{"main.tf", true, true},
		{"main.tf.json", true, true},
		{"main.tofu", false, true},
		{"main.tofu.json", false, true},
	}
	for _, c := range cases {
		path := filepath.Join(dir, c.name)
		if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := hasConfiguration(dir, engineTerraform); got != c.terraform {
			t.Fatalf("%s as Terraform configuration: got %v", c.name, got)
		}
		if got := hasConfiguration(dir, engineOpenTofu); got != c.opentofu {
			t.Fatalf("%s as OpenTofu configuration: got %v", c.name, got)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBackendOverrideIsNotNamedAfterAFileTheEngineSkips(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := writeBackendOverride(dir); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(filepath.Join(dir, backendOverrideSuffix)); err != nil {
		t.Fatalf("the override was not written under a name the engine reads: %v", err)
	}
}

func TestDescribeDirectoryRepeatsOnlyPlainPaths(t *testing.T) {
	cases := map[string]string{
		"":                   "the repository root",
		".":                  "the repository root",
		"envs/prod":          "the working directory envs/prod",
		"ghp_secret value=1": "the project's working directory",
	}
	for input, want := range cases {
		if got := describeDirectory(input); got != want {
			t.Errorf("describeDirectory(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestJobClientReturnsTheProjectVariables(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"variables":[{"key":"DIGITALOCEAN_TOKEN","value":"v","category":"env","isSensitive":true}]}`))
	}))
	defer server.Close()

	variables, err := NewJobClient(server.URL, "token").Variables(context.Background())

	if err != nil || len(variables) != 1 || variables[0].Key != "DIGITALOCEAN_TOKEN" {
		t.Fatalf("got %v, %v", variables, err)
	}
}

func TestMaskingWriterHidesMembersOfSensitiveHclValues(t *testing.T) {
	var out bytes.Buffer
	writer := newMaskingWriter(&out, []Variable{
		{Key: "credentials", Value: `{ password = "hunter2-secret", note = "a \"quoted\" value" }`, IsSensitive: true, IsHcl: true},
		{Key: "plain", Value: `{ name = "visible-name" }`, IsHcl: true},
	})

	_, err := writer.Write([]byte("input = \"hunter2-secret\" for visible-name and a \"quoted\" value\n"))
	if err != nil {
		t.Fatal(err)
	}
	writer.Flush()

	got := out.String()
	if strings.Contains(got, "hunter2-secret") || strings.Contains(got, `a "quoted" value`) {
		t.Fatalf("a member of a sensitive HCL value was printed: %s", got)
	}
	if !strings.Contains(got, "visible-name") {
		t.Fatalf("a value that is not sensitive was masked: %s", got)
	}
}

func TestJobClientReturnsWhereTheSourceIsDownloadedFrom(t *testing.T) {
	const address = "https://codeload.github.com/acme/infra/legacy.tar.gz/abc123?token=t"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"url": address})
	}))
	defer server.Close()

	got, err := NewJobClient(server.URL, "token").SourceURL(context.Background())

	if err != nil || got != address {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestJobClientRefusesASourceAddressThatIsNotHTTPS(t *testing.T) {
	for _, address := range []string{"", "http://codeload.github.com/acme/infra", "file:///etc/passwd", "codeload.github.com/acme"} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{"url": address})
		}))

		_, err := NewJobClient(server.URL, "token").SourceURL(context.Background())

		server.Close()
		if err == nil {
			t.Fatalf("%q was accepted", address)
		}
	}
}

func TestDownloadKeepsTheAddressOutOfItsError(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	address := server.URL + "/acme/infra?token=download-secret"
	server.Close()

	_, err := download(context.Background(), address, 1024)

	if err == nil || strings.Contains(err.Error(), "download-secret") {
		t.Fatalf("got %v", err)
	}
}
