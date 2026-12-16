package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/spf13/cobra"
)

const dryRunNotice = "Dry run: nothing was "

// fakeDryRunAPI is a project with a shared secret EXISTING=old and a personal secret MINE=p, and no
// tags. It records every request.
type fakeDryRunAPI struct {
	mu          sync.Mutex
	requests    []string
	secretReads []string
}

func (f *fakeDryRunAPI) serve(t *testing.T) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v4/secrets":
			f.mu.Lock()
			f.secretReads = append(f.secretReads, r.URL.RawQuery)
			f.mu.Unlock()
			_, _ = w.Write([]byte(`{"secrets":[` +
				`{"_id":"s1","id":"s1","secretKey":"EXISTING","secretValue":"old","type":"shared"},` +
				`{"_id":"s2","id":"s2","secretKey":"MINE","secretValue":"p","type":"personal"}],"imports":[]}`))
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/tags/slug/"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"NotFound","message":"tag not found","reqId":"req-test"}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(server.Close)
	orig := config.INFISICAL_URL
	config.INFISICAL_URL = server.URL
	t.Cleanup(func() { config.INFISICAL_URL = orig })
}

func (f *fakeDryRunAPI) writes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var writes []string
	for _, request := range f.requests {
		if !strings.HasPrefix(request, http.MethodGet+" ") {
			writes = append(writes, request)
		}
	}
	return writes
}

// buildConfirmedSecretsCmd is `secrets-manager secrets` with the delete confirmation sm.go wires in.
func buildConfirmedSecretsCmd() *cobra.Command {
	secretsCmd := buildNamespacedSecretsCmd()
	deleteCmd, _, err := secretsCmd.Find([]string{"delete"})
	if err != nil {
		panic(err)
	}
	requireConfirmation(deleteCmd, describeSecretsDelete)
	return secretsCmd
}

type secretOperation struct {
	SecretKey   string `json:"secretKey"`
	SecretValue string `json:"secretValue"`
	Operation   string `json:"operation"`
}

// Every write command previews in the same shape as the real run and sends nothing that writes,
// under secrets-manager and at the legacy top level.
func TestSecretWriteDryRunSendsNoWrites(t *testing.T) {
	cases := []struct {
		build  func() *cobra.Command
		action string
		args   []string
		want   []secretOperation
	}{
		{buildNamespacedSecretsCmd, "create", []string{"NEW=1", "--tag", "team"}, []secretOperation{{"NEW", "1", "SECRET CREATED"}}},
		{buildNamespacedSecretsCmd, "update", []string{"EXISTING=2"}, []secretOperation{{"EXISTING", "2", "SECRET VALUE MODIFIED"}}},
		{buildNamespacedSecretsCmd, "update", []string{"EXISTING=old", "--tag", "team"}, []secretOperation{{"EXISTING", "old", "SECRET TAGS MODIFIED"}}},
		{buildNamespacedSecretsCmd, "set", []string{"NEW=1", "EXISTING=old"}, []secretOperation{{"NEW", "1", "SECRET CREATED"}, {"EXISTING", "old", "SECRET VALUE UNCHANGED"}}},
		{buildSecretsCmd, "set", []string{"NEW=1", "EXISTING=2"}, []secretOperation{{"NEW", "1", "SECRET CREATED"}, {"EXISTING", "2", "SECRET VALUE MODIFIED"}}},
	}
	for _, c := range cases {
		fake := &fakeDryRunAPI{}
		fake.serve(t)
		args := append([]string{"secrets", c.action, "--dry-run", "--projectId", tokenProjectID, "-o", "json"}, c.args...)
		stderr, stdout, exited := runUnderSecretsManager(t, c.build, args...)
		if exited {
			t.Errorf("%s %v: exited, stderr=%s", c.action, c.args, stderr)
			continue
		}
		if writes := fake.writes(); len(writes) != 0 {
			t.Errorf("%s %v: a dry run sent %v", c.action, c.args, writes)
		}
		var got []secretOperation
		if err := json.Unmarshal([]byte(stdout), &got); err != nil {
			t.Errorf("%s %v: stdout isn't the JSON the real run prints: %q", c.action, c.args, stdout)
			continue
		}
		if len(got) != len(c.want) {
			t.Errorf("%s %v: got %+v, want %+v", c.action, c.args, got, c.want)
			continue
		}
		for i := range c.want {
			if got[i] != c.want[i] {
				t.Errorf("%s %v: got %+v, want %+v", c.action, c.args, got[i], c.want[i])
			}
		}
		if !strings.Contains(stderr, dryRunNotice+"written") || strings.Contains(stdout, dryRunNotice) {
			t.Errorf("%s %v: the notice belongs on stderr only: stdout=%q stderr=%q", c.action, c.args, stdout, stderr)
		}
	}
}

// Without -o, the table is the one the real run prints, values masked, followed by the notice.
func TestSecretWriteDryRunPrintsTheTable(t *testing.T) {
	fake := &fakeDryRunAPI{}
	fake.serve(t)
	// visualize.Table writes to os.Stdout itself.
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStdout := os.Stdout
	os.Stdout = writer
	stderr, stdout, exited := runUnderSecretsManager(t, buildNamespacedSecretsCmd,
		"secrets", "create", "NEW=hunter2-value", "--dry-run", "--projectId", tokenProjectID)
	os.Stdout = oldStdout
	writer.Close()
	table, _ := io.ReadAll(reader)
	stdout += string(table)
	combined := stdout + stderr
	if exited || !strings.Contains(combined, "SECRET CREATED") || strings.Contains(combined, "hunter2-value") ||
		!strings.Contains(stderr, dryRunNotice+"written") {
		t.Errorf("exited=%v stdout=%q stderr=%q", exited, stdout, stderr)
	}
	if writes := fake.writes(); len(writes) != 0 {
		t.Errorf("sent %v", writes)
	}
}

// A preview never shows a write that the real run would refuse.
func TestSecretWriteDryRunKeepsCreateAndUpdateChecks(t *testing.T) {
	cases := map[string]struct {
		arg  string
		code string
	}{
		"create": {"EXISTING=1", errCodeSecretExists},
		"update": {"MISSING=1", errCodeSecretNotFound},
	}
	for action, c := range cases {
		fake := &fakeDryRunAPI{}
		fake.serve(t)
		stderr, stdout, exited := runUnderSecretsManager(t, buildNamespacedSecretsCmd,
			"secrets", action, c.arg, "--dry-run", "--projectId", tokenProjectID, "-o", "json")
		if !exited || errorCode(t, stderr) != c.code || stdout != "" {
			t.Errorf("%s: exited=%v stdout=%q stderr=%s", action, exited, stdout, stderr)
		}
		if writes := fake.writes(); len(writes) != 0 {
			t.Errorf("%s: sent %v", action, writes)
		}
	}
}

// A dry-run delete deletes nothing, so it doesn't ask either, even without a terminal and --yes.
func TestSecretDeleteDryRunNeitherAsksNorDeletes(t *testing.T) {
	cases := []struct {
		name  string
		build func() *cobra.Command
		args  []string
		want  []string
	}{
		{"secrets-manager, shared", buildConfirmedSecretsCmd, []string{"EXISTING", "--type", "shared"}, []string{"EXISTING"}},
		{"secrets-manager, personal by default", buildConfirmedSecretsCmd, []string{"MINE"}, []string{"MINE"}},
		{"legacy top level", buildSecretsCmd, []string{"EXISTING", "--type", "shared"}, []string{"EXISTING"}},
	}
	for _, c := range cases {
		fake := &fakeDryRunAPI{}
		fake.serve(t)
		args := append([]string{"secrets", "delete", "--dry-run", "--projectId", tokenProjectID, "-o", "json"}, c.args...)
		stderr, stdout, exited := runUnderSecretsManager(t, c.build, args...)
		if exited {
			t.Errorf("%s: exited, stderr=%s", c.name, stderr)
			continue
		}
		if writes := fake.writes(); len(writes) != 0 {
			t.Errorf("%s: a dry run sent %v", c.name, writes)
		}
		var got []map[string]string
		if err := json.Unmarshal([]byte(stdout), &got); err != nil || len(got) != len(c.want) || got[0]["secretKey"] != c.want[0] {
			t.Errorf("%s: stdout=%q", c.name, stdout)
		}
		if !strings.Contains(stderr, dryRunNotice+"deleted") {
			t.Errorf("%s: no notice on stderr: %q", c.name, stderr)
		}
		for _, query := range fake.secretReads {
			if !strings.Contains(query, "viewSecretValue=false") {
				t.Errorf("%s: a dry-run delete read secret values: %s", c.name, query)
			}
		}
	}
}

func TestSecretDeleteDryRunTextOutput(t *testing.T) {
	fake := &fakeDryRunAPI{}
	fake.serve(t)
	stderr, stdout, exited := runUnderSecretsManager(t, buildConfirmedSecretsCmd,
		"secrets", "delete", "EXISTING", "--type", "shared", "--dry-run", "--projectId", tokenProjectID)
	if exited || stdout != "" || !strings.Contains(stderr, "[EXISTING] would be deleted") || strings.Contains(stderr, "have been deleted") {
		t.Errorf("exited=%v stdout=%q stderr=%q", exited, stdout, stderr)
	}
}

// The real delete would fail on a name that isn't there, so the preview fails on it too, naming only
// the missing ones. The secret type counts: EXISTING is shared, and delete defaults to personal.
func TestSecretDeleteDryRunReportsMissingSecrets(t *testing.T) {
	cases := []struct {
		args    []string
		message string
	}{
		{[]string{"EXISTING", "GONE"}, `Secret \"GONE\" doesn't exist, so the delete would fail.`},
		{[]string{"GONE", "ALSO_GONE", "GONE"}, `Secrets \"GONE\", \"ALSO_GONE\" don't exist`},
		{[]string{"EXISTING"}, `Secret \"EXISTING\" doesn't exist`},
	}
	for i, c := range cases {
		fake := &fakeDryRunAPI{}
		fake.serve(t)
		args := append([]string{"secrets", "delete", "--dry-run", "--projectId", tokenProjectID, "-o", "json"}, c.args...)
		if i < 2 {
			args = append(args, "--type", "shared")
		}
		stderr, stdout, exited := runUnderSecretsManager(t, buildConfirmedSecretsCmd, args...)
		if !exited || errorCode(t, stderr) != errCodeSecretNotFound || !strings.Contains(stderr, c.message) ||
			!strings.Contains(stderr, "Nothing was deleted.") || stdout != "" {
			t.Errorf("%v: exited=%v stdout=%q stderr=%s", c.args, exited, stdout, stderr)
		}
		if writes := fake.writes(); len(writes) != 0 {
			t.Errorf("%v: sent %v", c.args, writes)
		}
	}
}

// Without --dry-run nothing changes: secrets-manager still asks, and the legacy delete still deletes.
func TestSecretDeleteWithoutDryRunIsUnchanged(t *testing.T) {
	fake := &fakeDryRunAPI{}
	fake.serve(t)
	stderr, _, exited := runUnderSecretsManager(t, buildConfirmedSecretsCmd,
		"secrets", "delete", "EXISTING", "--type", "shared", "--projectId", tokenProjectID, "-o", "json")
	if !exited || errorCode(t, stderr) != errCodeConfirmationRequired || len(fake.requests) != 0 {
		t.Errorf("secrets-manager: exited=%v requests=%v stderr=%s", exited, fake.requests, stderr)
	}

	fake = &fakeDryRunAPI{}
	fake.serve(t)
	stderr, _, exited = runUnderSecretsManager(t, buildSecretsCmd,
		"secrets", "delete", "EXISTING", "--type", "shared", "--projectId", tokenProjectID)
	if exited || strings.Join(fake.writes(), ",") != "DELETE /v3/secrets/raw/EXISTING" || strings.Contains(stderr, dryRunNotice) {
		t.Errorf("legacy: exited=%v writes=%v stderr=%s", exited, fake.writes(), stderr)
	}
}
