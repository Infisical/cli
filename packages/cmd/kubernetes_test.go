package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/Infisical/infisical-merge/packages/xray"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

func kubernetesConstructedErrors() []*util.CLIError {
	errs := []*util.CLIError{
		errKubeconfigInvalid(errors.New(`context "prod" does not exist`)),
		errInvalidNamespace("Payments"),
	}
	for _, err := range []error{xray.ErrNothingInstalled, &xray.StatusError{Code: 403, Message: "forbidden"}, errors.New("dial tcp 10.0.0.1:443: connect: connection refused")} {
		var cliErr *util.CLIError
		errors.As(classifyKubernetesError(err, "prod"), &cliErr)
		errs = append(errs, cliErr)
	}
	return errs
}

// xrayFixture is a namespace "api" where an InfisicalStaticSecret writes backend-env, which the web
// Deployment reads into its environment without anything restarting it when the Secret changes.
func xrayFixture(now time.Time) map[string]string {
	at := func(d time.Duration) string { return now.Add(d).UTC().Format(time.RFC3339) }
	return map[string]string{
		"InfisicalStaticSecret": fmt.Sprintf(`{"items":[{"metadata":{"namespace":"api","name":"backend","generation":1},
			"spec":{"sources":[{"projectSlug":"payments","environmentSlug":"prod","secretPath":"/backend"}],"targets":[{"name":"backend-env"}],"syncOptions":{"refreshInterval":"1m"}},
			"status":{"observedGeneration":1,"conditions":[
				{"type":"secrets.infisical.com/LastReconcileStatus","status":"True","message":"ok","lastTransitionTime":%q},
				{"type":"secrets.infisical.com/LastSuccessfulReconcileAt","status":"True","message":%q,"lastTransitionTime":%q}]}},
			{"metadata":{"namespace":"api","name":"broken"},"spec":{"targets":[{"name":"broken-env"}]},
			"status":{"conditions":[{"type":"secrets.infisical.com/LastReconcileStatus","status":"False","message":"403 Forbidden\u001b[31m: identity lacks access","lastTransitionTime":%q}]}}]}`,
			at(-time.Hour), at(-time.Minute), at(-time.Hour), at(-time.Hour)),
		"pods": `{"items":[{"metadata":{"namespace":"api","name":"web-5d4c7b9f8-abcde","labels":{"pod-template-hash":"5d4c7b9f8"},"ownerReferences":[{"kind":"ReplicaSet","name":"web-5d4c7b9f8"}]},
			"spec":{"containers":[{"env":[{"name":"PASSWORD","value":"hunter2"}],"envFrom":[{"secretRef":{"name":"backend-env"}}]}]},
			"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}]}}]}`,
		"deployments.apps": `{"items":[{"metadata":{"name":"web","annotations":{}}}]}`,
	}
}

type fakeXrayReader struct {
	lists     map[string]string
	forbidden map[string]bool
	err       error
	mu        sync.Mutex
	listed    []string
	context   string
}

func (f *fakeXrayReader) Context() string { return f.context }

func (f *fakeXrayReader) List(_ context.Context, k xray.Kind) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.forbidden[k.ID()] {
		return nil, &xray.StatusError{Code: 403, Message: k.Plural + " is forbidden"}
	}
	if k.APIGroup() != xray.Group {
		return nil, xray.ErrNotInstalled
	}
	return []byte(f.list(k.ID())), nil
}

func (f *fakeXrayReader) Get(_ context.Context, resource, namespace string) ([]byte, error) {
	if f.forbidden[resource] {
		return nil, &xray.StatusError{Code: 403, Message: resource + " is forbidden"}
	}
	return []byte(f.list(resource)), nil
}

func (f *fakeXrayReader) SecretTimes(context.Context, string) (map[string]time.Time, error) {
	return nil, xray.ErrSecretMetadataOff
}

func (f *fakeXrayReader) list(name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listed = append(f.listed, name)
	if body, ok := f.lists[name]; ok {
		return body
	}
	return `{"items":[]}`
}

func runXrayForTest(t *testing.T, reader xray.Reader, args ...string) (xrayReport, string, string) {
	t.Helper()
	oldNoColor := color.NoColor
	color.NoColor = true
	t.Cleanup(func() { color.NoColor = oldNoColor })
	opts, err := parseXrayArgs(args...)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	report, err := runXray(context.Background(), reader, opts, &stdout, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	return report, stdout.String(), stderr.String()
}

func parseXrayArgs(args ...string) (xrayOptions, error) {
	cmd := &cobra.Command{Use: "xray", Args: cobra.MaximumNArgs(1)}
	addXrayFlags(cmd)
	cmd.Flags().Bool("silent", false, "")
	if err := cmd.ParseFlags(args); err != nil {
		return xrayOptions{}, err
	}
	return xrayOptionsFrom(cmd, cmd.Flags().Args())
}

func TestXrayTree(t *testing.T) {
	reader := &fakeXrayReader{lists: xrayFixture(time.Now()), context: "prod-eks"}
	report, out, stderr := runXrayForTest(t, reader, "api", "-o", "tree")
	for _, want := range []string{
		"xray prod-eks / api",
		"StaticSecret api/backend  synced  ← payments prod:/backend",
		"└── Secret api/backend-env",
		"└── Deployment api/web  1/1 ready",
		"warning  Deployment api/web: won't restart when backend-env changes (read into env)",
		"critical StaticSecret api/broken: failing: 403 Forbidden[31m: identity lacks access",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "hunter2") || strings.Contains(out, "\x1b") {
		t.Fatalf("output has a literal env value or an escape sequence:\n%q", out)
	}
	if !strings.Contains(stderr, "pass --secret-metadata") {
		t.Errorf("stderr = %q", stderr)
	}
	if report.count(xray.SevCrit) != 1 || report.count(xray.SevWarn) != 1 {
		t.Fatalf("critical %d, warnings %d", report.count(xray.SevCrit), report.count(xray.SevWarn))
	}
	for _, listed := range reader.listed {
		if listed == "secrets" || listed == "configmaps" {
			t.Fatalf("listed %s", listed)
		}
	}
}

func TestXrayFailOn(t *testing.T) {
	report, _, _ := runXrayForTest(t, &fakeXrayReader{lists: xrayFixture(time.Now())}, "api", "-o", "tree")
	if report.fails("") || !report.fails(xrayFailOnCritical) || !report.fails(xrayFailOnWarning) {
		t.Fatal("a critical problem fails --fail-on critical and warning, and nothing without --fail-on")
	}
	lists := xrayFixture(time.Now())
	delete(lists, "InfisicalStaticSecret")
	lists["InfisicalStaticSecret"] = strings.Replace(xrayFixture(time.Now())["InfisicalStaticSecret"], `"status":"False"`, `"status":"True"`, 1)
	report, _, _ = runXrayForTest(t, &fakeXrayReader{lists: lists}, "api", "-o", "tree")
	if report.fails(xrayFailOnCritical) || !report.fails(xrayFailOnWarning) {
		t.Fatal("a warning fails only --fail-on warning")
	}
}

func TestXrayJSON(t *testing.T) {
	_, out, stderr := runXrayForTest(t, &fakeXrayReader{lists: xrayFixture(time.Now()), context: "prod-eks"}, "api", "-o", "json")
	var doc xrayDocument
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if doc.Context != "prod-eks" || doc.Namespace != "api" || len(doc.Nodes) != 5 || len(doc.Problems) != 3 || len(doc.Notes) == 0 {
		t.Fatalf("doc = %+v", doc)
	}
	edges := map[string]bool{}
	for _, e := range doc.Edges {
		edges[e.From+" -> "+e.To] = true
	}
	if !edges["InfisicalStaticSecret/api/backend -> Secret/api/backend-env"] || !edges["Secret/api/backend-env -> Deployment/api/web"] {
		t.Fatalf("edges = %v", doc.Edges)
	}
	if stderr != "" {
		t.Fatalf("notes belong in the document, not on stderr: %q", stderr)
	}
	_, out, _ = runXrayForTest(t, &fakeXrayReader{lists: xrayFixture(time.Now())}, "api", "-o", "yaml")
	if !strings.Contains(out, "namespace: api") {
		t.Fatalf("yaml = %s", out)
	}
}

func TestXrayFlowMermaidAndSVG(t *testing.T) {
	reader := &fakeXrayReader{lists: xrayFixture(time.Now()), context: "prod-eks"}
	_, out, _ := runXrayForTest(t, reader, "api")
	if !strings.Contains(out, "╭") || !strings.Contains(out, "╔") || !strings.Contains(out, "▶") || !strings.Contains(out, "Problems (3)") {
		t.Fatalf("flow:\n%s", out)
	}
	if _, out, _ = runXrayForTest(t, reader, "api", "-o", "mermaid"); !strings.HasPrefix(out, "flowchart LR\n") {
		t.Fatalf("mermaid:\n%s", out)
	}
	if _, out, _ = runXrayForTest(t, reader, "api", "-o", "svg"); !strings.HasPrefix(out, "<svg ") || !strings.Contains(out, "prod-eks / api") {
		t.Fatalf("svg:\n%s", out)
	}
}

func TestXrayEmptyNamespace(t *testing.T) {
	_, out, _ := runXrayForTest(t, &fakeXrayReader{lists: xrayFixture(time.Now())}, "web", "-o", "tree")
	if !strings.Contains(out, "Nothing in namespace web uses Infisical.") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestXrayNamespaces(t *testing.T) {
	reader := &fakeXrayReader{lists: xrayFixture(time.Now()), context: "prod-eks"}
	_, out, stderr := runXrayForTest(t, reader)
	if !strings.Contains(out, "NAMESPACE") || !strings.Contains(out, "api") || !strings.Contains(out, "operator") {
		t.Fatalf("table:\n%s", out)
	}
	if !strings.Contains(stderr, "infisical kubernetes xray <namespace>") {
		t.Fatalf("stderr = %q", stderr)
	}
	for _, listed := range reader.listed {
		if listed == "pods" {
			t.Fatal("listing namespaces doesn't need pods")
		}
	}
	_, out, _ = runXrayForTest(t, reader, "-o", "json")
	var doc struct {
		Context    string                  `json:"context"`
		Namespaces []xray.NamespaceSummary `json:"namespaces"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Context != "prod-eks" || len(doc.Namespaces) != 1 || doc.Namespaces[0].Failing != 1 {
		t.Fatalf("json = %s (%v)", out, err)
	}
	if _, _, stderr = runXrayForTest(t, reader, "--silent"); stderr != "" {
		t.Fatalf("--silent printed %q", stderr)
	}
}

func TestXrayOptions(t *testing.T) {
	opts, err := parseXrayArgs("api")
	if err != nil || opts.output != xrayOutputFlow || opts.namespace != "api" {
		t.Fatalf("defaults: %+v %v", opts, err)
	}
	for args, code := range map[string]string{
		"api -o table":           errCodeInvalidFlagValue,
		"api --fail-on note":     errCodeInvalidFlagValue,
		"Payments":               errCodeInvalidArgument,
		"api/../../secrets":      errCodeInvalidArgument,
		"-api":                   "",
		"api --kube-context dev": "",
	} {
		_, err := parseXrayArgs(strings.Fields(args)...)
		var cliErr *util.CLIError
		switch {
		case code == "" && args == "-api":
			if err == nil {
				t.Errorf("%s: want an error", args)
			}
		case code == "":
			if err != nil {
				t.Errorf("%s: %v", args, err)
			}
		case !errors.As(err, &cliErr) || cliErr.Code != code:
			t.Errorf("%s: %v, want %s", args, err, code)
		}
	}
}

func TestXrayErrors(t *testing.T) {
	var stdout, stderr bytes.Buffer
	opts, _ := parseXrayArgs("api")
	_, err := runXray(context.Background(), &fakeXrayReader{err: errors.New("dial tcp 10.0.0.1:443: connect: connection refused")}, opts, &stdout, &stderr)
	var cliErr *util.CLIError
	if !errors.As(err, &cliErr) || cliErr.Code != errCodeKubernetesAPIError || !strings.Contains(cliErr.Message, "connection refused") {
		t.Fatalf("unreachable: %v", err)
	}
	_, err = runXray(context.Background(), &fakeXrayReader{err: &xray.StatusError{Code: 403, Message: "infisicalstaticsecrets is forbidden"}}, opts, &stdout, &stderr)
	if !errors.As(err, &cliErr) || cliErr.Code != errCodePermissionDenied {
		t.Fatalf("forbidden: %v", err)
	}
}

func TestXrayAgainstAnAPIServer(t *testing.T) {
	fixture := xrayFixture(time.Now())
	var mu sync.Mutex
	var paths []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api":
			fmt.Fprint(w, `{"kind":"APIVersions","versions":["v1"]}`)
		case "/apis":
			fmt.Fprint(w, `{"kind":"APIGroupList","groups":[{"name":"secrets.infisical.com","versions":[{"version":"v1beta1"}],"preferredVersion":{"version":"v1beta1"}},{"name":"apps","versions":[{"version":"v1"}],"preferredVersion":{"version":"v1"}}]}`)
		case "/apis/secrets.infisical.com/v1beta1/infisicalstaticsecrets":
			fmt.Fprint(w, fixture["InfisicalStaticSecret"])
		case "/api/v1/namespaces/api/pods":
			fmt.Fprint(w, fixture["pods"])
		case "/apis/apps/v1/namespaces/api/deployments":
			fmt.Fprint(w, fixture["deployments.apps"])
		default:
			if strings.Contains(r.URL.Path, "/namespaces/api/") || strings.HasPrefix(r.URL.Path, "/apis/secrets.infisical.com/") {
				fmt.Fprint(w, `{"items":[]}`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`)
		}
	}))
	defer server.Close()
	kubeconfig := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(kubeconfig, []byte(fmt.Sprintf(`apiVersion: v1
kind: Config
clusters: [{name: test, cluster: {server: %q, insecure-skip-tls-verify: true}}]
users: [{name: dev, user: {token: test-token}}]
contexts: [{name: staging, context: {cluster: test, user: dev}}]
current-context: staging
`, server.URL)), 0o600); err != nil {
		t.Fatal(err)
	}
	opts, err := parseXrayArgs("api", "--kubeconfig", kubeconfig, "-o", "tree")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := newXrayReader(opts)
	if err != nil {
		t.Fatal(err)
	}
	report, out, _ := runXrayForTest(t, reader, "api", "-o", "tree")
	if report.context != "staging" || !strings.Contains(out, "xray staging / api") || !strings.Contains(out, "Deployment api/web") {
		t.Fatalf("output:\n%s", out)
	}
	for _, p := range paths {
		if strings.HasSuffix(p, "/secrets") || strings.HasSuffix(p, "/configmaps") {
			t.Fatalf("read %s", p)
		}
	}
	if _, err := newXrayReader(xrayOptions{kubeconfig: kubeconfig, kubeContext: "prod"}); err == nil {
		t.Fatal("an unknown context must fail")
	}
}

func TestXrayNotes(t *testing.T) {
	reader := &fakeXrayReader{lists: xrayFixture(time.Now()), forbidden: map[string]bool{"InfisicalAuth": true, "ingresses.networking.k8s.io": true, "events": true}}
	_, _, stderr := runXrayForTest(t, reader, "api", "-o", "tree")
	for _, want := range []string{"not read (forbidden): InfisicalAuth", "Ingresses not readable", "events not readable", "pass --secret-metadata"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr lacks %q:\n%s", want, stderr)
		}
	}
	_, out, stderr := runXrayForTest(t, reader, "api", "-o", "tree", "--silent")
	if strings.Contains(stderr, "--secret-metadata") || !strings.Contains(stderr, "not read (forbidden)") {
		t.Fatalf("--silent drops only the tip:\n%s", stderr)
	}
	if strings.Contains(out, "unused") {
		t.Fatalf("a Secret can't be called unused when Ingresses weren't readable:\n%s", out)
	}

	_, out, stderr = runXrayForTest(t, reader)
	if !strings.Contains(out, "api") || !strings.Contains(stderr, "not read (forbidden): InfisicalAuth") {
		t.Fatalf("namespace list: %s\n%s", out, stderr)
	}
	_, out, _ = runXrayForTest(t, reader, "-o", "json")
	var doc struct {
		Notes []string `json:"notes"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Notes) != 1 {
		t.Fatalf("json notes = %s (%v)", out, err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

// A failed write to stdout must fail the command, even when there's nothing to list.
func TestXrayNamespaceListWriteError(t *testing.T) {
	for _, lists := range []map[string]string{{}, xrayFixture(time.Now())} {
		opts, err := parseXrayArgs()
		if err != nil {
			t.Fatal(err)
		}
		var stderr bytes.Buffer
		if _, err := runXray(context.Background(), &fakeXrayReader{lists: lists}, opts, failingWriter{}, &stderr); err == nil || !strings.Contains(err.Error(), "broken pipe") {
			t.Fatalf("err = %v", err)
		}
	}
}
