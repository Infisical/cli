package xray

import (
	"context"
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
)

// fakeAPIServer serves discovery and list responses the way the Kubernetes API server does, and records
// every request.
type fakeAPIServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []string
	accepts  map[string]string
	// forbidden paths answer 403, everything not in lists answers 404.
	forbidden map[string]bool
	lists     map[string]string
}

func newFakeAPIServer(t *testing.T) *fakeAPIServer {
	t.Helper()
	f := &fakeAPIServer{accepts: map[string]string{}, forbidden: map[string]bool{}, lists: map[string]string{
		"/apis/secrets.infisical.com/v1beta1/infisicalstaticsecrets": `{"items":[{"metadata":{"namespace":"api","name":"backend"},"spec":{"targets":[{"name":"backend-env"}]}}]}`,
		"/apis/external-secrets.io/v1/externalsecrets":               `{"items":[]}`,
		"/apis/external-secrets.io/v1beta1/pushsecrets":              `{"items":[{"metadata":{"namespace":"api","name":"push-db"}}]}`,
		"/api/v1/namespaces/api/pods":                                `{"items":[]}`,
		"/api/v1/namespaces/api/secrets":                             `{"kind":"PartialObjectMetadataList","items":[{"metadata":{"name":"backend-env","creationTimestamp":"2026-01-01T00:00:00Z","managedFields":[{"time":"2026-03-01T00:00:00Z","fieldsV1":{"f:data":{}}},{"time":"2026-02-01T00:00:00Z"},{"time":"2026-04-01T00:00:00Z","fieldsV1":{"f:metadata":{"f:annotations":{}}}}]}}]}`,
	}}
	// client-go sends credentials only over TLS.
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path)
		f.accepts[r.URL.Path] = r.Header.Get("Accept")
		forbidden, body := f.forbidden[r.URL.Path], f.lists[r.URL.Path]
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api":
			fmt.Fprint(w, `{"kind":"APIVersions","versions":["v1"]}`)
		case r.URL.Path == "/apis":
			fmt.Fprint(w, `{"kind":"APIGroupList","groups":[
				{"name":"secrets.infisical.com","versions":[{"version":"v1alpha1"},{"version":"v1beta1"}],"preferredVersion":{"version":"v1beta1"}},
				{"name":"external-secrets.io","versions":[{"version":"v1"},{"version":"v1beta1"}],"preferredVersion":{"version":"v1"}},
				{"name":"apps","versions":[{"version":"v1"}],"preferredVersion":{"version":"v1"}}]}`)
		case forbidden:
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","code":403,"message":"%s is forbidden: User \"dev\" cannot list resource at the cluster scope"}`, r.URL.Path)
		case body != "":
			fmt.Fprint(w, body)
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404,"message":"the server could not find the requested resource"}`)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeAPIServer) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.requests...)
}

func writeKubeconfig(t *testing.T, server string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config")
	cfg := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: test
  cluster:
    server: %s
    insecure-skip-tls-verify: true
contexts:
- name: dev
  context:
    cluster: test
    user: dev
- name: other
  context:
    cluster: test
    user: dev
current-context: dev
users:
- name: dev
  user:
    token: test-token
`, server)
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func kindByID(t *testing.T, id string) Kind {
	t.Helper()
	for _, k := range Kinds {
		if k.ID() == id {
			return k
		}
	}
	t.Fatalf("no kind %s", id)
	return Kind{}
}

func TestClusterContextAndVersions(t *testing.T) {
	api := newFakeAPIServer(t)
	path := writeKubeconfig(t, api.URL)
	c, err := NewCluster(ClusterOptions{Kubeconfig: path})
	if err != nil {
		t.Fatal(err)
	}
	if c.Context() != "dev" {
		t.Fatalf("context = %q", c.Context())
	}
	if other, err := NewCluster(ClusterOptions{Kubeconfig: path, KubeContext: "other"}); err != nil || other.Context() != "other" {
		t.Fatalf("--kube-context: %v %v", other, err)
	}
	if _, err := NewCluster(ClusterOptions{Kubeconfig: path, KubeContext: "missing"}); err == nil {
		t.Fatal("an unknown context must be an error")
	}

	ctx := context.Background()
	data, err := c.List(ctx, kindByID(t, "InfisicalStaticSecret"))
	if err != nil || !strings.Contains(string(data), "backend-env") {
		t.Fatalf("static secrets: %s %v", data, err)
	}
	// ESO kinds use the group's preferred version.
	if _, err := c.List(ctx, kindByID(t, "ExternalSecret.external-secrets.io")); err != nil {
		t.Fatal(err)
	}
	// A served group without the resource in any version, and a group that isn't served, are both not
	// installed.
	if _, err := c.List(ctx, kindByID(t, "SecretStore.external-secrets.io")); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("missing resource: %v", err)
	}
	if _, err := c.List(ctx, kindByID(t, "Certificate.cert-manager.io")); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("missing group: %v", err)
	}
	// A kind that only an older version of the group serves.
	if data, err := c.List(ctx, kindByID(t, "PushSecret.external-secrets.io")); err != nil || !strings.Contains(string(data), "push-db") {
		t.Fatalf("PushSecret at v1beta1: %s %v", data, err)
	}
	for _, r := range api.seen() {
		if strings.Contains(r, "cert-manager.io/") {
			t.Fatalf("listed a kind of a group the server doesn't serve: %s", r)
		}
	}
}

func TestClusterNeverReadsSecretsOrConfigMaps(t *testing.T) {
	api := newFakeAPIServer(t)
	c, err := NewCluster(ClusterOptions{Kubeconfig: writeKubeconfig(t, api.URL)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, resource := range []string{"secrets", "configmaps", "secrets.v1", "nodes"} {
		if _, err := c.Get(ctx, resource, "api"); err == nil {
			t.Errorf("Get(%s) must be refused", resource)
		}
	}
	if _, err := c.SecretTimes(ctx, "api"); !errors.Is(err, ErrSecretMetadataOff) {
		t.Fatalf("secret metadata must be opt-in: %v", err)
	}
	if _, err := Fetch(ctx, c, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := Inspect(ctx, c, "api", time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, r := range api.seen() {
		if strings.HasSuffix(r, "/secrets") || strings.HasSuffix(r, "/configmaps") {
			t.Fatalf("read %s", r)
		}
	}
}

func TestClusterSecretTimesAsksForMetadataOnly(t *testing.T) {
	api := newFakeAPIServer(t)
	c, err := NewCluster(ClusterOptions{Kubeconfig: writeKubeconfig(t, api.URL), SecretMetadata: true})
	if err != nil {
		t.Fatal(err)
	}
	times, err := c.SecretTimes(context.Background(), "api")
	if err != nil {
		t.Fatal(err)
	}
	if got := times["backend-env"]; !got.Equal(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("backend-env changed at %v", got)
	}
	if accept := api.accepts["/api/v1/namespaces/api/secrets"]; !strings.HasPrefix(accept, "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io") {
		t.Fatalf("Accept = %q", accept)
	}
}

func TestClusterFallsBackToTheNamespace(t *testing.T) {
	api := newFakeAPIServer(t)
	api.forbidden["/apis/secrets.infisical.com/v1beta1/infisicalstaticsecrets"] = true
	api.lists["/apis/secrets.infisical.com/v1beta1/namespaces/api/infisicalstaticsecrets"] = `{"items":[]}`
	c, err := NewCluster(ClusterOptions{Kubeconfig: writeKubeconfig(t, api.URL)})
	if err != nil {
		t.Fatal(err)
	}
	k := kindByID(t, "InfisicalStaticSecret")
	var status *StatusError
	if _, err := c.List(context.Background(), k); !errors.As(err, &status) || status.Code != 403 || !strings.Contains(err.Error(), "is forbidden: User") || strings.Contains(err.Error(), "\n") {
		t.Fatalf("without a namespace: %v", err)
	}
	c.ScopeTo("api")
	if _, err := c.List(context.Background(), k); err != nil {
		t.Fatal(err)
	}
	if got := c.ScopedKinds(); len(got) != 1 || got[0] != "InfisicalStaticSecret" {
		t.Fatalf("scoped = %v", got)
	}
}
