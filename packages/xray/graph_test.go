package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func demoGraph(t *testing.T) (*Graph, Result) {
	t.Helper()
	now := time.Now()
	f := NewDemo(now)
	res, err := Fetch(context.Background(), f, now)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{"items": f.Pods})
	if err != nil {
		t.Fatal(err)
	}
	pods, err := ParsePods(data)
	if err != nil {
		t.Fatal(err)
	}
	return Build(res.Resources, Inputs{Pods: pods, PodsRead: true}), res
}

// render prints a tree as indented "Kind ns/name" lines.
func render(ts []*TreeNode) string {
	var b strings.Builder
	var walk func(t *TreeNode, depth int)
	walk = func(t *TreeNode, depth int) {
		mark := ""
		if t.Repeat {
			mark = " (above)"
		}
		fmt.Fprintf(&b, "%s%s %s%s\n", strings.Repeat("  ", depth), t.Node.Kind, t.Node.Ref(), mark)
		for _, c := range t.Children {
			walk(c, depth+1)
		}
	}
	for _, t := range ts {
		walk(t, 0)
	}
	return b.String()
}

func TestESOTemplatingAnOperatorSecret(t *testing.T) {
	_, res := demoGraph(t)
	es := get(t, res, "ExternalSecret.external-secrets.io/api/gateway-config")
	if len(es.Via) != 1 || es.Via[0] != "Secret api/api-gateway-env" || es.Parents[0] != "Secret/api/api-gateway-env" {
		t.Fatalf("via = %v parents = %v", es.Via, es.Parents)
	}
	if len(es.Sources) != 1 || es.Sources[0].ProjectSlug != "api-gateway" || !strings.Contains(es.Auth, "kubernetes provider") {
		t.Fatalf("inherits the StaticSecret's folder: %+v auth %q", es.Sources, es.Auth)
	}
	tp := es.Templates[0]
	if tp.Target != "Secret api/gateway-config" || len(tp.Data) != 2 || strings.Join(tp.Vars, ",") != "DATABASE_URL,REDIS_URL" ||
		tp.From[0] != "ConfigMap api/gateway-config-tpl (nginx.conf)" || tp.Engine != "v2" {
		t.Fatalf("template = %+v", tp)
	}
	// The kubernetes-provider store itself is not Infisical's.
	if has(res, "SecretStore.external-secrets.io/api/cluster-secrets") {
		t.Fatal("kubernetes store kept")
	}
	op := get(t, res, "InfisicalStaticSecret/api/api-gateway-backend")
	if len(op.Templates) != 1 || op.Templates[0].Target != "ConfigMap api/backend-config" || strings.Join(op.Templates[0].Vars, ",") != "QUEUE_NAME,REDIS_URL" {
		t.Fatalf("operator template = %+v", op.Templates)
	}
	owned := get(t, res, "ExternalSecret.external-secrets.io/api/registry-credentials")
	if len(owned.Parents) != 1 || owned.Parents[0] != "ClusterExternalSecret.external-secrets.io//registry-pull-secret" {
		t.Fatalf("CES-owned parents = %v", owned.Parents)
	}
}

func TestTemplateVars(t *testing.T) {
	got := templateVars(`{{ .password | b64dec }}:{{.user}} {{- .DB.Value -}} {{ printf "%s" .host }} {{ $x := .port }}`)
	if strings.Join(got, ",") != "DB,host,password,port,user" {
		t.Fatalf("vars = %v", got)
	}
}

func TestPodsKeepOnlyReferences(t *testing.T) {
	f := NewDemo(time.Now())
	data, _ := f.Get(context.Background(), "pods", "api")
	pods, err := ParsePods(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(pods) != 4 {
		t.Fatalf("pods in api = %d", len(pods))
	}
	gw := pods[0]
	if gw.Workload != "Deployment/gateway" || !gw.Ready ||
		strings.Join(gw.Secrets, ",") != "gateway-config,gateway-internal-tls,gateway-keys,registry-credentials,some-other-secret" {
		t.Fatalf("gateway pod = %+v", gw)
	}
	if strings.Contains(fmt.Sprintf("%+v", pods), "hunter2") {
		t.Fatal("a literal env value survived parsing")
	}
	if pods[2].Workload != "Deployment/worker" || pods[2].Reason != "CrashLoopBackOff" || pods[2].ConfigMaps[0] != "backend-config" {
		t.Fatalf("worker = %+v", pods[2])
	}
	if pods[3].Workload != "StatefulSet/orders" {
		t.Fatalf("orders = %+v", pods[3])
	}
}

func TestNamespaceTree(t *testing.T) {
	g, res := demoGraph(t)
	out := render(g.Tree("api"))
	t.Log("\n" + out)
	// Brandon's chain: connection → auth → static secret → Secret → ESO template → Secret → pods.
	want := []string{
		"Connection infisical-system/infisical",
		"  Auth api/infisical-auth",
		"    StaticSecret api/api-gateway-env",
		"      Secret api/api-gateway-env",
		"        ExternalSecret api/gateway-config",
		"          Secret api/gateway-config",
		"            Deployment api/gateway",
	}
	if !inOrder(out, want) {
		t.Fatalf("chain missing:\n%s", out)
	}
	for _, seq := range [][]string{
		{"ClusterSecretStore infisical", "  ClusterExternalSecret registry-pull-secret", "    ExternalSecret api/registry-credentials", "      Secret api/registry-credentials", "        Deployment api/gateway (above)"},
		{"PKI ClusterIssuer infisical-pki", "  Certificate api/gateway-internal-tls", "    Secret api/gateway-internal-tls", "      Deployment api/gateway (above)"},
		{"    StaticSecret api/api-gateway-backend", "      ConfigMap api/backend-config", "        Deployment api/worker"},
		{"    DynamicSecretLease api/orders-db-ro", "      Secret api/orders-db-creds", "        StatefulSet api/orders"},
	} {
		if !inOrder(out, seq) {
			t.Errorf("missing %q", seq)
		}
	}
	for _, gone := range []string{"billing", "some-other-secret", "web/", "data/"} {
		if strings.Contains(out, gone) {
			t.Errorf("namespace api tree contains %q", gone)
		}
	}
	w := g.Nodes["Deployment/api/worker"]
	if w.Health != Failing || w.Status != "0/1 ready" || w.Detail != "CrashLoopBackOff" {
		t.Fatalf("worker node = %+v", w)
	}
	if gw := g.Nodes["Deployment/api/gateway"]; gw.Pods != 2 || gw.Health != Healthy {
		t.Fatalf("gateway node = %+v", gw)
	}
	// A Secret written by a failing resource is shown failing.
	if s := g.Nodes["Secret/billing/billing-env"]; s.Health != Failing {
		t.Fatalf("billing-env secret = %+v", s)
	}
	ns := Namespaces(res.Resources)
	var names []string
	for _, n := range ns {
		names = append(names, n.Name)
	}
	if strings.Join(names, ",") != "api,billing,data,infisical-system,web" {
		t.Fatalf("namespaces = %v", names)
	}
}

// inOrder reports whether the lines appear in order, each at its exact
// indentation (which encodes the nesting).
func inOrder(out string, want []string) bool {
	lines := strings.Split(out, "\n")
	i := 0
	for _, l := range lines {
		if i < len(want) && l == want[i] {
			i++
		}
	}
	return i == len(want)
}
