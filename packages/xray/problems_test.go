package xray

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func inspect(t *testing.T, f *Fake, ns string) (*Graph, Notes) {
	t.Helper()
	_, g, notes, err := Inspect(context.Background(), f, ns, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return g, notes
}

func problems(n *Node) string {
	var out []string
	for _, p := range n.Problems {
		out = append(out, p.Text)
	}
	return strings.Join(out, " | ")
}

func TestProblemsReloadAndStale(t *testing.T) {
	g, notes := inspect(t, NewDemo(time.Now()), "api")
	if notes.Pods != nil || notes.Workloads != nil || notes.SecretMeta != nil {
		t.Fatalf("notes = %+v", notes)
	}
	gw := g.Nodes["Deployment/api/gateway"]
	p := problems(gw)
	// ESO-written Secrets read into env, no Reloader: the operator's
	// annotation would not help, so Reloader is suggested.
	if !strings.Contains(p, "won't restart when gateway-config, gateway-keys changes") || !strings.Contains(p, "reloader.stakater.com/auto") {
		t.Errorf("gateway reload: %s", p)
	}
	if !strings.Contains(p, "pods started 3d ago still have the old values of gateway-config (changed 2h ago), gateway-keys (changed 6m ago)") {
		t.Errorf("gateway stale: %s", p)
	}
	if gw.Health != Pending || gw.Uses["Secret/api/gateway-config"] != "env" || gw.Uses["Secret/api/gateway-internal-tls"] != "volume" {
		t.Errorf("gateway = %+v", gw)
	}
	// The worker has the operator's auto-reload annotation.
	if w := g.Nodes["Deployment/api/worker"]; strings.Contains(problems(w), "won't restart") || strings.Contains(problems(w), "old values") {
		t.Errorf("worker: %s", problems(w))
	}
	// A dynamic secret lease in env, no annotation: the operator's
	// annotation is suggested.
	if o := problems(g.Nodes["StatefulSet/api/orders"]); !strings.Contains(o, "won't restart when orders-db-creds changes") || !strings.Contains(o, AutoReloadAnnotation) {
		t.Errorf("orders: %s", o)
	}
}

func TestProblemsMissingAndUnused(t *testing.T) {
	f := NewDemo(time.Now())
	g, _ := inspect(t, f, "billing")
	env := g.Nodes["Secret/billing/billing-env"]
	if !env.Missing || env.Status != "missing" || !strings.Contains(problems(env), "does not exist yet: the resource writing it has not succeeded") || env.Health != Failing {
		t.Errorf("billing-env = %+v", env)
	}
	if p := problems(g.Nodes["Deployment/billing/billing-api"]); !strings.Contains(p, "can't start: Secret billing-env not found") {
		t.Errorf("billing-api: %s", p)
	}
	if p := problems(g.Nodes["Secret/billing/stripe"]); !strings.HasPrefix(p, "unused") {
		t.Errorf("stripe: %s", p)
	}

	g, _ = inspect(t, f, "web")
	co := g.Nodes["Secret/web/checkout-env"]
	if co == nil || !strings.Contains(problems(co), "no Infisical resource writes it") {
		t.Fatalf("checkout-env = %+v", co)
	}
	if ing := g.Nodes["Ingress/web/storefront"]; ing == nil || ing.Uses["Secret/web/storefront-tls"] != "tls" {
		t.Fatalf("ingress = %+v", ing)
	}
	if p := problems(g.Nodes["Secret/web/storefront-tls"]); strings.Contains(p, "unused") {
		t.Errorf("TLS Secret used by the Ingress and a pod: %s", p)
	}
	ps := g.Problems("web")
	if len(ps) == 0 || ps[0].Problem.Sev != SevCrit {
		t.Fatalf("problems = %+v", ps)
	}
	// A missing Secret unrelated to Infisical (pod uses nothing else) is
	// not drawn.
	f.Pods = append(f.Pods, map[string]any{"metadata": map[string]any{"namespace": "web", "name": "other-0"},
		"spec":   map[string]any{"containers": []any{map[string]any{"envFrom": []any{map[string]any{"secretRef": map[string]any{"name": "unrelated"}}}}}},
		"status": map[string]any{"containerStatuses": []any{map[string]any{"state": map[string]any{"waiting": map[string]any{"reason": "CreateContainerConfigError", "message": `secret "unrelated" not found`}}}}}})
	g, _ = inspect(t, f, "web")
	if g.Nodes["Secret/web/unrelated"] != nil {
		t.Fatal("unrelated missing Secret drawn")
	}
}

func TestProblemsDegrade(t *testing.T) {
	f := NewDemo(time.Now())
	f.SecretTimesByNS = nil
	f.PodsErr = errors.New("pods is forbidden")
	g, notes := inspect(t, f, "billing")
	if !errors.Is(notes.SecretMeta, ErrSecretMetadataOff) || notes.Pods == nil {
		t.Fatalf("notes = %+v", notes)
	}
	if p := problems(g.Nodes["Secret/billing/stripe"]); p != "" {
		t.Errorf("unused needs pods: %s", p)
	}
}

func TestParseMissingAndEvents(t *testing.T) {
	got := parseMissing(`couldn't find key PASSWORD in Secret api/db-creds; secret "x" not found; MountVolume.SetUp failed for volume "cfg" : configmap "app-cfg" not found`)
	if len(got) != 3 || got[0] != (Missing{"Secret", "db-creds", "PASSWORD"}) || got[1] != (Missing{"Secret", "x", ""}) || got[2] != (Missing{"ConfigMap", "app-cfg", ""}) {
		t.Fatalf("missing = %+v", got)
	}
	data, err := NewDemo(time.Now()).Get(context.Background(), "events", "billing")
	if err != nil {
		t.Fatal(err)
	}
	ev, err := ParseEvents(data)
	if err != nil || len(ev) != 3 || ev[0].Name != "billing-api-6b8d9c7f5-m4n2b" || ev[2].Count != 12 {
		t.Fatalf("events = %+v %v", ev, err)
	}
}

// Resources that report their own failure are problems too (they used to
// be only colored red, so the CLI said "no problems" and exited 0).
func TestProblemsIncludeFailingResources(t *testing.T) {
	for _, ns := range []string{"billing", "data"} {
		g, _ := inspect(t, NewDemo(time.Now()), ns)
		in, _ := g.scope(ns)
		listed := map[string]bool{}
		for _, p := range g.Problems(ns) {
			listed[p.Node.Key] = true
		}
		for k := range in {
			n := g.Nodes[k]
			if n.Class == ClassResource && n.Res.Health != Healthy && !listed[k] {
				t.Errorf("%s: %s is %s but not listed as a problem", ns, k, n.Res.Status)
			}
		}
	}
	g, _ := inspect(t, NewDemo(time.Now()), "billing")
	n := g.Nodes[findKey(t, g, "InfisicalStaticSecret", "billing", "billing-env")]
	if len(n.Problems) == 0 || n.Problems[0].Sev != SevCrit || !strings.Contains(n.Problems[0].Text, "403") {
		t.Fatalf("problems = %+v", n.Problems)
	}
}

func findKey(t *testing.T, g *Graph, kind, ns, name string) string {
	t.Helper()
	for k, n := range g.Nodes {
		if n.Res != nil && n.Res.Kind.Kind == kind && n.Namespace == ns && n.Name == name {
			return k
		}
	}
	t.Fatalf("no %s %s/%s", kind, ns, name)
	return ""
}
