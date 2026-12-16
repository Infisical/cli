package xray

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func staticSecret(ns, name, target string) Resource {
	k, _ := KindByName("InfisicalStaticSecret")
	return Resource{Kind: k, Namespace: ns, Name: name, Health: Healthy, Status: "synced", Refresh: time.Minute,
		Targets: []string{"Secret " + ns + "/" + target}}
}

func mustPods(t *testing.T, pods ...map[string]any) []Pod {
	t.Helper()
	data, err := json.Marshal(map[string]any{"items": pods})
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParsePods(data)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func envPod(name, owner, hash string, ready bool, started time.Time, secrets ...string) map[string]any {
	var envFrom []any
	for _, s := range secrets {
		envFrom = append(envFrom, map[string]any{"secretRef": map[string]any{"name": s}})
	}
	return map[string]any{
		"metadata": map[string]any{"namespace": "api", "name": name, "labels": map[string]any{"pod-template-hash": hash},
			"ownerReferences": []any{map[string]any{"kind": "ReplicaSet", "name": owner + "-" + hash}}},
		"spec": map[string]any{"containers": []any{map[string]any{"name": "app", "envFrom": envFrom}}},
		"status": map[string]any{"startTime": started.Format(time.RFC3339),
			"conditions": []any{map[string]any{"type": "Ready", "status": map[bool]string{true: "True", false: "False"}[ready]}}},
	}
}

// An event about a missing Secret outlives the failure: once the pod is ready, it isn't a problem.
func TestOldEventsDontFailRecoveredPods(t *testing.T) {
	now := time.Now()
	pods := mustPods(t, envPod("web-abc-1", "web", "abc", true, now.Add(-time.Hour), "backend-env"))
	ev := []Event{{Kind: "Pod", Name: "web-abc-1", Type: "Warning", Reason: "Failed", Message: `Error: secret "backend-env" not found`}}
	g := Build([]Resource{staticSecret("api", "backend", "backend-env")}, Inputs{Namespace: "api", Pods: pods, PodsRead: true, Events: ev, IngressesRead: true, Now: now})
	for _, p := range g.Problems("api") {
		if p.Problem.Sev == SevCrit {
			t.Fatalf("recovered pod still reported: %s %s", p.Node.Key, p.Problem.Text)
		}
	}
	pods = mustPods(t, envPod("web-abc-1", "web", "abc", false, now.Add(-time.Hour), "backend-env"))
	g = Build([]Resource{staticSecret("api", "backend", "backend-env")}, Inputs{Namespace: "api", Pods: pods, PodsRead: true, Events: ev, IngressesRead: true, Now: now})
	if n := g.Nodes["Secret/api/backend-env"]; n == nil || !n.Missing {
		t.Fatal("a pod that's still failing keeps the event's missing Secret")
	}
}

func TestInitContainerMissingSecret(t *testing.T) {
	p := envPod("web-abc-1", "web", "abc", false, time.Now(), "backend-env")
	p["status"].(map[string]any)["initContainerStatuses"] = []any{map[string]any{"state": map[string]any{
		"waiting": map[string]any{"reason": "CreateContainerConfigError", "message": `secret "migrations-env" not found`}}}}
	pods := mustPods(t, p)
	if len(pods[0].Missing) != 1 || pods[0].Missing[0].Name != "migrations-env" || pods[0].Reason != "CreateContainerConfigError" {
		t.Fatalf("pod = %+v", pods[0])
	}
}

// During a rollout, an old pod reads one Secret and a new pod another: only the old pod's Secret can be stale.
func TestStalenessIsPerPod(t *testing.T) {
	now := time.Now()
	pods := mustPods(t,
		envPod("web-old-1", "web", "old", true, now.Add(-48*time.Hour), "secret-a"),
		envPod("web-new-1", "web", "new", true, now.Add(-time.Hour), "secret-b"),
	)
	pods[0].Workload, pods[1].Workload = "Deployment/web", "Deployment/web"
	resources := []Resource{staticSecret("api", "a", "secret-a"), staticSecret("api", "b", "secret-b")}
	times := map[string]time.Time{"secret-a": now.Add(-30 * time.Minute), "secret-b": now.Add(-2 * time.Hour)}
	g := Build(resources, Inputs{Namespace: "api", Pods: pods, PodsRead: true, IngressesRead: true, SecretTimes: times, Now: now})
	text := problems(g.Nodes["Deployment/api/web"])
	if !strings.Contains(text, "may have old values of secret-a") || strings.Contains(text, "secret-b") {
		t.Fatalf("problems = %s", text)
	}
}

func TestUnusedNeedsIngresses(t *testing.T) {
	resources := []Resource{staticSecret("api", "tls", "web-tls")}
	g := Build(resources, Inputs{Namespace: "api", PodsRead: true, Now: time.Now()})
	if p := problems(g.Nodes["Secret/api/web-tls"]); p != "" {
		t.Fatalf("unused without readable Ingresses: %s", p)
	}
	g = Build(resources, Inputs{Namespace: "api", PodsRead: true, IngressesRead: true, Now: time.Now()})
	if p := problems(g.Nodes["Secret/api/web-tls"]); !strings.Contains(p, "unused") {
		t.Fatalf("problems = %q", p)
	}
}

func TestPushSecretAndTemplateInputsAreEdges(t *testing.T) {
	es := func(it map[string]any) map[string]any { return it }
	f := &Fake{Lists: map[string][]map[string]any{
		"ClusterSecretStore.external-secrets.io": {{"metadata": map[string]any{"name": "infisical"},
			"spec": map[string]any{"provider": map[string]any{"infisical": map[string]any{"secretsScope": map[string]any{"projectSlug": "api", "environmentSlug": "prod"}}}}}},
		"PushSecret.external-secrets.io": {{"metadata": map[string]any{"namespace": "api", "name": "push-jwt"},
			"spec": map[string]any{"secretStoreRefs": []any{map[string]any{"kind": "ClusterSecretStore", "name": "infisical"}},
				"selector": map[string]any{"secret": map[string]any{"name": "jwt-keypair"}}}}},
		"ExternalSecret.external-secrets.io": {es(map[string]any{"metadata": map[string]any{"namespace": "api", "name": "config"},
			"spec": map[string]any{"secretStoreRef": map[string]any{"kind": "ClusterSecretStore", "name": "infisical"},
				"data": []any{map[string]any{"secretKey": "url", "remoteRef": map[string]any{"key": "DATABASE_URL"}}},
				"target": map[string]any{"name": "config", "template": map[string]any{"templateFrom": []any{
					map[string]any{"secret": map[string]any{"name": "backend-env"}},
					map[string]any{"configMap": map[string]any{"name": "app-settings"}},
				}}}}})},
		"InfisicalStaticSecret": {{"metadata": map[string]any{"namespace": "api", "name": "backend"},
			"spec": map[string]any{"sources": []any{map[string]any{"projectSlug": "payments", "environmentSlug": "prod", "secretPath": "/backend"}},
				"targets": []any{map[string]any{"name": "backend-env"}}}}},
	}}
	res, err := Fetch(t.Context(), f, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	g := Build(res.Resources, Inputs{Namespace: "api", Now: time.Now()})
	for _, r := range res.Resources {
		if r.Name == "config" && len(r.Sources) < 2 {
			t.Errorf("ExternalSecret config lacks the template Secret's Infisical source: %+v", r.Sources)
		}
	}
	for _, e := range [][2]string{
		{"Secret/api/jwt-keypair", "PushSecret.external-secrets.io/api/push-jwt"},
		{"Secret/api/backend-env", "ExternalSecret.external-secrets.io/api/config"},
		{"ConfigMap/api/app-settings", "ExternalSecret.external-secrets.io/api/config"},
	} {
		if !contains(g.children[e[0]], e[1]) {
			t.Errorf("no edge %s -> %s (children %v)", e[0], e[1], g.children[e[0]])
		}
	}
}

// Every path through repeated split-and-join stages counts once: without memoizing, this layout takes 2^40 steps.
func TestLayoutOfManySharedPaths(t *testing.T) {
	g := &Graph{Nodes: map[string]*Node{}, children: map[string][]string{}, parents: map[string][]string{}}
	prev := "ConfigMap/api/start"
	g.Nodes[prev] = &Node{Key: prev, Kind: "ConfigMap", Namespace: "api", Name: "start", Class: ClassData}
	for i := 0; i < 40; i++ {
		join := "Secret/api/join" + string(rune('a'+i%26)) + strings.Repeat("x", i/26)
		g.Nodes[join] = &Node{Key: join, Kind: "Secret", Namespace: "api", Name: join[len("Secret/api/"):], Class: ClassData}
		for _, side := range []string{"l", "r"} {
			key := join + side
			g.Nodes[key] = &Node{Key: key, Kind: "Secret", Namespace: "api", Name: key[len("Secret/api/"):], Class: ClassData}
			g.edge(prev, key)
			g.edge(key, join)
		}
		prev = join
	}
	done := make(chan struct{})
	go func() {
		g.Flow("api")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("layout didn't finish")
	}
}

// An ExternalSecret created by a ClusterExternalSecret hangs off it, and keeps its template inputs.
func TestClusterExternalSecretKeepsTemplateInputs(t *testing.T) {
	store := map[string]any{"kind": "ClusterSecretStore", "name": "infisical"}
	f := &Fake{Lists: map[string][]map[string]any{
		"ClusterSecretStore.external-secrets.io": {{"metadata": map[string]any{"name": "infisical"},
			"spec": map[string]any{"provider": map[string]any{"infisical": map[string]any{"secretsScope": map[string]any{"projectSlug": "api", "environmentSlug": "prod"}}}}}},
		"ClusterExternalSecret.external-secrets.io": {{"metadata": map[string]any{"name": "shared"},
			"spec": map[string]any{"externalSecretSpec": map[string]any{"secretStoreRef": store}}}},
		"ExternalSecret.external-secrets.io": {{"metadata": map[string]any{"namespace": "api", "name": "shared",
			"ownerReferences": []any{map[string]any{"kind": "ClusterExternalSecret", "name": "shared"}}},
			"spec": map[string]any{"secretStoreRef": store,
				"data": []any{map[string]any{"secretKey": "url", "remoteRef": map[string]any{"key": "DATABASE_URL"}}},
				"target": map[string]any{"name": "shared", "template": map[string]any{"templateFrom": []any{
					map[string]any{"configMap": map[string]any{"name": "app-settings"}}}}}}}},
	}}
	res, err := Fetch(t.Context(), f, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	g := Build(res.Resources, Inputs{Namespace: "api", Now: time.Now()})
	es := "ExternalSecret.external-secrets.io/api/shared"
	for _, parent := range []string{"ClusterExternalSecret.external-secrets.io//shared", "ConfigMap/api/app-settings"} {
		if !contains(g.children[parent], es) {
			t.Errorf("no edge %s -> %s (parents %v)", parent, es, g.parents[es])
		}
	}
}
