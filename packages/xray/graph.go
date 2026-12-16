package xray

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Pod is what infi9 keeps of a pod: which Secrets and ConfigMaps it mounts
// or reads into env, and its owner. Everything else in the pod spec,
// including literal env values, is discarded while decoding.
type Pod struct {
	Namespace  string
	Name       string
	Workload   string // Kind/name of the owning workload (Deployment, StatefulSet...), or Pod/name
	Ready      bool
	Reason     string // e.g. CrashLoopBackOff, CreateContainerConfigError
	Secrets    []string
	ConfigMaps []string
	EnvSecrets []string  // Secrets read into env (env/envFrom): fixed until the container restarts
	Started    time.Time // oldest running container start (or the pod's)
	Missing    []Missing // Secrets/ConfigMaps (or keys) the kubelet could not find
}

type podJSON struct {
	Metadata struct {
		Namespace       string            `json:"namespace"`
		Name            string            `json:"name"`
		Labels          map[string]string `json:"labels"`
		OwnerReferences []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		Containers          []containerJSON `json:"containers"`
		InitContainers      []containerJSON `json:"initContainers"`
		EphemeralContainers []containerJSON `json:"ephemeralContainers"`
		ImagePullSecrets    []struct {
			Name string `json:"name"`
		} `json:"imagePullSecrets"`
		Volumes []struct {
			Secret *struct {
				SecretName string `json:"secretName"`
			} `json:"secret"`
			ConfigMap *struct {
				Name string `json:"name"`
			} `json:"configMap"`
			Projected *struct {
				Sources []struct {
					Secret *struct {
						Name string `json:"name"`
					} `json:"secret"`
					ConfigMap *struct {
						Name string `json:"name"`
					} `json:"configMap"`
				} `json:"sources"`
			} `json:"projected"`
		} `json:"volumes"`
	} `json:"spec"`
	Status struct {
		Phase      string `json:"phase"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
		StartTime             string                `json:"startTime"`
		ContainerStatuses     []containerStatusJSON `json:"containerStatuses"`
		InitContainerStatuses []containerStatusJSON `json:"initContainerStatuses"`
	} `json:"status"`
}

type containerStatusJSON struct {
	State struct {
		Waiting *struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"waiting"`
		Running *struct {
			StartedAt string `json:"startedAt"`
		} `json:"running"`
	} `json:"state"`
}

// containerJSON deliberately has no field for env values.
type containerJSON struct {
	Env []struct {
		ValueFrom *struct {
			SecretKeyRef *struct {
				Name string `json:"name"`
			} `json:"secretKeyRef"`
			ConfigMapKeyRef *struct {
				Name string `json:"name"`
			} `json:"configMapKeyRef"`
		} `json:"valueFrom"`
	} `json:"env"`
	EnvFrom []struct {
		SecretRef *struct {
			Name string `json:"name"`
		} `json:"secretRef"`
		ConfigMapRef *struct {
			Name string `json:"name"`
		} `json:"configMapRef"`
	} `json:"envFrom"`
}

// ParsePods reads `kubectl get pods -o json`.
func ParsePods(data []byte) ([]Pod, error) {
	var list struct {
		Items []podJSON `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("pods: %w", err)
	}
	out := make([]Pod, 0, len(list.Items))
	for _, it := range list.Items {
		p := Pod{Namespace: it.Metadata.Namespace, Name: it.Metadata.Name, Workload: "Pod/" + it.Metadata.Name}
		if len(it.Metadata.OwnerReferences) > 0 {
			o := it.Metadata.OwnerReferences[0]
			p.Workload = o.Kind + "/" + o.Name
			// ReplicaSet <deployment>-<pod-template-hash> belongs to a Deployment.
			if hash := it.Metadata.Labels["pod-template-hash"]; o.Kind == "ReplicaSet" && hash != "" && strings.HasSuffix(o.Name, "-"+hash) {
				p.Workload = "Deployment/" + strings.TrimSuffix(o.Name, "-"+hash)
			}
		}
		secrets, cms, envSecrets := map[string]bool{}, map[string]bool{}, map[string]bool{}
		for _, cs := range [][]containerJSON{it.Spec.Containers, it.Spec.InitContainers, it.Spec.EphemeralContainers} {
			for _, c := range cs {
				for _, e := range c.Env {
					if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
						secrets[e.ValueFrom.SecretKeyRef.Name] = true
						envSecrets[e.ValueFrom.SecretKeyRef.Name] = true
					}
					if e.ValueFrom != nil && e.ValueFrom.ConfigMapKeyRef != nil {
						cms[e.ValueFrom.ConfigMapKeyRef.Name] = true
					}
				}
				for _, e := range c.EnvFrom {
					if e.SecretRef != nil {
						secrets[e.SecretRef.Name] = true
						envSecrets[e.SecretRef.Name] = true
					}
					if e.ConfigMapRef != nil {
						cms[e.ConfigMapRef.Name] = true
					}
				}
			}
		}
		for _, ps := range it.Spec.ImagePullSecrets {
			secrets[ps.Name] = true
		}
		for _, v := range it.Spec.Volumes {
			if v.Secret != nil {
				secrets[v.Secret.SecretName] = true
			}
			if v.ConfigMap != nil {
				cms[v.ConfigMap.Name] = true
			}
			if v.Projected != nil {
				for _, src := range v.Projected.Sources {
					if src.Secret != nil {
						secrets[src.Secret.Name] = true
					}
					if src.ConfigMap != nil {
						cms[src.ConfigMap.Name] = true
					}
				}
			}
		}
		p.Secrets, p.ConfigMaps, p.EnvSecrets = sortedKeys(secrets), sortedKeys(cms), sortedKeys(envSecrets)
		p.Started = ts(it.Status.StartTime)
		for _, c := range it.Status.Conditions {
			if c.Type == "Ready" {
				p.Ready = c.Status == "True"
			}
		}
		for _, cs := range it.Status.InitContainerStatuses {
			if w := cs.State.Waiting; w != nil {
				if w.Reason != "" && p.Reason == "" {
					p.Reason = w.Reason
				}
				p.Missing = append(p.Missing, parseMissing(w.Message)...)
			}
		}
		for _, cs := range it.Status.ContainerStatuses {
			if w := cs.State.Waiting; w != nil {
				if w.Reason != "" && p.Reason == "" {
					p.Reason = w.Reason
				}
				p.Missing = append(p.Missing, parseMissing(w.Message)...)
			}
			if r := cs.State.Running; r != nil {
				if t := ts(r.StartedAt); !t.IsZero() && (p.Started.IsZero() || t.Before(p.Started) || p.Started.Equal(ts(it.Status.StartTime))) {
					p.Started = t
				}
			}
		}
		if p.Reason == "" && !p.Ready {
			p.Reason = it.Status.Phase
		}
		out = append(out, p)
	}
	return out, nil
}

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// Node classes.
const (
	ClassResource = iota // an Infisical operator / ESO / cert-manager resource
	ClassData            // a Secret or ConfigMap
	ClassConsumer        // a workload or Ingress using one
)

// Problem severities.
const (
	SevInfo = iota
	SevWarn
	SevCrit
)

// Problem is something wrong found by looking at the namespace as a whole.
type Problem struct {
	Sev  int
	Text string
}

// Node is one box in the graph: an Infisical-related resource, a Secret or
// ConfigMap it writes or reads, or a workload using one.
type Node struct {
	Key       string // Kind/namespace/name (resources use Resource.Key)
	Kind      string // label: StaticSecret, Secret, Deployment...
	Namespace string
	Name      string
	Class     int
	Health    Health
	Status    string
	Detail    string
	Res       *Resource // nil for Secrets, ConfigMaps and workloads
	Pods      int       // workloads
	Ready     int
	PodNames  []string
	Started   time.Time         // workloads: oldest pod start
	Uses      map[string]string // workloads: data node key -> "env", "volume" or "tls"
	Workload  *Workload         // workloads, when Deployments etc. are readable
	Updated   time.Time         // Secrets, with kubernetes.secretMetadata
	Missing   bool              // a Secret/ConfigMap pods need that does not exist
	Problems  []Problem
	podEnv    []podEnv
}

// podEnv is when one pod started and the data nodes it reads into env.
type podEnv struct {
	Started time.Time
	Secrets []string
}

func (n *Node) addProblem(sev int, text string) {
	for _, p := range n.Problems {
		if p.Text == text {
			return
		}
	}
	n.Problems = append(n.Problems, Problem{sev, text})
	sort.SliceStable(n.Problems, func(i, j int) bool { return n.Problems[i].Sev > n.Problems[j].Sev })
}

// Worst is the highest problem severity, or -1.
func (n *Node) Worst() int {
	if len(n.Problems) == 0 {
		return -1
	}
	return n.Problems[0].Sev
}

// Ref is namespace/name or name.
func (n *Node) Ref() string {
	if n.Namespace == "" {
		return n.Name
	}
	return n.Namespace + "/" + n.Name
}

// Graph links Infisical resources to the Secrets they write, the resources
// that read those, and the workloads that use them.
type Graph struct {
	Nodes    map[string]*Node
	children map[string][]string
	parents  map[string][]string
}

func (g *Graph) edge(from, to string) {
	if from == to || contains(g.children[from], to) {
		return
	}
	g.children[from] = append(g.children[from], to)
	g.parents[to] = append(g.parents[to], from)
}

// objNode returns the node of a Secret/ConfigMap, creating it.
func (g *Graph) objNode(kind, ref string) string {
	ns, name, _ := strings.Cut(ref, "/")
	key := kind + "/" + ns + "/" + name
	if g.Nodes[key] == nil {
		g.Nodes[key] = &Node{Key: key, Kind: kind, Namespace: ns, Name: name, Health: Healthy, Class: ClassData}
	}
	return key
}

// Inputs are what Build reads besides the custom resources. Everything
// except Pods is optional; the *Read flags say whether a list was readable
// (an empty list then means "none").
type Inputs struct {
	Namespace     string // the namespace Workloads, Ingresses, Events and SecretTimes belong to
	Pods          []Pod
	PodsRead      bool
	Workloads     []Workload
	WorkloadsRead bool
	Ingresses     []Ingress
	Events        []Event
	IngressesRead bool
	SecretTimes   map[string]time.Time
	Now           time.Time
}

// Build builds the graph and looks for problems: missing Secrets, workloads
// that won't pick up Secret changes, pods running old Secret values, and
// Secrets nothing uses.
func Build(resources []Resource, in Inputs) *Graph {
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	pods := in.Pods
	g := &Graph{Nodes: map[string]*Node{}, children: map[string][]string{}, parents: map[string][]string{}}
	for i := range resources {
		r := &resources[i]
		g.Nodes[r.Key()] = &Node{Key: r.Key(), Kind: r.Kind.Short, Namespace: r.Namespace, Name: r.Name, Class: ClassResource, Health: r.Health, Status: r.Status, Detail: nodeDetail(r), Res: r}
	}
	for i := range resources {
		r := &resources[i]
		for _, p := range r.Parents {
			if kind, ref, ok := strings.Cut(p, "/"); ok && (kind == "Secret" || kind == "ConfigMap") {
				g.edge(g.objNode(kind, ref), r.Key())
				continue
			}
			if g.Nodes[p] != nil {
				g.edge(p, r.Key())
			}
		}
		for _, t := range r.Targets {
			kind, ref, ok := strings.Cut(t, " ")
			if !ok || strings.Contains(ref, " ") || (kind != "Secret" && kind != "ConfigMap") {
				continue // "from Secret ..." (pushes) are parents, not outputs
			}
			g.edge(r.Key(), g.objNode(kind, ref))
		}
	}
	// Pods that need a missing Secret/ConfigMap: add it when an Infisical
	// resource is supposed to write it or the pod otherwise uses the graph.
	podMissing := map[string][]Missing{}
	failing := map[string]bool{}
	for _, p := range pods {
		podMissing[p.Name] = append(podMissing[p.Name], p.Missing...)
		failing[p.Name] = !p.Ready
	}
	// Events outlive the failure they report, so they only count for a pod that's still not ready.
	for _, e := range in.Events {
		if e.Kind == "Pod" && failing[e.Name] && (e.Reason == "FailedMount" || e.Reason == "Failed") {
			podMissing[e.Name] = append(podMissing[e.Name], parseMissing(e.Message)...)
		}
	}
	for _, p := range pods {
		uses := map[string]string{}
		mark := func(kind, name, how string) {
			key := kind + "/" + p.Namespace + "/" + name
			if g.Nodes[key] != nil && uses[key] != "env" {
				uses[key] = how
			}
		}
		env := map[string]bool{}
		for _, s := range p.EnvSecrets {
			env[s] = true
		}
		for _, s := range p.Secrets {
			mark("Secret", s, map[bool]string{true: "env", false: "volume"}[env[s]])
		}
		for _, c := range p.ConfigMaps {
			mark("ConfigMap", c, "volume")
		}
		missing := podMissing[p.Name]
		if len(uses) == 0 && len(missing) == 0 {
			continue
		}
		related := len(uses) > 0
		for _, m := range missing {
			related = related || g.Nodes[m.Kind+"/"+p.Namespace+"/"+m.Name] != nil
		}
		if !related {
			continue // a pod with problems unrelated to Infisical
		}
		kind, name, _ := strings.Cut(p.Workload, "/")
		key := kind + "/" + p.Namespace + "/" + name
		w := g.Nodes[key]
		if w == nil {
			w = &Node{Key: key, Kind: kind, Namespace: p.Namespace, Name: name, Class: ClassConsumer, Uses: map[string]string{}}
			g.Nodes[key] = w
		}
		w.Pods++
		w.PodNames = append(w.PodNames, p.Name)
		envReads := podEnv{Started: p.Started}
		for k, how := range uses {
			if how == "env" {
				envReads.Secrets = append(envReads.Secrets, k)
			}
		}
		w.podEnv = append(w.podEnv, envReads)
		if !p.Started.IsZero() && (w.Started.IsZero() || p.Started.Before(w.Started)) {
			w.Started = p.Started
		}
		if p.Ready {
			w.Ready++
		} else if w.Detail == "" || p.Reason != "" {
			w.Detail = p.Reason
		}
		for k, how := range uses {
			if w.Uses[k] != "env" {
				w.Uses[k] = how
			}
			g.edge(k, key)
		}
		for _, m := range missing {
			dk := g.objNode(m.Kind, p.Namespace+"/"+m.Name)
			d := g.Nodes[dk]
			g.edge(dk, key)
			if m.Key != "" {
				msg := fmt.Sprintf("has no key %q that %s %s needs", m.Key, kind, name)
				d.addProblem(SevCrit, msg)
				w.addProblem(SevCrit, fmt.Sprintf("%s %s has no key %q", m.Kind, m.Name, m.Key))
				continue
			}
			d.Missing, d.Status = true, "missing"
			if len(g.parents[dk]) == 0 {
				d.addProblem(SevCrit, "does not exist, and no Infisical resource writes it")
			} else {
				d.addProblem(SevCrit, "does not exist yet: the resource writing it has not succeeded")
			}
			w.addProblem(SevCrit, fmt.Sprintf("can't start: %s %s not found", m.Kind, m.Name))
		}
	}
	for _, ing := range in.Ingresses {
		key := "Ingress/" + in.Namespace + "/" + ing.Name
		for _, sname := range ing.Secrets {
			dk := "Secret/" + in.Namespace + "/" + sname
			if g.Nodes[dk] == nil {
				continue
			}
			n := g.Nodes[key]
			if n == nil {
				n = &Node{Key: key, Kind: "Ingress", Namespace: in.Namespace, Name: ing.Name, Class: ClassConsumer, Health: Healthy, Status: "tls", Uses: map[string]string{}}
				g.Nodes[key] = n
			}
			n.Uses[dk] = "tls"
			g.edge(dk, key)
		}
	}
	for _, n := range g.Nodes {
		if n.Class == ClassConsumer && n.Pods > 0 {
			n.Status = fmt.Sprintf("%d/%d ready", n.Ready, n.Pods)
			switch {
			case n.Ready == n.Pods:
				n.Health = Healthy
			case n.Ready == 0:
				n.Health = Failing
			default:
				n.Health = Pending
			}
		}
	}
	// A Secret is as healthy as the worst resource writing it.
	for _, n := range g.Nodes {
		if n.Class != ClassData {
			continue
		}
		for _, p := range g.parents[n.Key] {
			if pn := g.Nodes[p]; pn.Class == ClassResource && pn.Health > n.Health {
				n.Health = pn.Health
			}
		}
	}
	g.checkResources()
	g.checkReload(in)
	g.checkStale(in)
	g.checkUnused(in)
	for _, n := range g.Nodes {
		switch n.Worst() {
		case SevCrit:
			n.Health = Failing
		case SevWarn:
			if n.Health == Healthy {
				n.Health = Pending
			}
		}
		n.sanitize()
	}
	return g
}

// sanitize drops control characters from everything a node prints: condition and event messages are free text
// written by controllers, and an escape sequence in one would reach the terminal.
func (n *Node) sanitize() {
	n.Kind, n.Namespace, n.Name = printable(n.Kind), printable(n.Namespace), printable(n.Name)
	n.Status, n.Detail = printable(n.Status), printable(n.Detail)
	for i := range n.Problems {
		n.Problems[i].Text = printable(n.Problems[i].Text)
	}
	if n.Res != nil {
		n.Res.Message = printable(n.Res.Message)
	}
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			return ' '
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			return -1
		}
		return r
	}, s)
}

// checkResources turns resources that report a failure (or are pending or
// stale) into problems, so they are listed and counted with the rest.
func (g *Graph) checkResources() {
	for _, n := range g.Nodes {
		if n.Class != ClassResource || n.Res == nil {
			continue
		}
		var sev int
		switch n.Res.Health {
		case Failing:
			sev = SevCrit
		case Pending:
			sev = SevWarn
		default:
			continue
		}
		text := n.Res.Status
		if msg := strings.TrimSpace(n.Res.Message); msg != "" {
			text += ": " + firstLine(msg)
		}
		n.addProblem(sev, text)
	}
}

// writers returns the Infisical resources writing a data node.
func (g *Graph) writers(dataKey string) []*Resource {
	var out []*Resource
	for _, p := range g.parents[dataKey] {
		if n := g.Nodes[p]; n.Class == ClassResource {
			out = append(out, n.Res)
		}
	}
	return out
}

// checkReload flags workloads that read a refreshing Secret into env without
// anything restarting them when it changes.
func (g *Graph) checkReload(in Inputs) {
	if !in.WorkloadsRead {
		return
	}
	ws := map[string]*Workload{}
	for i := range in.Workloads {
		w := &in.Workloads[i]
		ws[w.Kind+"/"+in.Namespace+"/"+w.Name] = w
	}
	for key, n := range g.Nodes {
		w := ws[key]
		if n.Class != ClassConsumer || w == nil {
			continue
		}
		n.Workload = w
		var stuck []string
		operatorOnly := true
		for dk, how := range n.Uses {
			if how != "env" {
				continue // mounted files follow the Secret (unless subPath)
			}
			name := g.Nodes[dk].Name
			for _, r := range g.writers(dk) {
				if r.Refresh <= 0 && !r.Instant && r.Kind.Role != "lease" {
					continue // written once: nothing to pick up
				}
				operator := r.Kind.APIGroup() == Group
				if ok, _ := w.reloads(name, operator); !ok {
					stuck = append(stuck, name)
					operatorOnly = operatorOnly && operator
				}
				break
			}
		}
		if len(stuck) == 0 {
			continue
		}
		sort.Strings(stuck)
		fix := "annotate it " + AutoReloadAnnotation + `: "true" or use Reloader`
		if !operatorOnly {
			fix = `use Reloader (reloader.stakater.com/auto: "true")`
		}
		n.addProblem(SevWarn, fmt.Sprintf("won't restart when %s changes (read into env): %s", strings.Join(stuck, ", "), fix))
	}
}

// checkStale flags workloads with pods that started before a Secret the same pod reads into env last changed
// (needs --secret-metadata). Each pod is compared with its own reads, so a rollout's new pods don't count as old.
func (g *Graph) checkStale(in Inputs) {
	if in.SecretTimes == nil {
		return
	}
	for _, n := range g.Nodes {
		if n.Class == ClassData && n.Namespace == in.Namespace {
			n.Updated = in.SecretTimes[n.Name]
		}
	}
	for _, n := range g.Nodes {
		if n.Class != ClassConsumer {
			continue
		}
		stale := map[string]bool{}
		var oldest time.Time
		for _, p := range n.podEnv {
			for _, dk := range p.Secrets {
				d := g.Nodes[dk]
				if p.Started.IsZero() || d.Updated.IsZero() || !d.Updated.After(p.Started.Add(time.Minute)) {
					continue
				}
				stale[dk] = true
				if oldest.IsZero() || p.Started.Before(oldest) {
					oldest = p.Started
				}
			}
		}
		if len(stale) == 0 {
			continue
		}
		var old []string
		for dk := range stale {
			d := g.Nodes[dk]
			old = append(old, fmt.Sprintf("%s (changed %s ago)", d.Name, roundAge(in.Now.Sub(d.Updated))))
		}
		sort.Strings(old)
		n.addProblem(SevWarn, fmt.Sprintf("pods started %s ago may have old values of %s: restart them", roundAge(in.Now.Sub(oldest)), strings.Join(old, ", ")))
	}
}

// checkUnused flags Secrets written by Infisical resources in the namespace
// that nothing in it uses (only when pods were readable).
func (g *Graph) checkUnused(in Inputs) {
	// A Secret is only unused if everything that could read it was listed.
	if !in.PodsRead || !in.IngressesRead || in.Namespace == "" {
		return
	}
	for key, n := range g.Nodes {
		if n.Class != ClassData || n.Missing || n.Namespace != in.Namespace || len(g.children[key]) > 0 || len(g.writers(key)) == 0 {
			continue
		}
		n.addProblem(SevInfo, "unused: no pod, Ingress or ExternalSecret in "+in.Namespace+" reads it")
	}
}

func roundAge(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dm", max(1, int(d.Minutes())))
	}
}

// ProblemRef is a problem on a node in a namespace's chart.
type ProblemRef struct {
	Node    *Node
	Problem Problem
}

// Problems lists the problems in a namespace's chart, worst first.
func (g *Graph) Problems(namespace string) []ProblemRef {
	in, _ := g.scope(namespace)
	var out []ProblemRef
	for k := range in {
		for _, p := range g.Nodes[k].Problems {
			out = append(out, ProblemRef{g.Nodes[k], p})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Problem.Sev != out[j].Problem.Sev {
			return out[i].Problem.Sev > out[j].Problem.Sev
		}
		return out[i].Node.Key < out[j].Node.Key
	})
	return out
}

func nodeDetail(r *Resource) string {
	var parts []string
	switch {
	case len(r.Sources) > 0 && !(r.Kind.FamilyName() == FamilyESO && r.Kind.Role != "store" && len(r.Parents) > 0 && strings.HasPrefix(r.Parents[0], "Secret/")):
		var src []string
		for _, s := range r.Sources {
			src = append(src, s.String())
		}
		parts = append(parts, "← "+strings.Join(src, "; "))
	case r.Kind.Role == "connection" || (r.Kind.Role == "store" && r.Address != ""):
		parts = append(parts, r.Address)
	case r.Detail != "":
		parts = append(parts, r.Detail)
	}
	if r.Kind.Role == "auth" && r.Auth != "" {
		parts = append(parts, r.Auth)
	}
	for _, t := range r.Templates {
		n := len(t.Data)
		desc := fmt.Sprintf("template %d key(s)", n)
		if t.Raw != "" && n == 0 {
			desc = "template (YAML)"
		}
		if len(t.Vars) > 0 {
			desc += " from " + strings.Join(t.Vars, ", ")
		}
		parts = append(parts, desc)
	}
	return strings.Join(parts, "  ")
}

// Namespaces lists the namespaces holding graph nodes, with counts.
type NamespaceSummary struct {
	Name      string   `json:"name"`
	Resources int      `json:"resources"`
	Failing   int      `json:"failing"`
	Pending   int      `json:"pending"`
	Kinds     []string `json:"uses"`
}

// Namespaces summarizes the namespaces of the resources (no pods needed).
func Namespaces(resources []Resource) []NamespaceSummary {
	by := map[string]*NamespaceSummary{}
	kinds := map[string]map[string]bool{}
	for _, r := range resources {
		ns := r.Namespace
		if ns == "" {
			continue // cluster-scoped: shown in every namespace that uses it
		}
		s := by[ns]
		if s == nil {
			s = &NamespaceSummary{Name: ns}
			by[ns] = s
			kinds[ns] = map[string]bool{}
		}
		s.Resources++
		switch r.Health {
		case Failing:
			s.Failing++
		case Pending:
			s.Pending++
		}
		kinds[ns][familyShort(r.Kind.FamilyName())] = true
	}
	var out []NamespaceSummary
	for _, s := range by {
		for _, f := range Families {
			if kinds[s.Name][familyShort(f)] {
				s.Kinds = append(s.Kinds, familyShort(f))
			}
		}
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func familyShort(f string) string {
	switch f {
	case FamilyESO:
		return "ESO"
	case FamilyCertManager:
		return "cert-manager"
	}
	return "operator"
}

// TreeNode is one line of a namespace tree.
type TreeNode struct {
	Node     *Node
	Children []*TreeNode
	Repeat   bool // already shown above; not expanded again
}

// Tree renders the flows touching a namespace as trees, top down:
// connection → auth → InfisicalStaticSecret → Secret → ExternalSecret
// (template) → Secret → Deployment. Everything in the namespace is
// included, plus what it comes from in other namespaces or at cluster scope.
func (g *Graph) Tree(namespace string) []*TreeNode {
	in := map[string]bool{}
	var up func(k string)
	up = func(k string) {
		if in[k] {
			return
		}
		in[k] = true
		for _, p := range g.parents[k] {
			up(p)
		}
	}
	for k, n := range g.Nodes {
		if n.Namespace == namespace {
			up(k)
		}
	}
	// Downstream, stay in the namespace (a connection's other auths are
	// not part of this namespace's story), plus the direct outputs of the
	// namespace's own resources wherever they are written.
	var roots []string
	for k := range in {
		root := true
		for _, p := range g.parents[k] {
			root = root && !in[p]
		}
		if root {
			roots = append(roots, k)
		}
	}
	g.sortKeys(roots)
	shown := map[string]bool{}
	var walk func(k string) *TreeNode
	walk = func(k string) *TreeNode {
		t := &TreeNode{Node: g.Nodes[k]}
		if shown[k] {
			t.Repeat = true
			return t
		}
		shown[k] = true
		kids := []string{}
		for _, c := range g.children[k] {
			if in[c] || g.Nodes[c].Namespace == namespace || g.Nodes[k].Namespace == namespace {
				kids = append(kids, c)
			}
		}
		g.sortKeys(kids)
		for _, c := range kids {
			t.Children = append(t.Children, walk(c))
		}
		return t
	}
	var out []*TreeNode
	for _, r := range roots {
		out = append(out, walk(r))
	}
	return out
}

// kindOrder puts upstream kinds first.
var kindOrder = map[string]int{"connection": 0, "auth": 1, "store": 2, "issuer": 2}

func (g *Graph) sortKeys(keys []string) {
	rank := func(k string) int {
		n := g.Nodes[k]
		switch {
		case n.Res != nil:
			if r, ok := kindOrder[n.Res.Kind.Role]; ok {
				return r
			}
			return 3
		case n.Class == ClassData:
			return 4
		}
		return 5 // workloads
	}
	sort.SliceStable(keys, func(i, j int) bool {
		a, b := g.Nodes[keys[i]], g.Nodes[keys[j]]
		if ra, rb := rank(keys[i]), rank(keys[j]); ra != rb {
			return ra < rb
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Ref() < b.Ref()
	})
}
