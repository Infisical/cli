package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Workload is a Deployment, StatefulSet or DaemonSet: only its kind, name
// and annotations (to see if it restarts when a Secret changes).
type Workload struct {
	Kind        string
	Name        string
	Annotations map[string]string
}

// ParseWorkloads reads `kubectl get deployments|statefulsets|daemonsets -o json`.
// The pod template is not decoded.
func ParseWorkloads(kind string, data []byte) ([]Workload, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name        string            `json:"name"`
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", kind, err)
	}
	var out []Workload
	for _, it := range list.Items {
		out = append(out, Workload{Kind: kind, Name: it.Metadata.Name, Annotations: it.Metadata.Annotations})
	}
	return out, nil
}

// Reload annotations: the Infisical operator redeploys workloads with
// secrets.infisical.com/auto-reload (for Secrets it manages); Stakater
// Reloader handles any Secret.
const AutoReloadAnnotation = "secrets.infisical.com/auto-reload"

// reloads reports whether a workload restarts when the named Secret changes,
// and how. operatorManaged says the Infisical operator writes the Secret.
func (w Workload) reloads(secret string, operatorManaged bool) (bool, string) {
	a := w.Annotations
	if operatorManaged && a[AutoReloadAnnotation] == "true" {
		return true, AutoReloadAnnotation
	}
	if a["reloader.stakater.com/auto"] == "true" || a["secret.reloader.stakater.com/auto"] == "true" {
		return true, "Reloader (auto)"
	}
	if a["reloader.stakater.com/search"] == "true" || a["secret.reloader.stakater.com/search"] == "true" {
		return true, "Reloader (search)"
	}
	for _, key := range []string{"secret.reloader.stakater.com/reload", "reloader.stakater.com/reload"} {
		for _, n := range strings.Split(a[key], ",") {
			if strings.TrimSpace(n) == secret {
				return true, "Reloader (" + key + ")"
			}
		}
	}
	return false, ""
}

// Ingress is an Ingress's TLS Secrets.
type Ingress struct {
	Name    string
	Secrets []string
}

// ParseIngresses reads `kubectl get ingresses -o json`.
func ParseIngresses(data []byte) ([]Ingress, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				TLS []struct {
					SecretName string `json:"secretName"`
				} `json:"tls"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("ingresses: %w", err)
	}
	var out []Ingress
	for _, it := range list.Items {
		in := Ingress{Name: it.Metadata.Name}
		for _, t := range it.Spec.TLS {
			if t.SecretName != "" {
				in.Secrets = append(in.Secrets, t.SecretName)
			}
		}
		if len(in.Secrets) > 0 {
			out = append(out, in)
		}
	}
	return out, nil
}

// Event is a Kubernetes event.
type Event struct {
	Kind, Name string // involved object
	Type       string // Normal / Warning
	Reason     string
	Message    string
	Count      int
	Last       time.Time
}

// ParseEvents reads `kubectl get events -o json`, newest first.
func ParseEvents(data []byte) ([]Event, error) {
	var list struct {
		Items []struct {
			InvolvedObject struct {
				Kind string `json:"kind"`
				Name string `json:"name"`
			} `json:"involvedObject"`
			Type           string `json:"type"`
			Reason         string `json:"reason"`
			Message        string `json:"message"`
			Count          int    `json:"count"`
			LastTimestamp  string `json:"lastTimestamp"`
			FirstTimestamp string `json:"firstTimestamp"`
			EventTime      string `json:"eventTime"`
			Series         *struct {
				Count            int    `json:"count"`
				LastObservedTime string `json:"lastObservedTime"`
			} `json:"series"`
		} `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("events: %w", err)
	}
	var out []Event
	for _, it := range list.Items {
		e := Event{Kind: it.InvolvedObject.Kind, Name: it.InvolvedObject.Name, Type: it.Type, Reason: it.Reason, Message: it.Message, Count: it.Count}
		for _, v := range []string{it.LastTimestamp, it.EventTime, it.FirstTimestamp} {
			if t := ts(v); !t.IsZero() {
				e.Last = t
				break
			}
		}
		if it.Series != nil {
			if t := ts(it.Series.LastObservedTime); t.After(e.Last) {
				e.Last = t
			}
			e.Count = max(e.Count, it.Series.Count)
		}
		e.Count = max(e.Count, 1)
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	return out, nil
}

// missingRef finds "secret "x" not found" style messages in pod statuses and
// events (CreateContainerConfigError, FailedMount).
var missingRef = regexp.MustCompile(`(?i)\b(secret|configmap)s? "([^"]+)" not found|couldn't find key (\S+) in (Secret|ConfigMap) ([-a-z0-9.]+)/([-a-z0-9.]*[a-z0-9])`)

// Missing is a Secret or ConfigMap (or a key in one) a pod needs but cannot
// find.
type Missing struct {
	Kind string // Secret or ConfigMap
	Name string
	Key  string // a missing key, or "" when the object itself is missing
}

func parseMissing(msg string) []Missing {
	var out []Missing
	for _, mt := range missingRef.FindAllStringSubmatch(msg, -1) {
		switch {
		case mt[2] != "":
			kind := "Secret"
			if strings.EqualFold(mt[1], "configmap") {
				kind = "ConfigMap"
			}
			out = append(out, Missing{Kind: kind, Name: mt[2]})
		case mt[6] != "":
			out = append(out, Missing{Kind: mt[4], Name: mt[6], Key: mt[3]})
		}
	}
	return out
}

// Notes say what Inspect could not read; the chart is still drawn.
type Notes struct {
	Pods       error // no workloads, no missing-Secret or unused checks
	Workloads  error // no reload check
	Ingresses  error
	Events     error
	SecretMeta error // no stale-pod check (ErrSecretMetadataOff when not enabled)
}

// Inspect reads everything one namespace's chart needs: the custom
// resources, and in the namespace its pods, workloads, ingresses, events
// and (opt-in) Secret change times, then builds the graph.
func Inspect(ctx context.Context, r Reader, namespace string, now time.Time) (Result, *Graph, Notes, error) {
	var notes Notes
	res, err := Fetch(ctx, r, now)
	if err != nil {
		return res, nil, notes, err
	}
	in := Inputs{Namespace: namespace, Now: now}
	var mu sync.Mutex
	var wg sync.WaitGroup
	get := func(resource string, apply func([]byte) error, note *error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data, err := r.Get(ctx, resource, namespace)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				err = apply(data)
			}
			if err != nil && *note == nil {
				*note = err
			}
		}()
	}
	get("pods", func(b []byte) error {
		pods, err := ParsePods(b)
		in.Pods, in.PodsRead = pods, err == nil
		return err
	}, &notes.Pods)
	workloadsOK := 0
	for _, w := range []struct{ res, kind string }{{"deployments.apps", "Deployment"}, {"statefulsets.apps", "StatefulSet"}, {"daemonsets.apps", "DaemonSet"}} {
		get(w.res, func(b []byte) error {
			ws, err := ParseWorkloads(w.kind, b)
			if err == nil {
				in.Workloads = append(in.Workloads, ws...)
				workloadsOK++
			}
			return err
		}, &notes.Workloads)
	}
	get("ingresses.networking.k8s.io", func(b []byte) error {
		ing, err := ParseIngresses(b)
		in.Ingresses, in.IngressesRead = ing, err == nil
		return err
	}, &notes.Ingresses)
	get("events", func(b []byte) error {
		ev, err := ParseEvents(b)
		in.Events = ev
		return err
	}, &notes.Events)
	wg.Add(1)
	go func() {
		defer wg.Done()
		times, err := r.SecretTimes(ctx, namespace)
		mu.Lock()
		defer mu.Unlock()
		in.SecretTimes, notes.SecretMeta = times, err
	}()
	wg.Wait()
	in.WorkloadsRead = workloadsOK == 3
	return res, Build(res.Resources, in), notes, nil
}
