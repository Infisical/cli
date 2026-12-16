package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

// Reader reads what xray needs from a cluster. Every call is a read-only list, and none reads a Secret's or a
// ConfigMap's contents.
type Reader interface {
	// List returns the List object of a custom resource kind in every namespace.
	List(ctx context.Context, k Kind) ([]byte, error)
	// Get returns the List object of one of readableResources in a namespace.
	Get(ctx context.Context, resource, namespace string) ([]byte, error)
	// SecretTimes returns when each Secret in a namespace last changed, or ErrSecretMetadataOff.
	SecretTimes(ctx context.Context, namespace string) (map[string]time.Time, error)
	// Context is the kubeconfig context in use.
	Context() string
}

// ErrNotInstalled means the cluster doesn't serve the kind: its CRD isn't installed.
var ErrNotInstalled = errors.New("CRD not installed")

// ErrSecretMetadataOff means Secret change times weren't asked for.
var ErrSecretMetadataOff = errors.New("secret metadata is off")

// readableResources are the built-in resources Get may list, as API paths. Secrets and ConfigMaps are not
// among them.
var readableResources = map[string]string{
	"pods":                        "/api/v1",
	"events":                      "/api/v1",
	"deployments.apps":            "/apis/apps/v1",
	"statefulsets.apps":           "/apis/apps/v1",
	"daemonsets.apps":             "/apis/apps/v1",
	"ingresses.networking.k8s.io": "/apis/networking.k8s.io/v1",
}

const requestTimeout = 20 * time.Second

// ClusterOptions select the kubeconfig and context, the way kubectl's --kubeconfig and --context do.
type ClusterOptions struct {
	Kubeconfig  string
	KubeContext string
	// SecretMetadata allows listing the metadata of the namespace's Secrets, for the stale-pod check.
	SecretMetadata bool
}

// Cluster reads a cluster through the Kubernetes API with the kubeconfig's credentials, so every auth method
// kubectl supports (exec plugins for EKS, GKE and OIDC included) works.
type Cluster struct {
	rest           rest.Interface
	discovery      discovery.DiscoveryInterface
	context        string
	secretMetadata bool

	groupsOnce sync.Once
	groups     map[string][]string // API group -> served versions, preferred first
	groupsErr  error

	mu          sync.Mutex
	namespaced  string // the namespace lists fall back to when a cluster-wide list is forbidden
	scopedKinds []string
}

// NewCluster loads the kubeconfig. It doesn't contact the cluster.
func NewCluster(opts ClusterOptions) (*Cluster, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = opts.Kubeconfig
	loader := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: opts.KubeContext})
	raw, err := loader.RawConfig()
	if err != nil {
		return nil, err
	}
	cfg, err := loader.ClientConfig()
	if err != nil {
		return nil, err
	}
	cfg.Timeout = requestTimeout
	// The defaults (5 QPS, burst 10) would queue xray's few dozen concurrent lists behind each other.
	cfg.QPS, cfg.Burst = 50, 100
	dc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return nil, err
	}
	name := opts.KubeContext
	if name == "" {
		name = raw.CurrentContext
	}
	return &Cluster{rest: dc.RESTClient(), discovery: dc, context: name, secretMetadata: opts.SecretMetadata}, nil
}

func (c *Cluster) Context() string { return c.context }

// ScopeTo makes List fall back to listing in namespace when a cluster-wide list is forbidden.
func (c *Cluster) ScopeTo(namespace string) { c.namespaced = namespace }

// ScopedKinds are the kinds listed only in the ScopeTo namespace, because a cluster-wide list was forbidden.
func (c *Cluster) ScopedKinds() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := append([]string(nil), c.scopedKinds...)
	sort.Strings(out)
	return out
}

func (c *Cluster) loadGroups() (map[string][]string, error) {
	c.groupsOnce.Do(func() {
		list, err := c.discovery.ServerGroups()
		if err != nil {
			c.groupsErr = err
			return
		}
		c.groups = map[string][]string{}
		for _, g := range list.Groups {
			versions := []string{g.PreferredVersion.Version}
			for _, v := range g.Versions {
				if v.Version != g.PreferredVersion.Version {
					versions = append(versions, v.Version)
				}
			}
			c.groups[g.Name] = versions
		}
	})
	return c.groups, c.groupsErr
}

func (c *Cluster) List(ctx context.Context, k Kind) ([]byte, error) {
	groups, err := c.loadGroups()
	if err != nil {
		return nil, apiError(err, nil)
	}
	versions, ok := groups[k.APIGroup()]
	if !ok {
		return nil, ErrNotInstalled
	}
	if k.Version != "" {
		if !contains(versions, k.Version) {
			return nil, ErrNotInstalled
		}
		versions = []string{k.Version}
	}
	// A group's versions don't all serve every kind: External Secrets Operator serves ExternalSecret at its
	// preferred v1 but PushSecret only at v1alpha1. Like kubectl, take the first version that has the kind.
	for _, version := range versions {
		data, err := c.listVersion(ctx, k, "/apis/"+k.APIGroup()+"/"+version)
		if k8serrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, apiError(err, nil)
		}
		return data, nil
	}
	return nil, ErrNotInstalled
}

func (c *Cluster) listVersion(ctx context.Context, k Kind, base string) ([]byte, error) {
	data, err := c.get(ctx, base+"/"+k.Plural)
	if !k8serrors.IsForbidden(err) || k.Cluster || c.namespaced == "" {
		return data, err
	}
	data, err = c.get(ctx, base+"/namespaces/"+c.namespaced+"/"+k.Plural)
	if err == nil {
		c.mu.Lock()
		c.scopedKinds = append(c.scopedKinds, k.ID())
		c.mu.Unlock()
	}
	return data, err
}

func (c *Cluster) Get(ctx context.Context, resource, namespace string) ([]byte, error) {
	base, ok := readableResources[resource]
	if !ok {
		return nil, fmt.Errorf("xray doesn't read %s", resource)
	}
	plural, _, _ := strings.Cut(resource, ".")
	data, err := c.get(ctx, base+"/namespaces/"+namespace+"/"+plural)
	if err != nil {
		return nil, apiError(err, nil)
	}
	return data, nil
}

// SecretTimes asks the API server for the Secrets' metadata only (a PartialObjectMetadataList), so their data
// never leaves the cluster. It still needs permission to list Secrets, which is why it's opt-in.
func (c *Cluster) SecretTimes(ctx context.Context, namespace string) (map[string]time.Time, error) {
	if !c.secretMetadata {
		return nil, ErrSecretMetadataOff
	}
	data, err := c.rest.Get().AbsPath("/api/v1/namespaces/"+namespace+"/secrets").
		SetHeader("Accept", "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io").
		DoRaw(ctx)
	if err != nil {
		return nil, apiError(err, data)
	}
	return ParseSecretTimes(data)
}

func (c *Cluster) get(ctx context.Context, path string) ([]byte, error) {
	data, err := c.rest.Get().AbsPath(path).DoRaw(ctx)
	if err != nil {
		return nil, apiError(err, data)
	}
	return data, nil
}

// apiError keeps the first line of the API server's message. client-go's error often has none ("unknown"), so
// it's read from the Status the server sent, when there is one.
func apiError(err error, body []byte) error {
	var known *StatusError
	if errors.As(err, &known) {
		return err
	}
	var status k8serrors.APIStatus
	if !errors.As(err, &status) {
		return err
	}
	s := status.Status()
	message := s.Message
	var sent struct {
		Kind    string `json:"kind"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &sent) == nil && sent.Kind == "Status" && sent.Message != "" {
		message = sent.Message
	}
	if message == "" || message == "unknown" {
		message = fmt.Sprintf("the server answered %d %s", s.Code, s.Reason)
	}
	return &StatusError{Code: int(s.Code), Reason: string(s.Reason), Message: firstLine(message), cause: err}
}

// StatusError is an error the Kubernetes API server returned.
type StatusError struct {
	Code    int
	Reason  string
	Message string
	cause   error
}

func (e *StatusError) Error() string { return e.Message }
func (e *StatusError) Unwrap() error { return e.cause }

// ParseSecretTimes reads a PartialObjectMetadataList of Secrets: the latest of each one's creation and
// managedFields times.
func ParseSecretTimes(data []byte) (map[string]time.Time, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name              string `json:"name"`
				CreationTimestamp string `json:"creationTimestamp"`
				ManagedFields     []struct {
					Time     string                     `json:"time"`
					FieldsV1 map[string]json.RawMessage `json:"fieldsV1"`
				} `json:"managedFields"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("secrets: %w", err)
	}
	out := map[string]time.Time{}
	for _, it := range list.Items {
		latest := ts(it.Metadata.CreationTimestamp)
		for _, f := range it.Metadata.ManagedFields {
			if onlyMetadata(f.FieldsV1) {
				continue
			}
			if t := ts(f.Time); t.After(latest) {
				latest = t
			}
		}
		out[it.Metadata.Name] = latest
	}
	return out, nil
}

// onlyMetadata reports whether a managedFields entry owns nothing but metadata, such as a label or an annotation
// some controller set: its time isn't a change to the Secret's data.
func onlyMetadata(fields map[string]json.RawMessage) bool {
	if len(fields) == 0 {
		return false
	}
	for k := range fields {
		if k != "f:metadata" {
			return false
		}
	}
	return true
}
