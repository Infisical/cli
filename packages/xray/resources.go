// Package xray maps how Infisical secrets and certificates flow through a Kubernetes namespace: the Infisical
// operator's resources, External Secrets Operator stores and secrets backed by its Infisical provider, and
// cert-manager issuers and certificates backed by Infisical PKI, the Secrets they write, and the workloads that
// use those, with the problems it finds along the way. It only lists resources, and never reads a Secret's or a
// ConfigMap's contents: pods are decoded into the names of what they reference.
package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Group is the Infisical operator's API group.
const Group = "secrets.infisical.com"

// API groups of the other integrations.
const (
	GroupESO         = "external-secrets.io"
	GroupCertManager = "cert-manager.io"
	GroupPKIIssuer   = "infisical-issuer.infisical.com"
)

// Families of resources, for filtering.
const (
	FamilyOperator    = "operator"
	FamilyESO         = "eso"
	FamilyCertManager = "cert-manager"
)

// Families lists the families in display order.
var Families = []string{FamilyOperator, FamilyESO, FamilyCertManager}

// Kind describes one custom resource type.
type Kind struct {
	Kind       string // e.g. InfisicalStaticSecret
	Plural     string // e.g. infisicalstaticsecrets
	Version    string // v1beta1 or v1alpha1; "" = the server's preferred version
	Group      string // API group; "" = secrets.infisical.com
	Family     string // operator, eso or cert-manager; "" = operator
	Role       string // sync, push, lease, auth, connection, store, issuer, cert
	Deprecated string // replacement kind for deprecated CRDs
	Short      string // label in tables
	Cluster    bool   // cluster-scoped
}

// APIGroup returns the kind's API group.
func (k Kind) APIGroup() string { return or(k.Group, Group) }

// FamilyName returns the kind's family.
func (k Kind) FamilyName() string { return or(k.Family, FamilyOperator) }

// ID is unique across groups ("Issuer" exists in two): the kind for
// operator CRDs, kind.group otherwise.
func (k Kind) ID() string {
	if k.APIGroup() == Group {
		return k.Kind
	}
	return k.Kind + "." + k.APIGroup()
}

// Infra reports whether the kind configures access (auth, connections,
// stores, issuers) rather than syncing secrets or certificates.
func (k Kind) Infra() bool {
	switch k.Role {
	case "auth", "connection", "store", "issuer":
		return true
	}
	return false
}

// Kinds lists every supported resource type, operator CRDs (newest first)
// then External Secrets Operator and cert-manager.
var Kinds = []Kind{
	{Kind: "InfisicalStaticSecret", Plural: "infisicalstaticsecrets", Version: "v1beta1", Role: "sync", Short: "StaticSecret"},
	{Kind: "InfisicalStaticSecretPush", Plural: "infisicalstaticsecretpushes", Version: "v1beta1", Role: "push", Short: "StaticSecretPush"},
	{Kind: "InfisicalDynamicSecretLease", Plural: "infisicaldynamicsecretleases", Version: "v1beta1", Role: "lease", Short: "DynamicSecretLease"},
	{Kind: "InfisicalAuth", Plural: "infisicalauths", Version: "v1beta1", Role: "auth", Short: "Auth"},
	{Kind: "InfisicalConnection", Plural: "infisicalconnections", Version: "v1beta1", Role: "connection", Short: "Connection"},
	{Kind: "InfisicalSecret", Plural: "infisicalsecrets", Version: "v1alpha1", Role: "sync", Deprecated: "InfisicalStaticSecret", Short: "Secret v1alpha1"},
	{Kind: "InfisicalPushSecret", Plural: "infisicalpushsecrets", Version: "v1alpha1", Role: "push", Deprecated: "InfisicalStaticSecretPush", Short: "PushSecret v1alpha1"},
	{Kind: "InfisicalDynamicSecret", Plural: "infisicaldynamicsecrets", Version: "v1alpha1", Role: "lease", Deprecated: "InfisicalDynamicSecretLease", Short: "DynamicSecret v1alpha1"},

	{Kind: "ExternalSecret", Plural: "externalsecrets", Group: GroupESO, Family: FamilyESO, Role: "sync", Short: "ExternalSecret"},
	{Kind: "ClusterExternalSecret", Plural: "clusterexternalsecrets", Group: GroupESO, Family: FamilyESO, Role: "sync", Short: "ClusterExternalSecret", Cluster: true},
	{Kind: "PushSecret", Plural: "pushsecrets", Group: GroupESO, Family: FamilyESO, Role: "push", Short: "PushSecret"},
	{Kind: "SecretStore", Plural: "secretstores", Group: GroupESO, Family: FamilyESO, Role: "store", Short: "SecretStore"},
	{Kind: "ClusterSecretStore", Plural: "clustersecretstores", Group: GroupESO, Family: FamilyESO, Role: "store", Short: "ClusterSecretStore", Cluster: true},

	{Kind: "Certificate", Plural: "certificates", Version: "v1", Group: GroupCertManager, Family: FamilyCertManager, Role: "cert", Short: "Certificate"},
	{Kind: "Issuer", Plural: "issuers", Group: GroupPKIIssuer, Family: FamilyCertManager, Role: "issuer", Short: "PKI Issuer"},
	{Kind: "ClusterIssuer", Plural: "clusterissuers", Group: GroupPKIIssuer, Family: FamilyCertManager, Role: "issuer", Short: "PKI ClusterIssuer", Cluster: true},
	{Kind: "Issuer", Plural: "issuers", Version: "v1", Group: GroupCertManager, Family: FamilyCertManager, Role: "issuer", Short: "ACME Issuer"},
	{Kind: "ClusterIssuer", Plural: "clusterissuers", Version: "v1", Group: GroupCertManager, Family: FamilyCertManager, Role: "issuer", Short: "ACME ClusterIssuer", Cluster: true},
}

// KindByName finds a Kind.
func KindByName(name string) (Kind, bool) {
	for _, k := range Kinds {
		if strings.EqualFold(k.ID(), name) || strings.EqualFold(k.Plural+"."+k.APIGroup(), name) {
			return k, true
		}
	}
	for _, k := range Kinds {
		if strings.EqualFold(k.Kind, name) || strings.EqualFold(k.Plural, name) {
			return k, true
		}
	}
	return Kind{}, false
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return s
}

// Source is where a resource reads from or writes to in Infisical.
type Source struct {
	ProjectID   string
	ProjectSlug string
	Env         string
	Path        string
	Recursive   bool
	Name        string // dynamic secret name
}

func (s Source) String() string {
	p := s.ProjectSlug
	if p == "" {
		p = s.ProjectID
	}
	out := fmt.Sprintf("%s %s:%s", p, s.Env, pathOr(s.Path))
	if s.Recursive {
		out = strings.TrimSuffix(out, "/") + "/**"
	}
	if s.Name != "" {
		out += " " + s.Name
	}
	return out
}

func pathOr(p string) string {
	if p == "" {
		return "/"
	}
	return p
}

// Condition is a metav1.Condition.
type Condition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason"`
	Message            string    `json:"message"`
	LastTransitionTime time.Time `json:"lastTransitionTime"`
}

// Health of a resource.
type Health int

// Health values.
const (
	Healthy Health = iota
	Pending        // no status yet / stale
	Failing
)

func (h Health) String() string { return [...]string{"synced", "pending", "failing"}[h] }

// Resource is one operator object, normalized across versions.
type Resource struct {
	Kind       Kind
	Namespace  string
	Name       string
	Created    time.Time
	Generation int64
	Observed   int64

	Sources []Source
	Targets []string // "Secret ns/name", "ConfigMap ns/name", or Infisical targets for pushes
	AuthRef string   // ns/name of an InfisicalAuth (v1beta1)
	Auth    string   // auth method
	Address string   // connections; host for legacy resources
	Refresh time.Duration
	Instant bool

	Health   Health
	Status   string // short: synced / failing / pending / stale / ready / not ready
	Message  string
	LastSync time.Time // last successful reconcile (v1beta1 only; zero if unknown)
	Since    time.Time // when the current health state began
	Affected string    // deployments restarted on change
	Lease    *Lease
	Conds    []Condition
	Managed  int // pushed secrets (push status.managedSecrets)

	// External Secrets / cert-manager.
	Labels  map[string]string
	Uses    []Ref    // stores or issuers this resource reads through
	Via     []string // the Infisical stores/issuers it uses ("ClusterSecretStore infisical")
	Detail  string   // Infisical side when there is no project source (issuers, certificates)
	Keys    []string // remote keys an ExternalSecret reads
	Cert    *Cert
	Foreign bool // a store/issuer for another provider (dropped by Fetch)

	// Templates render the target from the fetched keys (ESO
	// target.template, operator targets[].template).
	Templates []Template
	// Parents are graph keys of what this resource reads from: stores,
	// issuers, the ClusterExternalSecret that owns it, or Secrets written by
	// other Infisical resources (Secret/ns/name).
	Parents []string
	Owners  []string // ownerReferences as Kind/name

	kubeRemoteNS  string   // kubernetes-provider SecretStore: the namespace it reads
	reads         []read   // ESO: (store, remote key) pairs
	tplSecrets    []string // ESO templateFrom Secrets, ns/name
	tplConfigMaps []string // ESO templateFrom ConfigMaps, ns/name
}

// read is one ExternalSecret data source: a remote key through a store.
type read struct {
	store Ref
	key   string
}

// Template is a secret template: per-key templates, or one template whose
// output is parsed as YAML (operator Raw).
type Template struct {
	Target      string // the Secret/ConfigMap it renders (operator, several targets)
	Engine      string
	Type        string // Secret type (ESO)
	MergePolicy string // ESO: Replace or Merge
	IncludeAll  bool   // operator v1alpha1: also copy every fetched key
	Data        map[string]string
	Raw         string
	From        []string // ESO templateFrom sources
	Vars        []string // variables the templates use
}

// Ref points at a store or issuer, by name or label selector.
type Ref struct {
	Kind      string // Kind.ID()
	Namespace string // "" for cluster-scoped kinds
	Name      string
	Selector  map[string]string // matchLabels when Name is empty
}

func (r Ref) String() string {
	k, _ := KindByName(r.Kind)
	name := r.Name
	if name == "" {
		var parts []string
		for k, v := range r.Selector {
			parts = append(parts, k+"="+v)
		}
		sort.Strings(parts)
		name = "{" + strings.Join(parts, ",") + "}"
	}
	if r.Namespace != "" {
		name = r.Namespace + "/" + name
	}
	return or(k.Short, r.Kind) + " " + name
}

// Cert is a cert-manager Certificate's status.
type Cert struct {
	CommonName string
	DNSNames   []string
	NotBefore  time.Time
	NotAfter   time.Time
	Renewal    time.Time
}

// Lease is a dynamic secret lease's status.
type Lease struct {
	ID      string
	Expires time.Time
	Renewed time.Time
}

// Key is unique per resource.
func (r Resource) Key() string { return r.Kind.ID() + "/" + r.Namespace + "/" + r.Name }

// Ref is namespace/name, or the name of a cluster-scoped resource.
func (r Resource) Ref() string {
	if r.Namespace == "" {
		return r.Name
	}
	return r.Namespace + "/" + r.Name
}

// raw JSON helpers ---------------------------------------------------------

type obj = map[string]any

func m(o obj, path ...string) obj {
	for _, p := range path {
		next, _ := o[p].(map[string]any)
		if next == nil {
			return obj{}
		}
		o = next
	}
	return o
}

func s(o obj, key string) string {
	switch v := o[key].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

func b(o obj, key string) bool { v, _ := o[key].(bool); return v }

func arr(o obj, key string) []obj {
	list, _ := o[key].([]any)
	out := make([]obj, 0, len(list))
	for _, x := range list {
		if mo, ok := x.(map[string]any); ok {
			out = append(out, mo)
		}
	}
	return out
}

func ts(v string) time.Time {
	t, _ := time.Parse(time.RFC3339, v)
	return t
}

func i64(o obj, key string) int64 {
	f, _ := o[key].(float64)
	return int64(f)
}

func nsName(o obj, defNS string) string {
	name := s(o, "name")
	if name == "" {
		return ""
	}
	ns := s(o, "namespace")
	if ns == "" {
		ns = defNS
	}
	return ns + "/" + name
}

// Parse turns a `kubectl get -o json` list into resources.
func Parse(k Kind, data []byte, now time.Time) ([]Resource, error) {
	var list struct {
		Items []obj `json:"items"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", k.Plural, err)
	}
	out := make([]Resource, 0, len(list.Items))
	for _, it := range list.Items {
		out = append(out, parseOne(k, it, now))
	}
	return out, nil
}

func parseOne(k Kind, it obj, now time.Time) Resource {
	md, spec, status := m(it, "metadata"), m(it, "spec"), m(it, "status")
	var owners []string
	for _, o := range arr(md, "ownerReferences") {
		owners = append(owners, s(o, "kind")+"/"+s(o, "name"))
	}
	r := Resource{Owners: owners, Kind: k, Namespace: s(md, "namespace"), Name: s(md, "name"), Created: ts(s(md, "creationTimestamp")),
		Generation: i64(md, "generation"), Observed: i64(status, "observedGeneration")}
	for _, c := range arr(status, "conditions") {
		r.Conds = append(r.Conds, Condition{Type: s(c, "type"), Status: s(c, "status"), Reason: s(c, "reason"), Message: s(c, "message"), LastTransitionTime: ts(s(c, "lastTransitionTime"))})
	}
	cond := func(t string) (Condition, bool) {
		if k.APIGroup() == Group {
			t = Group + "/" + t
		}
		for _, c := range r.Conds {
			if c.Type == t {
				return c, true
			}
		}
		return Condition{}, false
	}
	refreshOf := func(v string) time.Duration {
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0
		}
		return d
	}

	if k.Version == "v1beta1" {
		r.AuthRef = nsName(m(spec, "infisicalAuthRef"), r.Namespace)
		if c, ok := cond("LastReconcileAuthMethod"); ok {
			r.Auth = c.Message
		}
		if c, ok := cond("LastReconcileAffectedDeployments"); ok {
			r.Affected = c.Message
		}
	}

	switch {
	case k.APIGroup() != Group:
		parseExternal(k, it, &r, spec, status, refreshOf)
	case k.Kind == "InfisicalStaticSecret":
		for _, src := range arr(spec, "sources") {
			r.Sources = append(r.Sources, Source{ProjectID: s(src, "projectId"), ProjectSlug: s(src, "projectSlug"), Env: s(src, "environmentSlug"), Path: s(src, "secretPath"), Recursive: b(src, "recursive")})
		}
		for _, t := range arr(spec, "targets") {
			target := fmt.Sprintf("%s %s", or(s(t, "kind"), "Secret"), nsName(t, r.Namespace))
			r.Targets = append(r.Targets, target)
			if tp := m(t, "template"); len(tp) > 0 {
				r.Templates = append(r.Templates, operatorTemplate(target, tp, s(t, "secretType")))
			}
		}
		so := m(spec, "syncOptions")
		r.Refresh, r.Instant = refreshOf(s(so, "refreshInterval")), b(so, "instantUpdates")
	case k.Kind == "InfisicalStaticSecretPush":
		for _, src := range arr(m(spec, "sources"), "secrets") {
			r.Targets = append(r.Targets, "from Secret "+nsName(src, r.Namespace))
		}
		for _, t := range arr(spec, "targets") {
			r.Sources = append(r.Sources, Source{ProjectID: s(t, "projectId"), ProjectSlug: s(t, "projectSlug"), Env: s(t, "environmentSlug"), Path: s(t, "secretPath")})
		}
		r.Refresh = refreshOf(s(m(spec, "syncOptions"), "refreshInterval"))
		if ms, ok := status["managedSecrets"].(map[string]any); ok {
			r.Managed = len(ms)
		}
	case k.Kind == "InfisicalDynamicSecretLease":
		ds := m(spec, "dynamicSecret")
		r.Sources = []Source{{ProjectID: s(ds, "projectId"), ProjectSlug: s(ds, "projectSlug"), Env: s(ds, "environmentSlug"), Path: s(ds, "secretPath"), Name: s(ds, "name")}}
		for _, t := range arr(spec, "targets") {
			r.Targets = append(r.Targets, "Secret "+nsName(t, r.Namespace))
		}
		r.Lease = parseLease(m(status, "lease"))
	case k.Kind == "InfisicalAuth":
		r.Auth = s(spec, "method")
		r.AuthRef = nsName(m(spec, "infisicalConnectionRef"), r.Namespace)
	case k.Kind == "InfisicalConnection":
		r.Address = s(spec, "address")
	case k.Kind == "InfisicalSecret":
		auth := m(spec, "authentication")
		for _, method := range []string{"universalAuth", "kubernetesAuth", "awsIamAuth", "azureAuth", "gcpIdTokenAuth", "gcpIamAuth", "ldapAuth", "serviceToken", "serviceAccount"} {
			a := m(auth, method)
			sc := m(a, "secretsScope")
			if len(a) == 0 || (len(sc) == 0 && method != "serviceAccount") {
				continue
			}
			r.Auth = method
			r.Sources = append(r.Sources, Source{ProjectID: s(sc, "projectId"), ProjectSlug: s(sc, "projectSlug"), Env: s(sc, "envSlug"), Path: s(sc, "secretsPath"), Recursive: b(sc, "recursive")})
			break
		}
		if ref := m(spec, "managedSecretReference"); s(ref, "secretName") != "" {
			r.Targets = append(r.Targets, "Secret "+or(s(ref, "secretNamespace"), r.Namespace)+"/"+s(ref, "secretName"))
		}
		for _, ref := range arr(spec, "managedKubeSecretReferences") {
			target := "Secret " + or(s(ref, "secretNamespace"), r.Namespace) + "/" + s(ref, "secretName")
			r.Targets = append(r.Targets, target)
			if tp := m(ref, "template"); len(tp) > 0 {
				t := operatorTemplate(target, tp, s(ref, "secretType"))
				t.IncludeAll = b(tp, "includeAllSecrets")
				r.Templates = append(r.Templates, t)
			}
		}
		for _, ref := range arr(spec, "managedKubeConfigMapReferences") {
			r.Targets = append(r.Targets, "ConfigMap "+or(s(ref, "configMapNamespace"), r.Namespace)+"/"+s(ref, "configMapName"))
		}
		r.Address = s(spec, "hostAPI")
		if n, ok := spec["resyncInterval"].(float64); ok && n > 0 {
			r.Refresh = time.Duration(n) * time.Second
		}
		r.Instant = b(spec, "instantUpdates")
		// Newer v1alpha1 versions moved these into syncConfig.
		if sc := m(spec, "syncConfig"); len(sc) > 0 {
			if d := refreshOf(s(sc, "resyncInterval")); d > 0 {
				r.Refresh = d
			}
			r.Instant = r.Instant || b(sc, "instantUpdates")
		}
	case k.Kind == "InfisicalPushSecret":
		d := m(spec, "destination")
		r.Sources = []Source{{ProjectID: s(d, "projectId"), ProjectSlug: s(d, "projectSlug"), Env: s(d, "environmentSlug"), Path: s(d, "secretsPath")}}
		if src := m(spec, "push", "secret"); s(src, "secretName") != "" {
			r.Targets = append(r.Targets, "from Secret "+or(s(src, "secretNamespace"), r.Namespace)+"/"+s(src, "secretName"))
		}
		r.Auth = legacyAuth(m(spec, "authentication"))
		r.Address = s(spec, "hostAPI")
		r.Refresh = refreshOf(s(spec, "resyncInterval"))
		if ms, ok := status["managedSecrets"].(map[string]any); ok {
			r.Managed = len(ms)
		}
	case k.Kind == "InfisicalDynamicSecret":
		ds := m(spec, "dynamicSecret")
		r.Sources = []Source{{ProjectID: s(ds, "projectId"), ProjectSlug: s(ds, "projectSlug"), Env: s(ds, "environmentSlug"), Path: s(ds, "secretsPath"), Name: s(ds, "secretName")}}
		if ref := m(spec, "managedSecretReference"); s(ref, "secretName") != "" {
			r.Targets = append(r.Targets, "Secret "+or(s(ref, "secretNamespace"), r.Namespace)+"/"+s(ref, "secretName"))
		}
		r.Auth = legacyAuth(m(spec, "authentication"))
		r.Address = s(spec, "hostAPI")
		r.Lease = parseLease(m(status, "lease"))
	}

	// Status: v1beta1 uses LastReconcileStatus / IsReady; v1alpha1 uses
	// per-kind conditions. Any False condition counts as a failure.
	r.Health, r.Status = Pending, "pending"
	primary := map[string]string{
		"InfisicalStaticSecret": "LastReconcileStatus", "InfisicalStaticSecretPush": "LastReconcileStatus", "InfisicalDynamicSecretLease": "LastReconcileStatus",
		"InfisicalAuth": "IsReady", "InfisicalConnection": "IsReady",
		"InfisicalSecret": "ReadyToSyncSecrets", "InfisicalPushSecret": "Reconcile", "InfisicalDynamicSecret": "Reconcile",
	}[k.Kind]
	if k.APIGroup() != Group {
		primary = "Ready" // ESO, cert-manager and the PKI issuer
	}
	if c, ok := cond(primary); ok && (c.Status == "True" || c.Status == "False") {
		r.Message, r.Since = c.Message, c.LastTransitionTime
		if ConditionFailed(k, c) {
			r.Health, r.Status = Failing, "failing"
		} else {
			r.Health, r.Status = Healthy, "synced"
		}
	}
	// The operator writes the time into the message; lastTransitionTime
	// only moves when the status flips, so it would be the first success.
	if c, ok := cond("LastSuccessfulReconcileAt"); ok {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(c.Message)); err == nil {
			r.LastSync = t
		} else {
			r.LastSync = c.LastTransitionTime
		}
	}
	for _, c := range r.Conds {
		if r.Health != Failing && ConditionFailed(k, c) {
			r.Health, r.Status, r.Message, r.Since = Failing, "failing", c.Message, c.LastTransitionTime
		}
	}
	if r.Health == Pending && r.Message == "" && len(r.Conds) == 0 {
		r.Message = "no status yet: the " + controllerName(k) + " has not reconciled this resource (is it running and watching this namespace?)"
	}
	if b(status, "error") && r.Health != Failing {
		r.Health, r.Status = Failing, "failing"
	}
	if k.Infra() {
		switch r.Health {
		case Healthy:
			r.Status = "ready"
		case Failing:
			r.Status = "not ready"
		}
	}
	// Stale: the operator stopped reconciling (e.g. it is down).
	if r.Health == Healthy && r.Refresh > 0 && !r.LastSync.IsZero() && !r.Instant && !k.Infra() {
		if now.Sub(r.LastSync) > 3*r.Refresh+5*time.Minute && (k.Version == "v1beta1" || k.FamilyName() == FamilyESO) {
			r.Health, r.Status = Pending, "stale"
			r.Message = fmt.Sprintf("no successful sync for %s (refresh every %s); is the %s running?", now.Sub(r.LastSync).Round(time.Minute), r.Refresh, controllerName(k))
		}
	}
	if r.Generation > 0 && r.Observed > 0 && r.Observed < r.Generation && r.Health == Healthy {
		r.Health, r.Status = Pending, "pending"
		r.Message = "spec changed; waiting for the operator"
	}
	if r.Lease != nil && !r.Lease.Expires.IsZero() && r.Lease.Expires.Before(now) {
		r.Health, r.Status, r.Message = Failing, "failing", "lease expired "+now.Sub(r.Lease.Expires).Round(time.Minute).String()+" ago"
	}
	if r.Cert != nil {
		certHealth(&r, now)
	}
	return r
}

func controllerName(k Kind) string {
	switch k.FamilyName() {
	case FamilyESO:
		return "External Secrets Operator"
	case FamilyCertManager:
		if k.APIGroup() == GroupPKIIssuer {
			return "Infisical PKI issuer"
		}
		return "cert-manager"
	}
	return "operator"
}

// ConditionFailed reports whether a condition signals a failure. Most conditions
// are "good when True", but the legacy push controller's are inverted:
// FailedTo* are True on failure, and InfisicalPushSecret's Reconcile is True
// (reason "Error") when it failed.
func ConditionFailed(k Kind, c Condition) bool {
	short := strings.TrimPrefix(c.Type, Group+"/")
	switch {
	case short == "AutoRedeployReady" || short == "LastReconcileAffectedDeployments" || short == "LastReconcileAuthMethod" || short == "AuthMethod" || short == "LastSuccessfulReconcileAt":
		return false // informational
	case strings.HasPrefix(short, "FailedTo"):
		return c.Status == "True"
	case k.Kind == "InfisicalPushSecret" && short == "Reconcile":
		return c.Status == "True"
	}
	return c.Status == "False"
}

func parseLease(l obj) *Lease {
	if s(l, "id") == "" {
		return nil
	}
	return &Lease{ID: s(l, "id"), Expires: ts(s(l, "expiresAt")), Renewed: ts(s(l, "lastRenewedAt"))}
}

func legacyAuth(auth obj) string {
	for _, method := range []string{"universalAuth", "kubernetesAuth", "awsIamAuth", "azureAuth", "gcpIdTokenAuth", "gcpIamAuth", "ldapAuth"} {
		if len(m(auth, method)) > 0 {
			return method
		}
	}
	return ""
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ErrNothingInstalled means the cluster has none of the CRDs xray reads.
var ErrNothingInstalled = errors.New("neither the Infisical operator's, External Secrets Operator's nor cert-manager's CRDs are installed in this cluster")

// Result is everything found in a cluster.
type Result struct {
	Context   string
	Resources []Resource
	Missing   []string // kinds whose CRD is not installed
	Errors    map[string]error
}

// fetchParallel bounds concurrent kubectl processes.
const fetchParallel = 6

// Fetch lists every kind concurrently, keeps the External Secrets and
// cert-manager resources that use Infisical, and links them to their
// stores/issuers. It fails only if no kind could be read at all and at
// least one returned a real error.
func Fetch(ctx context.Context, l Reader, now time.Time) (Result, error) {
	res := Result{Context: l.Context(), Errors: map[string]error{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, fetchParallel)
	for _, k := range Kinds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			data, err := l.List(ctx, k)
			var items []Resource
			if err == nil {
				items, err = Parse(k, data, now)
			}
			mu.Lock()
			defer mu.Unlock()
			switch {
			case errors.Is(err, ErrNotInstalled):
				res.Missing = append(res.Missing, k.ID())
			case err != nil:
				res.Errors[k.ID()] = err
			default:
				res.Resources = append(res.Resources, items...)
			}
		}()
	}
	wg.Wait()
	res.Resources = link(res.Resources)
	for i := range res.Resources {
		setOperatorParents(&res.Resources[i])
	}
	sort.Strings(res.Missing)
	sort.SliceStable(res.Resources, func(i, j int) bool {
		a, b := res.Resources[i], res.Resources[j]
		if a.Health != b.Health {
			return a.Health > b.Health
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	if len(res.Errors) > 0 && len(res.Missing)+len(res.Errors) == len(Kinds) {
		for _, k := range Kinds {
			if err, ok := res.Errors[k.ID()]; ok {
				return res, err
			}
		}
	}
	if len(res.Missing) == len(Kinds) {
		return res, ErrNothingInstalled
	}
	return res, nil
}
