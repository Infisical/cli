package xray

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// infisicalACME matches the ACME directory URLs served by Infisical PKI:
// /api/v1/cert-manager/acme/profiles/<id>/directory and
// /api/v1/cert-manager/acme/applications/<app>/profiles/<id>/directory
// (older servers used /api/v1/pki/acme/...).
var infisicalACME = regexp.MustCompile(`/api/v\d+/(cert-manager|pki)/acme/(applications/([^/]+)/)?profiles/([^/]+)/directory/?$`)

// esoAuthMethods maps the ESO Infisical provider's auth keys to the names
// Infisical uses.
var esoAuthMethods = []struct{ key, name string }{
	{"universalAuthCredentials", "universal-auth"},
	{"kubernetesAuthCredentials", "kubernetes-auth"},
	{"awsAuthCredentials", "aws-iam"},
	{"azureAuthCredentials", "azure-auth"},
	{"gcpIdTokenAuthCredentials", "gcp-id-token"},
	{"gcpIamAuthCredentials", "gcp-iam"},
	{"jwtAuthCredentials", "jwt-auth"},
	{"ldapAuthCredentials", "ldap-auth"},
	{"ociAuthCredentials", "oci-auth"},
	{"tokenAuthCredentials", "token-auth"},
}

func labelsOf(o obj) map[string]string {
	raw, _ := o["labels"].(map[string]any)
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		out[k], _ = v.(string)
	}
	return out
}

// storeRef turns an ESO secretStoreRef into a Ref. A namespaced
// SecretStore lives in ns; ns is "" for cluster-wide resources, where any
// namespace's store of that name matches.
func storeRef(ref obj, ns string) (Ref, bool) {
	name := s(ref, "name")
	sel := map[string]string{}
	for k, v := range m(ref, "labelSelector", "matchLabels") {
		sel[k], _ = v.(string)
	}
	if name == "" && len(sel) == 0 {
		return Ref{}, false
	}
	kind := s(ref, "kind")
	switch kind {
	case "", "SecretStore":
		return Ref{Kind: "SecretStore." + GroupESO, Namespace: ns, Name: name, Selector: sel}, true
	case "ClusterSecretStore":
		return Ref{Kind: "ClusterSecretStore." + GroupESO, Name: name, Selector: sel}, true
	}
	return Ref{}, false // generators and other kinds are not stores
}

func esoRefresh(spec obj, refreshOf func(string) time.Duration) time.Duration {
	switch s(spec, "refreshPolicy") {
	case "CreatedOnce", "OnChange":
		return 0
	}
	v, ok := spec["refreshInterval"].(string)
	if !ok {
		return time.Hour // ESO's default
	}
	return refreshOf(v)
}

// parseExternal fills the External Secrets / cert-manager specific fields.
func parseExternal(k Kind, it obj, r *Resource, spec, status obj, refreshOf func(string) time.Duration) {
	r.Labels = labelsOf(m(it, "metadata"))
	switch k.ID() {
	case "SecretStore." + GroupESO, "ClusterSecretStore." + GroupESO:
		inf := m(spec, "provider", "infisical")
		if len(inf) == 0 {
			r.Foreign = true
			// A kubernetes-provider store can read Secrets that Infisical
			// resources wrote (e.g. to template them); see link.
			if k8s := m(spec, "provider", "kubernetes"); len(k8s) > 0 {
				r.kubeRemoteNS = or(s(k8s, "remoteNamespace"), "default")
			}
			return
		}
		sc := m(inf, "secretsScope")
		r.Sources = []Source{{ProjectSlug: s(sc, "projectSlug"), Env: s(sc, "environmentSlug"), Path: or(s(sc, "secretsPath"), "/"), Recursive: b(sc, "recursive")}}
		r.Address = or(s(inf, "hostAPI"), "https://app.infisical.com/api")
		auth := m(inf, "auth")
		for _, a := range esoAuthMethods {
			if len(m(auth, a.key)) > 0 {
				r.Auth = a.name
				break
			}
		}
		if org := s(sc, "organizationSlug"); org != "" {
			r.Detail = "org " + org
		}
	case "ExternalSecret." + GroupESO:
		esSpec(spec, r.Namespace, r)
		target := "Secret " + r.Namespace + "/" + or(s(m(spec, "target"), "name"), r.Name)
		r.Targets = []string{target}
		if t, ok := esoTemplate(m(spec, "target", "template"), r.Namespace, r); ok {
			t.Target = target
			r.Templates = []Template{t}
		}
		r.Refresh = esoRefresh(spec, refreshOf)
		r.LastSync = ts(s(status, "refreshTime"))
	case "ClusterExternalSecret." + GroupESO:
		es := m(spec, "externalSecretSpec")
		esSpec(es, "", r)
		name := or(s(spec, "externalSecretName"), r.Name)
		if t, ok := esoTemplate(m(es, "target", "template"), "", r); ok {
			t.Target = "Secret " + or(s(m(es, "target"), "name"), name) + " in each namespace"
			r.Templates = []Template{t}
		}
		var nss []string
		for _, n := range arrAny(status, "provisionedNamespaces") {
			nss = append(nss, n)
		}
		r.Targets = []string{fmt.Sprintf("ExternalSecret %s in %d namespace(s)", name, len(nss))}
		if len(nss) > 0 {
			r.Targets = append(r.Targets, "  "+strings.Join(nss, ", "))
		}
		r.Refresh = esoRefresh(es, refreshOf)
		if fails := arr(status, "failedNamespaces"); len(fails) > 0 {
			var parts []string
			for _, f := range fails {
				parts = append(parts, s(f, "namespace")+": "+s(f, "reason"))
			}
			// The Ready condition is True even with failed namespaces.
			r.Conds = append(r.Conds, Condition{Type: "NamespacesFailed", Status: "False", Message: strings.Join(parts, "; ")})
		}
	case "PushSecret." + GroupESO:
		for _, ref := range arr(spec, "secretStoreRefs") {
			if rf, ok := storeRef(ref, r.Namespace); ok {
				r.Uses = append(r.Uses, rf)
			}
		}
		for _, d := range arr(spec, "dataTo") {
			if rf, ok := storeRef(m(d, "storeRef"), r.Namespace); ok {
				r.Uses = append(r.Uses, rf)
			}
		}
		sel := m(spec, "selector")
		switch {
		case s(m(sel, "secret"), "name") != "":
			r.Targets = []string{"from Secret " + r.Namespace + "/" + s(m(sel, "secret"), "name")}
		case len(m(sel, "generatorRef")) > 0:
			g := m(sel, "generatorRef")
			r.Targets = []string{"from generator " + s(g, "kind") + " " + s(g, "name")}
		case len(m(sel, "secret", "selector")) > 0:
			r.Targets = []string{"from Secrets matching a label selector"}
		}
		for _, d := range arr(spec, "data") {
			if k := s(m(d, "match", "remoteRef"), "remoteKey"); k != "" {
				r.Keys = append(r.Keys, k)
			}
		}
		r.Refresh = esoRefresh(spec, refreshOf)
		r.LastSync = ts(s(status, "refreshTime"))
		for _, perStore := range m(status, "syncedPushSecrets") {
			if keys, ok := perStore.(map[string]any); ok {
				r.Managed += len(keys)
			}
		}
	case "Issuer." + GroupPKIIssuer, "ClusterIssuer." + GroupPKIIssuer:
		r.Address = s(spec, "url")
		r.Detail = fmt.Sprintf("application %s, profile %s", or(s(spec, "application"), "?"), or(s(spec, "profile"), "?"))
		r.Auth = s(m(spec, "authentication"), "method")
	case "Issuer." + GroupCertManager, "ClusterIssuer." + GroupCertManager:
		server := s(m(spec, "acme"), "server")
		mt := infisicalACME.FindStringSubmatch(server)
		if mt == nil {
			r.Foreign = true
			return
		}
		r.Address = server
		if u, err := url.Parse(server); err == nil {
			r.Address = u.Scheme + "://" + u.Host
		}
		r.Detail = "ACME profile " + mt[4]
		if mt[3] != "" {
			r.Detail = "ACME application " + mt[3] + ", profile " + mt[4]
		}
		if len(m(spec, "acme", "externalAccountBinding")) > 0 {
			r.Auth = "ACME EAB " + s(m(spec, "acme", "externalAccountBinding"), "keyID")
		}
	case "Certificate." + GroupCertManager:
		r.Owners = nil // CertificateRequests, not parents
		ref := m(spec, "issuerRef")
		group := or(s(ref, "group"), GroupCertManager)
		kind := or(s(ref, "kind"), "Issuer")
		ns := r.Namespace
		if kind == "ClusterIssuer" {
			ns = ""
		}
		if s(ref, "name") != "" && (group == GroupCertManager || group == GroupPKIIssuer) {
			r.Uses = []Ref{{Kind: kind + "." + group, Namespace: ns, Name: s(ref, "name")}}
		}
		if sec := s(spec, "secretName"); sec != "" {
			r.Targets = []string{"Secret " + r.Namespace + "/" + sec}
		}
		c := &Cert{CommonName: s(spec, "commonName"), NotBefore: ts(s(status, "notBefore")), NotAfter: ts(s(status, "notAfter")), Renewal: ts(s(status, "renewalTime"))}
		c.DNSNames = arrAny(spec, "dnsNames")
		r.Cert = c
		r.LastSync = c.NotBefore
	}
}

// esSpec reads an ExternalSecret spec's store references and remote keys.
// Keys are shown as "secretKey ← remote key": the names a template uses.
func esSpec(spec obj, ns string, r *Resource) {
	main, hasMain := storeRef(m(spec, "secretStoreRef"), ns)
	if hasMain {
		r.Uses = append(r.Uses, main)
	}
	storeOf := func(d obj) (Ref, bool) {
		if rf, ok := storeRef(m(d, "sourceRef", "storeRef"), ns); ok {
			return rf, true
		}
		return main, hasMain
	}
	for _, d := range arr(spec, "data") {
		st, ok := storeOf(d)
		if ok {
			r.Uses = append(r.Uses, st)
		}
		if k := s(m(d, "remoteRef"), "key"); k != "" {
			r.Keys = append(r.Keys, or(s(d, "secretKey"), "?")+" ← "+k)
			if ok {
				r.reads = append(r.reads, read{st, k})
			}
		}
	}
	for _, d := range arr(spec, "dataFrom") {
		st, ok := storeOf(d)
		if ok {
			r.Uses = append(r.Uses, st)
		}
		switch {
		case s(m(d, "extract"), "key") != "":
			k := s(m(d, "extract"), "key")
			r.Keys = append(r.Keys, "all keys of "+k)
			if ok {
				r.reads = append(r.reads, read{st, k})
			}
		case len(m(d, "find")) > 0:
			f := m(d, "find")
			r.Keys = append(r.Keys, "find "+strings.TrimSpace(s(f, "path")+" "+s(m(f, "name"), "regexp")))
		}
	}
	// A data entry without its own sourceRef uses the spec's store, so
	// only the first reference is implied; dedupe the rest.
	r.Uses = dedupeRefs(r.Uses)
}

func dedupeRefs(in []Ref) []Ref {
	seen := map[string]bool{}
	var out []Ref
	for _, r := range in {
		if k := r.String(); !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out
}

func arrAny(o obj, key string) []string {
	list, _ := o[key].([]any)
	var out []string
	for _, x := range list {
		if v, ok := x.(string); ok {
			out = append(out, v)
		}
	}
	return out
}

// certHealth judges a Certificate on its validity window, on top of its
// Ready condition.
func certHealth(r *Resource, now time.Time) {
	c := r.Cert
	// cert-manager prefixes every failure with the same sentence.
	r.Message = strings.TrimPrefix(r.Message, "The certificate request has failed to complete and will be retried: ")
	switch {
	case !c.NotAfter.IsZero() && c.NotAfter.Before(now):
		r.Health, r.Status, r.Message = Failing, "expired", "expired "+now.Sub(c.NotAfter).Round(time.Hour).String()+" ago"
		if m := r.condMessage(false); m != "" {
			r.Message += "; " + m
		}
	case r.Health == Healthy && !c.Renewal.IsZero() && now.Sub(c.Renewal) > time.Hour:
		r.Health, r.Status = Pending, "renewal overdue"
		r.Message = fmt.Sprintf("renewal was due %s ago; expires %s", now.Sub(c.Renewal).Round(time.Minute), c.NotAfter.Format("2006-01-02 15:04"))
	case r.Health == Healthy:
		r.Status = "valid"
		if !c.NotAfter.IsZero() {
			r.Message = "valid until " + c.NotAfter.Format("2006-01-02 15:04")
			if !c.Renewal.IsZero() {
				r.Message += ", renews " + c.Renewal.Format("2006-01-02 15:04")
			}
		}
	}
	if r.Health == Pending && r.Status == "pending" {
		for _, cd := range r.Conds {
			if cd.Type == "Issuing" && cd.Status == "True" {
				r.Status, r.Message = "issuing", cd.Message
			}
		}
	}
}

// condMessage returns the message of the first failed (or any) condition.
func (r Resource) condMessage(any bool) string {
	for _, c := range r.Conds {
		if (any || ConditionFailed(r.Kind, c)) && c.Message != "" {
			return c.Message
		}
	}
	return ""
}

// tplVar finds the variables a Go template reads: {{ .password }},
// {{ .DB_URL.Value }}, {{ .tls_crt | b64dec }}.
var tplVar = regexp.MustCompile(`(?:^|[\s(|{])\.([A-Za-z_][A-Za-z0-9_]*)`)

func templateVars(bodies ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, body := range bodies {
		for _, blk := range regexp.MustCompile(`\{\{-?(.*?)-?\}\}`).FindAllStringSubmatch(body, -1) {
			for _, mt := range tplVar.FindAllStringSubmatch(blk[1], -1) {
				if v := mt[1]; !seen[v] {
					seen[v] = true
					out = append(out, v)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func templateBodies(t Template) []string {
	out := []string{t.Raw}
	for _, v := range t.Data {
		out = append(out, v)
	}
	return out
}

// operatorTemplate reads an Infisical operator target template. data is a
// map of per-key templates or a single string rendered as YAML.
func operatorTemplate(target string, tp obj, secretType string) Template {
	t := Template{Target: target, Engine: or(s(tp, "engineVersion"), "v1"), Type: secretType}
	switch d := tp["data"].(type) {
	case string:
		t.Raw = d
	case map[string]any:
		t.Data = map[string]string{}
		for k, v := range d {
			t.Data[k], _ = v.(string)
		}
	}
	t.Vars = templateVars(templateBodies(t)...)
	return t
}

// esoTemplate reads an ExternalSecret target.template.
func esoTemplate(tp obj, ns string, r *Resource) (Template, bool) {
	if len(tp) == 0 {
		return Template{}, false
	}
	t := Template{Engine: or(s(tp, "engineVersion"), "v2"), Type: s(tp, "type"), MergePolicy: or(s(tp, "mergePolicy"), "Replace")}
	if d := m(tp, "data"); len(d) > 0 {
		t.Data = map[string]string{}
		for k, v := range d {
			t.Data[k], _ = v.(string)
		}
	}
	for _, f := range arr(tp, "templateFrom") {
		var items []string
		describe := func(kind string, ref obj) {
			for _, it := range arr(ref, "items") {
				items = append(items, s(it, "key"))
			}
			where := s(ref, "name")
			if ns != "" {
				where = ns + "/" + where
			}
			src := kind + " " + where
			if len(items) > 0 {
				src += " (" + strings.Join(items, ", ") + ")"
			}
			if tgt := s(f, "target"); tgt != "" && tgt != "Data" {
				src += " → " + tgt
			}
			t.From = append(t.From, src)
		}
		switch {
		case len(m(f, "configMap")) > 0:
			describe("ConfigMap", m(f, "configMap"))
			if ns != "" {
				r.tplConfigMaps = append(r.tplConfigMaps, ns+"/"+s(m(f, "configMap"), "name"))
			}
		case len(m(f, "secret")) > 0:
			describe("Secret", m(f, "secret"))
			if ns != "" {
				r.tplSecrets = append(r.tplSecrets, ns+"/"+s(m(f, "secret"), "name"))
			}
		case s(f, "literal") != "":
			t.From = append(t.From, "literal → "+or(s(f, "target"), "Data"))
			t.Raw = strings.TrimSpace(t.Raw + "\n" + s(f, "literal"))
		}
	}
	t.Vars = templateVars(templateBodies(t)...)
	return t, true
}

// setOperatorParents links pushes (the operator's and External Secrets Operator's) to the Secret they read,
// and operator resources to their InfisicalAuth (and auths to their connection).
func setOperatorParents(r *Resource) {
	for _, t := range r.Targets {
		if from, ok := strings.CutPrefix(t, "from Secret "); ok && !contains(r.Parents, "Secret/"+from) {
			r.Parents = append(r.Parents, "Secret/"+from)
		}
	}
	if r.Kind.APIGroup() != Group || r.AuthRef == "" {
		return
	}
	parent := "InfisicalAuth/" + r.AuthRef
	if r.Kind.Role == "auth" {
		parent = "InfisicalConnection/" + r.AuthRef
	}
	r.Parents = append(r.Parents, parent)
}

// link keeps the stores and issuers that point at Infisical, and the
// External Secrets / cert-manager resources that use them, copying the
// Infisical side (project scope, host, issuer details) onto the users and
// recording graph parents. A second pass keeps ExternalSecrets that read a
// Secret some kept resource writes, through a kubernetes-provider store or
// templateFrom (e.g. an InfisicalStaticSecret's Secret templated by ESO).
// Operator resources pass through unchanged.
func link(all []Resource) []Resource {
	roots := map[string][]int{}      // Kind ID -> Infisical stores/issuers
	kubeStores := map[string][]int{} // Kind ID -> kubernetes-provider stores
	for i, r := range all {
		switch {
		case r.Kind.APIGroup() != Group && r.Kind.Infra() && !r.Foreign:
			roots[r.Kind.ID()] = append(roots[r.Kind.ID()], i)
		case r.kubeRemoteNS != "":
			kubeStores[r.Kind.ID()] = append(kubeStores[r.Kind.ID()], i)
		}
	}
	match := func(index map[string][]int, ref Ref) []int {
		var out []int
		for _, i := range index[ref.Kind] {
			root := all[i]
			if ref.Namespace != "" && root.Namespace != ref.Namespace {
				continue
			}
			if ref.Name != "" {
				if root.Name == ref.Name {
					out = append(out, i)
				}
				continue
			}
			ok := len(ref.Selector) > 0
			for k, v := range ref.Selector {
				ok = ok && root.Labels[k] == v
			}
			if ok {
				out = append(out, i)
			}
		}
		return out
	}
	keep := make([]bool, len(all))
	addSources := func(r *Resource, from Resource) {
		for _, src := range from.Sources {
			dup := false
			for _, have := range r.Sources {
				dup = dup || have == src
			}
			if !dup {
				r.Sources = append(r.Sources, src)
			}
		}
		if r.Address == "" {
			r.Address = from.Address
		}
		if r.Detail == "" {
			r.Detail = from.Detail
		}
	}
	for i := range all {
		r := &all[i]
		switch {
		case r.Kind.APIGroup() == Group:
			keep[i] = true
			continue
		case r.Foreign:
			continue
		case r.Kind.Infra():
			keep[i] = true
			continue
		}
		var used []int
		seen := map[int]bool{}
		for _, ref := range r.Uses {
			for _, j := range match(roots, ref) {
				if !seen[j] {
					seen[j] = true
					used = append(used, j)
				}
			}
		}
		if len(used) == 0 {
			continue // reads from another provider or issuer (maybe pass 2)
		}
		keep[i] = true
		for _, j := range used {
			root := all[j]
			r.Via = append(r.Via, root.Kind.Short+" "+root.Ref())
			r.Parents = append(r.Parents, root.Key())
			addSources(r, root)
			if r.Auth == "" {
				r.Auth = root.Auth
			}
		}
		sort.Strings(r.Via)
	}

	// Pass 2: ExternalSecrets reading Secrets written by kept resources.
	produced := map[string][]int{} // ns/name -> writers
	addProduced := func(i int) {
		for _, t := range all[i].Targets {
			if name, ok := strings.CutPrefix(t, "Secret "); ok && !strings.Contains(name, " ") {
				produced[name] = append(produced[name], i)
			}
		}
	}
	for i := range all {
		if keep[i] {
			addProduced(i)
		}
	}
	for changed := true; changed; {
		changed = false
		for i := range all {
			r := &all[i]
			if keep[i] || r.Kind.ID() != "ExternalSecret."+GroupESO {
				continue
			}
			var secrets []string
			for _, rd := range r.reads {
				for _, j := range match(kubeStores, rd.store) {
					name := all[j].kubeRemoteNS + "/" + rd.key
					if len(produced[name]) > 0 {
						secrets = append(secrets, name)
					}
				}
			}
			for _, name := range r.tplSecrets {
				if len(produced[name]) > 0 {
					secrets = append(secrets, name)
				}
			}
			if len(secrets) == 0 {
				continue
			}
			keep[i], changed = true, true
			sort.Strings(secrets)
			for _, name := range secrets {
				if contains(r.Parents, "Secret/"+name) {
					continue
				}
				r.Via = append(r.Via, "Secret "+name)
				r.Parents = append(r.Parents, "Secret/"+name)
				for _, w := range produced[name] {
					addSources(r, all[w])
				}
			}
			for _, ref := range r.Uses {
				for _, j := range match(kubeStores, ref) {
					r.Auth = or(r.Auth, "via "+all[j].Kind.Short+" "+all[j].Ref()+" (kubernetes provider)")
				}
			}
			addProduced(i)
		}
	}

	// Template inputs of every kept ExternalSecret, including ones kept for their Infisical store, which the
	// pass above skips.
	for i := range all {
		r := &all[i]
		if !keep[i] || r.Kind.ID() != "ExternalSecret."+GroupESO {
			continue
		}
		for _, name := range r.tplSecrets {
			if len(produced[name]) > 0 && !contains(r.Parents, "Secret/"+name) {
				r.Via = append(r.Via, "Secret "+name)
				r.Parents = append(r.Parents, "Secret/"+name)
				for _, w := range produced[name] {
					addSources(r, all[w])
				}
			}
		}
		for _, name := range r.tplConfigMaps {
			if !contains(r.Parents, "ConfigMap/"+name) {
				r.Parents = append(r.Parents, "ConfigMap/"+name)
			}
		}
	}

	// ExternalSecrets created by a kept ClusterExternalSecret hang off it.
	ces := map[string]bool{}
	for i, r := range all {
		if keep[i] && r.Kind.ID() == "ClusterExternalSecret."+GroupESO {
			ces[r.Name] = true
		}
	}
	out := make([]Resource, 0, len(all))
	for i, r := range all {
		if !keep[i] {
			continue
		}
		for _, o := range r.Owners {
			if name, ok := strings.CutPrefix(o, "ClusterExternalSecret/"); ok && ces[name] {
				// The ClusterExternalSecret replaces the store as parent; template inputs stay.
				parents := []string{"ClusterExternalSecret." + GroupESO + "//" + name}
				for _, p := range r.Parents {
					if strings.HasPrefix(p, "Secret/") || strings.HasPrefix(p, "ConfigMap/") {
						parents = append(parents, p)
					}
				}
				r.Parents = parents
			}
		}
		out = append(out, r)
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
