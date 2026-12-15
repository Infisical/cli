package xray

import (
	"strings"
	"testing"
	"time"
)

func has(r Result, key string) bool {
	for _, x := range r.Resources {
		if x.Key() == key {
			return true
		}
	}
	return false
}

func TestESOOnlyInfisical(t *testing.T) {
	r := demo(t)
	for _, key := range []string{"ClusterSecretStore.external-secrets.io//vault", "ExternalSecret.external-secrets.io/web/legacy-vault-creds"} {
		if has(r, key) {
			t.Errorf("%s uses Vault, not Infisical", key)
		}
	}
	store := get(t, r, "ClusterSecretStore.external-secrets.io//infisical")
	if store.Status != "ready" || store.Auth != "universal-auth" || store.Address != "https://app.infisical.com/api" || store.Ref() != "infisical" {
		t.Fatalf("store = %+v", store)
	}
	if s := store.Sources[0]; s.ProjectSlug != "api-gateway" || s.Env != "prod" || s.Path != "/" || !s.Recursive {
		t.Fatalf("store scope = %+v", s)
	}
	bad := get(t, r, "SecretStore.external-secrets.io/data/infisical-data")
	if bad.Health != Failing || bad.Status != "not ready" || !strings.Contains(bad.Message, "401") || bad.Auth != "kubernetes-auth" {
		t.Fatalf("failing store = %+v", bad)
	}

	es := get(t, r, "ExternalSecret.external-secrets.io/api/gateway-tls-keys")
	if es.Health != Healthy || es.Status != "synced" || es.Refresh != 15*time.Minute || es.LastSync.IsZero() ||
		es.Targets[0] != "Secret api/gateway-keys" || len(es.Via) != 1 || es.Via[0] != "ClusterSecretStore infisical" {
		t.Fatalf("es = %+v", es)
	}
	if len(es.Sources) != 1 || es.Sources[0].ProjectSlug != "api-gateway" {
		t.Fatalf("es inherits the store scope: %+v", es.Sources)
	}
	if strings.Join(es.Keys, ",") != "jwt ← JWT_SIGNING_KEY,redis ← backend/REDIS_URL" {
		t.Fatalf("keys = %v", es.Keys)
	}
	failing := get(t, r, "ExternalSecret.external-secrets.io/data/airflow-connections")
	if failing.Health != Failing || !strings.Contains(failing.Message, "not ready") || failing.Keys[0] != "find /airflow ^AIRFLOW_CONN_" {
		t.Fatalf("failing es = %+v", failing)
	}

	ces := get(t, r, "ClusterExternalSecret.external-secrets.io//registry-pull-secret")
	if ces.Health != Healthy || !strings.Contains(ces.Targets[0], "registry-credentials in 3 namespace(s)") || ces.Keys[0] != "all keys of REGISTRY_DOCKERCONFIG" {
		t.Fatalf("ces = %+v", ces)
	}
	ps := get(t, r, "PushSecret.external-secrets.io/api/push-generated-jwt")
	if ps.Health != Healthy || ps.Managed != 1 || ps.Targets[0] != "from Secret api/jwt-keypair" || ps.Via[0] != "ClusterSecretStore infisical" {
		t.Fatalf("push (label selector) = %+v", ps)
	}
}

func TestESOStaleAndFailedNamespaces(t *testing.T) {
	now := time.Now()
	es := `{"items":[{"metadata":{"namespace":"a","name":"x"},"spec":{"secretStoreRef":{"name":"s"},"refreshInterval":"1m"},
	  "status":{"refreshTime":"` + now.Add(-2*time.Hour).Format(time.RFC3339) + `","conditions":[{"type":"Ready","status":"True"}]}},
	  {"metadata":{"namespace":"a","name":"once"},"spec":{"secretStoreRef":{"name":"s"},"refreshPolicy":"CreatedOnce"},
	  "status":{"refreshTime":"` + now.Add(-200*time.Hour).Format(time.RFC3339) + `","conditions":[{"type":"Ready","status":"True"}]}}]}`
	k, _ := KindByName("ExternalSecret.external-secrets.io")
	rs, err := Parse(k, []byte(es), now)
	if err != nil {
		t.Fatal(err)
	}
	if rs[0].Status != "stale" || !strings.Contains(rs[0].Message, "External Secrets Operator") {
		t.Fatalf("stale = %+v", rs[0])
	}
	if rs[1].Health != Healthy {
		t.Fatalf("CreatedOnce never goes stale: %+v", rs[1])
	}
	ces := `{"items":[{"metadata":{"name":"c"},"spec":{"externalSecretSpec":{"secretStoreRef":{"name":"s"}}},
	  "status":{"provisionedNamespaces":["a"],"failedNamespaces":[{"namespace":"b","reason":"namespace is terminating"}],"conditions":[{"type":"Ready","status":"True"}]}}]}`
	k, _ = KindByName("ClusterExternalSecret.external-secrets.io")
	rs, _ = Parse(k, []byte(ces), now)
	if rs[0].Health != Failing || !strings.Contains(rs[0].Message, "b: namespace is terminating") {
		t.Fatalf("failed namespaces = %+v", rs[0])
	}
}

func TestCertManagerOnlyInfisical(t *testing.T) {
	r := demo(t)
	for _, key := range []string{"ClusterIssuer.cert-manager.io//letsencrypt-prod", "Certificate.cert-manager.io/web/marketing-site"} {
		if has(r, key) {
			t.Errorf("%s is Let's Encrypt, not Infisical", key)
		}
	}
	pki := get(t, r, "ClusterIssuer.infisical-issuer.infisical.com//infisical-pki")
	if pki.Status != "ready" || pki.Detail != "application internal-services, profile tls-server-90d" || pki.Auth != "kubernetes" {
		t.Fatalf("pki issuer = %+v", pki)
	}
	acme := get(t, r, "Issuer.cert-manager.io/web/infisical-acme")
	if acme.Address != "https://app.infisical.com" || acme.Detail != "ACME application 9b1c-web, profile 4f2e-public" || acme.Auth != "ACME EAB kid-7d1e" {
		t.Fatalf("acme issuer = %+v", acme)
	}

	ok := get(t, r, "Certificate.cert-manager.io/api/gateway-internal-tls")
	if ok.Status != "valid" || ok.Health != Healthy || ok.Via[0] != "PKI ClusterIssuer infisical-pki" || ok.Detail != pki.Detail ||
		ok.Targets[0] != "Secret api/gateway-internal-tls" || len(ok.Cert.DNSNames) != 2 || !strings.HasPrefix(ok.Message, "valid until") {
		t.Fatalf("cert = %+v", ok)
	}
	bad := get(t, r, "Certificate.cert-manager.io/billing/billing-mtls")
	if bad.Health != Failing || !strings.HasPrefix(bad.Message, "profile tls-server-90d does not allow DNS name") {
		t.Fatalf("failing cert = %+v", bad)
	}
	viaACME := get(t, r, "Certificate.cert-manager.io/web/storefront-public")
	if viaACME.Via[0] != "ACME Issuer web/infisical-acme" {
		t.Fatalf("acme cert = %+v", viaACME)
	}
}

func TestCertExpiryAndRenewal(t *testing.T) {
	now := time.Now()
	f := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	data := `{"items":[
	  {"metadata":{"namespace":"a","name":"expired"},"spec":{"issuerRef":{"name":"i"}},"status":{"notAfter":"` + f(-time.Hour*48) + `","conditions":[{"type":"Ready","status":"False","message":"Certificate expired"}]}},
	  {"metadata":{"namespace":"a","name":"overdue"},"spec":{"issuerRef":{"name":"i"}},"status":{"notAfter":"` + f(time.Hour*48) + `","renewalTime":"` + f(-time.Hour*5) + `","conditions":[{"type":"Ready","status":"True"}]}},
	  {"metadata":{"namespace":"a","name":"issuing"},"spec":{"issuerRef":{"name":"i"}},"status":{"conditions":[{"type":"Issuing","status":"True","message":"Issuing certificate as Secret does not exist"}]}}]}`
	k, _ := KindByName("Certificate.cert-manager.io")
	rs, err := Parse(k, []byte(data), now)
	if err != nil {
		t.Fatal(err)
	}
	if rs[0].Status != "expired" || rs[0].Health != Failing {
		t.Fatalf("expired = %+v", rs[0])
	}
	if rs[1].Status != "renewal overdue" || rs[1].Health != Pending {
		t.Fatalf("overdue = %+v", rs[1])
	}
	if rs[2].Status != "issuing" || !strings.Contains(rs[2].Message, "Secret does not exist") {
		t.Fatalf("issuing = %+v", rs[2])
	}
}

func TestInfisicalACMEURLs(t *testing.T) {
	for url, want := range map[string]bool{
		"https://app.infisical.com/api/v1/cert-manager/acme/profiles/abc/directory":               true,
		"https://infisical.corp/api/v1/cert-manager/acme/applications/app1/profiles/p1/directory": true,
		"https://infisical.corp:8443/sub/api/v1/pki/acme/profiles/p1/directory":                   true,
		"https://acme-v02.api.letsencrypt.org/directory":                                          false,
		"https://infisical.corp/api/v1/cert-manager/acme/profiles/abc/new-account":                false,
	} {
		if got := infisicalACME.MatchString(url); got != want {
			t.Errorf("%s: %v", url, got)
		}
	}
}

func TestKindIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range Kinds {
		if seen[k.ID()] {
			t.Fatalf("duplicate kind ID %s", k.ID())
		}
		seen[k.ID()] = true
	}
}
