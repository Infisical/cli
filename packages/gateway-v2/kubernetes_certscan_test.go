package gatewayv2

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/gateway-v2/certscan"
)

const (
	fakeKubernetesToken      = "fake-service-account-token"
	fakeKubernetesClusterUID = "7915c2df-2502-4da7-8e83-30d27dc0b24a"
	// Stands in for tls.key, so a test can prove the key never reaches the response.
	fakePrivateKeyMarker = "PRIVATE-KEY-MARKER-b7c1f0"
	fakeTLSSecretType    = "kubernetes.io/tls"
)

type fakeSecret struct {
	namespace, name, secretType string
	tlsCrt, caCrt               string
	// Other data keys, base64 encoded.
	extraData map[string]string
}

type fakeKubernetesAPI struct {
	server *httptest.Server

	mu       sync.Mutex
	secrets  []fakeSecret
	pageSize int
	requests []string
	// Keyed by namespace, with "" for the listing of every namespace.
	listStatus     map[string]int
	failFromPage   map[string]int
	hangFromPage   map[string]int
	identityStatus int
	// Replaces the message of the identity request's error Status when it is not empty.
	identityMessage string
	itemsFirst      bool
	// The next throttled list requests get a 429, with Retry-After set to retryAfter when it is not empty.
	throttled  int
	retryAfter string
	// Replaces the continue token of a page that has a next page.
	continueToken string
	// Replaces the whole body of every list response when it is not empty.
	listBody string
	// Lists every secret type, as a server that ignores the field selector would.
	ignoreFieldSelector bool
	// Answers every request with 101 Switching Protocols and leaves the connection open.
	upgrade bool
	// TLS connections the scanner opened.
	connections int
	// The Accept-Encoding header of every request.
	acceptEncodings []string
	// Adds this many 1 KiB headers to every response.
	extraHeaders int
}

func newFakeKubernetesAPI(t *testing.T, secrets ...fakeSecret) *fakeKubernetesAPI {
	t.Helper()
	f := &fakeKubernetesAPI{secrets: secrets, pageSize: 2, listStatus: map[string]int{}, failFromPage: map[string]int{}, hangFromPage: map[string]int{}}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			f.mu.Lock()
			f.connections++
			f.mu.Unlock()
		}
	}
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeKubernetesAPI) target(token string) kubernetesAPITarget {
	return kubernetesAPITarget{
		address:   f.server.Listener.Addr().String(),
		token:     token,
		tlsConfig: f.server.Client().Transport.(*http.Transport).TLSClientConfig,
	}
}

func (f *fakeKubernetesAPI) caCertificate() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.server.Certificate().Raw}))
}

func (f *fakeKubernetesAPI) hostPort(t *testing.T) (string, int) {
	t.Helper()
	host, port, err := net.SplitHostPort(f.server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(port)
	return host, p
}

func (f *fakeKubernetesAPI) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

func writeKubernetesStatus(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Status", "apiVersion": "v1", "status": "Failure", "message": message, "code": code})
}

func (f *fakeKubernetesAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	request := r.URL.Path
	if r.URL.RawQuery != "" {
		request += "?" + r.URL.Query().Encode()
	}
	f.requests = append(f.requests, request)
	f.acceptEncodings = append(f.acceptEncodings, r.Header.Get("Accept-Encoding"))
	f.mu.Unlock()

	for i := 0; i < f.extraHeaders; i++ {
		w.Header().Set(fmt.Sprintf("X-Padding-%d", i), strings.Repeat("p", 1024))
	}
	if f.upgrade {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: fake\r\n\r\n")
		_ = buf.Flush()
		<-r.Context().Done()
		_ = conn.Close()
		return
	}

	if r.Header.Get("Authorization") != "Bearer "+fakeKubernetesToken {
		writeKubernetesStatus(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	if r.URL.Path == "/api/v1/namespaces/kube-system" {
		if f.identityStatus != 0 {
			message := `namespaces "kube-system" is forbidden`
			if f.identityMessage != "" {
				message = f.identityMessage
			}
			writeKubernetesStatus(w, f.identityStatus, message)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Namespace", "metadata": map[string]string{"name": "kube-system", "uid": fakeKubernetesClusterUID}})
		return
	}

	namespace := ""
	switch {
	case r.URL.Path == "/api/v1/secrets":
	case strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/") && strings.HasSuffix(r.URL.Path, "/secrets"):
		namespace = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/"), "/secrets")
	default:
		writeKubernetesStatus(w, http.StatusNotFound, "not found")
		return
	}
	f.mu.Lock()
	throttle := f.throttled > 0
	if throttle {
		f.throttled--
	}
	f.mu.Unlock()
	if throttle {
		if f.retryAfter != "" {
			w.Header().Set("Retry-After", f.retryAfter)
		}
		writeKubernetesStatus(w, http.StatusTooManyRequests, "the server has received too many requests")
		return
	}
	if status := f.listStatus[namespace]; status != 0 {
		writeKubernetesStatus(w, status, fmt.Sprintf("secrets is forbidden in namespace %q", namespace))
		return
	}

	if f.listBody != "" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, f.listBody)
		return
	}

	var wanted string
	if selector := r.URL.Query().Get("fieldSelector"); selector != "" && !f.ignoreFieldSelector {
		wanted = strings.TrimPrefix(selector, "type=")
	}
	var matching []fakeSecret
	for _, s := range f.secrets {
		if (namespace == "" || s.namespace == namespace) && (wanted == "" || s.secretType == wanted) {
			matching = append(matching, s)
		}
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("continue"))
	page := offset / f.pageSize
	if from, ok := f.failFromPage[namespace]; ok && page >= from {
		writeKubernetesStatus(w, http.StatusInternalServerError, "etcd is unavailable")
		return
	}
	if from, ok := f.hangFromPage[namespace]; ok && page >= from {
		<-r.Context().Done()
		return
	}

	end := min(offset+f.pageSize, len(matching))
	items := make([]map[string]any, 0, f.pageSize)
	for _, s := range matching[min(offset, len(matching)):end] {
		data := map[string]string{"tls.crt": s.tlsCrt, "tls.key": base64.StdEncoding.EncodeToString([]byte(fakePrivateKeyMarker))}
		if s.caCrt != "" {
			data["ca.crt"] = s.caCrt
		}
		for key, value := range s.extraData {
			data[key] = value
		}
		items = append(items, map[string]any{
			"metadata": map[string]string{"name": s.name, "namespace": s.namespace, "uid": "uid-" + s.name},
			"type":     s.secretType,
			"data":     data,
		})
	}
	next := ""
	if end < len(matching) {
		next = strconv.Itoa(end)
		if f.continueToken != "" {
			next = f.continueToken
		}
	}
	itemsJSON, _ := json.Marshal(items)
	metadataJSON, _ := json.Marshal(map[string]string{"resourceVersion": "42", "continue": next})
	w.Header().Set("Content-Type", "application/json")
	if f.itemsFirst {
		_, _ = fmt.Fprintf(w, `{"items":%s,"kind":"SecretList","apiVersion":"v1","metadata":%s}`, itemsJSON, metadataJSON)
		return
	}
	_, _ = fmt.Fprintf(w, `{"kind":"SecretList","apiVersion":"v1","metadata":%s,"items":%s}`, metadataJSON, itemsJSON)
}

type testCertificates struct {
	root, inter *x509.Certificate
	interKey    *ecdsa.PrivateKey
	t           *testing.T
	serial      int64
}

func newTestCertificates(t *testing.T) *testCertificates {
	t.Helper()
	c := &testCertificates{t: t, serial: 10}
	rootKey := c.key()
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Scan Test Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{1},
	}
	c.root = c.sign(rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	c.interKey = c.key()
	interTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Scan Test Issuing CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{2},
	}
	c.inter = c.sign(interTmpl, c.root, &c.interKey.PublicKey, rootKey)
	return c
}

func (c *testCertificates) key() *ecdsa.PrivateKey {
	c.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		c.t.Fatal(err)
	}
	return key
}

func (c *testCertificates) sign(tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	c.t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		c.t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		c.t.Fatal(err)
	}
	return cert
}

func (c *testCertificates) leaf(commonName string) *x509.Certificate {
	c.t.Helper()
	c.serial++
	key := c.key()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(c.serial), Subject: pkix.Name{CommonName: commonName}, DNSNames: []string{commonName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
	}
	return c.sign(tmpl, c.inter, &key.PublicKey, c.interKey)
}

func encodeBundle(certs ...*x509.Certificate) string {
	var buf bytes.Buffer
	for _, cert := range certs {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func (c *testCertificates) tlsSecret(namespace, name string) fakeSecret {
	return fakeSecret{namespace: namespace, name: name, secretType: fakeTLSSecretType, tlsCrt: encodeBundle(c.leaf(name+".example.com"), c.inter)}
}

var defaultKubernetesScanLimits = kubernetesScanLimits{maxSecrets: maxKubernetesCertScanSecrets, poolBudget: kubernetesScanPoolBudget}

func secretNames(response certscan.KubernetesScanResponse) []string {
	names := make([]string, 0, len(response.Secrets))
	for _, s := range response.Secrets {
		names = append(names, s.Namespace+"/"+s.Name)
	}
	return names
}

func scopeStatuses(response certscan.KubernetesScanResponse) []string {
	statuses := make([]string, 0, len(response.Scopes))
	for _, s := range response.Scopes {
		statuses = append(statuses, s.Namespace+"="+string(s.Status))
	}
	return statuses
}

func TestKubernetesScanListsEveryNamespaceAcrossPages(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t,
		certs.tlsSecret("web", "web-tls"),
		certs.tlsSecret("web", "api-tls"),
		fakeSecret{namespace: "web", name: "opaque-cert", secretType: "Opaque", tlsCrt: encodeBundle(certs.leaf("opaque.example.com"))},
		certs.tlsSecret("payments", "checkout-tls"),
		fakeSecret{namespace: "platform", name: "pending-tls", secretType: fakeTLSSecretType},
		fakeSecret{namespace: "platform", name: "garbage-tls", secretType: fakeTLSSecretType, tlsCrt: base64.StdEncoding.EncodeToString([]byte("not a certificate"))},
	)

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), nil, defaultKubernetesScanLimits)
	if err != nil {
		t.Fatal(err)
	}

	if response.Cluster.ID != fakeKubernetesClusterUID {
		t.Fatalf("expected the kube-system UID as the cluster ID, got %q", response.Cluster.ID)
	}
	if got := scopeStatuses(response); !slices.Equal(got, []string{"=ok"}) {
		t.Fatalf("expected one complete scope for every namespace, got %v", got)
	}
	want := []string{"web/web-tls", "web/api-tls", "payments/checkout-tls", "platform/pending-tls", "platform/garbage-tls"}
	if got := secretNames(response); !slices.Equal(got, want) {
		t.Fatalf("expected the TLS secrets from every page and no Opaque secret, got %v", got)
	}
	if response.Secrets[3].Status != certscan.StatusNoCertificates || response.Secrets[4].Status != certscan.StatusParseError {
		t.Fatalf("expected an empty and an unreadable secret, got %s and %s", response.Secrets[3].Status, response.Secrets[4].Status)
	}
	if len(response.Pool) != 4 {
		t.Fatalf("three leaves share one intermediate, so the pool holds 4 certificates, got %d", len(response.Pool))
	}
	if response.TruncatedReason != "" {
		t.Fatalf("a complete scan is not truncated, got %q", response.TruncatedReason)
	}

	selector := "fieldSelector=type%3Dkubernetes.io%2Ftls"
	wantRequests := []string{
		"/api/v1/namespaces/kube-system",
		"/api/v1/secrets?" + selector + "&limit=250",
		"/api/v1/secrets?continue=2&" + selector + "&limit=250",
		"/api/v1/secrets?continue=4&" + selector + "&limit=250",
	}
	if got := api.seen(); !slices.Equal(got, wantRequests) {
		t.Fatalf("unexpected requests:\n got %v\nwant %v", got, wantRequests)
	}
}

func TestKubernetesScanNeverReturnsPrivateKeys(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "web-tls"), certs.tlsSecret("web", "api-tls"), certs.tlsSecret("web", "admin-tls"))

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), nil, defaultKubernetesScanLimits)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(kubernetesCertScanResponse{Result: response})
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Secrets) != 3 {
		t.Fatalf("expected 3 secrets, got %d", len(response.Secrets))
	}
	encodedMarker := base64.StdEncoding.EncodeToString([]byte(fakePrivateKeyMarker))
	if bytes.Contains(body, []byte(fakePrivateKeyMarker)) || bytes.Contains(body, []byte(encodedMarker)) {
		t.Fatal("the response contains tls.key data")
	}
	if bytes.Contains(body, []byte(fakeKubernetesToken)) {
		t.Fatal("the response contains the service account token")
	}
}

func TestKubernetesScanListsOnlyRequestedNamespaces(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "web-tls"), certs.tlsSecret("payments", "checkout-tls"), certs.tlsSecret("platform", "internal-tls"))

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"payments", "web", "empty"}, defaultKubernetesScanLimits)
	if err != nil {
		t.Fatal(err)
	}

	if got := scopeStatuses(response); !slices.Equal(got, []string{"payments=ok", "web=ok", "empty=ok"}) {
		t.Fatalf("expected one scope per namespace in request order, got %v", got)
	}
	if got := secretNames(response); !slices.Equal(got, []string{"payments/checkout-tls", "web/web-tls"}) {
		t.Fatalf("expected only the listed namespaces, got %v", got)
	}
	selector := "?fieldSelector=type%3Dkubernetes.io%2Ftls&limit=250"
	wantRequests := []string{
		"/api/v1/namespaces/kube-system",
		"/api/v1/namespaces/payments/secrets" + selector,
		"/api/v1/namespaces/web/secrets" + selector,
		"/api/v1/namespaces/empty/secrets" + selector,
	}
	if got := api.seen(); !slices.Equal(got, wantRequests) {
		t.Fatalf("unexpected requests:\n got %v\nwant %v", got, wantRequests)
	}
}

func TestKubernetesScanRefusesOversizedResponseHeaders(t *testing.T) {
	api := newFakeKubernetesAPI(t)
	api.extraHeaders = 100

	if _, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), nil, defaultKubernetesScanLimits); err == nil {
		t.Fatal("expected a response with 100 KiB of headers to fail")
	}

	api.extraHeaders = 8
	if _, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), nil, defaultKubernetesScanLimits); err != nil {
		t.Fatalf("a response with a few KiB of headers still works: %v", err)
	}
}

func TestKubernetesScanOpensAConnectionPerRequest(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "a-tls"), certs.tlsSecret("web", "b-tls"), certs.tlsSecret("web", "c-tls"))

	if _, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"web"}, defaultKubernetesScanLimits); err != nil {
		t.Fatal(err)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	if requests := len(api.requests); api.connections != requests {
		t.Fatalf("expected no idle connection to be reused, got %d connections for %d requests", api.connections, requests)
	}
}

func TestKubernetesScanReadsAListWithItemsBeforeMetadata(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "a-tls"), certs.tlsSecret("web", "b-tls"), certs.tlsSecret("web", "c-tls"))
	api.itemsFirst = true

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), nil, defaultKubernetesScanLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Secrets) != 3 || response.Scopes[0].Status != certscan.KubernetesScopeOK {
		t.Fatalf("expected both pages whatever the key order, got %v and %v", secretNames(response), scopeStatuses(response))
	}
}

func TestKubernetesScanStopsAScopeAtAnOversizedContinueToken(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "a-tls"), certs.tlsSecret("web", "b-tls"), certs.tlsSecret("web", "c-tls"))
	api.continueToken = strings.Repeat("a", maxKubernetesContinueBytes+1)

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"web"}, defaultKubernetesScanLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got := scopeStatuses(response); !slices.Equal(got, []string{"web=partial"}) || response.TruncatedReason != certscan.TruncatedIncomplete {
		t.Fatalf("expected a partial scope and an incomplete scan, got %v and %q", got, response.TruncatedReason)
	}
	if len(response.Secrets) != 2 || len(api.seen()) != 2 {
		t.Fatalf("expected the first page and no request with the token, got %d secrets and requests %v", len(response.Secrets), api.seen())
	}
}

func TestKubernetesScanStopsAScopeWhoseContinueTokenRepeats(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "a-tls"), certs.tlsSecret("web", "b-tls"), certs.tlsSecret("web", "c-tls"))
	api.continueToken = "same-token"

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"web"}, defaultKubernetesScanLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got := scopeStatuses(response); !slices.Equal(got, []string{"web=partial"}) || response.TruncatedReason != certscan.TruncatedIncomplete {
		t.Fatalf("expected a partial scope and an incomplete scan, got %v and %q", got, response.TruncatedReason)
	}
	if got := len(api.seen()); got != 3 {
		t.Fatalf("expected the identity request and two pages before the repeat was seen, got %d requests", got)
	}
}

func TestKubernetesScanCountsRetriesAgainstTheRequestLimit(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("a", "one"))
	api.throttled = 1
	api.retryAfter = "0"

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"a"},
		kubernetesScanLimits{maxSecrets: 100, poolBudget: kubernetesScanPoolBudget, maxRequests: 1})
	if err != nil {
		t.Fatal(err)
	}
	if got := scopeStatuses(response); !slices.Equal(got, []string{"a=partial"}) || response.TruncatedReason != certscan.TruncatedResponseSize {
		t.Fatalf("expected the retry to hit the request limit, got %v and %q", got, response.TruncatedReason)
	}
	if got := len(api.seen()); got != 2 {
		t.Fatalf("expected the identity request and one list request, got %d", got)
	}
}

func TestKubernetesScanStopsAtThePageLimit(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("a", "one"), certs.tlsSecret("a", "two"), certs.tlsSecret("a", "three"), certs.tlsSecret("b", "four"))

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"a", "b"},
		kubernetesScanLimits{maxSecrets: 100, poolBudget: kubernetesScanPoolBudget, maxRequests: 1})
	if err != nil {
		t.Fatal(err)
	}
	if got := scopeStatuses(response); !slices.Equal(got, []string{"a=partial", "b=skipped"}) {
		t.Fatalf("unexpected scope statuses: %v", got)
	}
	if len(response.Secrets) != 2 || response.TruncatedReason != certscan.TruncatedResponseSize {
		t.Fatalf("expected the first page and a responseSize truncation, got %d secrets and %q", len(response.Secrets), response.TruncatedReason)
	}
}

func TestKubernetesScanRefusesAProtocolUpgrade(t *testing.T) {
	api := newFakeKubernetesAPI(t)
	api.upgrade = true
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := scanKubernetesCertificates(ctx, api.target(fakeKubernetesToken), nil, defaultKubernetesScanLimits)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "switched protocols") {
			t.Fatalf("expected the upgrade to fail the scan, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the scan was still reading an upgraded connection")
	}
}

func TestKubernetesRequestErrorTextIsBounded(t *testing.T) {
	s := &kubernetesScanner{token: fakeKubernetesToken}
	location := &url.Error{Op: "Get", URL: "https://k8s.example.com", Err: fmt.Errorf("failed to parse Location header %q: invalid", strings.Repeat("x", 1<<20))}
	if got := s.requestErrorText(location); strings.Contains(got, "xxx") {
		t.Fatalf("a Location header must not be repeated, got %d bytes", len(got))
	}
	long := &url.Error{Op: "Get", URL: "https://k8s.example.com", Err: errors.New(strings.Repeat("y", 10000))}
	if got := s.requestErrorText(long); len(got) > maxKubernetesStatusMessage+3 {
		t.Fatalf("expected the error text to be cut, got %d bytes", len(got))
	}
	header := &url.Error{Op: "Get", URL: "https://k8s.example.com", Err: fmt.Errorf("net/http: HTTP/1.x transport connection broken: %w", textproto.ProtocolError(`malformed MIME header line: "X-Other-Secret: s3cret"`))}
	if got := s.requestErrorText(header); strings.Contains(got, "s3cret") {
		t.Fatalf("a malformed header line must not be repeated, got %q", got)
	}
	if got := s.requestErrorText(errors.New(`malformed HTTP response "s3cret"`)); strings.Contains(got, "s3cret") {
		t.Fatalf("a malformed status line must not be repeated, got %q", got)
	}
	// The token starts just before the cut, so cutting first would leave its start in the text.
	reflected := errors.New(strings.Repeat("z", maxKubernetesStatusMessage-5) + fakeKubernetesToken)
	if got := s.requestErrorText(reflected); strings.Contains(got, fakeKubernetesToken[:5]) {
		t.Fatalf("expected the token to be redacted before the text was cut, got %q", got[len(got)-20:])
	}
}

func TestKubernetesRequestErrorTextDescribesACertificateError(t *testing.T) {
	api := newFakeKubernetesAPI(t)
	// A CA with the same name as the server's, but another key, makes Go quote both names in its error.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	impostorTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: api.server.Certificate().Subject,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	impostorDER, err := x509.CreateCertificate(rand.Reader, impostorTmpl, impostorTmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	impostor, _ := x509.ParseCertificate(impostorDER)
	roots := x509.NewCertPool()
	roots.AddCert(impostor)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}

	_, requestErr := client.Get(api.server.URL)
	if requestErr == nil || !strings.ContainsRune(requestErr.Error(), '"') {
		t.Fatalf("expected a certificate error that quotes the CA's name, got %v", requestErr)
	}
	s := &kubernetesScanner{token: fakeKubernetesToken}
	if got := s.requestErrorText(requestErr); got != "the API server's certificate is not signed by a CA the gateway trusts" {
		t.Fatalf("expected the certificate error to be described, got %q", got)
	}
}

func TestKubernetesScanStopsReadingAListItemOverTheItemLimit(t *testing.T) {
	certs := newTestCertificates(t)
	padded := func(name string, size int) fakeSecret {
		secret := certs.tlsSecret("a", name)
		secret.extraData = map[string]string{"padding": base64.StdEncoding.EncodeToString(make([]byte, size))}
		return secret
	}
	// one and two share a page and each fits the limit, though together they pass it; big is over it by itself.
	api := newFakeKubernetesAPI(t,
		padded("one", maxKubernetesListItemBytes/2), padded("two", maxKubernetesListItemBytes/2),
		padded("big", maxKubernetesListItemBytes), certs.tlsSecret("b", "three"))

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"a", "b"}, defaultKubernetesScanLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got := secretNames(response); !slices.Equal(got, []string{"a/one", "a/two", "b/three"}) {
		t.Fatalf("expected every secret but the one over the limit, got %v", got)
	}
	if got := scopeStatuses(response); !slices.Equal(got, []string{"a=partial", "b=ok"}) {
		t.Fatalf("expected the namespace with the large secret to be partial, got %v", got)
	}
}

func TestKubernetesGatewayAuthTestUsesThePodServiceAccount(t *testing.T) {
	var gotToken, gotUser string
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken, gotUser = r.Header.Get("Authorization"), r.Header.Get("Impersonate-User")
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(api.Close)
	host, port, _ := net.SplitHostPort(api.Listener.Addr().String())
	caCertificate := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}))

	previous := loadKubernetesInClusterConfig
	t.Cleanup(func() { loadKubernetesInClusterConfig = previous })
	loadKubernetesInClusterConfig = func() (kubernetesInClusterConfig, error) {
		return kubernetesInClusterConfig{host: host, port: port, token: fakeKubernetesToken, caCertificate: caCertificate}, nil
	}
	if err := doKubernetesGatewayAuthTest(context.Background(), "infisical", "scanner"); err != nil {
		t.Fatal(err)
	}
	if gotToken != "Bearer "+fakeKubernetesToken || gotUser != "system:serviceaccount:infisical:scanner" {
		t.Fatalf("expected the pod's token and the impersonated service account, got %q and %q", gotToken, gotUser)
	}

	loadKubernetesInClusterConfig = func() (kubernetesInClusterConfig, error) {
		return kubernetesInClusterConfig{}, errors.New("the gateway is not running inside a Kubernetes cluster")
	}
	err := doKubernetesGatewayAuthTest(context.Background(), "infisical", "scanner")
	if classifyTestConnFailure(err) != failureKindTransport || !strings.Contains(err.Error(), "not running inside a Kubernetes cluster") {
		t.Fatalf("expected a transport failure with the reason, got %v", err)
	}
}

func TestKubernetesScanRefusesAListThatIsNotASecretList(t *testing.T) {
	for name, body := range map[string]string{
		"items only":    `{"items":[]}`,
		"no metadata":   `{"kind":"SecretList","apiVersion":"v1","items":[]}`,
		"other kind":    `{"kind":"ConfigMapList","apiVersion":"v1","metadata":{},"items":[]}`,
		"other version": `{"kind":"SecretList","apiVersion":"v2","metadata":{},"items":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			api := newFakeKubernetesAPI(t)
			api.listBody = body

			response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"web"}, defaultKubernetesScanLimits)
			if err != nil {
				t.Fatal(err)
			}
			if got := scopeStatuses(response); !slices.Equal(got, []string{"web=failed"}) {
				t.Fatalf("a body that is not a SecretList must not read as a complete listing, got %v", got)
			}
		})
	}
}

func TestKubernetesScanLeavesMalformedResponseHeadersOutOfErrors(t *testing.T) {
	for name, head := range map[string]string{
		"header line":       "HTTP/1.1 200 OK\r\nX-Other s3cret\r\n",
		"status code":       "HTTP/1.1 2s3cret OK\r\n",
		"content length":    "HTTP/1.1 200 OK\r\nContent-Length: s3cret\r\n",
		"content lengths":   "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2s3cret\r\n",
		"transfer encoding": "HTTP/1.1 200 OK\r\nTransfer-Encoding: s3cret\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, buf, err := http.NewResponseController(w).Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				_, _ = buf.WriteString(head + "\r\n")
				_ = buf.Flush()
			}))
			t.Cleanup(server.Close)
			target := kubernetesAPITarget{
				address:   server.Listener.Addr().String(),
				token:     fakeKubernetesToken,
				tlsConfig: server.Client().Transport.(*http.Transport).TLSClientConfig,
			}
			logs := captureLogs(t)

			_, err := scanKubernetesCertificates(context.Background(), target, nil, defaultKubernetesScanLimits)
			if err == nil || strings.Contains(err.Error(), "s3cret") || strings.Contains(logs.String(), "s3cret") {
				t.Fatalf("expected the header to be left out, got %v and logs %s", err, logs.String())
			}
		})
	}
}

func TestKubernetesScanAsksForUncompressedResponses(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "web-tls"))

	if _, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"web"}, defaultKubernetesScanLimits); err != nil {
		t.Fatal(err)
	}
	api.mu.Lock()
	defer api.mu.Unlock()
	for _, encoding := range api.acceptEncodings {
		if strings.Contains(encoding, "gzip") {
			t.Fatalf("expected no request to accept a compressed response, got %v", api.acceptEncodings)
		}
	}
	if len(api.acceptEncodings) < 2 {
		t.Fatalf("expected the identity and list requests, got %v", api.acceptEncodings)
	}
}

func TestKubernetesScanReadsOnlyTheExactDataKeys(t *testing.T) {
	certs := newTestCertificates(t)
	upper := fakeSecret{namespace: "web", name: "upper-ca", secretType: fakeTLSSecretType, tlsCrt: encodeBundle(certs.leaf("upper.example.com")),
		extraData: map[string]string{"CA.CRT": encodeBundle(certs.inter)}}
	exact := fakeSecret{namespace: "web", name: "exact-ca", secretType: fakeTLSSecretType, tlsCrt: encodeBundle(certs.leaf("exact.example.com")),
		caCrt: encodeBundle(certs.inter)}
	api := newFakeKubernetesAPI(t, upper, exact)

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"web"}, defaultKubernetesScanLimits)
	if err != nil {
		t.Fatal(err)
	}
	lengths := map[string]int{}
	for _, secret := range response.Secrets {
		if len(secret.Chains) != 1 {
			t.Fatalf("%s: expected one chain, got %d", secret.Name, len(secret.Chains))
		}
		lengths[secret.Name] = len(secret.Chains[0].Indexes)
	}
	if lengths["exact-ca"] != 2 || lengths["upper-ca"] != 1 {
		t.Fatalf("expected the issuer from ca.crt only, got chain lengths %v", lengths)
	}
}

func TestKubernetesSecretDataReadsOnlyTheExactKeys(t *testing.T) {
	for name, tc := range map[string]struct {
		data          string
		tlsCrt, caCrt string
		wantsAnError  bool
	}{
		"exact keys":            {data: `{"ca.crt":"Q0E=","tls.crt":"VExT","tls.key":"S0VZ"}`, tlsCrt: "VExT", caCrt: "Q0E="},
		"other cases":           {data: `{"CA.CRT":"Q0E=","TLS.CRT":"VExT","tls.crt":""}`},
		"nested and escaped":    {data: ` { "a" : {"b":["}\\\"]",{"c":null}]}, "tls.crt" : "VExT" , "x\"y":1.5e3,"z":true } `, tlsCrt: "VExT"},
		"escaped key spelling":  {data: `{"tls\u002ecrt":"VExT"}`},
		"null data":             {data: `null`},
		"null value":            {data: `{"tls.crt":null}`},
		"empty object":          {data: `{}`},
		"not an object":         {data: `"VExT"`, wantsAnError: true},
		"value of a wrong type": {data: `{"tls.crt":5}`, wantsAnError: true},
	} {
		t.Run(name, func(t *testing.T) {
			var d kubernetesTLSSecretData
			err := json.Unmarshal([]byte(tc.data), &d)
			if (err != nil) != tc.wantsAnError {
				t.Fatalf("expected an error: %v, got %v", tc.wantsAnError, err)
			}
			if !tc.wantsAnError && (d.TLSCrt != tc.tlsCrt || d.CACrt != tc.caCrt) {
				t.Fatalf("expected %q and %q, got %q and %q", tc.tlsCrt, tc.caCrt, d.TLSCrt, d.CACrt)
			}
		})
	}
}

func TestKubernetesSecretDataKeepsNothingForOtherKeys(t *testing.T) {
	var data strings.Builder
	data.WriteString("{")
	for i := 0; i < 200000; i++ {
		fmt.Fprintf(&data, `"k%d":"",`, i)
	}
	data.WriteString(`"tls.crt":"VExT"}`)
	raw := []byte(data.String())

	allocs := testing.AllocsPerRun(3, func() {
		var d kubernetesTLSSecretData
		if err := d.UnmarshalJSON(raw); err != nil || d.TLSCrt != "VExT" {
			t.Fatalf("expected tls.crt, got %q and %v", d.TLSCrt, err)
		}
	})
	if allocs > 5 {
		t.Fatalf("expected no allocation per ignored key, got %.0f allocations", allocs)
	}
}

func TestKubernetesScanRefusesASecretOfAnotherType(t *testing.T) {
	certs := newTestCertificates(t)
	opaque := certs.tlsSecret("web", "opaque-cert")
	opaque.secretType = "Opaque"
	api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "web-tls"), opaque)
	api.ignoreFieldSelector = true

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"web"}, defaultKubernetesScanLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got := scopeStatuses(response); !slices.Equal(got, []string{"web=failed"}) {
		t.Fatalf("a listing that holds another secret type must not read as complete, got %v", got)
	}
	if slices.Contains(secretNames(response), "web/opaque-cert") {
		t.Fatalf("expected no secret of another type in the response, got %v", secretNames(response))
	}
}

func TestKubernetesScanKeepsGoingPastAScopeItCannotList(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t,
		certs.tlsSecret("web", "web-tls"),
		certs.tlsSecret("restricted", "secret-tls"),
		certs.tlsSecret("flaky", "a-tls"), certs.tlsSecret("flaky", "b-tls"), certs.tlsSecret("flaky", "c-tls"),
		certs.tlsSecret("payments", "checkout-tls"),
	)
	api.listStatus["restricted"] = http.StatusForbidden
	api.listStatus["broken"] = http.StatusInternalServerError
	api.listStatus["expired"] = http.StatusGone
	api.failFromPage["flaky"] = 1

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken),
		[]string{"web", "restricted", "broken", "expired", "flaky", "payments"}, defaultKubernetesScanLimits)
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"web=ok", "restricted=forbidden", "broken=failed", "expired=failed", "flaky=partial", "payments=ok"}
	if got := scopeStatuses(response); !slices.Equal(got, want) {
		t.Fatalf("unexpected scope statuses:\n got %v\nwant %v", got, want)
	}
	if got := secretNames(response); !slices.Equal(got, []string{"web/web-tls", "flaky/a-tls", "flaky/b-tls", "payments/checkout-tls"}) {
		t.Fatalf("secrets read before a failure stay in the response, got %v", got)
	}
	if response.TruncatedReason != certscan.TruncatedIncomplete {
		t.Fatalf("a scope that failed after its first page makes the scan incomplete, got %q", response.TruncatedReason)
	}
}

func TestKubernetesScanKeepsTheFirstPagesWhenALaterPageFails(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "a-tls"), certs.tlsSecret("web", "b-tls"), certs.tlsSecret("payments", "c-tls"))
	api.failFromPage[""] = 1

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), nil, defaultKubernetesScanLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got := scopeStatuses(response); !slices.Equal(got, []string{"=partial"}) {
		t.Fatalf("expected the listing of every namespace to be partial, got %v", got)
	}
	if got := secretNames(response); !slices.Equal(got, []string{"web/a-tls", "web/b-tls"}) {
		t.Fatalf("expected the secrets from the first page, got %v", got)
	}
	if response.TruncatedReason != certscan.TruncatedIncomplete {
		t.Fatalf("expected the scan to be incomplete, got %q", response.TruncatedReason)
	}
}

func TestKubernetesScanFailsAScopeWhoseFirstPageFails(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "a-tls"))
	api.failFromPage[""] = 0

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), nil, defaultKubernetesScanLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got := scopeStatuses(response); !slices.Equal(got, []string{"=failed"}) {
		t.Fatalf("expected the scope to fail, got %v", got)
	}
	if response.TruncatedReason != "" {
		t.Fatalf("a scope that read nothing is not a truncation, got %q", response.TruncatedReason)
	}
}

func TestKubernetesScanRetriesAPageTheAPIServerAsksToRetry(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "a-tls"), certs.tlsSecret("web", "b-tls"), certs.tlsSecret("web", "c-tls"))
	api.throttled = 2
	api.retryAfter = "0"

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), nil, defaultKubernetesScanLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got := scopeStatuses(response); !slices.Equal(got, []string{"=ok"}) {
		t.Fatalf("expected the retried scope to complete, got %v", got)
	}
	if got := secretNames(response); !slices.Equal(got, []string{"web/a-tls", "web/b-tls", "web/c-tls"}) {
		t.Fatalf("expected every secret, got %v", got)
	}
	if got := len(api.seen()); got != 5 {
		t.Fatalf("expected the identity request, two throttled requests and two pages, got %d requests", got)
	}
}

func TestKubernetesScanRetriesOnlyWhenToldWhen(t *testing.T) {
	cases := map[string]struct {
		throttled  int
		retryAfter string
		deadline   time.Duration
		requests   int
	}{
		"no Retry-After":              {throttled: 1, retryAfter: "", requests: 2},
		"a Retry-After in a date":     {throttled: 1, retryAfter: "Wed, 21 Oct 2026 07:28:00 GMT", requests: 2},
		"still throttled after three": {throttled: 10, retryAfter: "0", requests: 5},
		"a wait past the deadline":    {throttled: 1, retryAfter: "5", deadline: 2 * time.Second, requests: 2},
		"a wait longer than the cap":  {throttled: 1, retryAfter: "11", requests: 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			certs := newTestCertificates(t)
			api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "a-tls"))
			api.throttled = tc.throttled
			api.retryAfter = tc.retryAfter

			ctx := context.Background()
			if tc.deadline > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.deadline)
				defer cancel()
			}
			start := time.Now()
			response, err := scanKubernetesCertificates(ctx, api.target(fakeKubernetesToken), nil, defaultKubernetesScanLimits)
			if err != nil {
				t.Fatal(err)
			}
			if time.Since(start) > time.Second {
				t.Fatalf("the scan waited %s instead of giving up on the page", time.Since(start))
			}
			if got := scopeStatuses(response); !slices.Equal(got, []string{"=failed"}) {
				t.Fatalf("expected the scope to fail, got %v", got)
			}
			if got := len(api.seen()); got != tc.requests {
				t.Fatalf("expected %d requests, got %d", tc.requests, got)
			}
		})
	}
}

func TestKubernetesScanStopsAtTheSecretLimit(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t,
		certs.tlsSecret("a", "one"), certs.tlsSecret("a", "two"),
		certs.tlsSecret("b", "three"), certs.tlsSecret("b", "four"),
		certs.tlsSecret("c", "five"),
	)

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"a", "b", "c"},
		kubernetesScanLimits{maxSecrets: 3, poolBudget: kubernetesScanPoolBudget})
	if err != nil {
		t.Fatal(err)
	}
	if got := scopeStatuses(response); !slices.Equal(got, []string{"a=ok", "b=partial", "c=skipped"}) {
		t.Fatalf("unexpected scope statuses: %v", got)
	}
	if len(response.Secrets) != 3 || response.TruncatedReason != certscan.TruncatedMaxFiles {
		t.Fatalf("expected 3 secrets and a maxFiles truncation, got %d and %q", len(response.Secrets), response.TruncatedReason)
	}

	exact, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"a"},
		kubernetesScanLimits{maxSecrets: 2, poolBudget: kubernetesScanPoolBudget})
	if err != nil {
		t.Fatal(err)
	}
	if got := scopeStatuses(exact); !slices.Equal(got, []string{"a=ok"}) || exact.TruncatedReason != "" {
		t.Fatalf("a scope that ends exactly at the limit is complete, got %v and %q", got, exact.TruncatedReason)
	}
}

func TestKubernetesScanStopsAtTheResponseBudget(t *testing.T) {
	certs := newTestCertificates(t)
	first := certs.tlsSecret("a", "one")
	api := newFakeKubernetesAPI(t, first, certs.tlsSecret("a", "two"), certs.tlsSecret("b", "three"))
	firstBundle, _ := base64.StdEncoding.DecodeString(first.tlsCrt)
	block, rest := pem.Decode(firstBundle)
	interBlock, _ := pem.Decode(rest)

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"a", "b"},
		kubernetesScanLimits{maxSecrets: 100, poolBudget: len(block.Bytes) + len(interBlock.Bytes)})
	if err != nil {
		t.Fatal(err)
	}
	if got := scopeStatuses(response); !slices.Equal(got, []string{"a=partial", "b=skipped"}) {
		t.Fatalf("unexpected scope statuses: %v", got)
	}
	if len(response.Secrets) != 1 || response.TruncatedReason != certscan.TruncatedResponseSize {
		t.Fatalf("expected 1 secret and a responseSize truncation, got %d and %q", len(response.Secrets), response.TruncatedReason)
	}
}

func TestKubernetesScanStopsAtTheScanInputLimit(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("a", "one"), certs.tlsSecret("a", "two"), certs.tlsSecret("a", "three"), certs.tlsSecret("b", "four"))

	response, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), []string{"a", "b"},
		kubernetesScanLimits{maxSecrets: 100, poolBudget: kubernetesScanPoolBudget, inputBytes: 2048})
	if err != nil {
		t.Fatal(err)
	}
	if got := scopeStatuses(response); !slices.Equal(got, []string{"a=partial", "b=skipped"}) {
		t.Fatalf("unexpected scope statuses: %v", got)
	}
	if len(response.Secrets) >= 3 || response.TruncatedReason != certscan.TruncatedResponseSize {
		t.Fatalf("expected the scan to stop early with a responseSize truncation, got %d secrets and %q", len(response.Secrets), response.TruncatedReason)
	}
}

func TestKubernetesScanReturnsWhatItHasWhenTimeRunsOut(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("a", "one"), certs.tlsSecret("a", "two"), certs.tlsSecret("a", "three"), certs.tlsSecret("b", "four"))
	api.hangFromPage["a"] = 1

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	response, err := scanKubernetesCertificates(ctx, api.target(fakeKubernetesToken), []string{"a", "b"}, defaultKubernetesScanLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got := scopeStatuses(response); !slices.Equal(got, []string{"a=partial", "b=skipped"}) {
		t.Fatalf("unexpected scope statuses: %v", got)
	}
	if len(response.Secrets) != 2 || response.TruncatedReason != certscan.TruncatedTimeLimit {
		t.Fatalf("expected the first page and a timeLimit truncation, got %d secrets and %q", len(response.Secrets), response.TruncatedReason)
	}
}

func TestKubernetesScanTimesOutWhenNothingWasListed(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("a", "one"))
	api.hangFromPage[""] = 0

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := scanKubernetesCertificates(ctx, api.target(fakeKubernetesToken), nil, defaultKubernetesScanLimits)
	if !errors.Is(err, errKubernetesScanTimedOut) {
		t.Fatalf("expected a timeout, got %v", err)
	}
}

func TestKubernetesScanFailsWhenTheTokenIsRejected(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "web-tls"))

	_, err := scanKubernetesCertificates(context.Background(), api.target("wrong-token"), nil, defaultKubernetesScanLimits)
	if classifyTestConnFailure(err) != failureKindAuth {
		t.Fatalf("expected an auth failure, got %v", err)
	}

	api.listStatus[""] = http.StatusUnauthorized
	_, err = scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), nil, defaultKubernetesScanLimits)
	if classifyTestConnFailure(err) != failureKindAuth {
		t.Fatalf("a 401 while listing fails the whole scan as an auth failure, got %v", err)
	}
}

func TestKubernetesScanNeedsTheClusterIdentity(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			api := newFakeKubernetesAPI(t)
			api.identityStatus = status

			_, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), nil, defaultKubernetesScanLimits)
			if classifyTestConnFailure(err) != failureKindClusterIdentity {
				t.Fatalf("expected a clusterIdentity failure, got %v", err)
			}
			if got := api.seen(); len(got) != 1 {
				t.Fatalf("no secrets may be listed for a cluster that cannot be identified, got %v", got)
			}
		})
	}
}

func TestKubernetesScanLeavesTheAPIServersMessageOutOfErrors(t *testing.T) {
	api := newFakeKubernetesAPI(t)
	api.identityStatus = http.StatusForbidden
	api.identityMessage = "server-supplied text " + fakeKubernetesToken
	logs := captureLogs(t)

	_, err := scanKubernetesCertificates(context.Background(), api.target(fakeKubernetesToken), nil, defaultKubernetesScanLimits)
	if err == nil || strings.Contains(err.Error(), "server-supplied") || strings.Contains(err.Error(), fakeKubernetesToken[:5]) {
		t.Fatalf("expected an error without the API server's message, got %v", err)
	}
	if strings.Contains(logs.String(), "server-supplied") {
		t.Fatalf("expected the logs to leave out the API server's message, got %s", logs.String())
	}
}

func TestKubernetesScanReportsAnUnreachableServer(t *testing.T) {
	api := newFakeKubernetesAPI(t)
	target := api.target(fakeKubernetesToken)
	api.server.Close()

	_, err := scanKubernetesCertificates(context.Background(), target, nil, defaultKubernetesScanLimits)
	if classifyTestConnFailure(err) != failureKindTransport {
		t.Fatalf("expected a transport failure, got %v", err)
	}
}

type kubernetesScanRPCResult struct {
	status int
	raw    []byte
	result certscan.KubernetesScanResponse
	err    rpcErrorBody
}

func callKubernetesScanRPC(t *testing.T, method string, body map[string]any, target rpcTarget) kubernetesScanRPCResult {
	t.Helper()
	payload, _ := json.Marshal(body)
	req := httptest.NewRequest(method, "/v1/scan-kubernetes-certificates", bytes.NewReader(payload))
	req = req.WithContext(context.WithValue(req.Context(), rpcTargetContextKey{}, target))
	rw := newBufferedResponseWriter()
	dispatchRPC(discoveryRoutes().mux, rw, req, "discovery")

	out := kubernetesScanRPCResult{status: rw.status, raw: rw.body.Bytes()}
	if rw.status == http.StatusOK {
		var envelope kubernetesCertScanResponse
		if err := json.Unmarshal(out.raw, &envelope); err != nil {
			t.Fatalf("unreadable response: %v: %s", err, out.raw)
		}
		out.result = envelope.Result
	} else {
		_ = json.Unmarshal(out.raw, &out.err)
	}
	return out
}

func TestKubernetesScanRPCRejectsInvalidRequests(t *testing.T) {
	valid := func(overrides map[string]any) map[string]any {
		body := map[string]any{"authMethod": "token", "token": fakeKubernetesToken, "maxSecrets": 100}
		for k, v := range overrides {
			body[k] = v
		}
		return body
	}
	cases := map[string]map[string]any{
		"unknown auth method":   valid(map[string]any{"authMethod": "kubeconfig"}),
		"token method no token": valid(map[string]any{"token": "  "}),
		"uppercase namespace":   valid(map[string]any{"namespaces": []string{"Prod"}}),
		"namespace with a path": valid(map[string]any{"namespaces": []string{"prod/secrets"}}),
		"namespace too long":    valid(map[string]any{"namespaces": []string{strings.Repeat("a", 64)}}),
		"duplicate namespaces":  valid(map[string]any{"namespaces": []string{"prod", "prod"}}),
		"zero secrets":          valid(map[string]any{"maxSecrets": 0}),
		"too many secrets":      valid(map[string]any{"maxSecrets": maxKubernetesCertScanSecrets + 1}),
	}
	tooMany := make([]string, maxKubernetesCertScanNamespaces+1)
	for i := range tooMany {
		tooMany[i] = "ns-" + strconv.Itoa(i)
	}
	cases["too many namespaces"] = valid(map[string]any{"namespaces": tooMany})

	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			got := callKubernetesScanRPC(t, http.MethodPost, body, rpcTarget{host: "127.0.0.1", port: 1})
			if got.status != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d: %s", got.status, got.raw)
			}
		})
	}

	if got := callKubernetesScanRPC(t, http.MethodGet, valid(nil), rpcTarget{host: "127.0.0.1", port: 1}); got.status != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET, got %d", got.status)
	}
}

func TestKubernetesScanRPCLeavesARejectedNamespaceOutOfTheError(t *testing.T) {
	pasted := "sk_live_" + strings.Repeat("x", 24)
	body := map[string]any{"authMethod": "token", "token": fakeKubernetesToken, "maxSecrets": 100, "namespaces": []string{"prod", pasted}}

	got := callKubernetesScanRPC(t, http.MethodPost, body, rpcTarget{host: "127.0.0.1", port: 1})
	if got.status != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", got.status, got.raw)
	}
	if bytes.Contains(got.raw, []byte(pasted)) {
		t.Fatalf("the error repeats the rejected namespace: %s", got.raw)
	}
	if !bytes.Contains(got.raw, []byte("namespaces[1]")) {
		t.Fatalf("the error should name the position of the rejected namespace: %s", got.raw)
	}
}

func TestKubernetesAPIAddressAcceptsOnlyAHostAndPort(t *testing.T) {
	for _, tc := range []struct {
		host string
		port int
		want string
	}{
		{"10.43.0.1", 443, "10.43.0.1:443"},
		{"fd00::1", 6443, "[fd00::1]:6443"},
		{"k8s.example.com", 6443, "k8s.example.com:6443"},
		{"k8s.example.com.", 6443, "k8s.example.com.:6443"},
		{"k8s..example.com", 6443, ""},
		{"user@other.example.com", 6443, ""},
		{"k8s.example.com/path", 6443, ""},
		{"k8s.example.com:1", 6443, ""},
		{"", 6443, ""},
		{"k8s.example.com", 0, ""},
		{"k8s.example.com", 70000, ""},
	} {
		got, ok := kubernetesAPIAddress(tc.host, tc.port)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("kubernetesAPIAddress(%q, %d) = %q, %v; want %q", tc.host, tc.port, got, ok, tc.want)
		}
	}
}

func TestKubernetesScanRPCRefusesABoundHostWithUserInfo(t *testing.T) {
	api := newFakeKubernetesAPI(t)
	host, port := api.hostPort(t)
	body := map[string]any{"authMethod": "token", "token": fakeKubernetesToken, "caCertificate": api.caCertificate(), "insecure": true, "maxSecrets": 100}

	got := callKubernetesScanRPC(t, http.MethodPost, body, rpcTarget{host: "user@" + host, port: port})
	if got.status != http.StatusBadRequest || len(api.seen()) != 0 {
		t.Fatalf("expected a 400 before any request, got %d and requests %v", got.status, api.seen())
	}
}

func TestKubernetesScanRPCTokenMethodUsesTheCertBoundTarget(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "web-tls"))
	host, port := api.hostPort(t)
	body := map[string]any{
		"authMethod": "token", "token": fakeKubernetesToken, "caCertificate": api.caCertificate(), "maxSecrets": 100,
		// Not part of the contract: the gateway must not take an address from the body.
		"host": "203.0.113.1", "port": 6443, "url": "https://203.0.113.1:6443",
	}

	got := callKubernetesScanRPC(t, http.MethodPost, body, rpcTarget{host: host, port: port})
	if got.status != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", got.status, got.raw)
	}
	if got.result.Cluster.ID != fakeKubernetesClusterUID || len(got.result.Secrets) != 1 {
		t.Fatalf("unexpected result: %s", got.raw)
	}
	if bytes.Contains(got.raw, []byte(fakeKubernetesToken)) {
		t.Fatal("the response contains the token")
	}
}

func TestKubernetesScanRPCTokenMethodVerifiesTheAPIServerCertificate(t *testing.T) {
	api := newFakeKubernetesAPI(t)
	host, port := api.hostPort(t)
	body := map[string]any{"authMethod": "token", "token": fakeKubernetesToken, "maxSecrets": 100}

	untrusted := callKubernetesScanRPC(t, http.MethodPost, body, rpcTarget{host: host, port: port})
	if untrusted.status != http.StatusBadGateway || untrusted.err.Error.Kind != string(failureKindTransport) {
		t.Fatalf("expected a 502 transport failure for an untrusted certificate, got %d: %s", untrusted.status, untrusted.raw)
	}
	if got := api.seen(); len(got) != 0 {
		t.Fatalf("the token must not be sent to a server whose certificate is not trusted, got %v", got)
	}

	body["insecure"] = true
	if insecure := callKubernetesScanRPC(t, http.MethodPost, body, rpcTarget{host: host, port: port}); insecure.status != http.StatusOK {
		t.Fatalf("expected 200 with verification off, got %d: %s", insecure.status, insecure.raw)
	}

	body["insecure"] = false
	body["caCertificate"] = "not a certificate"
	if badCA := callKubernetesScanRPC(t, http.MethodPost, body, rpcTarget{host: host, port: port}); badCA.status != http.StatusBadRequest {
		t.Fatalf("expected 400 for an unreadable CA certificate, got %d: %s", badCA.status, badCA.raw)
	}
}

func TestKubernetesScanRPCMapsFailuresToKinds(t *testing.T) {
	api := newFakeKubernetesAPI(t)
	host, port := api.hostPort(t)
	body := map[string]any{"authMethod": "token", "token": "wrong-token", "caCertificate": api.caCertificate(), "maxSecrets": 100}

	rejected := callKubernetesScanRPC(t, http.MethodPost, body, rpcTarget{host: host, port: port})
	if rejected.status != http.StatusBadGateway || rejected.err.Error.Kind != string(failureKindAuth) {
		t.Fatalf("expected a 502 auth failure, got %d: %s", rejected.status, rejected.raw)
	}
	if strings.Contains(rejected.err.Error.Message, "wrong-token") {
		t.Fatalf("the error message repeats the token: %s", rejected.err.Error.Message)
	}

	body["token"] = fakeKubernetesToken
	api.identityStatus = http.StatusForbidden
	unidentified := callKubernetesScanRPC(t, http.MethodPost, body, rpcTarget{host: host, port: port})
	if unidentified.status != http.StatusBadGateway || unidentified.err.Error.Kind != string(failureKindClusterIdentity) {
		t.Fatalf("expected a 502 clusterIdentity failure, got %d: %s", unidentified.status, unidentified.raw)
	}
}

func TestKubernetesScanRPCGatewayMethodNeedsACluster(t *testing.T) {
	t.Setenv(KUBERNETES_SERVICE_HOST_ENV_NAME, "")
	t.Setenv(KUBERNETES_SERVICE_PORT_HTTPS_ENV_NAME, "")

	got := callKubernetesScanRPC(t, http.MethodPost, map[string]any{"authMethod": "gateway", "maxSecrets": 100}, rpcTarget{host: "kubernetes.default.svc.cluster.local", port: 443})
	if got.status != http.StatusBadGateway || got.err.Error.Kind != string(failureKindNotInCluster) {
		t.Fatalf("expected a 502 notInCluster failure, got %d: %s", got.status, got.raw)
	}
}

func TestKubernetesScanRPCGatewayMethodInAClusterWithoutItsServiceAccount(t *testing.T) {
	t.Setenv(KUBERNETES_SERVICE_HOST_ENV_NAME, "10.43.0.1")
	t.Setenv(KUBERNETES_SERVICE_PORT_HTTPS_ENV_NAME, "443")
	previous := loadKubernetesInClusterConfig
	loadKubernetesInClusterConfig = func() (kubernetesInClusterConfig, error) {
		return readKubernetesInClusterConfig(t.TempDir()+"/missing-token", t.TempDir()+"/missing-ca.crt")
	}
	t.Cleanup(func() { loadKubernetesInClusterConfig = previous })

	got := callKubernetesScanRPC(t, http.MethodPost, map[string]any{"authMethod": "gateway", "maxSecrets": 100}, rpcTarget{host: kubernetesInClusterAPIHost, port: kubernetesInClusterAPIPort})
	if got.status != http.StatusBadGateway || got.err.Error.Kind != string(failureKindServiceAccount) {
		t.Fatalf("expected a 502 serviceAccount failure, got %d: %s", got.status, got.raw)
	}
}

func TestKubernetesScanRPCGatewayMethodUsesThePodServiceAccount(t *testing.T) {
	certs := newTestCertificates(t)
	api := newFakeKubernetesAPI(t, certs.tlsSecret("web", "web-tls"))
	host, port := api.hostPort(t)

	previous := loadKubernetesInClusterConfig
	loadKubernetesInClusterConfig = func() (kubernetesInClusterConfig, error) {
		return kubernetesInClusterConfig{host: host, port: strconv.Itoa(port), token: fakeKubernetesToken, caCertificate: api.caCertificate()}, nil
	}
	t.Cleanup(func() { loadKubernetesInClusterConfig = previous })

	// A token in the body is ignored for this method, and the request must be bound to the in-cluster API.
	body := map[string]any{"authMethod": "gateway", "token": "ignored-token", "maxSecrets": 100}
	got := callKubernetesScanRPC(t, http.MethodPost, body, rpcTarget{host: kubernetesInClusterAPIHost, port: kubernetesInClusterAPIPort})
	if got.status != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", got.status, got.raw)
	}
	if len(got.result.Secrets) != 1 || got.result.Secrets[0].Name != "web-tls" {
		t.Fatalf("unexpected result: %s", got.raw)
	}
}

func TestKubernetesScanRPCGatewayMethodNeedsTheInClusterTarget(t *testing.T) {
	previous := loadKubernetesInClusterConfig
	loaded := false
	loadKubernetesInClusterConfig = func() (kubernetesInClusterConfig, error) {
		loaded = true
		return kubernetesInClusterConfig{}, errors.New("not expected")
	}
	t.Cleanup(func() { loadKubernetesInClusterConfig = previous })

	for _, target := range []rpcTarget{{host: "203.0.113.1", port: 6443}, {host: kubernetesInClusterAPIHost, port: 6443}, {}} {
		got := callKubernetesScanRPC(t, http.MethodPost, map[string]any{"authMethod": "gateway", "maxSecrets": 100}, target)
		if got.status != http.StatusBadRequest || loaded {
			t.Fatalf("expected a 400 before the pod's credentials are read for target %+v, got %d", target, got.status)
		}
	}
}

func TestReleaseAfterResponse(t *testing.T) {
	released := 0
	release := func() { released++ }

	releaseAfterResponse(context.Background(), release)()
	if released != 1 {
		t.Fatalf("called outside an RPC connection, the release runs when the handler returns, got %d", released)
	}

	after := &afterResponse{}
	ctx := context.WithValue(context.Background(), afterResponseContextKey{}, after)
	releaseAfterResponse(ctx, release)()
	if released != 1 {
		t.Fatal("called on an RPC connection, the release waits for the response to be written")
	}
	after.run()
	if released != 2 {
		t.Fatalf("expected the release to run after the response, got %d", released)
	}
}

func TestRunWithinAbortsAWriteThatStalls(t *testing.T) {
	unblock := make(chan struct{})
	err := runWithin(func() error { <-unblock; return nil }, func() error { close(unblock); return nil }, 50*time.Millisecond)
	if err == nil {
		t.Fatal("expected a stalled write to time out")
	}
	if err := runWithin(func() error { return nil }, func() error { t.Fatal("a finished write is not aborted"); return nil }, time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestReadBodyWithinAbortsARequestThatStalls(t *testing.T) {
	reader, writer := io.Pipe()
	go func() { _, _ = writer.Write([]byte(`{"authMethod":`)) }()
	_, err := readBodyWithin(reader, 1024, func() error { return writer.CloseWithError(errors.New("connection closed")) }, 50*time.Millisecond)
	if err == nil {
		t.Fatal("expected a body that stops arriving to time out")
	}

	body, err := readBodyWithin(strings.NewReader(`{"authMethod":"token"}`), 1024, func() error { t.Fatal("a complete body is not aborted"); return nil }, time.Second)
	if err != nil || string(body) != `{"authMethod":"token"}` {
		t.Fatalf("expected the whole body, got %q and %v", body, err)
	}
	if body, _ := readBodyWithin(strings.NewReader(strings.Repeat("x", 4096)), 64, func() error { return nil }, time.Second); len(body) != 64 {
		t.Fatalf("expected the route's limit to cap the body, got %d bytes", len(body))
	}
	if body, _ := readBodyWithin(strings.NewReader("x"), discoveryRoutes().maxBodyBytes["/v1/unknown"], func() error { return nil }, time.Second); len(body) != 0 {
		t.Fatalf("a route with no limit reads no body, got %d bytes", len(body))
	}
}

func TestReadBodyWithinLeavesTheRequestBytesOutOfItsError(t *testing.T) {
	raw := "POST /v1/exec HTTP/1.1\r\nHost: gateway\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"3\r\nabc\r\n0\r\nnot a header " + fakeKubernetesToken + "\r\n\r\n"
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	_, err = readBodyWithin(req.Body, 1024, func() error { return nil }, time.Second)
	if err == nil || strings.Contains(err.Error(), fakeKubernetesToken[:5]) {
		t.Fatalf("expected an error without the request's bytes, got %v", err)
	}
}

func TestRPCRoutesRegisterEachHandlerWithItsBodyLimit(t *testing.T) {
	for _, tc := range []struct {
		routes *rpcRoutes
		path   string
		limit  int64
	}{
		{discoveryRoutes(), "/v1/exec", maxSshExecRequestBytes},
		{discoveryRoutes(), "/v1/sweep", maxSweepRequestBytes},
		{discoveryRoutes(), "/v1/scan-certificates", maxCertScanRequestBytes},
		{discoveryRoutes(), "/v1/scan-kubernetes-certificates", maxKubernetesCertScanRequestBytes},
		{sqlRoutes(), "/v1/rotate-credential", maxSQLRequestBytes},
		{connectionTestRoutes(), "/v1/test-connection", maxTestConnRequestBytes},
	} {
		if got := tc.routes.maxBodyBytes[tc.path]; got != tc.limit {
			t.Errorf("%s: expected a body limit of %d, got %d", tc.path, tc.limit, got)
		}
		if _, pattern := tc.routes.mux.Handler(httptest.NewRequest(http.MethodPost, tc.path, nil)); pattern != tc.path {
			t.Errorf("%s: expected a handler, got pattern %q", tc.path, pattern)
		}
	}
	if len(discoveryRoutes().maxBodyBytes) != 4 || len(sqlRoutes().maxBodyBytes) != 1 || len(connectionTestRoutes().maxBodyBytes) != 1 {
		t.Fatal("expected one body limit per route")
	}
}

func TestKubernetesScanRPCReturnsEmptyListsNotNull(t *testing.T) {
	api := newFakeKubernetesAPI(t)
	host, port := api.hostPort(t)
	body := map[string]any{"authMethod": "token", "token": fakeKubernetesToken, "caCertificate": api.caCertificate(), "maxSecrets": 100}

	got := callKubernetesScanRPC(t, http.MethodPost, body, rpcTarget{host: host, port: port})
	if got.status != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", got.status, got.raw)
	}
	for _, field := range []string{`"pool":[]`, `"secrets":[]`, `"scopes":[{"namespace":"","status":"ok"}]`} {
		if !bytes.Contains(got.raw, []byte(field)) {
			t.Fatalf("expected %s in %s", field, got.raw)
		}
	}
	if bytes.Contains(got.raw, []byte("truncatedReason")) {
		t.Fatalf("a complete scan carries no truncatedReason: %s", got.raw)
	}
}

func TestReadKubernetesInClusterConfig(t *testing.T) {
	dir := t.TempDir()
	tokenPath, caPath := dir+"/token", dir+"/ca.crt"
	write := func(path, content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(tokenPath, fakeKubernetesToken+"\n")
	write(caPath, "ca")

	t.Setenv(KUBERNETES_SERVICE_HOST_ENV_NAME, "10.43.0.1")
	t.Setenv(KUBERNETES_SERVICE_PORT_HTTPS_ENV_NAME, "443")
	config, err := readKubernetesInClusterConfig(tokenPath, caPath)
	if err != nil {
		t.Fatal(err)
	}
	if config.host != "10.43.0.1" || config.port != "443" || config.token != fakeKubernetesToken || config.caCertificate != "ca" {
		t.Fatalf("unexpected config: %+v", config)
	}

	write(caPath, " \n")
	if _, err := readKubernetesInClusterConfig(tokenPath, caPath); err == nil {
		t.Fatal("an empty CA file must not fall back to the host's trust store")
	}
	write(caPath, "ca")

	write(tokenPath, "  \n")
	if _, err := readKubernetesInClusterConfig(tokenPath, caPath); err == nil {
		t.Fatal("an empty token file is not a usable service account")
	}
	if _, err := readKubernetesInClusterConfig(dir+"/missing", caPath); err == nil {
		t.Fatal("a missing token file is not a usable service account")
	}

	if _, err := readKubernetesInClusterConfig(dir+"/missing", caPath); errors.Is(err, errKubernetesNotInCluster) {
		t.Fatal("a gateway in a cluster without its token is still in the cluster")
	}

	t.Setenv(KUBERNETES_SERVICE_HOST_ENV_NAME, "")
	if _, err := readKubernetesInClusterConfig(tokenPath, caPath); !errors.Is(err, errKubernetesNotInCluster) {
		t.Fatalf("without the service host the gateway is not in a cluster, got %v", err)
	}
}
