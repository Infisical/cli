package certscan

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"math/rand/v2"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.mozilla.org/pkcs7"
)

func pemBundle(certs ...*x509.Certificate) string {
	var buf bytes.Buffer
	for _, c := range certs {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func assertChain(t *testing.T, chain kubernetesChain, kind ChainKind, certs ...*x509.Certificate) {
	t.Helper()
	if chain.kind != kind {
		t.Fatalf("expected a %s chain, got %s", kind, chain.kind)
	}
	if len(chain.certs) != len(certs) {
		t.Fatalf("expected %d certificates in the chain, got %d", len(certs), len(chain.certs))
	}
	for i, c := range certs {
		if !bytes.Equal(chain.certs[i].Raw, c.Raw) {
			t.Fatalf("chain position %d holds %q, expected %q", i, chain.certs[i].Subject.CommonName, c.Subject.CommonName)
		}
	}
}

func TestKubernetesSecretChainsOrdersABundleFromItsLeaf(t *testing.T) {
	p := newTestPKI(t)
	orders := map[string][]*x509.Certificate{
		"leaf first":   {p.leaf, p.inter, p.root},
		"root first":   {p.root, p.inter, p.leaf},
		"leaf between": {p.inter, p.leaf, p.root},
	}
	for name, bundle := range orders {
		t.Run(name, func(t *testing.T) {
			status, chains := kubernetesSecretChains(pemBundle(bundle...), "", newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
			if status != StatusOK || len(chains) != 1 {
				t.Fatalf("expected one chain and status ok, got %d chains and %s", len(chains), status)
			}
			assertChain(t, chains[0], ChainKindLeaf, p.leaf, p.inter, p.root)
		})
	}
}

func TestKubernetesSecretChainsTreatsACASecretAsItsCertificate(t *testing.T) {
	p := newTestPKI(t)

	status, chains := kubernetesSecretChains(pemBundle(p.inter), "", newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
	if status != StatusOK || len(chains) != 1 {
		t.Fatalf("expected one chain and status ok, got %d chains and %s", len(chains), status)
	}
	assertChain(t, chains[0], ChainKindCA, p.inter)

	_, chains = kubernetesSecretChains(pemBundle(p.root, p.inter), "", newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
	if len(chains) != 1 {
		t.Fatalf("an intermediate and its root are one chain, got %d", len(chains))
	}
	assertChain(t, chains[0], ChainKindCA, p.inter, p.root)
}

func TestKubernetesSecretChainsReadsASelfSignedLeaf(t *testing.T) {
	key := mustKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "checkout.example.com"}, DNSNames: []string{"checkout.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
	}
	leaf := mustCert(t, tmpl, tmpl, &key.PublicKey, key)

	status, chains := kubernetesSecretChains(pemBundle(leaf), "", newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
	if status != StatusOK || len(chains) != 1 {
		t.Fatalf("expected one chain and status ok, got %d chains and %s", len(chains), status)
	}
	assertChain(t, chains[0], ChainKindLeaf, leaf)
}

func TestKubernetesSecretChainsUsesCACrtOnlyToCompleteAChain(t *testing.T) {
	p := newTestPKI(t)

	_, chains := kubernetesSecretChains(pemBundle(p.leaf), pemBundle(p.root, p.inter), newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
	if len(chains) != 1 {
		t.Fatalf("ca.crt must not start a chain of its own, got %d chains", len(chains))
	}
	assertChain(t, chains[0], ChainKindLeaf, p.leaf, p.inter, p.root)

	_, chains = kubernetesSecretChains(pemBundle(p.leaf), "not base64", newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
	if len(chains) != 1 {
		t.Fatalf("an unreadable ca.crt must not cost the secret its certificate, got %d chains", len(chains))
	}
	assertChain(t, chains[0], ChainKindLeaf, p.leaf)
}

func TestKubernetesSecretChainsKeepsACrossSignedCopyOfAnIntermediate(t *testing.T) {
	p := newTestPKI(t)
	otherRootKey := mustKey(t)
	otherRootTmpl := caTemplate(10, "Other Root CA", 9, time.Now().Add(24*time.Hour))
	otherRoot := mustCert(t, otherRootTmpl, otherRootTmpl, &otherRootKey.PublicKey, otherRootKey)
	// The same intermediate, with the same subject and key, cross-signed by another root.
	crossTmpl := caTemplate(11, p.inter.Subject.CommonName, p.inter.SubjectKeyId[0], time.Now().Add(24*time.Hour))
	crossSigned := mustCert(t, crossTmpl, otherRoot, &p.interKey.PublicKey, otherRootKey)

	status, chains := kubernetesSecretChains(pemBundle(p.leaf, p.inter, crossSigned), pemBundle(p.root, otherRoot), newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
	if status != StatusOK || len(chains) != 2 {
		t.Fatalf("expected two chains and status ok, got %d chains and %s", len(chains), status)
	}
	assertChain(t, chains[0], ChainKindLeaf, p.leaf, p.inter, p.root)
	assertChain(t, chains[1], ChainKindCA, crossSigned, otherRoot)
}

func TestKubernetesSecretChainsKeepsARootInTheLeafsChainWhenTheIntermediateIsInCACrt(t *testing.T) {
	p := newTestPKI(t)
	orders := map[string][]*x509.Certificate{
		"leaf first": {p.leaf, p.root},
		"root first": {p.root, p.leaf},
	}
	for name, bundle := range orders {
		t.Run(name, func(t *testing.T) {
			status, chains := kubernetesSecretChains(pemBundle(bundle...), pemBundle(p.inter), newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
			if status != StatusOK || len(chains) != 1 {
				t.Fatalf("the root must not start a chain of its own, got %d chains and status %s", len(chains), status)
			}
			assertChain(t, chains[0], ChainKindLeaf, p.leaf, p.inter, p.root)
		})
	}
}

func TestKubernetesSecretChainsReadsTheSameBlockTypesAsFiles(t *testing.T) {
	p := newTestPKI(t)
	// OpenSSL's trusted form is the certificate followed by its trust settings.
	trusted := append(slices.Clone(p.leaf.Raw), 0x30, 0x00)
	tlsCrt := base64.StdEncoding.EncodeToString(slices.Concat(
		pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: trusted}),
		pem.EncodeToMemory(&pem.Block{Type: "X509 CERTIFICATE", Bytes: p.inter.Raw}),
	))

	status, chains := kubernetesSecretChains(tlsCrt, "", newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
	if status != StatusOK || len(chains) != 1 {
		t.Fatalf("expected one chain and status ok, got %d chains and %s", len(chains), status)
	}
	assertChain(t, chains[0], ChainKindLeaf, p.leaf, p.inter)
}

func TestKubernetesResultBuilderKeepsOnlyTheCertificateFromAPaddedBlock(t *testing.T) {
	p := newTestPKI(t)
	padded := append(slices.Clone(p.leaf.Raw), make([]byte, 1<<20)...)
	tlsCrt := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: padded}))

	b := NewKubernetesResultBuilder(1 << 20)
	if !b.AddSecret(context.Background(), "prod", "padded-tls", tlsCrt, "") {
		t.Fatal("expected the secret to fit the budget")
	}
	pool := b.Pool()
	if len(pool) != 1 || !bytes.Equal(pool[0], p.leaf.Raw) {
		t.Fatalf("expected the pool to hold only the leaf, got %d entries", len(pool))
	}
	if cap(pool[0]) > 2*len(p.leaf.Raw) {
		t.Fatalf("the pool entry keeps %d bytes alive for a %d byte certificate", cap(pool[0]), len(p.leaf.Raw))
	}
}

func TestKubernetesSecretChainsDedupesRepeatedCertificates(t *testing.T) {
	p := newTestPKI(t)
	_, chains := kubernetesSecretChains(pemBundle(p.leaf, p.leaf, p.inter, p.inter), pemBundle(p.inter), newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
	if len(chains) != 1 {
		t.Fatalf("expected one chain, got %d", len(chains))
	}
	assertChain(t, chains[0], ChainKindLeaf, p.leaf, p.inter)
}

func TestKubernetesSecretChainsTellsEmptyFromUnreadable(t *testing.T) {
	p := newTestPKI(t)
	encode := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	mangled := "-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----\n"

	cases := map[string]struct {
		tlsCrt string
		status FileStatus
	}{
		"missing":                {"", StatusNoCertificates},
		"empty":                  {encode(""), StatusNoCertificates},
		"whitespace":             {encode("\n  \n"), StatusNoCertificates},
		"not base64":             {"%%%", StatusParseError},
		"text":                   {encode("this is not a certificate\n"), StatusParseError},
		"mangled certificate":    {encode(mangled), StatusParseError},
		"only a private key":     {encode("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), StatusParseError},
		"mangled then readable":  {base64.StdEncoding.EncodeToString(append([]byte(mangled), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.leaf.Raw})...)), StatusOK},
		"readable among garbage": {base64.StdEncoding.EncodeToString(append([]byte("some text\n"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.leaf.Raw})...)), StatusOK},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			status, chains := kubernetesSecretChains(tc.tlsCrt, "", newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
			if status != tc.status {
				t.Fatalf("expected %s, got %s", tc.status, status)
			}
			if (status == StatusOK) != (len(chains) > 0) {
				t.Fatalf("status %s came with %d chains", status, len(chains))
			}
		})
	}
}

func TestKubernetesSecretChainsCapsUnrelatedCertificates(t *testing.T) {
	var bundle []*x509.Certificate
	for i := range maxKubernetesChainsPerSecret + 3 {
		key := mustKey(t)
		tmpl := caTemplate(int64(100+i), "Unrelated Root "+string(rune('A'+i)), byte(100+i), time.Now().Add(time.Hour))
		bundle = append(bundle, mustCert(t, tmpl, tmpl, &key.PublicKey, key))
	}
	status, chains := kubernetesSecretChains(pemBundle(bundle...), "", newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
	if status != StatusOK || len(chains) != maxKubernetesChainsPerSecret {
		t.Fatalf("expected %d chains and status ok, got %d and %s", maxKubernetesChainsPerSecret, len(chains), status)
	}
}

func TestKubernetesResultBuilderSharesIssuersInThePool(t *testing.T) {
	p := newTestPKI(t)
	otherKey := mustKey(t)
	otherTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "web.example.com"}, DNSNames: []string{"web.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
	}
	other := mustCert(t, otherTmpl, p.inter, &otherKey.PublicKey, p.interKey)

	b := NewKubernetesResultBuilder(1024 * 1024)
	if !b.AddSecret(context.Background(), "prod", "api-tls", pemBundle(p.leaf, p.inter), "") || !b.AddSecret(context.Background(), "prod", "web-tls", pemBundle(other, p.inter), "") {
		t.Fatal("both secrets fit the budget")
	}
	if !b.AddSecret(context.Background(), "prod", "pending-tls", "", "") {
		t.Fatal("a secret without a certificate is still recorded")
	}

	if len(b.Pool()) != 3 {
		t.Fatalf("the shared intermediate belongs in the pool once, got %d entries", len(b.Pool()))
	}
	secrets := b.Secrets()
	if len(secrets) != 3 || secrets[0].Chains[0].Indexes[1] != secrets[1].Chains[0].Indexes[1] {
		t.Fatalf("both chains should point at the same intermediate: %+v", secrets)
	}
	if secrets[2].Status != StatusNoCertificates || secrets[2].Chains == nil || len(secrets[2].Chains) != 0 {
		t.Fatalf("a secret without a certificate has an empty chain list, got %+v", secrets[2])
	}
}

func TestKubernetesResultBuilderRefusesASecretPastTheBudget(t *testing.T) {
	p := newTestPKI(t)

	pool := NewKubernetesResultBuilder(len(p.leaf.Raw) + len(p.inter.Raw))
	if !pool.AddSecret(context.Background(), "prod", "api-tls", pemBundle(p.leaf, p.inter), "") {
		t.Fatal("the first secret fits exactly")
	}
	if pool.AddSecret(context.Background(), "prod", "root-tls", pemBundle(p.root), "") {
		t.Fatal("a certificate past the pool budget must be refused")
	}
	if len(pool.Secrets()) != 1 || len(pool.Pool()) != 2 {
		t.Fatalf("a refused secret must leave nothing behind, got %d secrets and %d pool entries", len(pool.Secrets()), len(pool.Pool()))
	}

	chains := newKubernetesResultBuilder(1024*1024, kubernetesChainOverheadBytes+kubernetesChainIndexBytes)
	if !chains.AddSecret(context.Background(), "prod", "root-tls", pemBundle(p.root), "") {
		t.Fatal("one single-certificate chain fits the chain budget")
	}
	if chains.AddSecret(context.Background(), "prod", "again-tls", pemBundle(p.root), "") {
		t.Fatal("chains count against their own budget even when the pool does not grow")
	}
}

func TestKubernetesSecretChainsKeepsTheServedLeafPastTheChainLimit(t *testing.T) {
	p := newTestPKI(t)
	now := time.Now()
	certs := []*x509.Certificate{p.leaf}
	for i := 0; i < maxKubernetesChainsPerSecret; i++ {
		key := mustKey(t)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(100 + i)), Subject: pkix.Name{CommonName: "decoy"}, DNSNames: []string{"decoy.example.com"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true,
		}
		tmpl.Subject.SerialNumber = tmpl.SerialNumber.String()
		certs = append(certs, mustCert(t, tmpl, tmpl, &key.PublicKey, key))
	}
	// A certificate the leaf issued makes the leaf look like an issuer, so no chain starts at it.
	childKey := mustKey(t)
	child := mustCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(200), Subject: pkix.Name{CommonName: "child"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true,
	}, p.leaf, &childKey.PublicKey, p.leafKey)

	status, chains := kubernetesSecretChains(pemBundle(certs...), pemBundle(child), newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
	if status != StatusOK || len(chains) != maxKubernetesChainsPerSecret {
		t.Fatalf("expected %d chains and status ok, got %d chains and %s", maxKubernetesChainsPerSecret, len(chains), status)
	}
	for _, chain := range chains {
		if chain.certs[0].Equal(p.leaf) {
			return
		}
	}
	t.Fatal("expected a chain that starts at the first certificate in tls.crt")
}

func TestKubernetesSecretChainsIgnoresPKCS7Blocks(t *testing.T) {
	p := newTestPKI(t)
	der, err := pkcs7.DegenerateCertificate(p.leaf.Raw)
	if err != nil {
		t.Fatal(err)
	}
	tlsCrt := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: der}))

	if status, chains := kubernetesSecretChains(tlsCrt, "", newSignatureChecker(maxSignatureChecks), newCertificateParseBudget()); status != StatusParseError || len(chains) != 0 {
		t.Fatalf("expected a PKCS7 block to be left unread, got %d chains and status %s", len(chains), status)
	}
}

// impostorOf copies the issuing CA's name and key ID onto a certificate with another key.
func impostorOf(t *testing.T, p testPKI) *x509.Certificate {
	t.Helper()
	now := time.Now()
	key := mustKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99), Subject: p.inter.Subject,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: p.inter.SubjectKeyId,
	}
	rootName := &x509.Certificate{Subject: p.root.Subject, SubjectKeyId: p.root.SubjectKeyId}
	return mustCert(t, tmpl, rootName, &key.PublicKey, key)
}

func TestKubernetesSecretChainsSkipAnIssuerThatDidNotSignTheCertificate(t *testing.T) {
	p := newTestPKI(t)
	impostor := impostorOf(t, p)

	_, chains := kubernetesSecretChains(pemBundle(p.leaf), pemBundle(impostor, p.inter, p.root), newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
	if len(chains) != 1 {
		t.Fatalf("expected one chain, got %d", len(chains))
	}
	assertChain(t, chains[0], ChainKindLeaf, p.leaf, p.inter, p.root)

	_, alone := kubernetesSecretChains(pemBundle(p.leaf), pemBundle(impostor), newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
	if len(alone) != 1 {
		t.Fatalf("expected one chain, got %d", len(alone))
	}
	assertChain(t, alone[0], ChainKindLeaf, p.leaf)
}

func TestKubernetesResultBuilderSpendsOneSignatureBudgetAcrossSecrets(t *testing.T) {
	p := newTestPKI(t)
	b := NewKubernetesResultBuilder(1024 * 1024)
	if !b.AddSecret(context.Background(), "prod", "api-tls", pemBundle(p.leaf), pemBundle(p.inter, p.root)) {
		t.Fatal("the secret fits the budget")
	}
	used := maxSignatureChecks - b.signaturesLeft
	if used == 0 {
		t.Fatal("expected the chain's issuers to be checked")
	}
	if !b.AddSecret(context.Background(), "staging", "api-tls", pemBundle(p.leaf), pemBundle(p.inter, p.root)) {
		t.Fatal("the secret fits the budget")
	}
	if got := maxSignatureChecks - b.signaturesLeft; got != 2*used {
		t.Fatalf("each secret checks its own chain against the scan's budget: expected %d checks, got %d", 2*used, got)
	}
}

func TestKubernetesResultBuilderStopsCheckingSignaturesOnceTheScanIsCancelled(t *testing.T) {
	p := newTestPKI(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	b := NewKubernetesResultBuilder(1024 * 1024)
	if !b.AddSecret(ctx, "prod", "api-tls", pemBundle(p.leaf), pemBundle(p.inter, p.root)) {
		t.Fatal("the secret fits the budget")
	}
	if b.signaturesLeft != maxSignatureChecks {
		t.Fatalf("expected no signature checks after cancellation, used %d", maxSignatureChecks-b.signaturesLeft)
	}
	if chains := b.Secrets()[0].Chains; len(chains) != 1 || len(chains[0].Indexes) != 3 {
		t.Fatalf("issuers still match by name and key ID, got %+v", chains)
	}
}

func TestMarkKubernetesIssuersFollowsTheKeyIdentifierRule(t *testing.T) {
	p := newTestPKI(t)
	now := time.Now()
	issued := func(subject string, authorityKeyID []byte) *x509.Certificate {
		key := mustKey(t)
		parent := &x509.Certificate{Subject: pkix.Name{CommonName: subject}, SubjectKeyId: authorityKeyID}
		return mustCert(t, &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "child"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true,
		}, parent, &key.PublicKey, key)
	}
	ca := func(name string, keyID []byte) *x509.Certificate {
		key := mustKey(t)
		// Go gives every CA certificate a key ID, so one without a key ID is left a non-CA certificate.
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			IsCA: keyID != nil, BasicConstraintsValid: true, SubjectKeyId: keyID,
		}
		rootName := &x509.Certificate{Subject: p.root.Subject, SubjectKeyId: p.root.SubjectKeyId}
		return mustCert(t, tmpl, rootName, &key.PublicKey, key)
	}
	withKeyA, withKeyB, withoutKey := ca("Issuing CA", []byte{0xa}), ca("Issuing CA", []byte{0xb}), ca("Issuing CA", nil)
	bundle := []*x509.Certificate{withKeyA, withKeyB, withoutKey}

	got := markKubernetesIssuers(bundle, append(slices.Clone(bundle), issued("Issuing CA", []byte{0xa})))
	if !got[0] || got[1] || !got[2] {
		t.Fatalf("a child with key ID A marks only the CA with key ID A and the one without a key ID, got %v", got)
	}
	got = markKubernetesIssuers(bundle, append(slices.Clone(bundle), issued("Issuing CA", nil)))
	if !got[0] || !got[1] || !got[2] {
		t.Fatalf("a child without a key ID marks every CA with that name, got %v", got)
	}
}

func uriHeavyCert(t *testing.T, p testPKI, uris int) *x509.Certificate {
	t.Helper()
	key := mustKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "names.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
	}
	for i := 0; i < uris; i++ {
		tmpl.URIs = append(tmpl.URIs, &url.URL{Scheme: "u", Opaque: big.NewInt(int64(i)).String()})
	}
	return mustCert(t, tmpl, p.inter, &key.PublicKey, p.interKey)
}

func TestKubernetesSkipWarningLeavesTheSecretsNameOut(t *testing.T) {
	p := newTestPKI(t)
	logs := captureScanLogs(t)
	b := NewKubernetesResultBuilder(1 << 20)
	if !b.AddSecret(context.Background(), "ns-from-server", "name-from-server", pemBundle(p.leaf), pemBundle(uriHeavyCert(t, p, 30000))) {
		t.Fatal("expected the secret to fit the response")
	}
	if got := logs.String(); !strings.Contains(got, `"skipped":1`) || strings.Contains(got, "from-server") {
		t.Fatalf("expected the skip count without the secret's name or namespace, got %s", got)
	}
}

func TestKubernetesSecretChainsWalkPastACARolloverCertificate(t *testing.T) {
	now := time.Now()
	oldKey, newKey, leafKey := mustKey(t), mustKey(t), mustKey(t)
	caTmpl := func(serial int64, keyID byte) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "Rolled Root CA"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{keyID},
		}
	}
	oldRoot := mustCert(t, caTmpl(10, 10), caTmpl(10, 10), &oldKey.PublicKey, oldKey)
	// The new key's certificate keeps the CA's name but is signed by the old key: self-issued, not self-signed.
	rollover := mustCert(t, caTmpl(11, 11), oldRoot, &newKey.PublicKey, oldKey)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(12), Subject: pkix.Name{CommonName: "rolled.example.com"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true,
	}
	leaf := mustCert(t, leafTmpl, caTmpl(11, 11), &leafKey.PublicKey, newKey)

	status, chains := kubernetesSecretChains(pemBundle(leaf, rollover), pemBundle(oldRoot), newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
	if status != StatusOK || len(chains) != 1 {
		t.Fatalf("expected one chain, got %s with %d chains", status, len(chains))
	}
	assertChain(t, chains[0], ChainKindLeaf, leaf, rollover, oldRoot)
}

func TestKubernetesSecretChainsSkipACertificateBlockPastTheSizeLimit(t *testing.T) {
	p := newTestPKI(t)
	oversized := uriHeavyCert(t, p, 30000)
	if len(oversized.Raw) <= maxKubernetesCertificateBytes {
		t.Fatalf("the test certificate must exceed the size limit, it is %d bytes", len(oversized.Raw))
	}

	var bundle bytes.Buffer
	for _, c := range []*x509.Certificate{oversized, p.inter} {
		_ = pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	budget := newCertificateParseBudget()
	read := readPEMCertificates(bundle.Bytes(), false, budget)
	if len(read.certs) != 1 || !read.certs[0].Equal(p.inter) || budget.skipped != 1 {
		t.Fatalf("expected only the certificate after the oversized block and one skip, got %d certificates and %d skips", len(read.certs), budget.skipped)
	}
}

func TestKubernetesSecretChainsReportASecretWhoseFirstCertificateIsUnread(t *testing.T) {
	p := newTestPKI(t)
	oversized := uriHeavyCert(t, p, 30000)
	unparseable := &x509.Certificate{Raw: []byte("not a certificate")}

	for name, first := range map[string]*x509.Certificate{"over the size limit": oversized, "unparseable": unparseable} {
		t.Run(name, func(t *testing.T) {
			status, chains := kubernetesSecretChains(pemBundle(first, p.inter), "", newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
			if status != StatusParseError || len(chains) != 0 {
				t.Fatalf("expected the secret to be unreadable rather than reported by its second certificate, got %s with %d chains", status, len(chains))
			}
		})
	}
	if status, _ := kubernetesSecretChains(pemBundle(p.leaf, oversized), "", newSignatureChecker(maxSignatureChecks), newCertificateParseBudget()); status != StatusOK {
		t.Fatalf("a later certificate past the limit leaves the secret readable, got %s", status)
	}
}

func TestKubernetesSecretChainsStopParsingOnceTheSecretsEntriesAreSpent(t *testing.T) {
	p := newTestPKI(t)
	heavy := uriHeavyCert(t, p, maxKubernetesParsedEntries)
	if len(heavy.Raw) > maxKubernetesCertificateBytes {
		t.Fatalf("the test certificate must fit the size limit, it is %d bytes", len(heavy.Raw))
	}

	var bundle bytes.Buffer
	for _, c := range []*x509.Certificate{p.leaf, heavy, p.inter} {
		_ = pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	budget := newCertificateParseBudget()
	read := readPEMCertificates(bundle.Bytes(), false, budget)
	if len(read.certs) != 2 || !read.certs[0].Equal(p.leaf) || !read.certs[1].Equal(heavy) {
		t.Fatalf("expected the leaf and the certificate that spent the budget, got %d certificates", len(read.certs))
	}
	if budget.entriesLeft > 0 || budget.skipped != 1 {
		t.Fatalf("expected the budget to be spent and one skip, %d entries left and %d skips", budget.entriesLeft, budget.skipped)
	}
}

func TestKubernetesSecretChainsChargeACertificateTheParserRejects(t *testing.T) {
	p := newTestPKI(t)
	rejected := append(slices.Clone(uriHeavyCert(t, p, 2000).Raw), 0)
	var bundle bytes.Buffer
	for _, der := range [][]byte{rejected, p.inter.Raw} {
		_ = pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}

	budget := newCertificateParseBudget()
	read := readPEMCertificates(bundle.Bytes(), false, budget)
	if len(read.certs) != 1 || !read.certs[0].Equal(p.inter) {
		t.Fatalf("expected only the certificate after the rejected block, got %d certificates", len(read.certs))
	}
	if want := maxKubernetesParsedBytes - len(rejected) - len(p.inter.Raw); budget.bytesLeft != want {
		t.Fatalf("expected the rejected block to be charged, %d bytes left, want %d", budget.bytesLeft, want)
	}

	budget = newCertificateParseBudget()
	budget.bytesLeft = len(rejected) + len(p.inter.Raw) - 1
	if read := readPEMCertificates(bundle.Bytes(), false, budget); len(read.certs) != 0 || budget.skipped != 1 {
		t.Fatalf("expected the budget a rejected block spent to keep the next one out, got %d certificates and %d skips", len(read.certs), budget.skipped)
	}
}

func TestKubernetesSecretChainsReadPEMBlocksWithHeaders(t *testing.T) {
	p := newTestPKI(t)
	// The cluster's TLS loader serves a leaf whose block has headers, so the scan must read it too.
	headered := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"Comment": "served leaf", "X-Padding": "x"}, Bytes: p.inter.Raw})
	plain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.root.Raw})
	malformed := []byte("-----BEGIN CERTIFICATE-----\n!!!not base64!!!\n-----END CERTIFICATE-----\n")

	for _, budget := range []*certificateParseBudget{newCertificateParseBudget(), nil} {
		read := readPEMCertificates(slices.Concat(malformed, headered, plain), false, budget)
		if len(read.certs) != 2 || !read.certs[0].Equal(p.inter) || !read.certs[1].Equal(p.root) {
			t.Fatalf("expected the block with headers and the one without, in order, got %d certificates", len(read.certs))
		}
	}
}

func TestKubernetesSecretChainsSkipAHeaderOnlyBlockAsGoDoes(t *testing.T) {
	p := newTestPKI(t)
	headerOnly := "-----BEGIN CERTIFICATE-----\nComment: no body\n-----END CERTIFICATE-----\n"
	bundle := headerOnly + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.leaf.Raw})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.inter.Raw}))

	keyDER, err := x509.MarshalECPrivateKey(p.leafKey)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(bundle), pem.EncodeToMemory(&pem.Block{Type: "EC " + "PRIVATE KEY", Bytes: keyDER}))
	if err != nil || !bytes.Equal(pair.Certificate[0], p.leaf.Raw) {
		t.Fatalf("expected Go's TLS loader to serve the leaf after the header-only block, got %v", err)
	}

	status, chains := kubernetesSecretChains(base64.StdEncoding.EncodeToString([]byte(bundle)), "", newSignatureChecker(maxSignatureChecks), newCertificateParseBudget())
	if status != StatusOK || len(chains) != 1 {
		t.Fatalf("expected the leaf's chain, got %s with %d chains", status, len(chains))
	}
	assertChain(t, chains[0], ChainKindLeaf, p.leaf, p.inter)
}

func TestKubernetesSecretChainsReadHeadersWithoutAMapEntryEach(t *testing.T) {
	p := newTestPKI(t)
	headers := map[string]string{}
	for i := 0; i < 10000; i++ {
		headers[fmt.Sprintf("X-Header-%d", i)] = "v"
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: headers, Bytes: p.leaf.Raw})

	budget := newCertificateParseBudget()
	allocs := testing.AllocsPerRun(3, func() {
		if decoded, _ := budget.nextPEMBlock(block); decoded == nil || !bytes.Equal(decoded.Bytes, p.leaf.Raw) {
			t.Fatal("expected the certificate in the block")
		}
	})
	if allocs > 10 {
		t.Fatalf("expected no allocation per header line, got %.0f allocations", allocs)
	}
}

// pemDifferentialPieces build inputs that exercise every branch of pem.Decode: valid and malformed BEGIN and END
// lines, header lines, stray markers, carriage returns, and text that runs into a marker without a newline.
var pemDifferentialPieces = []string{
	"-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----", "-----BEGIN CERTIFICATE----- \r\n",
	"-----BEGIN CERTIFICATE\n", "-----BEGIN X-----\n", "-----BEGIN ",
	"-----END CERTIFICATE-----\n", "\n-----END CERTIFICATE-----\n", "-----END CERTIFICATE-----", "-----END CERTIFICATE-----: c\n",
	"-----END CERTIFICATE----- junk\n", "-----END CERTIFICATE----- \t\r\n", "-----END X-----\n", "\n-----END ", "-----END ",
	"A: b\n", "Proc-Type: 4,ENCRYPTED\n", ":\n", "AAAA\n", "QUJD\n", "QUJDRA==\n", "!!\n", "QU JD\n",
	"\n", "\r\n", " ", "\t", "comment ",
}

func pemBlocks(data []byte, next func([]byte) (*pem.Block, []byte)) []string {
	var blocks []string
	for len(blocks) < 64 {
		var block *pem.Block
		block, data = next(data)
		if block == nil {
			break
		}
		blocks = append(blocks, block.Type+":"+base64.StdEncoding.EncodeToString(block.Bytes))
	}
	return blocks
}

func TestKubernetesPEMScannerMatchesPEMDecode(t *testing.T) {
	cases := 50000
	if n, err := strconv.Atoi(os.Getenv("PEM_DIFFERENTIAL_CASES")); err == nil {
		cases = n
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < cases; i++ {
		var data []byte
		for n := 1 + rng.IntN(14); n > 0; n-- {
			data = append(data, pemDifferentialPieces[rng.IntN(len(pemDifferentialPieces))]...)
		}
		budget := newCertificateParseBudget()
		got := pemBlocks(data, budget.nextPEMBlock)
		want := pemBlocks(data, pem.Decode)
		if !slices.Equal(got, want) {
			t.Fatalf("for %q the scanner found %v, pem.Decode found %v", data, got, want)
		}
	}
}

func FuzzKubernetesPEMScannerMatchesPEMDecode(f *testing.F) {
	for _, piece := range pemDifferentialPieces {
		f.Add([]byte(piece + "AAAA\n" + piece))
	}
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nA: b\n\nQUJD\n-----END CERTIFICATE-----\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		budget := newCertificateParseBudget()
		if got, want := pemBlocks(data, budget.nextPEMBlock), pemBlocks(data, pem.Decode); !slices.Equal(got, want) {
			t.Fatalf("for %q the scanner found %v, pem.Decode found %v", data, got, want)
		}
	})
}

func TestKubernetesSecretChainsFindPEMBlocksWhereGoDoes(t *testing.T) {
	p := newTestPKI(t)
	block := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	for name, tc := range map[string]struct {
		data []byte
		want []*x509.Certificate
	}{
		"BEGIN inside a line":         {slices.Concat([]byte("comment "), block(p.inter), block(p.leaf)), []*x509.Certificate{p.leaf}},
		"END marker before a BEGIN":   {slices.Concat([]byte("\n-----END "), block(p.leaf), block(p.inter), block(p.root)), []*x509.Certificate{p.leaf, p.inter, p.root}},
		"END line that ends no block": {slices.Concat([]byte("text\n-----END CERTIFICATE-----\n"), block(p.leaf)), []*x509.Certificate{p.leaf}},
		"END line read as a header": {
			slices.Concat(block(p.leaf), []byte("-----BEGIN CERTIFICATE-----\nA: b\n-----END CERTIFICATE-----: c\n"), block(p.inter)),
			[]*x509.Certificate{p.leaf},
		},
		"block that does not decode": {slices.Concat([]byte("-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n"), block(p.leaf)), []*x509.Certificate{p.leaf}},
	} {
		t.Run(name, func(t *testing.T) {
			got := readPEMCertificates(tc.data, false, newCertificateParseBudget()).certs
			fromDecode := readPEMCertificates(tc.data, false, nil).certs
			if len(got) != len(tc.want) || len(fromDecode) != len(tc.want) {
				t.Fatalf("expected %d certificates, got %d (pem.Decode found %d)", len(tc.want), len(got), len(fromDecode))
			}
			for i := range tc.want {
				if !got[i].Equal(tc.want[i]) || !fromDecode[i].Equal(tc.want[i]) {
					t.Fatalf("certificate %d differs from what pem.Decode finds", i)
				}
			}
		})
	}
}

func TestKubernetesSecretChainsReadUnmatchedBeginLinesInLinearTime(t *testing.T) {
	p := newTestPKI(t)
	begins := bytes.Repeat([]byte("-----BEGIN CERTIFICATE-----\n"), 50000)
	real := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.leaf.Raw})

	start := time.Now()
	withoutEnd := readPEMCertificates(begins, false, newCertificateParseBudget())
	withEnd := readPEMCertificates(slices.Concat(begins, real), false, newCertificateParseBudget())
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("expected one pass over 50,000 unmatched BEGIN lines, took %s", elapsed)
	}
	if len(withoutEnd.certs) != 0 || len(withEnd.certs) != 1 || !withEnd.certs[0].Equal(p.leaf) {
		t.Fatalf("expected no certificate without an END line and the real one after them, got %d and %d", len(withoutEnd.certs), len(withEnd.certs))
	}
}
