package certscan

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func chainDER(t *testing.T, resp StoreScanResponse, r StoreCertificateResult) [][]byte {
	t.Helper()
	if len(r.Chains) != 1 {
		t.Fatalf("expected one chain, got %d", len(r.Chains))
	}
	out := make([][]byte, 0, len(r.Chains[0].Indexes))
	for _, idx := range r.Chains[0].Indexes {
		out = append(out, resp.Pool[idx])
	}
	return out
}

func TestBuildStoreResultsCompletesChainFromIssuerStores(t *testing.T) {
	p := newTestPKI(t)
	resp := BuildStoreResults([]StoreCertificate{
		{Store: "CA", Thumbprint: "BB", DER: p.inter.Raw},
		{Store: "Root", Thumbprint: "CC", DER: p.root.Raw},
		{Store: "My", Thumbprint: "AA", HasPrivateKey: true, Requested: true, DER: p.leaf.Raw},
	})

	if len(resp.Certificates) != 1 {
		t.Fatalf("expected only the requested certificate, got %d results", len(resp.Certificates))
	}
	r := resp.Certificates[0]
	if r.Status != StatusOK || !r.HasPrivateKey || r.Store != "My" || r.Thumbprint != "AA" || r.Chains[0].Kind != ChainKindLeaf {
		t.Fatalf("unexpected result: %+v", r)
	}
	got := chainDER(t, resp, r)
	if len(got) != 3 || !bytes.Equal(got[0], p.leaf.Raw) || !bytes.Equal(got[1], p.inter.Raw) || !bytes.Equal(got[2], p.root.Raw) {
		t.Fatalf("expected leaf, intermediate, root; got %d certificates", len(got))
	}
}

func TestBuildStoreResultsSharesIssuersInThePool(t *testing.T) {
	p := newTestPKI(t)
	second := mustCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "web.example.com"}, DNSNames: []string{"web.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
	}, p.inter, &p.leafKey.PublicKey, p.interKey)
	resp := BuildStoreResults([]StoreCertificate{
		{Store: "CA", Thumbprint: "BB", DER: p.inter.Raw},
		{Store: "Root", Thumbprint: "CC", DER: p.root.Raw},
		{Store: "My", Thumbprint: "AA", Requested: true, DER: p.leaf.Raw},
		{Store: "My", Thumbprint: "DD", Requested: true, DER: second.Raw},
	})
	if len(resp.Certificates) != 2 || len(resp.Pool) != 4 {
		t.Fatalf("expected 2 results over a pool of 4 unique certificates, got %d results and %d pooled", len(resp.Certificates), len(resp.Pool))
	}
}

func TestBuildStoreResultsPrefersValidSelfSignedRootOverExpiredCrossSign(t *testing.T) {
	p := newTestPKI(t)
	oldRootKey := mustKey(t)
	oldRootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(20), Subject: pkix.Name{CommonName: "Old Root"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{9},
	}
	oldRoot := mustCert(t, oldRootTmpl, oldRootTmpl, &oldRootKey.PublicKey, oldRootKey)
	crossSigned := mustCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(21), Subject: p.root.Subject,
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{1},
	}, oldRoot, &p.rootKey.PublicKey, oldRootKey)

	resp := BuildStoreResults([]StoreCertificate{
		{Store: "CA", Thumbprint: "XS", DER: crossSigned.Raw},
		{Store: "CA", Thumbprint: "BB", DER: p.inter.Raw},
		{Store: "Root", Thumbprint: "OR", DER: oldRoot.Raw},
		{Store: "Root", Thumbprint: "CC", DER: p.root.Raw},
		{Store: "My", Thumbprint: "AA", Requested: true, DER: p.leaf.Raw},
	})
	got := chainDER(t, resp, resp.Certificates[0])
	if len(got) != 3 || !bytes.Equal(got[2], p.root.Raw) {
		t.Fatalf("expected the chain to end at the valid self-signed root, got %d certificates", len(got))
	}
}

func TestBuildStoreResultsStopsAtTheResponseBudget(t *testing.T) {
	p := newTestPKI(t)
	certs := []StoreCertificate{{Store: "Root", Thumbprint: "CC", DER: p.root.Raw}, {Store: "CA", Thumbprint: "BB", DER: p.inter.Raw}}
	for i := 0; i < 5; i++ {
		leaf := mustCert(t, &x509.Certificate{
			SerialNumber: big.NewInt(int64(100 + i)), Subject: pkix.Name{CommonName: "leaf"}, DNSNames: []string{"leaf.example.com"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
		}, p.inter, &p.leafKey.PublicKey, p.interKey)
		certs = append(certs, StoreCertificate{Store: "My", Thumbprint: string(rune('A' + i)), Requested: true, DER: leaf.Raw})
	}
	budget := len(p.root.Raw) + len(p.inter.Raw) + 2*len(certs[2].DER) + 10
	resp := buildStoreResults(certs, budget, maxSignatureChecks, time.Now())
	if resp.TruncatedReason != TruncatedResponseSize || len(resp.Certificates) != 2 {
		t.Fatalf("expected 2 results and a responseSize cut, got %d results and %q", len(resp.Certificates), resp.TruncatedReason)
	}
}

func TestBuildStoreResultsReportsRequestedCAAsCAChain(t *testing.T) {
	p := newTestPKI(t)
	resp := BuildStoreResults([]StoreCertificate{
		{Store: "Root", Thumbprint: "CC", Requested: true, DER: p.root.Raw},
	})
	if len(resp.Certificates) != 1 || resp.Certificates[0].Chains[0].Kind != ChainKindCA || len(resp.Certificates[0].Chains[0].Indexes) != 1 {
		t.Fatalf("expected a single CA chain, got %+v", resp.Certificates)
	}
}

func TestBuildStoreResultsTreatsAKeyOwningCAAsALeaf(t *testing.T) {
	p := newTestPKI(t)
	resp := BuildStoreResults([]StoreCertificate{
		{Store: "Root", Thumbprint: "CC", DER: p.root.Raw},
		{Store: "My", Thumbprint: "BB", HasPrivateKey: true, Requested: true, DER: p.inter.Raw},
	})
	r := resp.Certificates[0]
	if r.Chains[0].Kind != ChainKindLeaf {
		t.Fatalf("expected a key-owning CA certificate to be a leaf, got %q", r.Chains[0].Kind)
	}
	if got := chainDER(t, resp, r); len(got) != 2 || !bytes.Equal(got[1], p.root.Raw) {
		t.Fatalf("expected the chain to reach the root, got %d certificates", len(got))
	}
}

func TestBuildStoreResultsMarksUnparseableCertificates(t *testing.T) {
	resp := BuildStoreResults([]StoreCertificate{
		{Store: "My", Thumbprint: "DD", Requested: true, DER: []byte{0x30, 0x03, 0x02, 0x01, 0x01}},
	})
	if len(resp.Certificates) != 1 || resp.Certificates[0].Status != StatusParseError || len(resp.Certificates[0].Chains) != 0 {
		t.Fatalf("expected a parse error, got %+v", resp.Certificates)
	}
}

func TestBuildStoreResultsDedupesByStoreAndThumbprint(t *testing.T) {
	p := newTestPKI(t)
	resp := BuildStoreResults([]StoreCertificate{
		{Store: "My", Thumbprint: "AA", Requested: true, DER: p.leaf.Raw},
		{Store: "My", Thumbprint: "AA", Requested: true, DER: p.leaf.Raw},
		{Store: "WebHosting", Thumbprint: "AA", Requested: true, DER: p.leaf.Raw},
	})
	if len(resp.Certificates) != 2 {
		t.Fatalf("expected one result per store, got %d", len(resp.Certificates))
	}
}

func caTemplate(serial int64, name string, ski byte, notAfter time.Time) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-72 * time.Hour), NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{ski},
	}
}

func TestBuildStoreResultsPicksTheCAThatSignedTheLeaf(t *testing.T) {
	realKey, otherKey, leafKey := mustKey(t), mustKey(t), mustKey(t)
	realTmpl := caTemplate(30, "Shared CA", 31, time.Now().Add(-time.Hour))
	realCA := mustCert(t, realTmpl, realTmpl, &realKey.PublicKey, realKey)
	otherTmpl := caTemplate(32, "Shared CA", 33, time.Now().Add(24*time.Hour))
	otherCA := mustCert(t, otherTmpl, otherTmpl, &otherKey.PublicKey, otherKey)

	signer := *realCA
	signer.SubjectKeyId = nil
	leaf := mustCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(34), Subject: pkix.Name{CommonName: "app.example.com"}, DNSNames: []string{"app.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
	}, &signer, &leafKey.PublicKey, realKey)
	if len(leaf.AuthorityKeyId) != 0 {
		t.Fatal("test setup: the leaf must not carry an authority key ID")
	}

	resp := BuildStoreResults([]StoreCertificate{
		{Store: "Root", Thumbprint: "OT", DER: otherCA.Raw},
		{Store: "Root", Thumbprint: "RE", DER: realCA.Raw},
		{Store: "My", Thumbprint: "LF", Requested: true, DER: leaf.Raw},
	})
	got := chainDER(t, resp, resp.Certificates[0])
	if len(got) != 2 || !bytes.Equal(got[1], realCA.Raw) {
		t.Fatal("expected the chain to use the expired CA that actually signed the leaf")
	}
}

func TestBuildStoreResultsFollowsARolloverCertificateToTheOldRoot(t *testing.T) {
	oldKey, newKey, interKey, leafKey := mustKey(t), mustKey(t), mustKey(t), mustKey(t)
	oldTmpl := caTemplate(40, "Rollover Root", 41, time.Now().Add(24*time.Hour))
	oldRoot := mustCert(t, oldTmpl, oldTmpl, &oldKey.PublicKey, oldKey)
	newWithOld := mustCert(t, caTemplate(42, "Rollover Root", 43, time.Now().Add(24*time.Hour)), oldRoot, &newKey.PublicKey, oldKey)
	inter := mustCert(t, caTemplate(44, "Rollover Issuing CA", 45, time.Now().Add(24*time.Hour)), newWithOld, &interKey.PublicKey, newKey)
	leaf := mustCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(46), Subject: pkix.Name{CommonName: "svc.example.com"}, DNSNames: []string{"svc.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
	}, inter, &leafKey.PublicKey, interKey)

	resp := BuildStoreResults([]StoreCertificate{
		{Store: "Root", Thumbprint: "OR", DER: oldRoot.Raw},
		{Store: "CA", Thumbprint: "NO", DER: newWithOld.Raw},
		{Store: "CA", Thumbprint: "IN", DER: inter.Raw},
		{Store: "My", Thumbprint: "LF", Requested: true, DER: leaf.Raw},
	})
	got := chainDER(t, resp, resp.Certificates[0])
	if len(got) != 4 || !bytes.Equal(got[2], newWithOld.Raw) || !bytes.Equal(got[3], oldRoot.Raw) {
		t.Fatalf("expected leaf, intermediate, rollover certificate, old root; got %d certificates", len(got))
	}
}

func TestSignatureCheckerVerifiesSharedIssuersOnce(t *testing.T) {
	p := newTestPKI(t)
	var certs []StoreCertificate
	for i := 0; i < 20; i++ {
		leaf := mustCert(t, &x509.Certificate{
			SerialNumber: big.NewInt(int64(200 + i)), Subject: pkix.Name{CommonName: "leaf"}, DNSNames: []string{"leaf.example.com"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
		}, p.inter, &p.leafKey.PublicKey, p.interKey)
		certs = append(certs, StoreCertificate{DER: leaf.Raw})
	}
	issuers := newIssuerIndex([]*x509.Certificate{p.inter, p.root})
	checker := newSignatureChecker(maxSignatureChecks)
	for _, c := range certs {
		leaf, err := x509.ParseCertificate(c.DER)
		if err != nil {
			t.Fatal(err)
		}
		if _, chain := chainForStoreCertificate(leaf, false, issuers, checker, time.Now()); len(chain) != 3 {
			t.Fatalf("expected a 3-certificate chain, got %d", len(chain))
		}
	}
	if used := maxSignatureChecks - checker.remaining; used > len(certs)+3 {
		t.Fatalf("expected about one check per leaf plus the shared issuers, used %d", used)
	}
}

func TestSignedByRefusesAnRSAKeyPastTheSizeLimit(t *testing.T) {
	p := newTestPKI(t)
	// Go refuses MD5 before it looks at the key, so only the size check can tell these two keys apart.
	child := *p.leaf
	child.SignatureAlgorithm = x509.MD5WithRSA
	rsaIssuer := func(bits int) *x509.Certificate {
		n := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), big.NewInt(1))
		return &x509.Certificate{Subject: p.inter.Subject, PublicKey: &rsa.PublicKey{N: n, E: 65537}}
	}

	if ok, checked := signedBy(&child, rsaIssuer(maxRSAKeyBits)); !ok || checked {
		t.Fatalf("expected a key at the limit to match by name, got ok=%v checked=%v", ok, checked)
	}
	if ok, checked := signedBy(&child, rsaIssuer(maxRSAKeyBits+1)); ok || checked {
		t.Fatalf("expected a key past the limit to sign nothing, got ok=%v checked=%v", ok, checked)
	}
}

func TestBuildStoreResultsMatchesByNamePastTheSignatureBudget(t *testing.T) {
	p := newTestPKI(t)
	resp := buildStoreResults([]StoreCertificate{
		{Store: "CA", Thumbprint: "BB", DER: p.inter.Raw},
		{Store: "Root", Thumbprint: "CC", DER: p.root.Raw},
		{Store: "My", Thumbprint: "AA", Requested: true, DER: p.leaf.Raw},
	}, maxStoreResponseBytes, 0, time.Now())
	if got := chainDER(t, resp, resp.Certificates[0]); len(got) != 3 || !bytes.Equal(got[2], p.root.Raw) {
		t.Fatalf("expected the name-matched chain to reach the root, got %d certificates", len(got))
	}
}
