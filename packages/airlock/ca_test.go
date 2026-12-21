package airlock

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testCA(t *testing.T) *certAuthority {
	t.Helper()
	ca, err := loadCA(caFiles(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func caFiles(dir string) TLS {
	return TLS{CACert: filepath.Join(dir, "ca.crt"), CAKey: filepath.Join(dir, "ca.key")}
}

// writeCA writes a CA as a user would bring one. edit changes the certificate before it is signed.
func writeCA(t *testing.T, files TLS, key crypto.Signer, keyPEM []byte, edit func(*x509.Certificate)) {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "A CA from the user"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if edit != nil {
		edit(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(files.CACert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(files.CAKey, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func rsaKey(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func ecKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func verifies(t *testing.T, ca *certAuthority, host string) *x509.Certificate {
	t.Helper()
	leaf, err := ca.leaf(host)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: host}); err != nil {
		t.Fatalf("a client that trusts the CA refuses the certificate for %s: %v", host, err)
	}
	return leaf.Leaf
}

func TestCAIsCreatedWhenBothFilesAreMissing(t *testing.T) {
	files := caFiles(t.TempDir())
	ca, err := loadCA(files)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.cert.IsCA || time.Until(ca.cert.NotAfter) < caLifetime-time.Hour {
		t.Errorf("the created certificate: CA %v, valid until %s", ca.cert.IsCA, ca.cert.NotAfter)
	}
	// Windows has no owner-only mode bits.
	if info, err := os.Stat(files.CAKey); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Errorf("the key file: %v, mode %v, want 0600", err, info.Mode().Perm())
	}
	verifies(t, ca, "api.example.com")

	// A restart must keep the CA that clients already trust.
	again, err := loadCA(files)
	if err != nil || !again.cert.Equal(ca.cert) {
		t.Errorf("the second start did not load the same CA: %v", err)
	}
}

func TestCAFromTheUser(t *testing.T) {
	rsaSigner, rsaPEM := rsaKey(t)
	ecSigner, ecPEM := ecKey(t)
	for name, key := range map[string]struct {
		signer crypto.Signer
		pem    []byte
	}{"RSA": {rsaSigner, rsaPEM}, "ECDSA": {ecSigner, ecPEM}} {
		t.Run(name, func(t *testing.T) {
			files := caFiles(t.TempDir())
			writeCA(t, files, key.signer, key.pem, nil)
			ca, err := loadCA(files)
			if err != nil {
				t.Fatal(err)
			}
			verifies(t, ca, "api.example.com")
		})
	}
}

// A CA that is limited to certificates for servers is what Airlock needs.
func TestCAForServerCertificates(t *testing.T) {
	files := caFiles(t.TempDir())
	signer, keyPEM := ecKey(t)
	writeCA(t, files, signer, keyPEM, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} })
	ca, err := loadCA(files)
	if err != nil {
		t.Fatal(err)
	}
	verifies(t, ca, "api.example.com")
}

// The CA is only created when both files are missing, so a creation that fails must leave no file: one file
// alone would stop every later start.
func TestFailedCACreationLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	files := TLS{CACert: filepath.Join(dir, "none", "ca.crt"), CAKey: filepath.Join(dir, "ca.key")}
	if _, err := loadCA(files); err == nil || !strings.Contains(err.Error(), "tls.caCert can't be created") {
		t.Fatalf("error = %v, want the certificate file refused", err)
	}
	if _, err := os.Stat(files.CAKey); err == nil {
		t.Error("the key file is left, with no certificate")
	}
}

func TestLeafCertificates(t *testing.T) {
	ca := testCA(t)
	first, err := ca.leaf("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if second, _ := ca.leaf("api.example.com"); second != first {
		t.Error("the second handshake for a host made a new certificate")
	}
	if len(first.Certificate) != 2 || string(first.Certificate[1]) != string(ca.cert.Raw) {
		t.Error("the chain does not end with the CA")
	}
	// A common name holds 64 characters. A longer host name is still a valid server name.
	verifies(t, ca, strings.Repeat("a", 60)+"."+strings.Repeat("b", 60)+".example.com")

	// The cache has a limit, because a workload chooses the names. Past it, hosts still get certificates.
	for i := 0; i <= maxLeaves; i++ {
		if _, err := ca.leaf(strings.Repeat("x", i%50+1) + "." + big.NewInt(int64(i)).String() + ".example.com"); err != nil {
			t.Fatal(err)
		}
	}
	if len(ca.leaves) > maxLeaves {
		t.Errorf("the cache holds %d certificates, over its limit of %d", len(ca.leaves), maxLeaves)
	}

	// A certificate that is valid for longer than its CA fails at the client.
	files := caFiles(t.TempDir())
	signer, keyPEM := ecKey(t)
	writeCA(t, files, signer, keyPEM, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(2 * time.Hour) })
	short, err := loadCA(files)
	if err != nil {
		t.Fatal(err)
	}
	if leaf := verifies(t, short, "api.example.com"); leaf.NotAfter.After(short.cert.NotAfter) {
		t.Errorf("the certificate is valid until %s, after its CA ends at %s", leaf.NotAfter, short.cert.NotAfter)
	}
}

// A CA that can't be used stops the start. The error names the config field and never the path or the file
// content: someone can paste a key where a path belongs.
func TestCAThatCanNotBeUsed(t *testing.T) {
	signer, keyPEM := ecKey(t)
	_, otherPEM := ecKey(t)
	cases := map[string]struct {
		prepare func(t *testing.T, files TLS)
		want    string
	}{
		"only the certificate exists": {func(t *testing.T, files TLS) {
			writeCA(t, files, signer, keyPEM, nil)
			os.Remove(files.CAKey)
		}, "tls.caKey can't be read"},
		"only the key exists": {func(t *testing.T, files TLS) {
			writeCA(t, files, signer, keyPEM, nil)
			os.Remove(files.CACert)
		}, "tls.caCert can't be read"},
		"the key of another certificate": {func(t *testing.T, files TLS) {
			writeCA(t, files, signer, otherPEM, nil)
		}, "tls.caCert and tls.caKey must hold"},
		"a file that is not PEM": {func(t *testing.T, files TLS) {
			writeCA(t, files, signer, []byte("hunter2-not-a-key"), nil)
		}, "tls.caCert and tls.caKey must hold"},
		"a certificate that is no CA": {func(t *testing.T, files TLS) {
			writeCA(t, files, signer, keyPEM, func(c *x509.Certificate) { c.IsCA, c.KeyUsage = false, x509.KeyUsageDigitalSignature })
		}, "tls.caCert is not a CA certificate"},
		"a CA that may not sign certificates": {func(t *testing.T, files TLS) {
			writeCA(t, files, signer, keyPEM, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCRLSign })
		}, "tls.caCert is not a CA certificate"},
		"a CA for client certificates only": {func(t *testing.T, files TLS) {
			writeCA(t, files, signer, keyPEM, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} })
		}, "tls.caCert is a CA that may not sign certificates for servers"},
		"an expired CA": {func(t *testing.T, files TLS) {
			writeCA(t, files, signer, keyPEM, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) })
		}, "tls.caCert is expired or not valid yet"},
		"a directory that does not exist": {func(t *testing.T, files TLS) {}, "tls.caKey can't be created"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "hunter2-dir")
			files := caFiles(dir)
			if name != "a directory that does not exist" {
				if err := os.Mkdir(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			tc.prepare(t, files)
			_, err := loadCA(files)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to mention %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Errorf("the error repeats a path or the content of a file: %v", err)
			}
		})
	}
}
