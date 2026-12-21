package cmd

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// csrSigningServer stands in for Infisical: it signs the CSR of each issue or renew request, so a
// test can check that the certificate the agent writes is for the key it wrote.
type csrSigningServer struct {
	mu sync.Mutex

	caKey *ecdsa.PrivateKey
	ca    *x509.Certificate

	issuePending  bool
	renewStatus   int
	renewPending  bool
	renewEmpty    bool
	requestStatus string
	requestError  string
	renewedBy     string

	issueBodies []api.IssueCertificateRequest
	renewBodies []api.RenewCertificateRequest
	pendingCSR  string
	serial      int64
}

func (s *csrSigningServer) start(t *testing.T) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	s.caKey = key
	s.ca = &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true,
		BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour)}
	s.serial = 0x100

	// A failed check answers with an error and fails the test with t.Errorf: require would stop only
	// the handler's goroutine, and the agent would see a dropped connection instead.
	fixtureError := func(w http.ResponseWriter, err error) {
		t.Errorf("fake Infisical: %v", err)
		http.Error(w, `{"message":"fixture check failed"}`, http.StatusInternalServerError)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/cert-manager/certificates":
			var body api.IssueCertificateRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				fixtureError(w, err)
				return
			}
			s.issueBodies = append(s.issueBodies, body)
			if s.issuePending {
				s.pendingCSR = body.CSR
				_ = json.NewEncoder(w).Encode(api.CertificateResponse{CertificateRequestID: "req-1", Status: api.CertificateRequestStatusPendingApproval})
				return
			}
			data, err := s.sign(body.CSR)
			if err != nil {
				fixtureError(w, err)
				return
			}
			_ = json.NewEncoder(w).Encode(api.CertificateResponse{Certificate: &data})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/renew"):
			var body api.RenewCertificateRequest
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				fixtureError(w, err)
				return
			}
			s.renewBodies = append(s.renewBodies, body)
			if s.renewStatus != 0 {
				http.Error(w, `{"message":"refused"}`, s.renewStatus)
				return
			}
			if s.renewEmpty {
				_, _ = w.Write([]byte("{}"))
				return
			}
			if s.renewPending {
				s.pendingCSR = body.CSR
				_ = json.NewEncoder(w).Encode(api.RenewCertificateResponse{CertificateRequestID: "req-1", Status: api.CertificateRequestStatusPending})
				return
			}
			data, err := s.sign(body.CSR)
			if err != nil {
				fixtureError(w, err)
				return
			}
			_ = json.NewEncoder(w).Encode(api.RenewCertificateResponse{Certificate: data.Certificate, SerialNumber: data.SerialNumber, CertificateID: data.CertificateID})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/cert-manager/certificates/certificate-requests/req-1":
			response := api.GetCertificateRequestResponse{Status: s.requestStatus}
			if s.requestError != "" {
				response.ErrorMessage = &s.requestError
			}
			if s.requestStatus == api.CertificateRequestStatusIssued {
				data, err := s.sign(s.pendingCSR)
				if err != nil {
					fixtureError(w, err)
					return
				}
				response.Certificate, response.SerialNumber, response.CertificateID = &data.Certificate, &data.SerialNumber, &data.CertificateID
			}
			_ = json.NewEncoder(w).Encode(response)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/cert-manager/certificates/"):
			var resp api.RetrieveCertificateResponse
			resp.Certificate.ID = strings.TrimPrefix(r.URL.Path, "/v1/cert-manager/certificates/")
			resp.Certificate.Status = string(api.CertificateStatusActive)
			resp.Certificate.SerialNumber = big.NewInt(s.serial).Text(16)
			resp.Certificate.NotBefore = time.Now().Add(-time.Hour)
			resp.Certificate.NotAfter = time.Now().Add(10 * time.Minute)
			resp.Certificate.RenewedByCertificateID = s.renewedBy
			_ = json.NewEncoder(w).Encode(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	withMockInfisicalURL(t, server.URL)
}

// sign refuses a request that holds anything besides one CSR block, so no test passes while the agent
// sends its key along with the request.
func (s *csrSigningServer) sign(csrPEM string) (api.CertificateData, error) {
	block, rest := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return api.CertificateData{}, fmt.Errorf("the request carries no CSR")
	}
	if strings.Count(csrPEM, "-----BEGIN") != 1 || len(bytes.TrimSpace(rest)) > 0 {
		return api.CertificateData{}, fmt.Errorf("the request carries more than its CSR")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return api.CertificateData{}, err
	}
	if err := csr.CheckSignature(); err != nil {
		return api.CertificateData{}, err
	}

	s.serial++
	template := &x509.Certificate{SerialNumber: big.NewInt(s.serial), Subject: csr.Subject, DNSNames: csr.DNSNames,
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtraExtensions: csr.Extensions}
	der, err := x509.CreateCertificate(rand.Reader, template, s.ca, csr.PublicKey, s.caKey)
	if err != nil {
		return api.CertificateData{}, err
	}
	return api.CertificateData{
		Certificate:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		SerialNumber:  big.NewInt(s.serial).Text(16),
		CertificateID: fmt.Sprintf("cert-%d", s.serial),
	}, nil
}

func (s *csrSigningServer) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.issueBodies), len(s.renewBodies)
}

func newLocalKeyTestConfig(dir string) *AgentCertificateConfig {
	cfg := newResumeTestConfig(dir)
	cfg.PrivateKeySource = new(privateKeySourceLocal)
	cfg.Attributes = &CertificateAttributes{CommonName: "local.example.com", TTL: "1h"}
	cfg.Lifecycle = CertificateLifecycleConfig{RenewBeforeExpiry: "30m", FailureRetryInterval: "1m"}
	return cfg
}

func newLocalKeyTestManager(cfg *AgentCertificateConfig, state *CertificateState) (*AgentManager, *AgentCertificateConfig) {
	tm := newResumeTestManager(cfg)
	tm.retryConfig = &RetryConfig{MaxRetries: intPtr(0)}
	tm.certificateStates[1] = state
	return tm, &tm.certificates[0].Certificate
}

func parsePEMBlock(t *testing.T, contents string, blockType string) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(contents))
	require.NotNil(t, block)
	require.Equal(t, blockType, block.Type)
	return block.Bytes
}

func publicKeyOfKeyPEM(t *testing.T, contents string) crypto.PublicKey {
	t.Helper()
	key, err := x509.ParsePKCS8PrivateKey(parsePEMBlock(t, contents, "PRIVATE KEY"))
	require.NoError(t, err)
	return key.(crypto.Signer).Public()
}

// requireMatchingPair returns the public key of the certificate on disk, which must be for the key on disk.
func requireMatchingPair(t *testing.T, cfg *AgentCertificateConfig) crypto.PublicKey {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(cfg.FileConfig.Certificate.Path, cfg.FileConfig.PrivateKey.Path)
	require.NoError(t, err)
	return pair.Leaf.PublicKey
}

func samePublicKey(a, b crypto.PublicKey) bool {
	return a.(interface{ Equal(crypto.PublicKey) bool }).Equal(b)
}

// waitForHooks returns once every hook queued so far for the certificate has run, since one
// certificate's hooks run in order.
func waitForHooks(t *testing.T, tm *AgentManager) {
	t.Helper()
	done := make(chan struct{})
	tm.runHookInOrder(1, func() { close(done) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the queued hooks did not finish")
	}
}

func countLines(t *testing.T, path string) int {
	t.Helper()
	contents, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return 0
	}
	require.NoError(t, err)
	return strings.Count(string(contents), "\n")
}

// The agent's messages list the command's names, so each of them needs an encoding here.
func TestLocalKeyTables_CoverTheNamesTheCommandsList(t *testing.T) {
	assert.ElementsMatch(t, certClassicalKeyAlgorithms, slices.Collect(maps.Keys(localKeyTypes)))
	assert.Contains(t, certClassicalKeyAlgorithms, defaultLocalKeyAlgorithm)

	signatures := slices.Concat(slices.Collect(maps.Keys(rsaSignatureAlgorithms)), slices.Collect(maps.Keys(ecdsaSignatureAlgorithms)))
	classicalSignatures := slices.DeleteFunc(slices.Clone(certSignatureAlgorithms), func(name string) bool {
		return slices.Contains(certPostQuantumAlgorithms, name)
	})
	assert.ElementsMatch(t, classicalSignatures, signatures)

	assert.ElementsMatch(t, certKeyUsages, slices.Collect(maps.Keys(localKeyUsages)))
	assert.ElementsMatch(t, localExtendedKeyUsageNames, slices.Collect(maps.Keys(localExtendedKeyUsages)))
}

func TestNewLocalKeyAndCSR_CarriesNamesAndUsages(t *testing.T) {
	csrPEM, keyPEM, err := newLocalKeyAndCSR(&CertificateAttributes{
		CommonName:        "a.example.com",
		AltNames:          []string{"a.example.com", "b.example.com"},
		KeyUsages:         []string{"digital_signature", "key_encipherment", "decipher_only"},
		ExtendedKeyUsages: []string{"client_auth", "server_auth"},
	})
	require.NoError(t, err)

	csr, err := x509.ParseCertificateRequest(parsePEMBlock(t, csrPEM, "CERTIFICATE REQUEST"))
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	assert.Equal(t, "a.example.com", csr.Subject.CommonName)
	assert.Equal(t, []string{"a.example.com", "b.example.com"}, csr.DNSNames)

	assert.True(t, samePublicKey(publicKeyOfKeyPEM(t, keyPEM), csr.PublicKey))

	// Go reads the requested extensions back only from a certificate, so sign one with them.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), ExtraExtensions: csr.Extensions}
	der, err := x509.CreateCertificate(rand.Reader, template, template, csr.PublicKey, caKey)
	require.NoError(t, err)
	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	assert.Equal(t, x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment|x509.KeyUsageDecipherOnly, certificate.KeyUsage)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, certificate.ExtKeyUsage)
}

func TestNewLocalKeyAndCSR_MakesTheConfiguredKeyAndSignature(t *testing.T) {
	cases := []struct {
		attributes CertificateAttributes
		rsaBits    int
		curve      elliptic.Curve
		signature  x509.SignatureAlgorithm
	}{
		{attributes: CertificateAttributes{}, rsaBits: 2048, signature: x509.SHA256WithRSA},
		{attributes: CertificateAttributes{KeyAlgorithm: "RSA_3072", SignatureAlgorithm: "RSA-SHA384"}, rsaBits: 3072, signature: x509.SHA384WithRSA},
		{attributes: CertificateAttributes{KeyAlgorithm: "RSA_4096", SignatureAlgorithm: "RSA-SHA512"}, rsaBits: 4096, signature: x509.SHA512WithRSA},
		{attributes: CertificateAttributes{KeyAlgorithm: "EC_prime256v1"}, curve: elliptic.P256(), signature: x509.ECDSAWithSHA256},
		{attributes: CertificateAttributes{KeyAlgorithm: "EC_secp384r1", SignatureAlgorithm: "ECDSA-SHA384"}, curve: elliptic.P384(), signature: x509.ECDSAWithSHA384},
		{attributes: CertificateAttributes{KeyAlgorithm: "EC_secp521r1", SignatureAlgorithm: "ECDSA-SHA512"}, curve: elliptic.P521(), signature: x509.ECDSAWithSHA512},
	}
	for _, tc := range cases {
		t.Run(localKeyAlgorithm(&tc.attributes), func(t *testing.T) {
			tc.attributes.CommonName = "example.com"
			csrPEM, _, err := newLocalKeyAndCSR(&tc.attributes)
			require.NoError(t, err)
			csr, err := x509.ParseCertificateRequest(parsePEMBlock(t, csrPEM, "CERTIFICATE REQUEST"))
			require.NoError(t, err)

			assert.Equal(t, tc.signature, csr.SignatureAlgorithm)
			switch public := csr.PublicKey.(type) {
			case *rsa.PublicKey:
				assert.Equal(t, tc.rsaBits, public.N.BitLen())
			case *ecdsa.PublicKey:
				assert.Equal(t, tc.curve, public.Curve)
			default:
				t.Fatalf("unexpected key type %T", public)
			}
		})
	}
}

func TestValidateCertificateSourceConfig_PrivateKeySource(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*AgentCertificateConfig)
		want  string
	}{
		{"unknown source", func(c *AgentCertificateConfig) { c.PrivateKeySource = new("bogus") },
			"certificate 1: 'private-key-source' must be 'infisical' or 'local'"},
		{"empty source", func(c *AgentCertificateConfig) { c.PrivateKeySource = new("") },
			"certificate 1: 'private-key-source' must be 'infisical' or 'local'"},
		{"empty source with csr", func(c *AgentCertificateConfig) { c.PrivateKeySource = new(""); c.CSR = "csr" },
			"certificate 1: 'private-key-source' can't be used together with 'csr' or 'csr-path', because the key behind a CSR was made elsewhere"},
		{"no private key path", func(c *AgentCertificateConfig) { c.FileConfig.PrivateKey.Path = "" },
			"certificate 1: 'private-key-source: local' needs 'file-output.private-key.path', because the agent writes the key it makes only there"},
		{"no certificate path", func(c *AgentCertificateConfig) { c.FileConfig.Certificate.Path = "" },
			"certificate 1: 'private-key-source: local' needs 'file-output.certificate.path', because the agent writes the certificate only there"},
		{"key path is a link to a missing file", func(c *AgentCertificateConfig) {
			link := filepath.Join(filepath.Dir(c.FileConfig.PrivateKey.Path), "key-link.pem")
			if err := os.Symlink(c.FileConfig.Certificate.Path, link); err != nil {
				panic(err)
			}
			c.FileConfig.PrivateKey.Path = link
		}, "certificate 1: 'file-output.private-key.path' <file> can't be checked against the other output paths (it is a link whose target doesn't exist), so the key the agent makes could be overwritten; point the link at an existing file, or give the path directly"},
		{"key and certificate in one file", func(c *AgentCertificateConfig) { c.FileConfig.Certificate.Path = c.FileConfig.PrivateKey.Path },
			"certificate 1: 'file-output.private-key.path' and 'file-output.certificate.path' are the same file, so the key the agent makes would be overwritten; give each its own path"},
		{"key and chain in one file", func(c *AgentCertificateConfig) { c.FileConfig.Chain.Path = c.FileConfig.PrivateKey.Path },
			"certificate 1: 'file-output.private-key.path' and 'file-output.chain.path' are the same file, so the key the agent makes would be overwritten; give each its own path"},
		{"internationalized alt name", func(c *AgentCertificateConfig) { c.Attributes.AltNames = []string{"bücher.example"} },
			"certificate 1: 'attributes.alt-names' <alt-name> isn't ASCII; write an internationalized name in its Punycode form (xn--...)"},
		{"no names", func(c *AgentCertificateConfig) { c.Attributes.CommonName = "" },
			"certificate 1: 'private-key-source: local' needs 'attributes.common-name' or 'attributes.alt-names' to build the signing request"},
		{"blank common name", func(c *AgentCertificateConfig) { c.Attributes.CommonName = "  " },
			"certificate 1: 'private-key-source: local' needs 'attributes.common-name' or 'attributes.alt-names' to build the signing request"},
		{"blank alt name", func(c *AgentCertificateConfig) { c.Attributes.CommonName, c.Attributes.AltNames = "", []string{""} },
			"certificate 1: 'attributes.alt-names' has an empty name; give each entry a DNS name"},
		{"no attributes", func(c *AgentCertificateConfig) { c.Attributes = nil },
			"certificate 1: 'private-key-source: local' needs 'attributes.common-name' or 'attributes.alt-names' to build the signing request"},
		{"local with csr-path", func(c *AgentCertificateConfig) { c.CSRPath = "request.csr" },
			"certificate 1: 'private-key-source' can't be used together with 'csr' or 'csr-path', because the key behind a CSR was made elsewhere"},
		{"infisical with csr", func(c *AgentCertificateConfig) { c.PrivateKeySource = new(privateKeySourceInfisical); c.CSR = "csr" },
			"certificate 1: 'private-key-source' can't be used together with 'csr' or 'csr-path', because the key behind a CSR was made elsewhere"},
		{"local with certificate-id", func(c *AgentCertificateConfig) {
			*c = AgentCertificateConfig{CertificateID: "cert-1", PrivateKeySource: new(privateKeySourceLocal)}
		}, "certificate 1: 'private-key-source' is not supported when using 'certificate-id'"},
		{"post-quantum key", func(c *AgentCertificateConfig) { c.Attributes.KeyAlgorithm = "ML-DSA-44" },
			"certificate 1: 'attributes.key-algorithm' \"ML-DSA-44\" can't be generated locally; use one of RSA_2048, RSA_3072, RSA_4096, EC_prime256v1, EC_secp384r1, EC_secp521r1"},
		{"signature of the other family", func(c *AgentCertificateConfig) {
			c.Attributes.KeyAlgorithm, c.Attributes.SignatureAlgorithm = "RSA_2048", "ECDSA-SHA256"
		}, "certificate 1: 'attributes.signature-algorithm' \"ECDSA-SHA256\" doesn't match the key algorithm RSA_2048"},
		{"signature against the default key", func(c *AgentCertificateConfig) { c.Attributes.SignatureAlgorithm = "ECDSA-SHA384" },
			"certificate 1: 'attributes.signature-algorithm' \"ECDSA-SHA384\" doesn't match the key algorithm RSA_2048"},
		{"unknown key usage", func(c *AgentCertificateConfig) { c.Attributes.KeyUsages = []string{"signing"} },
			"certificate 1: 'attributes.key-usages' \"signing\" is not supported; use one of digital_signature, key_encipherment, non_repudiation, data_encipherment, key_agreement, key_cert_sign, crl_sign, encipher_only, decipher_only"},
		{"negative key permission", func(c *AgentCertificateConfig) { c.FileConfig.PrivateKey.Permission = "-1" },
			"certificate 1: 'file-output.private-key.permission' <permission> isn't an octal file mode from 0000 to 0777, such as \"0600\""},
		{"key permission wider than 0777", func(c *AgentCertificateConfig) { c.FileConfig.PrivateKey.Permission = "1777" },
			"certificate 1: 'file-output.private-key.permission' \"1777\" isn't an octal file mode from 0000 to 0777, such as \"0600\""},
		{"key permission that isn't octal", func(c *AgentCertificateConfig) { c.FileConfig.PrivateKey.Permission = "0o640" },
			"certificate 1: 'file-output.private-key.permission' \"0o640\" isn't an octal file mode from 0000 to 0777, such as \"0600\""},
		{"unknown extended key usage", func(c *AgentCertificateConfig) { c.Attributes.ExtendedKeyUsages = []string{"signing"} },
			"certificate 1: 'attributes.extended-key-usages' \"signing\" is not supported; use one of client_auth, server_auth, code_signing, email_protection, ocsp_signing, smart_card_logon, time_stamping, any_purpose, timestamping"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newLocalKeyTestConfig(t.TempDir())
			cfg.ApplicationName, cfg.ProfileName = "app", "web"
			tc.setup(cfg)
			certificates := []AgentCertificateConfig{*cfg}

			assert.EqualError(t, validateCertificateSourceConfig(AgentConfigVersionV2, &certificates), tc.want)
		})
	}
}

func TestValidateCertificateSourceConfig_AcceptsKeySources(t *testing.T) {
	for name, source := range map[string]*string{"omitted": nil, "infisical": new(privateKeySourceInfisical), "local": new(privateKeySourceLocal)} {
		t.Run(name, func(t *testing.T) {
			cfg := newLocalKeyTestConfig(t.TempDir())
			cfg.ApplicationName, cfg.ProfileName = "app", "web"
			cfg.PrivateKeySource = source
			cfg.Attributes.AltNames = []string{"local.example.com"}
			cfg.Attributes.KeyAlgorithm, cfg.Attributes.SignatureAlgorithm = "EC_secp384r1", "ECDSA-SHA384"
			cfg.Attributes.ExtendedKeyUsages = []string{"server_auth", "timestamping"}
			certificates := []AgentCertificateConfig{*cfg}

			assert.NoError(t, validateCertificateSourceConfig(AgentConfigVersionV2, &certificates))
		})
	}
}

func TestValidateCertificateSourceConfig_LocalKeyPathSharedWithAnotherEntry(t *testing.T) {
	cases := []struct {
		name  string
		setup func(local, other *AgentCertificateConfig)
		want  string
	}{
		{"other entry's key", func(local, other *AgentCertificateConfig) {
			other.FileConfig.PrivateKey.Path = local.FileConfig.PrivateKey.Path
		},
			"certificate 1: 'file-output.private-key.path' is the same file as certificate 2's 'file-output.private-key.path', so the key the agent makes would be overwritten; give each its own path"},
		{"other entry's certificate", func(local, other *AgentCertificateConfig) {
			other.FileConfig.Certificate.Path = local.FileConfig.PrivateKey.Path
		},
			"certificate 1: 'file-output.private-key.path' is the same file as certificate 2's 'file-output.certificate.path', so the key the agent makes would be overwritten; give each its own path"},
		{"other local entry's key", func(local, other *AgentCertificateConfig) {
			other.PrivateKeySource = new(privateKeySourceLocal)
			other.FileConfig.PrivateKey.Path = local.FileConfig.PrivateKey.Path
		}, "certificate 1: 'file-output.private-key.path' is the same file as certificate 2's 'file-output.private-key.path', so the key the agent makes would be overwritten; give each its own path"},
		{"distinct paths", func(local, other *AgentCertificateConfig) {}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			local := newLocalKeyTestConfig(t.TempDir())
			other := newResumeTestConfig(t.TempDir())
			for _, cfg := range []*AgentCertificateConfig{local, other} {
				cfg.ProfileID, cfg.ApplicationID = "", ""
				cfg.ApplicationName, cfg.ProfileName = "app", "web"
			}
			tc.setup(local, other)
			certificates := []AgentCertificateConfig{*local, *other}

			err := validateCertificateSourceConfig(AgentConfigVersionV2, &certificates)
			if tc.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tc.want)
		})
	}
}

func TestParseAgentConfig_PrivateKeySourceWithNoValue(t *testing.T) {
	entry := "version: v2\ncertificates:\n  - project-slug: proj\n    application-name: app\n    profile-name: web\n    file-output:\n      private-key:\n        path: key.pem\n      certificate:\n        path: cert.pem\n"
	cases := []struct {
		name, line string
		want       *string
	}{
		{"omitted", "", nil},
		{"no value", "    private-key-source:\n", new("")},
		{"null", "    private-key-source: null\n", new("")},
		{"tilde", "    private-key-source: ~\n", new("")},
		{"empty string", "    private-key-source: \"\"\n", new("")},
		{"local", "    private-key-source: local\n", new(privateKeySourceLocal)},
		{"unread metadata, omitted", "    x-meta:\n      ? [prod, eu]\n      : owner\n    x-tag: !!int s3cr3t\n", nil},
		{"unread metadata, no value", "    x-meta:\n      ? [prod, eu]\n      : owner\n    x-tag: !!int s3cr3t\n    private-key-source:\n", new("")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config, err := ParseAgentConfigForCertManager([]byte(entry + tc.line))
			require.NoError(t, err)
			require.Len(t, config.Certificates, 1)
			cert := config.Certificates[0]
			assert.Equal(t, tc.want, cert.PrivateKeySource)
			assert.Equal(t, "app", cert.ApplicationName)
			assert.Equal(t, "key.pem", cert.FileConfig.PrivateKey.Path)

			if tc.want != nil && *tc.want == "" {
				assert.EqualError(t, validatePrivateKeySource(1, &cert), "certificate 1: 'private-key-source' must be 'infisical' or 'local'")
			}
		})
	}
}

func TestIssueCertificate_LocalKeyWritesTheKeyItMade(t *testing.T) {
	server := &csrSigningServer{}
	server.start(t)
	cfg := newLocalKeyTestConfig(t.TempDir())
	cfg.Attributes.ExtendedKeyUsages = []string{"timestamping"}
	tm, cfg := newLocalKeyTestManager(cfg, &CertificateState{Status: "pending"})
	require.NoError(t, os.WriteFile(cfg.FileConfig.PrivateKey.Path, []byte("an older key"), 0o644))
	require.NoError(t, os.Chmod(cfg.FileConfig.PrivateKey.Path, 0o644))

	require.NoError(t, tm.IssueCertificate(1, cfg))

	require.Len(t, server.issueBodies, 1)
	assert.NotEmpty(t, server.issueBodies[0].CSR)
	assert.Equal(t, &api.CertificateAttributes{TTL: "1h"}, server.issueBodies[0].Attributes,
		"the CSR carries the names and usages, so only the validity goes beside it")
	requireMatchingPair(t, cfg)
	info, err := os.Stat(cfg.FileConfig.PrivateKey.Path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm(), "the key file keeps a mode wider than configured")
	assert.Equal(t, "active", tm.certificateStates[1].Status)
}

func TestWriteCertificateFiles_LocalKeyRefusesOutputsThatBecameOneFile(t *testing.T) {
	cfg := newLocalKeyTestConfig(t.TempDir())
	keyPath := cfg.FileConfig.PrivateKey.Path
	require.NoError(t, os.WriteFile(keyPath, []byte("the working key"), 0o600))
	require.NoError(t, os.Symlink(keyPath, cfg.FileConfig.Certificate.Path))
	tm := newResumeTestManager(cfg)

	err := tm.WriteCertificateFiles(cfg, &api.CertificateResponse{Certificate: &api.CertificateData{
		Certificate: "a certificate", PrivateKey: "a new key", CertificateID: "cert-1", SerialNumber: "01"}})

	require.EqualError(t, err, "'file-output.private-key.path' and 'file-output.certificate.path' are the same file, so the key the agent makes would be overwritten; give each its own path")
	content, err := os.ReadFile(keyPath)
	require.NoError(t, err)
	assert.Equal(t, "the working key", string(content))
}

func TestWriteCertificateFiles_LocalKeyRefusesAReplyWithoutItsKey(t *testing.T) {
	cfg := newLocalKeyTestConfig(t.TempDir())
	keyPath := cfg.FileConfig.PrivateKey.Path
	require.NoError(t, os.WriteFile(keyPath, []byte("the working key"), 0o600))
	require.NoError(t, os.WriteFile(cfg.FileConfig.Certificate.Path, []byte("the working certificate"), 0o600))
	tm := newResumeTestManager(cfg)

	err := tm.WriteCertificateFiles(cfg, &api.CertificateResponse{Certificate: &api.CertificateData{
		Certificate: "a certificate", CertificateID: "cert-1", SerialNumber: "01"}})

	require.EqualError(t, err, "refusing to write the certificate without its private key, which the agent makes on this machine")
	content, err := os.ReadFile(cfg.FileConfig.Certificate.Path)
	require.NoError(t, err)
	assert.Equal(t, "the working certificate", string(content))
}

func TestRenewCertificate_LocalKeyRenewsFromANewSigningRequest(t *testing.T) {
	server := &csrSigningServer{}
	server.start(t)
	tm, cfg := newLocalKeyTestManager(newLocalKeyTestConfig(t.TempDir()), &CertificateState{Status: "pending"})
	require.NoError(t, tm.IssueCertificate(1, cfg))
	firstKey := requireMatchingPair(t, cfg)

	require.NoError(t, tm.RenewCertificate(1, cfg))

	require.Len(t, server.renewBodies, 1)
	assert.Equal(t, renewalKeySourceCSR, server.renewBodies[0].RenewalKeySource)
	assert.NotEmpty(t, server.renewBodies[0].CSR)
	renewedKey := requireMatchingPair(t, cfg)
	assert.False(t, samePublicKey(firstKey, renewedKey), "the renewal reused the old key")
	assert.Equal(t, "cert-258", tm.certificateStates[1].CertificateID)
}

func TestRenewCertificate_InfisicalKeySendsNoSigningRequest(t *testing.T) {
	server := &csrSigningServer{}
	server.start(t)
	cfg := newLocalKeyTestConfig(t.TempDir())
	cfg.PrivateKeySource = nil
	tm, cfg := newLocalKeyTestManager(cfg, &CertificateState{Status: "active", CertificateID: "cert-1"})
	server.renewStatus = http.StatusInternalServerError

	_ = tm.RenewCertificate(1, cfg)

	require.Len(t, server.renewBodies, 1)
	assert.Empty(t, server.renewBodies[0].RenewalKeySource)
	assert.Empty(t, server.renewBodies[0].CSR)
}

func TestCheckCertificateRenewals_RefusedLocalKeyRenewalKeepsFilesRunsHookAndRetriesAsRenewal(t *testing.T) {
	server := &csrSigningServer{}
	server.start(t)
	marker := filepath.Join(t.TempDir(), "failures")
	cfg := newLocalKeyTestConfig(t.TempDir())
	cfg.PostHooks.OnFailure.Command = "echo failed >> " + marker
	tm, cfg := newLocalKeyTestManager(cfg, &CertificateState{Status: "pending"})
	require.NoError(t, tm.IssueCertificate(1, cfg))
	keyBefore, err := os.ReadFile(cfg.FileConfig.PrivateKey.Path)
	require.NoError(t, err)
	certificateBefore, err := os.ReadFile(cfg.FileConfig.Certificate.Path)
	require.NoError(t, err)

	server.renewStatus = http.StatusForbidden
	state := tm.certificateStates[1]
	state.IssuedAt, state.NextRenewalCheck = time.Now().Add(-time.Hour), time.Now().Add(-time.Second)
	tm.CheckCertificateRenewals()
	require.Equal(t, "failed", state.Status)

	state.LastRetry = time.Now().Add(-2 * time.Minute)
	tm.CheckCertificateRenewals()

	issues, renewals := server.counts()
	assert.Equal(t, 1, issues, "a refused renewal must be retried as a renewal")
	assert.Equal(t, 2, renewals)
	waitForHooks(t, tm)
	assert.Equal(t, 2, countLines(t, marker), "the failure hook runs once per failed attempt")
	keyAfter, err := os.ReadFile(cfg.FileConfig.PrivateKey.Path)
	require.NoError(t, err)
	certificateAfter, err := os.ReadFile(cfg.FileConfig.Certificate.Path)
	require.NoError(t, err)
	assert.Equal(t, keyBefore, keyAfter)
	assert.Equal(t, certificateBefore, certificateAfter)
}

func TestIssueCertificate_RefusedIssuanceRunsTheFailureHook(t *testing.T) {
	server := &retryTestServer{issueStatus: http.StatusForbidden}
	server.start(t)
	marker := filepath.Join(t.TempDir(), "failures")
	tm, cfg := newRetryTestManager(t, CertificateLifecycleConfig{}, &CertificateState{Status: "pending"})
	cfg.PostHooks.OnFailure.Command = "echo failed >> " + marker

	require.Error(t, tm.IssueCertificate(1, cfg))
	require.Equal(t, int32(1), server.issueCalls.Load())

	waitForHooks(t, tm)
	assert.Equal(t, 1, countLines(t, marker))
}

func TestCheckCertificateRenewals_RefusedRenewalRunsTheFailureHookForInfisicalKeys(t *testing.T) {
	server := &retryTestServer{renewStatus: http.StatusForbidden}
	server.start(t)
	marker := filepath.Join(t.TempDir(), "failures")
	state := &CertificateState{Delivered: true, Status: "active", CertificateID: "cert-1", IssuedAt: time.Now().Add(-3 * time.Hour), ExpiresAt: time.Now().Add(time.Hour), NextRenewalCheck: time.Now().Add(-time.Second)}
	tm, cfg := newRetryTestManager(t, CertificateLifecycleConfig{RenewBeforeExpiry: "2h", FailureRetryInterval: "1m"}, state)
	cfg.PostHooks.OnFailure.Command = "echo failed >> " + marker
	server.notAfter = state.ExpiresAt

	tm.CheckCertificateRenewals()

	require.Equal(t, int32(1), server.renewCalls.Load())
	waitForHooks(t, tm)
	assert.Equal(t, 1, countLines(t, marker))
}

func newTestCSRPEM(t *testing.T, commonName string) string {
	t.Helper()
	csrPEM, _, err := newLocalKeyAndCSR(&CertificateAttributes{CommonName: commonName, KeyAlgorithm: "EC_prime256v1"})
	require.NoError(t, err)
	return csrPEM
}

func newCSRPathTestConfig(t *testing.T, csrPEM string) *AgentCertificateConfig {
	t.Helper()
	dir := t.TempDir()
	cfg := &AgentCertificateConfig{
		ProfileID:     "profile-uuid-1",
		ApplicationID: "app-uuid-1",
		CSRPath:       filepath.Join(dir, "request.csr"),
		Lifecycle:     CertificateLifecycleConfig{RenewBeforeExpiry: "30m"},
	}
	cfg.FileConfig.Certificate.Path = filepath.Join(dir, "cert.pem")
	require.NoError(t, os.WriteFile(cfg.CSRPath, []byte(csrPEM), 0o600))
	certificates := []AgentCertificateConfig{*cfg}
	require.NoError(t, processCertificateCSRPaths(&certificates))
	return &certificates[0]
}

func TestProcessCertificateCSRPaths_NamesTheEntryWhenThePathIsHidden(t *testing.T) {
	present := newCSRPathTestConfig(t, newTestCSRPEM(t, "first.example.com"))
	missing := *present
	missing.CSR = ""
	missing.CSRPath = filepath.Join(t.TempDir(), "my request.csr")
	require.Equal(t, "<file>", quotedPath(missing.CSRPath))
	present.CSR = ""

	err := processCertificateCSRPaths(&[]AgentCertificateConfig{*present, missing})

	require.Error(t, err)
	assert.True(t, strings.HasPrefix(err.Error(), "certificate 2: CSR file <file> can't be read"), err.Error())
}

func TestIssueCertificate_CSRPathIsReadAgain(t *testing.T) {
	server := &csrSigningServer{}
	server.start(t)
	cfg := newCSRPathTestConfig(t, newTestCSRPEM(t, "first.example.com"))
	tm, cfg := newLocalKeyTestManager(cfg, &CertificateState{Status: "pending"})
	replaced := newTestCSRPEM(t, "second.example.com")
	require.NoError(t, os.WriteFile(cfg.CSRPath, []byte(replaced), 0o600))

	require.NoError(t, tm.IssueCertificate(1, cfg))

	require.Len(t, server.issueBodies, 1)
	assert.Equal(t, replaced, server.issueBodies[0].CSR)
}

func TestRenewCertificate_CSRPathRenewsFromTheReplacedFileAndResumesAfterRestart(t *testing.T) {
	server := &csrSigningServer{}
	server.start(t)
	cfg := newCSRPathTestConfig(t, newTestCSRPEM(t, "first.example.com"))
	keyPath := filepath.Join(filepath.Dir(cfg.FileConfig.Certificate.Path), "key.pem")
	cfg.FileConfig.PrivateKey.Path = keyPath
	tm, cfg := newLocalKeyTestManager(cfg, &CertificateState{Status: "pending"})
	require.NoError(t, tm.IssueCertificate(1, cfg))
	assert.NoFileExists(t, keyPath, "the agent wrote a key when it issued for a CSR entry")

	replaced := newTestCSRPEM(t, "second.example.com")
	require.NoError(t, os.WriteFile(cfg.CSRPath, []byte(replaced), 0o600))
	// The renewal loop works on a copy of the entry.
	renewing := *cfg
	require.NoError(t, tm.RenewCertificate(1, &renewing))

	require.Len(t, server.renewBodies, 1)
	assert.Equal(t, renewalKeySourceCSR, server.renewBodies[0].RenewalKeySource)
	assert.Equal(t, replaced, server.renewBodies[0].CSR)
	assert.NoFileExists(t, keyPath, "the agent wrote a key when it renewed for a CSR entry")

	// The restart loads the config again, outside the renewal window.
	restarted := []AgentCertificateConfig{tm.certificates[0].Certificate}
	restarted[0].CSR, restarted[0].Lifecycle = "", CertificateLifecycleConfig{}
	require.NoError(t, processCertificateCSRPaths(&restarted))
	restartedManager, restartedCfg := newLocalKeyTestManager(&restarted[0], &CertificateState{Status: "pending"})
	assert.True(t, restartedManager.resumeCertificateFromDisk(1, restartedCfg), "a restart with the unchanged file would issue again")
	issues, renewals := server.counts()
	assert.Equal(t, 1, issues)
	assert.Equal(t, 1, renewals)
}

func TestCheckCertificateRenewals_CSREntriesRenewInTheirWindow(t *testing.T) {
	server := &csrSigningServer{}
	server.start(t)
	cfg := newCSRPathTestConfig(t, newTestCSRPEM(t, "first.example.com"))
	tm, _ := newLocalKeyTestManager(cfg, &CertificateState{Status: "active", Delivered: true, CertificateID: "cert-1",
		IssuedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(10 * time.Minute), NextRenewalCheck: time.Now().Add(-time.Second)})

	tm.CheckCertificateRenewals()

	issues, renewals := server.counts()
	assert.Zero(t, issues)
	assert.Equal(t, 1, renewals)
}

func TestCheckCertificateRenewals_FailureBeforeAnyRequestRunsTheHookAndRetries(t *testing.T) {
	for name, tc := range map[string]struct {
		config     func(t *testing.T) *AgentCertificateConfig
		breakEntry func(tm *AgentManager, cfg *AgentCertificateConfig)
		wantErr    string
	}{
		"no access token": {
			config:     func(t *testing.T) *AgentCertificateConfig { return newLocalKeyTestConfig(t.TempDir()) },
			breakEntry: func(tm *AgentManager, _ *AgentCertificateConfig) { tm.accessToken = "" },
			wantErr:    "no access token available",
		},
		"a key the agent can't make": {
			config:     func(t *testing.T) *AgentCertificateConfig { return newLocalKeyTestConfig(t.TempDir()) },
			breakEntry: func(_ *AgentManager, cfg *AgentCertificateConfig) { cfg.Attributes.KeyAlgorithm = "ML-DSA-44" },
			wantErr:    "can't be generated locally",
		},
		"a csr-path file that can't be read": {
			config: func(t *testing.T) *AgentCertificateConfig {
				return newCSRPathTestConfig(t, newTestCSRPEM(t, "first.example.com"))
			},
			breakEntry: func(_ *AgentManager, cfg *AgentCertificateConfig) { _ = os.Remove(cfg.CSRPath) },
			wantErr:    "can't be read",
		},
		"a csr-path file that isn't a valid CSR": {
			config: func(t *testing.T) *AgentCertificateConfig {
				return newCSRPathTestConfig(t, newTestCSRPEM(t, "first.example.com"))
			},
			breakEntry: func(_ *AgentManager, cfg *AgentCertificateConfig) {
				_ = os.WriteFile(cfg.CSRPath, []byte("not a request"), 0o600)
			},
			wantErr: "isn't a PEM certificate signing request",
		},
		"a csr-path file whose request is damaged": {
			config: func(t *testing.T) *AgentCertificateConfig {
				return newCSRPathTestConfig(t, newTestCSRPEM(t, "first.example.com"))
			},
			breakEntry: func(_ *AgentManager, cfg *AgentCertificateConfig) {
				damaged := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte{0x30, 0x00}})
				_ = os.WriteFile(cfg.CSRPath, damaged, 0o600)
			},
			wantErr: "isn't a PEM certificate signing request",
		},
		"a csr-path file whose request has a damaged signature": {
			config: func(t *testing.T) *AgentCertificateConfig {
				return newCSRPathTestConfig(t, newTestCSRPEM(t, "first.example.com"))
			},
			breakEntry: func(_ *AgentManager, cfg *AgentCertificateConfig) {
				block, _ := pem.Decode([]byte(newTestCSRPEM(t, "first.example.com")))
				block.Bytes[len(block.Bytes)-1] ^= 0xff
				_ = os.WriteFile(cfg.CSRPath, pem.EncodeToMemory(block), 0o600)
			},
			wantErr: "has a signature that doesn't match its contents",
		},
		"a csr-path file with a broken block before the request": {
			config: func(t *testing.T) *AgentCertificateConfig {
				return newCSRPathTestConfig(t, newTestCSRPEM(t, "first.example.com"))
			},
			breakEntry: func(_ *AgentManager, cfg *AgentCertificateConfig) {
				_ = os.WriteFile(cfg.CSRPath, []byte("-----BEGIN PRIVATE KEY-----\n"+newTestCSRPEM(t, "first.example.com")), 0o600)
			},
			wantErr: "holds more than a certificate signing request",
		},
		"a csr-path file that holds the private key too": {
			config: func(t *testing.T) *AgentCertificateConfig {
				return newCSRPathTestConfig(t, newTestCSRPEM(t, "first.example.com"))
			},
			breakEntry: func(_ *AgentManager, cfg *AgentCertificateConfig) {
				csrPEM, keyPEM, _ := newLocalKeyAndCSR(&CertificateAttributes{CommonName: "first.example.com", KeyAlgorithm: "EC_prime256v1"})
				_ = os.WriteFile(cfg.CSRPath, []byte(csrPEM+keyPEM), 0o600)
			},
			wantErr: "holds more than a certificate signing request",
		},
	} {
		t.Run(name, func(t *testing.T) {
			server := &csrSigningServer{}
			server.start(t)
			marker := filepath.Join(t.TempDir(), "failures")
			cfg := tc.config(t)
			cfg.Lifecycle.FailureRetryInterval = "1m"
			cfg.PostHooks.OnFailure.Command = "echo failed >> " + marker
			tm, cfg := newLocalKeyTestManager(cfg, &CertificateState{Status: "active", Delivered: true, CertificateID: "cert-1",
				IssuedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(10 * time.Minute), NextRenewalCheck: time.Now().Add(-time.Second)})
			tc.breakEntry(tm, cfg)
			state := tm.certificateStates[1]

			tm.CheckCertificateRenewals()
			require.Equal(t, "failed", state.Status)
			assert.Contains(t, state.LastError, tc.wantErr)
			if cfg.CSRPath != "" {
				assert.Contains(t, state.LastError, "CSR file "+quotedPath(cfg.CSRPath)+" ")
			}

			tm.CheckCertificateRenewals()
			waitForHooks(t, tm)
			assert.Equal(t, 1, countLines(t, marker), "the agent retried before the failure retry interval")

			state.LastRetry = time.Now().Add(-2 * time.Minute)
			tm.CheckCertificateRenewals()

			issues, renewals := server.counts()
			assert.Zero(t, issues+renewals, "a request went out")
			assert.Equal(t, "failed", state.Status)
			waitForHooks(t, tm)
			assert.Equal(t, 2, countLines(t, marker), "the failure hook runs once per failed attempt")
		})
	}
}

func TestResumeCertificateFromDisk_ResumesCSRCertificates(t *testing.T) {
	for name, setCSR := range map[string]func(cfg *AgentCertificateConfig){
		"csr":      func(cfg *AgentCertificateConfig) { cfg.CSR = "-----BEGIN CERTIFICATE REQUEST-----" },
		"csr-path": func(cfg *AgentCertificateConfig) { cfg.CSRPath, cfg.CSR = "./request.csr", "contents" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := newResumeTestConfig(t.TempDir())
			setCSR(cfg)
			notAfter := time.Now().Add(80 * 24 * time.Hour)
			deliverCertificate(t, cfg, 0x1234, notAfter)

			server := &resumeTestServer{status: "active", serial: "1234", notAfter: notAfter}
			server.start(t, nil)

			tm := newResumeTestManager(cfg)
			assert.True(t, tm.resumeCertificateFromDisk(1, cfg))

			cfg.CSR = "a replaced request"
			assert.False(t, newResumeTestManager(cfg).resumeCertificateFromDisk(1, cfg), "a changed CSR must issue a new certificate")
			assert.Zero(t, server.renewCalls+server.issueCalls)
		})
	}
}

func TestResumeCertificateFromDisk_LocalKey(t *testing.T) {
	server := &csrSigningServer{}
	server.start(t)
	cfg := newLocalKeyTestConfig(t.TempDir())
	cfg.Lifecycle = CertificateLifecycleConfig{}
	tm, issued := newLocalKeyTestManager(cfg, &CertificateState{Status: "pending"})
	require.NoError(t, tm.IssueCertificate(1, issued))

	restarted, _ := newLocalKeyTestManager(cfg, &CertificateState{Status: "pending"})
	assert.True(t, restarted.resumeCertificateFromDisk(1, cfg))

	switched := *cfg
	switched.PrivateKeySource = nil
	again, _ := newLocalKeyTestManager(&switched, &CertificateState{Status: "pending"})
	assert.False(t, again.resumeCertificateFromDisk(1, &switched), "switching the key source must issue a new certificate")

	key, err := os.ReadFile(cfg.FileConfig.PrivateKey.Path)
	require.NoError(t, err)
	key[len(key)/2] ^= 1
	require.NoError(t, os.WriteFile(cfg.FileConfig.PrivateKey.Path, key, 0o600))
	changed, _ := newLocalKeyTestManager(cfg, &CertificateState{Status: "pending"})
	assert.False(t, changed.resumeCertificateFromDisk(1, cfg), "a changed key file must issue a new certificate")
}

func TestConfigFingerprint_MatchesRecordsWrittenBeforeTheKeySource(t *testing.T) {
	cfg := &AgentCertificateConfig{ProfileID: "profile-uuid-1", ApplicationID: "app-uuid-1",
		Attributes: &CertificateAttributes{CommonName: "example.com", TTL: "90d"}}
	cfg.FileConfig.Certificate.Path, cfg.FileConfig.PrivateKey.Path = "/etc/ssl/cert.pem", "/etc/ssl/key.pem"
	// What the agent before private-key-source wrote for this config.
	const written = "e9849fd209e70528bebce01fa1d2049f0e8cf5c33cfd6a5ad1e521c578b12eb8"

	assert.Equal(t, written, configFingerprint(cfg))
	cfg.PrivateKeySource = new(privateKeySourceInfisical)
	assert.Equal(t, written, configFingerprint(cfg))
	cfg.PrivateKeySource = new(privateKeySourceLocal)
	assert.NotEqual(t, written, configFingerprint(cfg))
}

func stateOf(tm *AgentManager) CertificateState {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()
	return *tm.certificateStates[1]
}

// A restart loses the key of a renewal waiting on an external CA, and Infisical still holds that
// request. The restarted agent renews again with a new key. The server's outcomes stand in for
// either request finishing first; either way the agent must end with a certificate for a key it holds.
func TestPendingLocalKeyRenewalAfterRestart_EndsWithACertificateForAKeyTheAgentHolds(t *testing.T) {
	restartDuringPendingRenewal := func(t *testing.T, server *csrSigningServer) (*AgentManager, *AgentCertificateConfig) {
		server.start(t)
		cfg := newLocalKeyTestConfig(t.TempDir())
		tm, issued := newLocalKeyTestManager(cfg, &CertificateState{Status: "pending"})
		require.NoError(t, tm.IssueCertificate(1, issued))
		server.mu.Lock()
		server.renewPending = true
		server.mu.Unlock()

		restarted, restartedCfg := newLocalKeyTestManager(cfg, &CertificateState{Status: "pending"})
		require.True(t, restarted.resumeCertificateFromDisk(1, restartedCfg))
		_, renewals := server.counts()
		require.Equal(t, 1, renewals, "the restarted agent renews in its window")
		return restarted, restartedCfg
	}

	t.Run("the restarted agent's request finishes first", func(t *testing.T) {
		server := &csrSigningServer{requestStatus: api.CertificateRequestStatusIssued}
		tm, cfg := restartDuringPendingRenewal(t, server)

		require.Eventually(t, func() bool {
			state := stateOf(tm)
			return state.Status == "active" && state.CertificateID == "cert-258" && serialMatchesCertificateOnDisk(cfg, state.SerialNumber)
		}, 5*time.Second, 20*time.Millisecond)
		requireMatchingPair(t, cfg)
	})

	t.Run("the lost request finishes first", func(t *testing.T) {
		server := &csrSigningServer{requestStatus: api.CertificateRequestStatusFailed}
		tm, cfg := restartDuringPendingRenewal(t, server)
		require.Eventually(t, func() bool { return stateOf(tm).Status == "failed" }, 5*time.Second, 20*time.Millisecond)

		server.mu.Lock()
		server.renewedBy = "cert-from-the-lost-request"
		server.mu.Unlock()
		tm.mutex.Lock()
		tm.certificateStates[1].LastRetry = time.Now().Add(-2 * time.Minute)
		tm.mutex.Unlock()
		tm.CheckCertificateRenewals()

		issues, _ := server.counts()
		assert.Equal(t, 2, issues, "the agent must issue a fresh certificate once the old one was renewed elsewhere")
		assert.Equal(t, "active", stateOf(tm).Status)
		requireMatchingPair(t, cfg)
	})
}

func TestPendingLocalKeyRenewal_RejectedRequestFailsTheRenewalAndRunsTheHook(t *testing.T) {
	server := &csrSigningServer{requestStatus: api.CertificateRequestStatusRejected, requestError: "Approval request expired"}
	server.start(t)
	marker := filepath.Join(t.TempDir(), "failures")
	cfg := newLocalKeyTestConfig(t.TempDir())
	cfg.PostHooks.OnFailure.Command = "echo failed >> " + marker
	tm, cfg := newLocalKeyTestManager(cfg, &CertificateState{Status: "pending"})
	require.NoError(t, tm.IssueCertificate(1, cfg))
	server.mu.Lock()
	server.renewPending = true
	server.mu.Unlock()

	tm.mutex.Lock()
	err := tm.RenewCertificate(1, cfg)
	tm.mutex.Unlock()
	require.NoError(t, err)

	require.Eventually(t, func() bool { return stateOf(tm).Status == "failed" }, 5*time.Second, 20*time.Millisecond)
	assert.Empty(t, stateOf(tm).CertificateRequestID)
	assert.Equal(t, "renewal failed: Approval request expired", stateOf(tm).LastError, "the agent drops Infisical's reason")
	waitForHooks(t, tm)
	assert.Equal(t, 1, countLines(t, marker))
}

func TestCheckCertificateRequestStatus_WaitingForApprovalIsNotAnUnknownStatus(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = previous })
	server := &csrSigningServer{requestStatus: api.CertificateRequestStatusPendingApproval}
	server.start(t)
	tm, cfg := newLocalKeyTestManager(newLocalKeyTestConfig(t.TempDir()), &CertificateState{Status: "pending_issuance", CertificateRequestID: "req-1"})

	require.NoError(t, tm.checkCertificateRequestStatus(1, cfg, ""))

	assert.Equal(t, "pending_issuance", tm.certificateStates[1].Status)
	assert.NotContains(t, logs.String(), "unknown certificate request status")
}

func TestCheckCertificateRequestStatus_RejectedIssuanceSaysItWasRejected(t *testing.T) {
	server := &csrSigningServer{requestStatus: api.CertificateRequestStatusRejected}
	server.start(t)
	tm, cfg := newLocalKeyTestManager(newLocalKeyTestConfig(t.TempDir()), &CertificateState{Status: "pending_issuance", CertificateRequestID: "req-1"})

	require.NoError(t, tm.checkCertificateRequestStatus(1, cfg, ""))

	assert.Equal(t, "failed", tm.certificateStates[1].Status)
	assert.Equal(t, "the request was rejected", tm.certificateStates[1].LastError)
}

func TestReadCSROnly_AcceptsABeginMarkerInsideAHeader(t *testing.T) {
	block, _ := pem.Decode([]byte(newTestCSRPEM(t, "first.example.com")))
	block.Headers = map[string]string{"Comment": "-----BEGIN"}
	path := filepath.Join(t.TempDir(), "request.csr")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(block), 0o600))

	read, err := readCSROnly(path)

	require.NoError(t, err)
	assert.Equal(t, block.Bytes, read.Bytes)
	assert.Empty(t, read.Headers)
}

func TestReadCSROnly_RefusesAPipeWithoutBlocking(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no named pipes")
	}
	pipe := filepath.Join(t.TempDir(), "request.csr")
	if err := exec.Command("mkfifo", pipe).Run(); err != nil {
		t.Skip("mkfifo unavailable:", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readCSROnly(pipe)
		done <- err
	}()
	select {
	case err := <-done:
		assert.EqualError(t, err, "isn't a regular file")
	case <-time.After(5 * time.Second):
		t.Fatal("blocked opening the pipe")
	}
}

func TestCheckCertificateRenewals_FailedCSRRenewalRetriesAsRenewal(t *testing.T) {
	server := &csrSigningServer{}
	server.start(t)
	cfg := newCSRPathTestConfig(t, newTestCSRPEM(t, "first.example.com"))
	cfg.Lifecycle.FailureRetryInterval = "1m"
	tm, _ := newLocalKeyTestManager(cfg, &CertificateState{Status: "failed", Delivered: true, CertificateID: "cert-1",
		ExpiresAt: time.Now().Add(10 * time.Minute), RetryCount: 1, LastRetry: time.Now().Add(-2 * time.Minute)})

	tm.CheckCertificateRenewals()

	issues, renewals := server.counts()
	assert.Zero(t, issues)
	assert.Equal(t, 1, renewals)
	assert.Equal(t, "active", tm.certificateStates[1].Status)
}

func TestIssueCertificate_LocalKeyWaitingForApprovalWritesTheKeyWithTheCertificate(t *testing.T) {
	server := &csrSigningServer{issuePending: true, requestStatus: api.CertificateRequestStatusPendingApproval}
	server.start(t)
	tm, cfg := newLocalKeyTestManager(newLocalKeyTestConfig(t.TempDir()), &CertificateState{Status: "pending"})

	require.NoError(t, tm.IssueCertificate(1, cfg))
	require.Equal(t, "pending_issuance", stateOf(tm).Status)
	_, err := os.Stat(cfg.FileConfig.PrivateKey.Path)
	assert.ErrorIs(t, err, os.ErrNotExist, "the key was written before its certificate arrived")

	server.mu.Lock()
	server.requestStatus = api.CertificateRequestStatusIssued
	server.mu.Unlock()
	require.Eventually(t, func() bool { return stateOf(tm).Status == "active" }, 15*time.Second, 50*time.Millisecond)
	requireMatchingPair(t, cfg)
}

func TestRenewCertificate_EmptyReplyKeepsTheFiles(t *testing.T) {
	server := &csrSigningServer{}
	server.start(t)
	tm, cfg := newLocalKeyTestManager(newLocalKeyTestConfig(t.TempDir()), &CertificateState{Status: "pending"})
	require.NoError(t, tm.IssueCertificate(1, cfg))
	keyBefore, err := os.ReadFile(cfg.FileConfig.PrivateKey.Path)
	require.NoError(t, err)
	server.mu.Lock()
	server.renewEmpty = true
	server.mu.Unlock()

	require.Error(t, tm.RenewCertificate(1, cfg))

	keyAfter, err := os.ReadFile(cfg.FileConfig.PrivateKey.Path)
	require.NoError(t, err)
	assert.Equal(t, keyBefore, keyAfter)
	requireMatchingPair(t, cfg)
}

func TestRenewCertificate_ReadOnlyKeyPermissionStillRenews(t *testing.T) {
	server := &csrSigningServer{}
	server.start(t)
	cfg := newLocalKeyTestConfig(t.TempDir())
	cfg.FileConfig.PrivateKey.Permission = "0400"
	tm, cfg := newLocalKeyTestManager(cfg, &CertificateState{Status: "pending"})
	require.NoError(t, tm.IssueCertificate(1, cfg))

	require.NoError(t, tm.RenewCertificate(1, cfg))

	requireMatchingPair(t, cfg)
	info, err := os.Stat(cfg.FileConfig.PrivateKey.Path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0400), info.Mode().Perm())
}

func TestResumeCertificateFromDisk_LocalKeyGetsTheConfiguredPermission(t *testing.T) {
	server := &csrSigningServer{}
	server.start(t)
	cfg := newLocalKeyTestConfig(t.TempDir())
	cfg.Lifecycle = CertificateLifecycleConfig{}
	tm, issued := newLocalKeyTestManager(cfg, &CertificateState{Status: "pending"})
	require.NoError(t, tm.IssueCertificate(1, issued))
	require.NoError(t, os.Chmod(cfg.FileConfig.PrivateKey.Path, 0o640))

	restarted, _ := newLocalKeyTestManager(cfg, &CertificateState{Status: "pending"})
	require.True(t, restarted.resumeCertificateFromDisk(1, cfg))

	info, err := os.Stat(cfg.FileConfig.PrivateKey.Path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm(), "a resumed local key keeps a mode wider than configured")
}

func TestWriteLocalPrivateKey_LeavesADirectoryAlone(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.Mkdir(dir, 0o755))

	require.Error(t, writeLocalPrivateKey(dir, "new key", 0o600))

	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o755), info.Mode().Perm(), "the agent changed the mode of a directory")
}
