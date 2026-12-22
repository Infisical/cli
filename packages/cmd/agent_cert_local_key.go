package cmd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/rs/zerolog/log"
)

const (
	privateKeySourceInfisical = "infisical"
	privateKeySourceLocal     = "local"
	defaultLocalKeyAlgorithm  = "RSA_2048"
	renewalKeySourceCSR       = "csr"
)

type localKeyType struct {
	generate         func() (crypto.Signer, error)
	signatures       map[string]x509.SignatureAlgorithm
	defaultSignature x509.SignatureAlgorithm
}

var (
	oidExtensionKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtensionExtendedKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}

	rsaSignatureAlgorithms = map[string]x509.SignatureAlgorithm{
		"RSA-SHA256": x509.SHA256WithRSA, "RSA-SHA384": x509.SHA384WithRSA, "RSA-SHA512": x509.SHA512WithRSA}
	ecdsaSignatureAlgorithms = map[string]x509.SignatureAlgorithm{
		"ECDSA-SHA256": x509.ECDSAWithSHA256, "ECDSA-SHA384": x509.ECDSAWithSHA384, "ECDSA-SHA512": x509.ECDSAWithSHA512}

	// Keyed by the names in certClassicalKeyAlgorithms.
	localKeyTypes = map[string]localKeyType{
		defaultLocalKeyAlgorithm: rsaKeyType(2048),
		"RSA_3072":               rsaKeyType(3072),
		"RSA_4096":               rsaKeyType(4096),
		"EC_prime256v1":          ecKeyType(elliptic.P256()),
		"EC_secp384r1":           ecKeyType(elliptic.P384()),
		"EC_secp521r1":           ecKeyType(elliptic.P521()),
	}
)

func rsaKeyType(bits int) localKeyType {
	return localKeyType{
		generate:         func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, bits) },
		signatures:       rsaSignatureAlgorithms,
		defaultSignature: x509.SHA256WithRSA,
	}
}

func ecKeyType(curve elliptic.Curve) localKeyType {
	return localKeyType{
		generate:         func() (crypto.Signer, error) { return ecdsa.GenerateKey(curve, rand.Reader) },
		signatures:       ecdsaSignatureAlgorithms,
		defaultSignature: x509.ECDSAWithSHA256,
	}
}

// Keyed by the names in certKeyUsages and certExtendedKeyUsages, plus the agent's documented
// "timestamping".
var (
	oidExtKeyUsageTimeStamping = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}

	localKeyUsages = map[string]x509.KeyUsage{
		"digital_signature": x509.KeyUsageDigitalSignature, "key_encipherment": x509.KeyUsageKeyEncipherment,
		"non_repudiation": x509.KeyUsageContentCommitment, "data_encipherment": x509.KeyUsageDataEncipherment,
		"key_agreement": x509.KeyUsageKeyAgreement, "key_cert_sign": x509.KeyUsageCertSign,
		"crl_sign": x509.KeyUsageCRLSign, "encipher_only": x509.KeyUsageEncipherOnly,
		"decipher_only": x509.KeyUsageDecipherOnly}
	localExtendedKeyUsages = map[string]asn1.ObjectIdentifier{
		"server_auth":      {1, 3, 6, 1, 5, 5, 7, 3, 1},
		"client_auth":      {1, 3, 6, 1, 5, 5, 7, 3, 2},
		"code_signing":     {1, 3, 6, 1, 5, 5, 7, 3, 3},
		"email_protection": {1, 3, 6, 1, 5, 5, 7, 3, 4},
		"timestamping":     oidExtKeyUsageTimeStamping,
		"time_stamping":    oidExtKeyUsageTimeStamping,
		"ocsp_signing":     {1, 3, 6, 1, 5, 5, 7, 3, 9},
		"smart_card_logon": {1, 3, 6, 1, 4, 1, 311, 20, 2, 2},
		"any_purpose":      {2, 5, 29, 37, 0}}
	localExtendedKeyUsageNames = append(slices.Clone(certExtendedKeyUsages), "timestamping")
)

func lookupUsage[T any](field, value string, usages map[string]T, names []string) (T, error) {
	usage, ok := usages[value]
	if !ok {
		return usage, fmt.Errorf("'%s' %s is not supported; use one of %s", field, quoted(value, "usage"), strings.Join(names, ", "))
	}
	return usage, nil
}

// yaml.v2 decodes `private-key-source:` with no value, or `null`, to the same nil pointer as an
// omitted key, and calls no unmarshaler for it. A blank value usually comes from a template whose
// variable is unset, so it is read as an empty source and refused rather than as the default.
// The second pass reads only that key, prefilled so that only a present null clears it: decoding
// the whole entry again would also read fields the agent ignores, and fail on some of them.
func (c *AgentCertificateConfig) UnmarshalYAML(unmarshal func(interface{}) error) error {
	type plain AgentCertificateConfig
	if err := unmarshal((*plain)(c)); err != nil {
		return err
	}
	source := struct {
		PrivateKeySource *string `yaml:"private-key-source"`
	}{PrivateKeySource: new(string)}
	if err := unmarshal(&source); err != nil {
		return err
	}
	if source.PrivateKeySource == nil {
		c.PrivateKeySource = new(string)
	}
	return nil
}

func (c *AgentCertificateConfig) generatesKeyLocally() bool {
	return c.PrivateKeySource != nil && *c.PrivateKeySource == privateKeySourceLocal
}

func localKeyAlgorithm(attributes *CertificateAttributes) string {
	if attributes.KeyAlgorithm == "" {
		return defaultLocalKeyAlgorithm
	}
	return attributes.KeyAlgorithm
}

func validatePrivateKeySource(certIndex int, cert *AgentCertificateConfig) error {
	if cert.PrivateKeySource == nil {
		return nil
	}
	if cert.HasCertificateID() {
		return fmt.Errorf("certificate %d: 'private-key-source' is not supported when using 'certificate-id'", certIndex)
	}
	if cert.CSR != "" || cert.CSRPath != "" {
		return fmt.Errorf("certificate %d: 'private-key-source' can't be used together with 'csr' or 'csr-path', because the key behind a CSR was made elsewhere", certIndex)
	}
	switch *cert.PrivateKeySource {
	case privateKeySourceInfisical:
		return nil
	case privateKeySourceLocal:
	default:
		return fmt.Errorf("certificate %d: 'private-key-source' must be '%s' or '%s'", certIndex, privateKeySourceInfisical, privateKeySourceLocal)
	}

	output := cert.FileConfig
	if output.PrivateKey.Path == "" {
		return fmt.Errorf("certificate %d: 'private-key-source: local' needs 'file-output.private-key.path', because the agent writes the key it makes only there", certIndex)
	}
	if output.Certificate.Path == "" {
		return fmt.Errorf("certificate %d: 'private-key-source: local' needs 'file-output.certificate.path', because the agent writes the certificate only there", certIndex)
	}
	if err := cert.checkLocalKeyOutputsDistinct(); err != nil {
		return fmt.Errorf("certificate %d: %v", certIndex, err)
	}
	attributes := cert.Attributes
	if attributes == nil || (strings.TrimSpace(attributes.CommonName) == "" && len(attributes.AltNames) == 0) {
		return fmt.Errorf("certificate %d: 'private-key-source: local' needs 'attributes.common-name' or 'attributes.alt-names' to build the signing request", certIndex)
	}
	for _, name := range attributes.AltNames {
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("certificate %d: 'attributes.alt-names' has an empty name; give each entry a DNS name", certIndex)
		}
		if strings.IndexFunc(name, func(r rune) bool { return r > unicode.MaxASCII }) >= 0 {
			return fmt.Errorf("certificate %d: 'attributes.alt-names' %s isn't ASCII; write an internationalized name in its Punycode form (xn--...)", certIndex, quoted(name, "alt-name"))
		}
	}
	if _, _, err := localKeyTypeAndSignature(attributes); err != nil {
		return fmt.Errorf("certificate %d: %v", certIndex, err)
	}
	if _, err := requestedUsageExtensions(attributes); err != nil {
		return fmt.Errorf("certificate %d: %v", certIndex, err)
	}
	// The agent sets this mode on a key file that already exists, where the umask no longer limits it,
	// so a value the parser would read as negative or wider than 0777 must not reach it.
	if permission := output.PrivateKey.Permission; permission != "" {
		if _, err := strconv.ParseUint(permission, 8, 9); err != nil {
			return fmt.Errorf("certificate %d: 'file-output.private-key.permission' %s isn't an octal file mode from 0000 to 0777, such as \"0600\"", certIndex, quoted(permission, "permission"))
		}
	}
	return nil
}

func localKeyTypeAndSignature(attributes *CertificateAttributes) (localKeyType, x509.SignatureAlgorithm, error) {
	keyAlgorithm := localKeyAlgorithm(attributes)
	keyType, ok := localKeyTypes[keyAlgorithm]
	if !ok {
		return localKeyType{}, 0, fmt.Errorf("'attributes.key-algorithm' %s can't be generated locally; use one of %s", quoted(keyAlgorithm, "key-algorithm"), strings.Join(certClassicalKeyAlgorithms, ", "))
	}
	signature := attributes.SignatureAlgorithm
	if signature == "" {
		return keyType, keyType.defaultSignature, nil
	}
	signatureAlgorithm, ok := keyType.signatures[signature]
	if !ok {
		return localKeyType{}, 0, fmt.Errorf("'attributes.signature-algorithm' %s doesn't match the key algorithm %s", quoted(signature, "signature-algorithm"), keyAlgorithm)
	}
	return keyType, signatureAlgorithm, nil
}

// checkLocalKeyOutputsDistinct refuses output paths that name one file, where the certificate would
// overwrite the only copy of the key the agent makes. A link can be repointed while the agent runs,
// so the writer checks again before each write.
func (c *AgentCertificateConfig) checkLocalKeyOutputsDistinct() error {
	file, other, shared, err := sharedDestination(c.outputDestinations())
	if err != nil {
		return fmt.Errorf("'%s' %s can't be checked against the other output paths (%s), so the key the agent makes could be overwritten; point the link at an existing file, or give the path directly", file.flag, quotedPath(file.path), util.SanitizeDisplay(pathErrorReason(err)))
	}
	if shared {
		return fmt.Errorf("'%s' and '%s' are the same file, so the key the agent makes would be overwritten; give each its own path", other.flag, file.flag)
	}
	return nil
}

func (c *AgentCertificateConfig) outputDestinations() []certOutputFile {
	output := c.FileConfig
	var destinations []certOutputFile
	if output.PrivateKey.Path != "" {
		destinations = append(destinations, certOutputFile{"file-output.private-key.path", output.PrivateKey.Path})
	}
	if output.Certificate.Path != "" {
		destinations = append(destinations, certOutputFile{"file-output.certificate.path", output.Certificate.Path})
	}
	if !output.CombineCertificateChain && output.Chain.Path != "" {
		destinations = append(destinations, certOutputFile{"file-output.chain.path", output.Chain.Path})
	}
	return destinations
}

// checkLocalKeyPathsNotShared refuses a local key path that another entry also writes to, where that
// entry's file would overwrite the only copy of the key.
func checkLocalKeyPathsNotShared(certificates []AgentCertificateConfig) error {
	for i := range certificates {
		if !certificates[i].generatesKeyLocally() {
			continue
		}
		key := certOutputFile{"file-output.private-key.path", certificates[i].FileConfig.PrivateKey.Path}
		for j := range certificates {
			if j == i {
				continue
			}
			for _, output := range certificates[j].outputDestinations() {
				// An error names the other entry's path, which is written as before; the key's own path
				// was already checked with its entry.
				if _, _, shared, err := sharedDestination([]certOutputFile{key, output}); err == nil && shared {
					return fmt.Errorf("certificate %d: 'file-output.private-key.path' is the same file as certificate %d's '%s', so the key the agent makes would be overwritten; give each its own path", i+1, j+1, output.flag)
				}
			}
		}
	}
	return nil
}

func requestedUsageExtensions(attributes *CertificateAttributes) ([]pkix.Extension, error) {
	var extensions []pkix.Extension

	if len(attributes.KeyUsages) > 0 {
		var keyUsage x509.KeyUsage
		for _, name := range attributes.KeyUsages {
			usage, err := lookupUsage("attributes.key-usages", name, localKeyUsages, certKeyUsages)
			if err != nil {
				return nil, err
			}
			keyUsage |= usage
		}
		value, err := asn1.Marshal(keyUsageBitString(keyUsage))
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, pkix.Extension{Id: oidExtensionKeyUsage, Critical: true, Value: value})
	}

	if len(attributes.ExtendedKeyUsages) > 0 {
		oids := make([]asn1.ObjectIdentifier, 0, len(attributes.ExtendedKeyUsages))
		for _, name := range attributes.ExtendedKeyUsages {
			oid, err := lookupUsage("attributes.extended-key-usages", name, localExtendedKeyUsages, localExtendedKeyUsageNames)
			if err != nil {
				return nil, err
			}
			oids = append(oids, oid)
		}
		value, err := asn1.Marshal(oids)
		if err != nil {
			return nil, err
		}
		extensions = append(extensions, pkix.Extension{Id: oidExtensionExtendedKeyUsage, Value: value})
	}

	return extensions, nil
}

// Go's x509 package encodes key usage only into certificates it signs, not into requests.
// Bit n of x509.KeyUsage is RFC 5280's bit n, and DER drops trailing zero bits.
func keyUsageBitString(keyUsage x509.KeyUsage) asn1.BitString {
	var bits asn1.BitString
	for bit := 0; bit < 9; bit++ {
		if keyUsage&(1<<bit) == 0 {
			continue
		}
		for len(bits.Bytes) <= bit/8 {
			bits.Bytes = append(bits.Bytes, 0)
		}
		bits.Bytes[bit/8] |= 0x80 >> (bit % 8)
		bits.BitLength = bit + 1
	}
	return bits
}

// newLocalKeyAndCSR makes a key pair on this machine and a signing request for it from the
// entry's attributes, and returns both as PEM. The key is PKCS#8, the format Infisical's own keys use.
func newLocalKeyAndCSR(attributes *CertificateAttributes) (csr string, localKey string, err error) {
	keyType, signatureAlgorithm, err := localKeyTypeAndSignature(attributes)
	if err != nil {
		return "", "", err
	}
	extensions, err := requestedUsageExtensions(attributes)
	if err != nil {
		return "", "", err
	}

	key, err := keyType.generate()
	if err != nil {
		return "", "", fmt.Errorf("failed to make a private key: %v", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: attributes.CommonName},
		DNSNames:           attributes.AltNames,
		SignatureAlgorithm: signatureAlgorithm,
		ExtraExtensions:    extensions,
	}, key)
	if err != nil {
		return "", "", fmt.Errorf("failed to build the certificate signing request: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", fmt.Errorf("failed to encode the private key: %v", err)
	}

	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return string(csrPEM), string(keyPEM), nil
}

// prepareSigningRequest returns the CSR the next issue or renew request sends, and the key the agent
// made for it when the entry makes its key locally. It returns no CSR when Infisical makes the key.
func (tm *AgentManager) prepareSigningRequest(certificateId int, certificate *AgentCertificateConfig) (csr string, localKey string, err error) {
	if certificate.generatesKeyLocally() {
		displayName := tm.getCertificateDisplayName(certificateId, certificate)
		log.Info().Str("Certificate", displayName).Msg("making a new private key on this machine; Infisical receives only a signing request for it")
		return newLocalKeyAndCSR(certificate.Attributes)
	}
	// Read csr-path again so a replaced request file takes effect. The resume record written after
	// this request fingerprints this config, so it records the CSR that was sent.
	if certificate.CSRPath != "" {
		if err := certificate.loadCSRFile(); err != nil {
			return "", "", err
		}
	}
	return certificate.CSR, "", nil
}

func (c *AgentCertificateConfig) loadCSRFile() error {
	block, err := readCSROnly(c.CSRPath)
	if err == nil {
		err = checkCSRSignature(block)
	}
	if err != nil {
		return fmt.Errorf("CSR file %s %v", quotedPath(c.CSRPath), err)
	}
	c.CSR = string(pem.EncodeToMemory(block))
	return nil
}

// checkCSRSignature catches a request damaged inside a valid PEM envelope before it reaches Infisical.
// A signature algorithm Go can't verify is left for Infisical to check.
func checkCSRSignature(block *pem.Block) error {
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return errors.New("isn't a PEM certificate signing request")
	}
	if err := request.CheckSignature(); err != nil && !errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return errors.New("has a signature that doesn't match its contents; make the CSR again")
	}
	return nil
}

func (tm *AgentManager) runFailureHook(certificateId int, certificate *AgentCertificateConfig) {
	tm.ExecutePostHook(certificate.PostHooks.OnFailure.Command, certificate.PostHooks.OnFailure.Timeout, "failure", certificateId, certificate)
}

// setFileMode gives an existing file the mode perm. It leaves a missing file, and a file that already
// has the mode, alone: only a file's owner can change its mode, and the agent may only be able to write it.
func setFileMode(path string, perm os.FileMode) error {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("it isn't a regular file")
	}
	if info.Mode().Perm() == perm {
		return nil
	}
	return os.Chmod(path, perm)
}

// writeLocalPrivateKey writes a key made on this machine with the configured mode, which WriteFile
// doesn't set on an existing file. The owner can write the file while the key is written, so a
// read-only mode doesn't block the next renewal.
func writeLocalPrivateKey(path, key string, perm os.FileMode) error {
	writable := perm | 0200
	if err := setFileMode(path, writable); err != nil {
		return err
	}
	err := os.WriteFile(path, []byte(key), writable)
	return errors.Join(err, setFileMode(path, perm))
}
