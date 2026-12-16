package airlock

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"slices"
	"sync"
	"time"
)

const (
	caLifetime   = 365 * 24 * time.Hour
	leafLifetime = 24 * time.Hour
	leafMargin   = time.Hour
	// A workload chooses the server names, and a wildcard rule covers any number of them.
	maxLeaves = 4096
)

// certAuthority signs one certificate for each host Airlock decrypts.
type certAuthority struct {
	cert *x509.Certificate
	key  crypto.Signer

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// loadCA reads the CA from the two files, and creates both when neither exists. Its errors name the config
// field and never the path or the content: someone can paste a key where a path belongs.
func loadCA(files TLS) (*certAuthority, error) {
	certPEM, certErr := os.ReadFile(files.CACert)
	keyPEM, keyErr := os.ReadFile(files.CAKey)
	if errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist) {
		var err error
		if certPEM, keyPEM, err = createCA(files); err != nil {
			return nil, err
		}
	} else if certErr != nil {
		return nil, fileError("tls.caCert can't be read", certErr)
	} else if keyErr != nil {
		return nil, fileError("tls.caKey can't be read", keyErr)
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, errors.New("tls.caCert and tls.caKey must hold a PEM certificate and the PEM private key that belongs to it")
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, errors.New("tls.caCert is not a certificate")
	}
	key, ok := pair.PrivateKey.(crypto.Signer)
	switch {
	case !ok:
		return nil, errors.New("tls.caKey is not a key that can sign")
	case !cert.IsCA || !cert.BasicConstraintsValid || (cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0):
		return nil, errors.New("tls.caCert is not a CA certificate")
	// Every certificate that Airlock signs is for a server. A client checks that use against the CA too.
	case (len(cert.ExtKeyUsage) > 0 || len(cert.UnknownExtKeyUsage) > 0) &&
		!slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageAny):
		return nil, errors.New("tls.caCert is a CA that may not sign certificates for servers")
	case time.Now().Before(cert.NotBefore) || time.Now().After(cert.NotAfter):
		return nil, errors.New("tls.caCert is expired or not valid yet")
	}
	return &certAuthority{cert: cert, key: key, leaves: map[string]*tls.Certificate{}}, nil
}

func createCA(files TLS) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Infisical Airlock CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	// Never over a file that is there: two Airlock processes that start together must not replace each other's CA.
	if err := writeNew(files.CAKey, keyPEM, 0o600); err != nil {
		return nil, nil, fileError("tls.caKey can't be created", err)
	}
	if err := writeNew(files.CACert, certPEM, 0o644); err != nil {
		_ = os.Remove(files.CAKey)
		return nil, nil, fileError("tls.caCert can't be created", err)
	}
	return certPEM, keyPEM, nil
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	// Half a file would stop every later start: the CA is only created when both files are missing.
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func fileError(problem string, err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return fmt.Errorf("%s (%w)", problem, err)
}

func (c *certAuthority) leaf(host string) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cached := c.leaves[host]; cached != nil && time.Until(cached.Leaf.NotAfter) > leafMargin {
		return cached, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	notAfter := time.Now().Add(leafLifetime)
	// A certificate that outlives its issuer fails at the client.
	if notAfter.After(c.cert.NotAfter) {
		notAfter = c.cert.NotAfter
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host},
	}
	// A common name holds 64 characters at most. Clients read the name from DNSNames.
	if len(host) <= 64 {
		template.Subject = pkix.Name{CommonName: host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	// The CA is in the chain for a client that trusts the CA's own issuer.
	cert := &tls.Certificate{Certificate: [][]byte{der, c.cert.Raw}, PrivateKey: key, Leaf: parsed}
	if len(c.leaves) >= maxLeaves {
		clear(c.leaves)
	}
	c.leaves[host] = cert
	return cert, nil
}
