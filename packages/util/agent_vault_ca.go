package util

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog/log"
)

// AgentVaultCACertificate returns the PEM of the proxy's certificate authority when this runs under
// `infisical agent-vault run`, else "". The proxy answers for Infisical with a certificate from that authority, and
// SSL_CERT_FILE alone is not enough: before Go 1.27, Go ignores it on macOS.
func AgentVaultCACertificate() string {
	path := strings.TrimSpace(os.Getenv(INFISICAL_AGENT_VAULT_CA_FILE_NAME))
	if path == "" {
		return ""
	}
	caPEM, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		log.Debug().Err(err).Msgf("The file in %s can't be read, so the Agent Vault proxy's certificate authority is not trusted", INFISICAL_AGENT_VAULT_CA_FILE_NAME)
		return ""
	}
	if !x509.NewCertPool().AppendCertsFromPEM(caPEM) {
		log.Debug().Msgf("The file in %s has no certificate, so the Agent Vault proxy's certificate authority is not trusted", INFISICAL_AGENT_VAULT_CA_FILE_NAME)
		return ""
	}
	return string(caPEM)
}

// nil means Go's defaults. The system roots stay trusted, since NO_PROXY can send a request straight to Infisical.
func agentVaultTLSConfig() *tls.Config {
	caPEM := AgentVaultCACertificate()
	if caPEM == "" {
		return nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		log.Debug().Err(err).Msg("The system's certificate authorities can't be loaded, so the Agent Vault proxy's is not added")
		return nil
	}
	pool.AppendCertsFromPEM([]byte(caPEM))
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
}

func infisicalStatusHTTPClient() *http.Client {
	tlsConfig := agentVaultTLSConfig()
	transport, ok := http.DefaultTransport.(*http.Transport)
	if tlsConfig == nil || !ok {
		return http.DefaultClient
	}
	transport = transport.Clone()
	transport.TLSClientConfig = tlsConfig
	return &http.Client{Transport: transport}
}
