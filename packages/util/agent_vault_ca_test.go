package util

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startAgentVaultTLSServer(t *testing.T) (serverURL, caFile string) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	caFile = filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	require.NoError(t, os.WriteFile(caFile, caPEM, 0o600))
	return server.URL, caFile
}

func TestAPIClientTrustsAgentVaultCA(t *testing.T) {
	serverURL, caFile := startAgentVaultTLSServer(t)
	get := func() error {
		client, err := GetRestyClientWithPolicy(RetryPolicy{})
		require.NoError(t, err)
		_, err = client.R().Get(serverURL)
		return err
	}

	t.Setenv(INFISICAL_AGENT_VAULT_CA_FILE_NAME, "")
	require.ErrorContains(t, get(), "certificate")

	t.Setenv(INFISICAL_AGENT_VAULT_CA_FILE_NAME, caFile)
	require.NoError(t, get())
}

func TestStatusCheckTrustsAgentVaultCA(t *testing.T) {
	serverURL, caFile := startAgentVaultTLSServer(t)
	previous := config.INFISICAL_URL
	t.Cleanup(func() { config.INFISICAL_URL = previous })
	config.INFISICAL_URL = serverURL

	t.Setenv(INFISICAL_AGENT_VAULT_CA_FILE_NAME, "")
	assert.False(t, ValidateInfisicalAPIConnection())

	t.Setenv(INFISICAL_AGENT_VAULT_CA_FILE_NAME, caFile)
	assert.True(t, ValidateInfisicalAPIConnection())
}

func TestUnusableAgentVaultCAFileKeepsDefaultTrust(t *testing.T) {
	notACertificate := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(notACertificate, []byte("not a certificate"), 0o600))

	for _, path := range []string{notACertificate, filepath.Join(t.TempDir(), "missing.pem")} {
		t.Setenv(INFISICAL_AGENT_VAULT_CA_FILE_NAME, path)
		assert.Empty(t, AgentVaultCACertificate())
		assert.Nil(t, agentVaultTLSConfig())
	}
}
