package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/rs/zerolog/log"
)

// certificateStateRecord is written next to the certificate file so a restarted
// agent can pick up the certificate it already issued instead of issuing a new one.
type certificateStateRecord struct {
	CertificateID string `json:"certificate_id"`
	SerialNumber  string `json:"serial_number"`
	// ConfigFingerprint is a hash of the certificate's configuration (see configFingerprint),
	// not of the certificate itself.
	ConfigFingerprint string `json:"config_fingerprint"`
	// Files maps each output that was actually written to the SHA-256 of its contents, so
	// a key or chain that was changed or truncated afterwards is caught, not just a missing
	// one. A configured private key or chain is legitimately absent when Infisical returns
	// none (ACME or CSR issuance).
	Files map[string]string `json:"files"`
}

func certificateStateFilePath(certConfig *AgentCertificateConfig) string {
	certificatePath := certConfig.FileConfig.Certificate.Path
	if certificatePath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(certificatePath), "."+filepath.Base(certificatePath)+".infisical-agent-state.json")
}

// configFingerprint hashes the parts of the certificate configuration that decide what
// gets issued and where it is written, so editing them leads to a fresh certificate rather
// than resuming the old one. File permissions are left out since changing them alone is
// not worth a new certificate.
func configFingerprint(certConfig *AgentCertificateConfig) string {
	output := certConfig.FileConfig
	payload, _ := json.Marshal(struct {
		ProfileID       string
		ApplicationID   string
		CSR             string
		Attributes      *CertificateAttributes
		CertificatePath string
		PrivateKeyPath  string
		ChainPath       string
		ChainOmitRoot   *bool
		// Omitted when false so records written before this field existed stay valid.
		CombineCertificateChain bool `json:",omitempty"`
		// Omitted unless the key is made locally, so records written before this field existed stay valid.
		LocalPrivateKey bool `json:",omitempty"`
	}{
		ProfileID:               certConfig.ProfileID,
		ApplicationID:           certConfig.ApplicationID,
		CSR:                     certConfig.CSR,
		Attributes:              certConfig.Attributes,
		CertificatePath:         output.Certificate.Path,
		PrivateKeyPath:          output.PrivateKey.Path,
		ChainPath:               output.Chain.Path,
		ChainOmitRoot:           output.Chain.OmitRoot,
		CombineCertificateChain: output.CombineCertificateChain,
		LocalPrivateKey:         certConfig.generatesKeyLocally(),
	})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func writeCertificateStateFile(certConfig *AgentCertificateConfig, certificateID, serialNumber string, writtenFiles map[string]string) error {
	statePath := certificateStateFilePath(certConfig)
	if statePath == "" || certificateID == "" {
		return nil
	}

	contents, err := json.Marshal(certificateStateRecord{
		CertificateID:     certificateID,
		SerialNumber:      serialNumber,
		ConfigFingerprint: configFingerprint(certConfig),
		Files:             writtenFiles,
	})
	if err != nil {
		return err
	}

	// Write then rename so a crash mid-write never leaves a truncated record behind.
	tmp, err := os.CreateTemp(filepath.Dir(statePath), filepath.Base(statePath)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())

	if _, err := tmp.Write(contents); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), statePath)
}

func removeCertificateStateFile(certConfig *AgentCertificateConfig) error {
	statePath := certificateStateFilePath(certConfig)
	if statePath == "" {
		return nil
	}
	if err := os.Remove(statePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		// A read-only mount refuses to remove even a file that isn't there.
		if _, statErr := os.Lstat(statePath); errors.Is(statErr, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return nil
}

func contentHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// filesUnchanged reports whether every file still holds exactly what the agent wrote.
func filesUnchanged(files map[string]string) bool {
	if len(files) == 0 {
		return false
	}
	for path, expectedHash := range files {
		contents, err := os.ReadFile(path)
		if err != nil || contentHash(string(contents)) != expectedHash {
			return false
		}
	}
	return true
}

func readCertificateStateFile(certConfig *AgentCertificateConfig) (*certificateStateRecord, error) {
	statePath := certificateStateFilePath(certConfig)
	if statePath == "" {
		return nil, os.ErrNotExist
	}

	contents, err := os.ReadFile(statePath)
	if err != nil {
		return nil, err
	}

	var record certificateStateRecord
	if err := json.Unmarshal(contents, &record); err != nil {
		return nil, fmt.Errorf("failed to parse %s: %v", statePath, err)
	}
	return &record, nil
}

// resumesOnRestart reports whether the agent saves state for this certificate and picks it
// back up on restart. Certificates distributed by certificate-id are fetched, not issued.
func (c *AgentCertificateConfig) resumesOnRestart() bool {
	return !c.HasCertificateID()
}

// resumeCertificateFromDisk adopts the certificate already on disk when it is still the
// one Infisical issued for this config and is active. It returns false when the agent
// should issue a new certificate instead.
func (tm *AgentManager) resumeCertificateFromDisk(certificateId int, certConfig *AgentCertificateConfig) bool {
	if !certConfig.resumesOnRestart() {
		return false
	}

	displayName := tm.getCertificateDisplayName(certificateId, certConfig)

	record, err := readCertificateStateFile(certConfig)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Warn().Str("Certificate", displayName).Msgf("unable to read saved certificate state; issuing a new certificate: %v", err)
		}
		return false
	}

	if record.ConfigFingerprint != configFingerprint(certConfig) {
		log.Info().Str("Certificate", displayName).Msg("certificate configuration changed since the certificate on disk was issued; issuing a new certificate")
		return false
	}

	serialOnDisk, ok := serialOfCertificateOnDisk(certConfig)
	if !filesUnchanged(record.Files) || !ok || !serialEquals(serialOnDisk, record.SerialNumber) {
		log.Info().Str("Certificate", displayName).Msg("certificate files on disk are missing or were changed since the agent wrote them; issuing a new certificate")
		return false
	}

	httpClient, err := tm.createAuthenticatedClient()
	if err != nil {
		log.Warn().Str("Certificate", displayName).Msgf("unable to verify the certificate on disk; issuing a new certificate: %v", err)
		return false
	}

	existing, err := api.CallRetrieveCertificate(context.Background(), httpClient, record.CertificateID)
	if err != nil {
		log.Warn().Str("Certificate", displayName).Msgf("unable to verify the certificate on disk with Infisical; issuing a new certificate: %v", err)
		return false
	}

	if status := effectiveCertificateStatus(existing); status != api.CertificateStatusActive {
		log.Info().Str("Certificate", displayName).Str("status", string(status)).Msg("certificate on disk is no longer active; issuing a new certificate")
		return false
	}

	// A renewed certificate stays active until it expires, but Infisical refuses to renew it
	// again, so resuming it would leave the agent unable to renew when the window comes.
	if existing.Certificate.RenewedByCertificateID != "" {
		log.Info().Str("Certificate", displayName).Str("renewedBy", existing.Certificate.RenewedByCertificateID).Msg("certificate on disk has already been renewed in Infisical; issuing a new certificate")
		return false
	}

	if !serialEquals(serialOnDisk, existing.Certificate.SerialNumber) {
		log.Info().Str("Certificate", displayName).Msg("certificate on disk does not match the one recorded in Infisical; issuing a new certificate")
		return false
	}

	// A changed permission reaches a resumed local key now rather than at its next renewal.
	if certConfig.generatesKeyLocally() {
		keyPath := certConfig.FileConfig.PrivateKey.Path
		if err := setFileMode(keyPath, outputFilePermission(certConfig.FileConfig.PrivateKey.Permission)); err != nil {
			log.Warn().Str("Certificate", displayName).Msgf("unable to set the permission of the private key file %s (%s); run the agent as the file's owner, or set 'file-output.private-key.permission' to the file's current mode", quotedPath(keyPath), util.SanitizeDisplay(pathErrorReason(err)))
		}
	}

	tm.mutex.Lock()
	defer tm.mutex.Unlock()

	state := tm.certificateStates[certificateId]
	state.CertificateID = existing.Certificate.ID
	state.SerialNumber = existing.Certificate.SerialNumber
	state.CommonName = existing.Certificate.CommonName
	state.IssuedAt = existing.Certificate.NotBefore
	state.ExpiresAt = existing.Certificate.NotAfter
	state.Status = "active"
	state.LastReportedStatus = "active"
	state.LastError = ""
	state.RetryCount = 0
	state.Delivered = true

	state.NextRenewalCheck = nextCertificateCheck(certConfig, state.IssuedAt, state.ExpiresAt, time.Now())

	if !tm.ShouldRenewCertificate(certificateId) {
		log.Info().Str("Certificate", displayName).Str("serial", state.SerialNumber).Time("expires", state.ExpiresAt).Msg("resuming management of the existing certificate on disk")
		return true
	}

	log.Info().Str("Certificate", displayName).Msg("certificate on disk is within its renewal window; renewing")
	if err := tm.renewCertificate(certificateId, certConfig, false); err != nil {
		// Issue now rather than wait out failure-retry-interval while the certificate on disk runs out.
		log.Error().Str("Certificate", displayName).Msgf("failed to renew certificate; issuing a new certificate: %v", err)
		state.Status = "pending"
		return false
	}
	return true
}
