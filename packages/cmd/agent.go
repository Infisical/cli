/*
Copyright (c) 2023 Infisical Inc.
*/
package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/ioutil"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/template"
	"time"

	"github.com/awnumar/memguard"
	"github.com/dgraph-io/badger/v3"
	"github.com/go-resty/resty/v2"
	infisicalSdk "github.com/infisical/go-sdk"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"gopkg.in/yaml.v2"

	"github.com/Infisical/infisical-merge/packages/agent"
	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/Infisical/infisical-merge/packages/models"
	"github.com/Infisical/infisical-merge/packages/systemd"
	"github.com/Infisical/infisical-merge/packages/templates"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/Infisical/infisical-merge/packages/util/cache"
	"github.com/spf13/cobra"
)

const DEFAULT_INFISICAL_CLOUD_URL = "https://app.infisical.com"

const CACHE_TYPE_KUBERNETES = "kubernetes"

const DYNAMIC_SECRET_LEASE_TEMPLATE = "dynamic-secret-lease-%s-%s-%s-%s-%s-%s"

// duration to reduce from expiry of dynamic leases so that it gets triggered before expiry
const DYNAMIC_SECRET_PRUNE_EXPIRE_BUFFER = -15

// duration remove leases from the cache before they expire when the agent is first started with existing leases in the cache.
// if a lease is expired, or expires in 30 seconds or less, it will be deleted from the cache and a new lease will be created.
var CACHE_LEASE_EXPIRE_BUFFER = 30 * time.Second

const EXTERNAL_CA_INITIAL_POLLING_INTERVAL = 10 * time.Second
const EXTERNAL_CA_MAX_POLLING_INTERVAL = 1 * time.Hour
const DEFAULT_MONITORING_INTERVAL = 10 * time.Second
const DEFAULT_STATUS_CHECK_INTERVAL = 1 * time.Hour
const DEFAULT_MAX_FAILURE_RETRIES = 10

const CHECK_DUE_SLACK = time.Second
const FAILURE_COOLDOWN_MULTIPLIER = 10
const MAX_FAILURE_COOLDOWN = 1 * time.Hour

type PersistentCacheConfig struct {
	Type                    string `yaml:"type"`                       // file or kubernetes
	ServiceAccountTokenPath string `yaml:"service-account-token-path"` // relevant if type is kubernetes
	Path                    string `yaml:"path"`                       // where to store the cache
}

type CacheConfig struct {
	Persistent *PersistentCacheConfig `yaml:"persistent,omitempty"`
}

type DecryptedCache struct {
	Type        string `json:"type"` // currently only "access_token" is supported
	AccessToken string `json:"access_token"`
}

type CacheManager struct {
	cacheConfig  *CacheConfig
	cacheStorage *cache.EncryptedStorage

	IsEnabled      bool
	DecryptedCache DecryptedCache
}

type RetryConfig struct {
	MaxRetries *int   `yaml:"max-retries"`
	BaseDelay  string `yaml:"base-delay"`
	MaxDelay   string `yaml:"max-delay"`
}

type Config struct {
	Version      string                   `yaml:"version,omitempty"`
	Infisical    InfisicalConfig          `yaml:"infisical"`
	Auth         AuthConfig               `yaml:"auth"`
	Sinks        []Sink                   `yaml:"sinks"`
	Cache        CacheConfig              `yaml:"cache,omitempty"`
	Templates    []Template               `yaml:"templates"`
	Certificates []AgentCertificateConfig `yaml:"certificates,omitempty"`
}

type TemplateWithID struct {
	ID       int
	Template Template
}

type CertificateWithID struct {
	ID          int
	Certificate AgentCertificateConfig
}

type CertificateState struct {
	CertificateID        string    `json:"certificate_id"`
	CertificateRequestID string    `json:"certificate_request_id,omitempty"`
	SerialNumber         string    `json:"serial_number"`
	CommonName           string    `json:"common_name"`
	IssuedAt             time.Time `json:"issued_at"`
	RequestedAt          time.Time `json:"requested_at,omitempty"`
	Delivered            bool      `json:"delivered,omitempty"`
	ExpiresAt            time.Time `json:"expires_at"`
	NextRenewalCheck     time.Time `json:"next_renewal_check"`
	Status               string    `json:"status"`
	LastReportedStatus   string    `json:"last_reported_status,omitempty"`
	LastError            string    `json:"last_error,omitempty"`
	RetryCount           int       `json:"retry_count"`
	LastRetry            time.Time `json:"last_retry,omitempty"`

	renewalWindowWarnedFor string
}

type InfisicalConfig struct {
	Address                     string       `yaml:"address"`
	ExitAfterAuth               bool         `yaml:"exit-after-auth"`
	RevokeCredentialsOnShutdown bool         `yaml:"revoke-credentials-on-shutdown"`
	RetryConfig                 *RetryConfig `yaml:"retry-strategy,omitempty"`
}

type AuthConfig struct {
	Type   string      `yaml:"type"`
	Config interface{} `yaml:"config"`
}

type UniversalAuth struct {
	ClientIDPath             string `yaml:"client-id"`
	ClientSecretPath         string `yaml:"client-secret"`
	RemoveClientSecretOnRead bool   `yaml:"remove_client_secret_on_read"`
}

type KubernetesAuth struct {
	IdentityID          string `yaml:"identity-id"`
	ServiceAccountToken string `yaml:"service-account-token"`
}

type AzureAuth struct {
	IdentityID string `yaml:"identity-id"`
}

type GcpIdTokenAuth struct {
	IdentityID string `yaml:"identity-id"`
}

type GcpIamAuth struct {
	IdentityID        string `yaml:"identity-id"`
	ServiceAccountKey string `yaml:"service-account-key"`
}

type AwsIamAuth struct {
	IdentityID string `yaml:"identity-id"`
}

type LdapAuth struct {
	IdentityID           string `yaml:"identity-id"`
	LdapUsername         string `yaml:"username"`
	LdapPassword         string `yaml:"password"`
	RemovePasswordOnRead bool   `yaml:"remove-password-on-read"`
}

type Sink struct {
	Type   string      `yaml:"type"`
	Config SinkDetails `yaml:"config"`
}

type SinkDetails struct {
	Path string `yaml:"path"`
}

type Template struct {
	SourcePath            string `yaml:"source-path"`
	Base64TemplateContent string `yaml:"base64-template-content"`
	DestinationPath       string `yaml:"destination-path"`
	TemplateContent       string `yaml:"template-content"`

	Config struct { // Configurations for the template
		PollingInterval string `yaml:"polling-interval"` // How often to poll for changes in the secret
		Execute         struct {
			Command string `yaml:"command"` // Command to execute once the template has been rendered
			Timeout int64  `yaml:"timeout"` // Timeout for the command
		} `yaml:"execute"` // Command to execute once the template has been rendered
	} `yaml:"config"`
}

type CertificateLifecycleConfig struct {
	RenewBeforeExpiry    string `yaml:"renew-before-expiry"`
	StatusCheckInterval  string `yaml:"status-check-interval"`
	FailureRetryInterval string `yaml:"failure-retry-interval,omitempty"`
	MaxFailureRetries    int    `yaml:"max-failure-retries,omitempty"`
	ReplaceOnRenewals    bool   `yaml:"replace-on-renewals,omitempty"`
}

type CertificateAttributes struct {
	CommonName           string   `yaml:"common-name,omitempty"`
	AltNames             []string `yaml:"alt-names,omitempty"`
	KeyAlgorithm         string   `yaml:"key-algorithm,omitempty"`
	SignatureAlgorithm   string   `yaml:"signature-algorithm,omitempty"`
	KeyUsages            []string `yaml:"key-usages,omitempty"`
	ExtendedKeyUsages    []string `yaml:"extended-key-usages,omitempty"`
	NotBefore            string   `yaml:"not-before,omitempty"`
	NotAfter             string   `yaml:"not-after,omitempty"`
	RemoveRootsFromChain bool     `yaml:"remove-roots-from-chain"`
	TTL                  string   `yaml:"ttl"`
}

type AgentCertificateConfig struct {
	ProjectName     string                 `yaml:"project-slug,omitempty"`
	ApplicationName string                 `yaml:"application-name,omitempty"`
	ApplicationID   string                 `yaml:"-"`
	ProfileName     string                 `yaml:"profile-name,omitempty"`
	ProfileID       string                 `yaml:"-"`
	CertificateID   string                 `yaml:"certificate-id,omitempty"`
	DestinationPath string                 `yaml:"destination-path,omitempty"`
	CSR             string                 `yaml:"csr,omitempty"`
	CSRPath         string                 `yaml:"csr-path,omitempty"`
	Attributes      *CertificateAttributes `yaml:"attributes,omitempty"`
	// "infisical" (the default) or "local", where the agent makes the key pair and sends a CSR.
	// A pointer, so an empty or blank value is refused instead of read as the default.
	PrivateKeySource *string `yaml:"private-key-source,omitempty"`
	// Certificate lifecycle and monitoring configuration
	Lifecycle CertificateLifecycleConfig `yaml:"lifecycle"`
	PostHooks struct {
		OnIssuance struct {
			Command string `yaml:"command,omitempty"`
			Timeout int64  `yaml:"timeout,omitempty"`
		} `yaml:"on-issuance,omitempty"`
		OnRenewal struct {
			Command string `yaml:"command,omitempty"`
			Timeout int64  `yaml:"timeout,omitempty"`
		} `yaml:"on-renewal,omitempty"`
		OnFailure struct {
			Command string `yaml:"command,omitempty"`
			Timeout int64  `yaml:"timeout,omitempty"`
		} `yaml:"on-failure,omitempty"`
	} `yaml:"post-hooks,omitempty"`
	FileConfig struct {
		CombineCertificateChain bool `yaml:"combine-certificate-chain,omitempty"`
		PrivateKey              struct {
			Path       string `yaml:"path,omitempty"`
			Permission string `yaml:"permission,omitempty"`
		} `yaml:"private-key,omitempty"`
		Certificate struct {
			Path       string `yaml:"path,omitempty"`
			Permission string `yaml:"permission,omitempty"`
		} `yaml:"certificate,omitempty"`
		Chain struct {
			Path       string `yaml:"path,omitempty"`
			Permission string `yaml:"permission,omitempty"`
			OmitRoot   *bool  `yaml:"omit-root,omitempty"`
		} `yaml:"chain,omitempty"`
	} `yaml:"file-output,omitempty"`
}

func (c *AgentCertificateConfig) HasCertificateID() bool {
	return c.CertificateID != ""
}

type DynamicSecretLeaseWithTTL struct {
	LeaseID           string
	ExpireAt          time.Time
	Environment       string
	SecretPath        string
	Slug              string
	ProjectSlug       string
	Data              map[string]interface{}
	TemplateIDs       []int
	RequestedLeaseTTL string
	Principals        string
}

func (c *CacheManager) WriteToCache(key string, value interface{}, ttl *time.Duration) error {

	if !c.IsEnabled {
		return nil
	}

	var err error

	if ttl != nil {
		if *ttl <= 0 {
			return fmt.Errorf("ttl must be greater than 0")
		}
		err = c.cacheStorage.SetWithTTL(key, value, *ttl)
	} else {
		err = c.cacheStorage.Set(key, value)
	}
	if err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
		return fmt.Errorf("unable to write to cache: %v", err)
	}
	return nil
}

func (c *CacheManager) GetAllCacheEntries() (map[string]interface{}, error) {

	if c.cacheStorage == nil || !c.IsEnabled {
		return nil, nil
	}

	response, err := c.cacheStorage.GetAll()
	if err != nil {
		return nil, fmt.Errorf("unable to get all cache keys: %v", err)
	}
	return response, nil
}

func (c *CacheManager) ReadFromCache(key string, destination interface{}) error {
	err := c.cacheStorage.Get(key, destination)
	if err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
		return fmt.Errorf("unable to read from cache: %v", err)
	}

	return nil
}

func (c *CacheManager) DeleteFromCache(key string) error {
	if !c.IsEnabled {
		return nil
	}
	err := c.cacheStorage.Delete(key)
	if err != nil && !errors.Is(err, badger.ErrKeyNotFound) {
		return fmt.Errorf("unable to delete from cache: %v", err)
	}
	return nil
}

func NewCacheManager(ctx context.Context, cacheConfig *CacheConfig) (*CacheManager, error) {

	if cacheConfig == nil || cacheConfig.Persistent == nil {
		log.Info().Msg("caching is disabled, continuing without caching.")
		return &CacheManager{
			IsEnabled:      false,
			DecryptedCache: DecryptedCache{},
			cacheConfig:    cacheConfig,
		}, nil
	}

	if cacheConfig.Persistent.Type != CACHE_TYPE_KUBERNETES {
		return &CacheManager{}, fmt.Errorf("unsupported cache type: %s", cacheConfig.Persistent.Type)
	}

	// try to read the service account token file
	serviceAccountToken, err := ReadFile(cacheConfig.Persistent.ServiceAccountTokenPath)
	if err != nil || len(serviceAccountToken) == 0 {
		return &CacheManager{}, fmt.Errorf("unable to read service account token: %v. Please ensure the file exists and is not empty", err)
	}

	hash := sha256.Sum256(serviceAccountToken)
	encryptionKey := memguard.NewBufferFromBytes(hash[:]) // the hash (source) is wiped after copied to the secure buffer

	defer encryptionKey.Destroy()

	cacheStorage, err := cache.NewEncryptedStorage(cache.EncryptedStorageOptions{
		DBPath:        cacheConfig.Persistent.Path,
		EncryptionKey: encryptionKey,
		InMemory:      false,
	})

	go cacheStorage.StartPeriodicGarbageCollection(ctx)

	if err != nil {
		return nil, fmt.Errorf("unable to create cache storage: %v", err)
	}

	return &CacheManager{
		IsEnabled:    true,
		cacheConfig:  cacheConfig,
		cacheStorage: cacheStorage,
	}, nil
}

type DynamicSecretLeaseManager struct {
	leases       []DynamicSecretLeaseWithTTL
	mutex        sync.Mutex
	cacheManager *CacheManager
	retryConfig  *infisicalSdk.RetryRequestsConfig
}

func (d *DynamicSecretLeaseManager) WriteLeaseToCache(lease *DynamicSecretLeaseWithTTL, requestedLeaseTTL string) {

	if d.cacheManager == nil || !d.cacheManager.IsEnabled {
		return
	}

	if lease == nil {
		return
	}

	cacheKey := fmt.Sprintf(
		DYNAMIC_SECRET_LEASE_TEMPLATE,
		lease.ProjectSlug,
		lease.Environment,
		lease.SecretPath,
		lease.Slug,
		requestedLeaseTTL,
		lease.Principals,
	)

	ttl := time.Until(lease.ExpireAt)

	log.Info().Msgf("[cache]: writing dynamic secret lease to cache: [cache-key=%s] [entry-ttl=%s]", cacheKey, ttl.String())

	if err := d.cacheManager.WriteToCache(cacheKey, lease, &ttl); err != nil {
		log.Error().Msgf("[cache]: unable to write dynamic secret lease to cache because %v", err)
	} else {
		log.Info().Msgf("[cache]: dynamic secret lease written to cache: %s", cacheKey)
	}
}

func (d *DynamicSecretLeaseManager) ReadLeaseFromCache(projectSlug, environment, secretPath, slug, requestedLeaseTTL, principals string) *DynamicSecretLeaseWithTTL {

	if d.cacheManager == nil || !d.cacheManager.IsEnabled {
		return nil
	}

	cacheKey := fmt.Sprintf(DYNAMIC_SECRET_LEASE_TEMPLATE, projectSlug, environment, secretPath, slug, requestedLeaseTTL, principals)
	var lease *DynamicSecretLeaseWithTTL
	err := d.cacheManager.ReadFromCache(cacheKey, &lease)
	if err != nil {
		if errors.Is(err, badger.ErrKeyNotFound) {
			return nil
		}
		log.Error().Msgf("[cache]: unable to read dynamic secret lease from cache because %v", err)
		return nil
	}
	return lease
}

func (d *DynamicSecretLeaseManager) DeleteLeaseFromCache(projectSlug, environment, secretPath, slug, requestedLeaseTTL, principals string) error {
	if d.cacheManager == nil || !d.cacheManager.IsEnabled {
		return nil
	}

	cacheKey := fmt.Sprintf(DYNAMIC_SECRET_LEASE_TEMPLATE, projectSlug, environment, secretPath, slug, requestedLeaseTTL, principals)
	err := d.cacheManager.DeleteFromCache(cacheKey)
	if err != nil {
		return fmt.Errorf("unable to delete lease from cache: %v", err)
	}
	return nil
}

func (d *DynamicSecretLeaseManager) DeleteUnusedLeasesFromCache() error {

	if d.cacheManager.IsEnabled {
		log.Info().Msgf("[cache]: deleting unused dynamic secret leases from cache")
	}

	d.mutex.Lock()
	defer d.mutex.Unlock()

	allCacheKeys, err := d.cacheManager.GetAllCacheEntries()

	if err != nil {
		return fmt.Errorf("unable to get all cache entries: %v", err)
	}

	if allCacheKeys == nil {
		log.Debug().Msgf("[cache]: no cache entries found")
		return nil
	}

	var cachedLeases []DynamicSecretLeaseWithTTL
	for cacheKey, leaseData := range allCacheKeys {
		if strings.HasPrefix(cacheKey, "dynamic-secret-lease-") {
			// Marshal back to JSON and unmarshal into the correct type
			jsonData, err := json.Marshal(leaseData)
			if err != nil {
				log.Warn().Msgf("[cache]: failed to marshal cached lease data for key %s: %v", cacheKey, err)
				continue
			}

			var lease DynamicSecretLeaseWithTTL
			if err := json.Unmarshal(jsonData, &lease); err != nil {
				log.Warn().Msgf("[cache]: failed to unmarshal cached lease data for key %s: %v", cacheKey, err)
				continue
			}

			cachedLeases = append(cachedLeases, lease)
		}
	}

	log.Debug().Msgf("[cache]: found %d cached leases", len(cachedLeases))
	log.Debug().Msgf("[cache]: current active leases count: %d", len(d.leases))

	// now we need to check if any of the cached leases are not in the d.leases list. If they are not, we need to delete them from the cache.
	for _, cachedLease := range cachedLeases {
		log.Debug().Msgf(
			"[cache]: checking cached lease: [project=%s], [env=%s], [path=%s], [slug=%s], [principals=%s]",
			cachedLease.ProjectSlug,
			cachedLease.Environment,
			cachedLease.SecretPath,
			cachedLease.Slug,
			cachedLease.Principals,
		)

		// check if a lease with the same configuration exists (not comparing LeaseID since that changes on refresh)
		found := slices.ContainsFunc(d.leases, func(s DynamicSecretLeaseWithTTL) bool {
			match := s.ProjectSlug == cachedLease.ProjectSlug &&
				s.Environment == cachedLease.Environment &&
				s.SecretPath == cachedLease.SecretPath &&
				s.Slug == cachedLease.Slug &&
				s.RequestedLeaseTTL == cachedLease.RequestedLeaseTTL &&
				s.Principals == cachedLease.Principals

			if match {
				log.Debug().Msgf("[cache]: found matching active lease: [project=%s], [env=%s], [path=%s], [slug=%s], [principals=%s]",
					s.ProjectSlug,
					s.Environment,
					s.SecretPath,
					s.Slug,
					s.Principals,
				)
			}
			return match
		})

		if !found {
			log.Info().Msgf(
				"[cache]: no matching active lease found, deleting cached lease: [lease-id=%s], [project=%s], [env=%s], [path=%s], [slug=%s], [principals=%s]",
				cachedLease.LeaseID,
				cachedLease.ProjectSlug,
				cachedLease.Environment,
				cachedLease.SecretPath,
				cachedLease.Slug,
				cachedLease.Principals,
			)

			if err := d.DeleteLeaseFromCache(
				cachedLease.ProjectSlug,
				cachedLease.Environment,
				cachedLease.SecretPath,
				cachedLease.Slug,
				cachedLease.RequestedLeaseTTL,
				cachedLease.Principals,
			); err != nil {
				log.Warn().Msgf("[cache]: unable to delete lease from cache: %v", err)
			}
		}
	}

	return nil

}

func (d *DynamicSecretLeaseManager) Prune() {

	d.mutex.Lock()
	defer d.mutex.Unlock()

	d.leases = slices.DeleteFunc(d.leases, func(s DynamicSecretLeaseWithTTL) bool {
		shouldDelete := time.Now().After(s.ExpireAt.Add(DYNAMIC_SECRET_PRUNE_EXPIRE_BUFFER * time.Second))

		if shouldDelete {
			if err := d.DeleteLeaseFromCache(s.ProjectSlug, s.Environment, s.SecretPath, s.Slug, s.RequestedLeaseTTL, s.Principals); err != nil {
				log.Warn().Msgf("[cache]: unable to delete lease from cache: %v", err)
			}
		}
		return shouldDelete
	})
}

// AppendUnsafe can be used if you already hold the lock
func (d *DynamicSecretLeaseManager) AppendUnsafe(lease DynamicSecretLeaseWithTTL) {

	index := slices.IndexFunc(d.leases, func(s DynamicSecretLeaseWithTTL) bool {
		// match by configuration (project, env, path, slug, TTL, principals) and same lease ID
		// this allows merging template IDs when the same lease is added multiple times
		if lease.SecretPath == s.SecretPath && lease.Environment == s.Environment && lease.ProjectSlug == s.ProjectSlug && lease.Slug == s.Slug && lease.LeaseID == s.LeaseID && lease.RequestedLeaseTTL == s.RequestedLeaseTTL && lease.Principals == s.Principals {
			return true
		}
		return false
	})

	if index != -1 {
		// merge template IDs, avoiding duplicates
		for _, newTemplateID := range lease.TemplateIDs {
			if !slices.Contains(d.leases[index].TemplateIDs, newTemplateID) {
				d.leases[index].TemplateIDs = append(d.leases[index].TemplateIDs, newTemplateID)
			}
		}
		return
	}

	d.leases = append(d.leases, lease)

	d.WriteLeaseToCache(&lease, lease.RequestedLeaseTTL)

}

// Expects a lock to be held before invocation
func (d *DynamicSecretLeaseManager) RegisterTemplateUnsafe(projectSlug, environment, secretPath, slug string, templateId int, requestedLeaseTTL, principals string) {

	index := slices.IndexFunc(d.leases, func(lease DynamicSecretLeaseWithTTL) bool {
		// find lease by configuration, not by template ID
		// this allows us to register new template IDs to existing leases
		return lease.SecretPath == secretPath && lease.Environment == environment && lease.ProjectSlug == projectSlug && lease.Slug == slug && lease.RequestedLeaseTTL == requestedLeaseTTL && lease.Principals == principals
	})

	log.Debug().Msgf("\n[cache]: registering template [template-id=%d] for lease [project=%s], [env=%s], [path=%s], [slug=%s]\nIndex: %d", templateId, projectSlug, environment, secretPath, slug, index)
	if index != -1 {
		log.Debug().Msgf("Lease: %+v", d.leases[index])
	} else {
		log.Debug().Msgf("No lease found for the given configuration")
	}

	if index != -1 {
		// only add template ID if it's not already present
		if !slices.Contains(d.leases[index].TemplateIDs, templateId) {
			log.Debug().Msgf("Adding template ID %d to lease", templateId)
			d.leases[index].TemplateIDs = append(d.leases[index].TemplateIDs, templateId)
			d.WriteLeaseToCache(&d.leases[index], d.leases[index].RequestedLeaseTTL)
		} else {
			log.Debug().Msgf("Template ID %d already exists for lease, skipping", templateId)
		}
	}
}

// Expects a lock to be held before invocation
func (d *DynamicSecretLeaseManager) GetLeaseUnsafe(accessToken, projectSlug, environment, secretPath, slug string, templateId int, requestedLeaseTTL, principals string) *DynamicSecretLeaseWithTTL {
	// first try to get from in-memory storage

	// find lease by configuration (project, env, path, slug, TTL, principals) regardless of template IDs
	// this allows multiple templates to share the same lease
	for i := range d.leases {
		lease := &d.leases[i]
		if lease.SecretPath == secretPath && lease.Environment == environment && lease.ProjectSlug == projectSlug && lease.Slug == slug && lease.RequestedLeaseTTL == requestedLeaseTTL && lease.Principals == principals {
			log.Debug().Msgf("[cache]: lease found in in-memory storage: [project=%s], [env=%s], [path=%s], [slug=%s]", projectSlug, environment, secretPath, slug)
			return lease
		}
	}

	// if no lease is found in in-memory storage, try to get from cache
	leaseFromCache := d.ReadLeaseFromCache(projectSlug, environment, secretPath, slug, requestedLeaseTTL, principals)

	if leaseFromCache == nil {
		log.Info().Msgf("[cache]: cache miss, no lease found [template-id=%d]", templateId)
	} else {
		log.Debug().Msgf("[cache]: cache hit, lease found [template-id=%d]", templateId)
	}

	log.Debug().Msgf("[cache]: lease from cache: %+v", leaseFromCache)

	if leaseFromCache != nil {

		// try to get the lease from the API
		dynamicSecretLease, err := util.GetDynamicSecretLease(accessToken, leaseFromCache.ProjectSlug, leaseFromCache.Environment, leaseFromCache.SecretPath, leaseFromCache.LeaseID)
		if err != nil {

			log.Warn().Msgf("[cache]: error: %+v", err)

			// lease not found in API, delete it from cache and return nil
			if errors.Is(err, api.ErrNotFound) {
				log.Warn().Msgf("dynamic secret lease does not exist, deleting from cache: [lease-id=%s]", leaseFromCache.LeaseID)
				if err := d.DeleteLeaseFromCache(leaseFromCache.ProjectSlug, leaseFromCache.Environment, leaseFromCache.SecretPath, leaseFromCache.Slug, leaseFromCache.RequestedLeaseTTL, leaseFromCache.Principals); err != nil {
					log.Warn().Msgf("[cache]: unable to delete lease from cache: %v", err)
				}

				return nil
			}

			// lease is found in cache but not in the the API, and the API returned a non 404-error. We should attempt to revoke it
			// at this point we know that we should be able to reach the API because we've done authentication successfully
			log.Warn().Msgf("unable to get dynamic secret lease from API. Revoking lease from cache: [lease-id=%s]", leaseFromCache.LeaseID)
			if err := d.DeleteLeaseFromCache(leaseFromCache.ProjectSlug, leaseFromCache.Environment, leaseFromCache.SecretPath, leaseFromCache.Slug, leaseFromCache.RequestedLeaseTTL, leaseFromCache.Principals); err != nil {
				log.Warn().Msgf("[cache]: unable to delete lease from cache: %v", err)
			}

			if err := revokeDynamicSecretLease(accessToken, leaseFromCache.ProjectSlug, leaseFromCache.Environment, leaseFromCache.SecretPath, leaseFromCache.LeaseID, d.retryConfig); err != nil {
				log.Warn().Msgf("unable to revoke dynamic secret lease %s: %v", leaseFromCache.LeaseID, err)
				return nil
			}

			return nil
		}

		// lease is expired or about to expire, delete from cache and attempt to revoke it
		if dynamicSecretLease.Lease.ExpireAt.Before(time.Now().Add(CACHE_LEASE_EXPIRE_BUFFER)) {
			log.Warn().Msgf("dynamic secret lease is expired or about to expire, deleting from cache: [lease-id=%s]", leaseFromCache.LeaseID)
			if err := d.DeleteLeaseFromCache(leaseFromCache.ProjectSlug, leaseFromCache.Environment, leaseFromCache.SecretPath, leaseFromCache.Slug, leaseFromCache.RequestedLeaseTTL, leaseFromCache.Principals); err != nil {
				log.Warn().Msgf("[cache]: unable to delete lease from cache: %v", err)
			}

			if err := revokeDynamicSecretLease(accessToken, leaseFromCache.ProjectSlug, leaseFromCache.Environment, leaseFromCache.SecretPath, leaseFromCache.LeaseID, d.retryConfig); err != nil {
				log.Warn().Msgf("unable to revoke expired dynamic secret lease %s: %v. Non-critical, the lease is already expired or will expire automatically within the next 2 minutes.", leaseFromCache.LeaseID, err)
				return nil
			}

			return nil
		}

		// we call appendUnsafe because we already hold the lock, and if we call Append directly we'll get a deadlock
		d.AppendUnsafe(*leaseFromCache)

		return leaseFromCache
	}

	return nil
}

// for a given template find the first expiring lease
// The bool indicates whether it contains valid expiry list
func (d *DynamicSecretLeaseManager) GetFirstExpiringLeaseTime() (time.Time, bool) {
	d.mutex.Lock()
	defer d.mutex.Unlock()

	if len(d.leases) == 0 {
		return time.Time{}, false
	}

	var firstExpiry time.Time
	for i, el := range d.leases {
		if i == 0 {
			firstExpiry = el.ExpireAt
		}
		newLeaseTime := el.ExpireAt.Add(DYNAMIC_SECRET_PRUNE_EXPIRE_BUFFER * time.Second)
		if newLeaseTime.Before(firstExpiry) {
			firstExpiry = newLeaseTime
		}
	}
	return firstExpiry, true
}

func NewDynamicSecretLeaseManager(cacheManager *CacheManager, retryConfig *infisicalSdk.RetryRequestsConfig) *DynamicSecretLeaseManager {
	manager := &DynamicSecretLeaseManager{
		cacheManager: cacheManager,
		retryConfig:  retryConfig,
	}
	return manager
}

func ReadFile(filePath string) ([]byte, error) {
	return ioutil.ReadFile(filePath)
}

func ExecuteCommandWithTimeout(command string, timeout int64) error {

	shell := [2]string{"sh", "-c"}
	if runtime.GOOS == "windows" {
		shell = [2]string{"cmd", "/C"}
	} else {
		currentShell := os.Getenv("SHELL")
		if currentShell != "" {
			shell[0] = currentShell
		}
	}

	ctx := context.Background()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
		defer cancel()
	}

	cmd := exec.CommandContext(ctx, shell[0], shell[1], command)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		if exitError, ok := err.(*exec.ExitError); ok { // type assertion
			if exitError.ProcessState.ExitCode() == -1 {
				return fmt.Errorf("command timed out")
			}
		}
		return err
	} else {
		return nil
	}
}

func FileExists(filepath string) bool {
	info, err := os.Stat(filepath)
	if os.IsNotExist(err) {
		return false
	}
	return !info.IsDir()
}

// WriteToFile writes data to the specified file path.
func WriteBytesToFile(data *bytes.Buffer, outputPath string) error {
	outputFile, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer outputFile.Close()

	_, err = outputFile.Write(data.Bytes())
	return err
}

func ParseAuthConfig(authConfigFile []byte, destination interface{}) error {
	if err := yaml.Unmarshal(authConfigFile, destination); err != nil {
		return err
	}

	return nil
}

func validateAgentConfigVersionCompatibility(config *Config) error {
	return validateAgentConfigVersionCompatibilityWithMode(config, false)
}

const (
	AgentConfigVersionV1 = "v1"
	AgentConfigVersionV2 = "v2"
)

func validateAgentConfigVersionCompatibilityWithMode(config *Config, isCertManagerMode bool) error {
	if config.Version == "" {
		if len(config.Certificates) > 0 {
			return fmt.Errorf("certificates are configured but 'version' field is not specified: add 'version: v2' to your config")
		}
		return nil
	}

	switch config.Version {
	case AgentConfigVersionV1, AgentConfigVersionV2:
		if isCertManagerMode {
			return validateCertificateManagementForCertManager(config)
		}
		return validateCertificateManagementForLegacyAgent(config)
	default:
		return fmt.Errorf("unsupported version: %s. Supported versions: v1, v2", config.Version)
	}
}

func validateCertificateManagementForLegacyAgent(config *Config) error {
	return fmt.Errorf("version: %s is for certificate management; use 'infisical cert-manager agent' for certificate configurations", config.Version)
}

func validateCertificateManagementForCertManager(config *Config) error {
	if len(config.Certificates) == 0 {
		return fmt.Errorf("certificate management requires at least one certificate to be configured")
	}
	return nil
}

func ParseAgentConfig(configFile []byte) (*Config, error) {
	return parseAgentConfigWithMode(configFile, false)
}

func ParseAgentConfigForCertManager(configFile []byte) (*Config, error) {
	return parseAgentConfigWithMode(configFile, true)
}

func parseAgentConfigWithMode(configFile []byte, isCertManagerMode bool) (*Config, error) {
	var rawConfig Config

	if err := yaml.Unmarshal(configFile, &rawConfig); err != nil {
		return nil, err
	}

	// Set defaults
	if rawConfig.Infisical.Address == "" {
		rawConfig.Infisical.Address = DEFAULT_INFISICAL_CLOUD_URL
	}

	if rawConfig.Cache.Persistent != nil && rawConfig.Cache.Persistent.Type == CACHE_TYPE_KUBERNETES {
		if rawConfig.Cache.Persistent.ServiceAccountTokenPath == "" {
			rawConfig.Cache.Persistent.ServiceAccountTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
		}
	}

	config.INFISICAL_URL = util.AppendAPIEndpoint(rawConfig.Infisical.Address)

	log.Info().Msgf("Infisical instance address set to %s", rawConfig.Infisical.Address)

	if err := validateAgentConfigVersionCompatibilityWithMode(&rawConfig, isCertManagerMode); err != nil {
		return nil, err
	}

	return &rawConfig, nil
}

type secretArguments struct {
	IsRecursive                  bool  `json:"recursive"`
	ShouldExpandSecretReferences *bool `json:"expandSecretReferences,omitempty"`
}

func (s *secretArguments) SetDefaults() {
	if s.ShouldExpandSecretReferences == nil {
		var bool = true
		s.ShouldExpandSecretReferences = &bool
	}
}

// appendTemplateEtag folds the etag of one fetch into the template's combined etag.
// A template can read from several sources and each etag only covers its own request,
// so the combined value has to change whenever any of them does.
func appendTemplateEtag(currentEtag *string, etag string) {
	combined := sha256.Sum256([]byte(*currentEtag + "\x00" + etag))
	*currentEtag = hex.EncodeToString(combined[:])
}

func dynamicSecretEtag(projectSlug, envSlug, secretPath, slug, ttl, principals string, data map[string]any) (string, error) {
	etagData := fmt.Sprintf("%s-%s-%s-%s-%s-%s", projectSlug, envSlug, secretPath, slug, ttl, principals)
	dynamicSecretDataBytes, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	hexEncodedData := hex.EncodeToString(dynamicSecretDataBytes)

	etag := sha256.Sum256(fmt.Appendf(nil, "%s-%s", etagData, hexEncodedData))
	return hex.EncodeToString(etag[:]), nil
}

func secretTemplateFunction(accessToken string, currentEtag *string) func(string, string, string, ...string) ([]models.SingleEnvironmentVariable, error) {
	// ...string is because golang doesn't have optional arguments.
	// thus we make it slice and pick it only first element
	return func(projectID, envSlug, secretPath string, args ...string) ([]models.SingleEnvironmentVariable, error) {
		var parsedArguments secretArguments
		// to make it optional
		if len(args) > 0 {
			err := json.Unmarshal([]byte(args[0]), &parsedArguments)
			if err != nil {
				return nil, err
			}
		}

		parsedArguments.SetDefaults()

		res, err := util.GetPlainTextSecretsV4(accessToken, projectID, envSlug, secretPath, true, parsedArguments.IsRecursive, "", *parsedArguments.ShouldExpandSecretReferences, false, nil)
		if err != nil {
			return nil, err
		}

		appendTemplateEtag(currentEtag, res.Etag)

		return res.Secrets, nil
	}
}

func secretTemplateByProjectSlugFunction(accessToken string, currentEtag *string) func(string, string, string, ...string) ([]models.SingleEnvironmentVariable, error) {
	return func(projectSlug, envSlug, secretPath string, args ...string) ([]models.SingleEnvironmentVariable, error) {
		httpClient, err := util.GetRestyClientWithCustomHeaders()
		if err != nil {
			return nil, fmt.Errorf("failed to create HTTP client: %v", err)
		}
		httpClient.SetAuthToken(accessToken)

		project, err := api.CallGetProjectBySlug(httpClient, projectSlug)
		if err != nil {
			return nil, fmt.Errorf("failed to get project by slug: %v", err)
		}

		return secretTemplateFunction(accessToken, currentEtag)(project.ID, envSlug, secretPath, args...)
	}
}

func getSingleSecretTemplateFunction(accessToken string, currentEtag *string) func(string, string, string, string) (models.SingleEnvironmentVariable, error) {
	return func(projectID, envSlug, secretPath, secretName string) (models.SingleEnvironmentVariable, error) {
		secret, etag, err := util.GetSinglePlainTextSecretByNameV3(accessToken, projectID, envSlug, secretPath, secretName)
		if err != nil {
			return models.SingleEnvironmentVariable{}, err
		}
		appendTemplateEtag(currentEtag, etag)

		return secret, nil
	}
}

func dynamicSecretTemplateFunction(accessToken string, dynamicSecretManager *DynamicSecretLeaseManager, agentManager *AgentManager, templateId int, currentEtag *string) func(...string) (map[string]interface{}, error) {

	return func(args ...string) (map[string]interface{}, error) {
		dynamicSecretManager.mutex.Lock()
		defer dynamicSecretManager.mutex.Unlock()

		argLength := len(args)
		if argLength < 4 || argLength > 6 {
			return nil, fmt.Errorf("invalid arguments found for dynamic-secret function. Check template %d", templateId)
		}

		projectSlug, envSlug, secretPath, slug, ttl, principals := args[0], args[1], args[2], args[3], "", ""
		if argLength >= 5 {
			ttl = args[4]
		}
		if argLength == 6 {
			principals = args[5]
		}

		dynamicSecretData := dynamicSecretManager.GetLeaseUnsafe(accessToken, projectSlug, envSlug, secretPath, slug, templateId, ttl, principals)

		// if a lease is found (either in memory or in cache), we register the template and return the data
		if dynamicSecretData != nil {
			dynamicSecretManager.RegisterTemplateUnsafe(projectSlug, envSlug, secretPath, slug, templateId, ttl, principals)

			etag, err := dynamicSecretEtag(projectSlug, envSlug, secretPath, slug, ttl, principals, dynamicSecretData.Data)
			if err != nil {
				return nil, err
			}
			appendTemplateEtag(currentEtag, etag)

			return dynamicSecretData.Data, nil
		}

		temporaryInfisicalClient := infisicalSdk.NewInfisicalClient(context.Background(), infisicalSdk.Config{
			SiteUrl:             config.INFISICAL_URL,
			UserAgent:           api.USER_AGENT,
			AutoTokenRefresh:    false,
			RetryRequestsConfig: agentManager.SdkRetryConfig(),
		})
		temporaryInfisicalClient.Auth().SetAccessToken(accessToken)

		// if there's no lease (either in memory or in cache), we create a new lease

		leaseConfig := map[string]any{}
		if principals != "" {
			parsedPrincipals := util.ParsePrincipals(principals)
			if len(parsedPrincipals) > 0 {
				leaseConfig["principals"] = parsedPrincipals
			}
		}

		leaseData, _, res, err := temporaryInfisicalClient.DynamicSecrets().Leases().Create(infisicalSdk.CreateDynamicSecretLeaseOptions{
			DynamicSecretName: slug,
			ProjectSlug:       projectSlug,
			EnvironmentSlug:   envSlug,
			SecretPath:        secretPath,
			TTL:               ttl,
			Config:            leaseConfig,
		})

		if err != nil {
			return nil, err
		}

		dynamicSecretManager.AppendUnsafe(DynamicSecretLeaseWithTTL{LeaseID: res.Id, ExpireAt: res.ExpireAt, Environment: envSlug, SecretPath: secretPath, Slug: slug, ProjectSlug: projectSlug, Data: leaseData, TemplateIDs: []int{templateId}, RequestedLeaseTTL: ttl, Principals: principals})

		// same etag the next render computes from the stored lease, so a fresh lease re-renders once instead of again on the next poll
		etag, err := dynamicSecretEtag(projectSlug, envSlug, secretPath, slug, ttl, principals, leaseData)
		if err != nil {
			return nil, err
		}
		appendTemplateEtag(currentEtag, etag)

		return leaseData, nil
	}
}

func newTemplateFunctions(accessToken string, currentEtag *string, dynamicSecretManager *DynamicSecretLeaseManager, agentManager *AgentManager, templateId int) template.FuncMap {

	secretFunction := secretTemplateFunction(accessToken, currentEtag)
	secretByProjectSlugFunction := secretTemplateByProjectSlugFunction(accessToken, currentEtag)
	dynamicSecretFunction := dynamicSecretTemplateFunction(accessToken, dynamicSecretManager, agentManager, templateId, currentEtag)
	getSingleSecretFunction := getSingleSecretTemplateFunction(accessToken, currentEtag)

	funcs := template.FuncMap{
		"secret":         secretFunction,        // deprecated
		"dynamic_secret": dynamicSecretFunction, // deprecated

		"listSecrets":              secretFunction,
		"listSecretsByProjectSlug": secretByProjectSlugFunction,
		"getSecretByName":          getSingleSecretFunction,
		"dynamicSecret":            dynamicSecretFunction,
	}

	return funcs
}

func ProcessTemplate(templateId int, templatePath string, data interface{}, accessToken string, currentEtag *string, dynamicSecretManager *DynamicSecretLeaseManager, agentManager *AgentManager) (*bytes.Buffer, error) {
	templateFunctions := newTemplateFunctions(accessToken, currentEtag, dynamicSecretManager, agentManager, templateId)

	// must match the name ParseFiles assigns (filepath.Base), otherwise the root template stays empty (e.g. backslash paths on Windows)
	templateName := filepath.Base(templatePath)
	tmpl, err := template.New(templateName).Funcs(templates.CompileTemplateFunctions(templateFunctions)).ParseFiles(templatePath)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, err
	}

	return &buf, nil
}

func ProcessBase64Template(templateId int, encodedTemplate string, data interface{}, accessToken string, currentEtag *string, dynamicSecretLeaseManager *DynamicSecretLeaseManager, agentManager *AgentManager) (*bytes.Buffer, error) {
	// custom template function to fetch secrets from Infisical
	decoded, err := base64.StdEncoding.DecodeString(encodedTemplate)
	if err != nil {
		return nil, err
	}

	templateString := string(decoded)

	templateName := "base64Template"
	templateFunctions := newTemplateFunctions(accessToken, currentEtag, dynamicSecretLeaseManager, agentManager, templateId)

	tmpl, err := template.New(templateName).Funcs(templates.CompileTemplateFunctions(templateFunctions)).Parse(templateString)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, err
	}

	return &buf, nil
}

func ProcessLiteralTemplate(templateId int, templateString string, data interface{}, accessToken string, currentEtag *string, dynamicSecretLeaseManager *DynamicSecretLeaseManager, agentManager *AgentManager) (*bytes.Buffer, error) {

	templateFunctions := newTemplateFunctions(accessToken, currentEtag, dynamicSecretLeaseManager, agentManager, templateId)

	templateName := "literalTemplate"

	tmpl, err := template.New(templateName).Funcs(templates.CompileTemplateFunctions(templateFunctions)).Parse(templateString)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, err
	}

	return &buf, nil
}

type AgentManager struct {
	accessToken                     string
	accessTokenTTL                  time.Duration
	accessTokenMaxTTL               time.Duration
	accessTokenFetchedTime          time.Time
	accessTokenRefreshedTime        time.Time
	mutex                           sync.Mutex
	tokenMutex                      sync.RWMutex
	filePaths                       []Sink // Store file paths if needed
	templates                       []TemplateWithID
	certificates                    []CertificateWithID
	certificateStates               map[int]*CertificateState
	dynamicSecretLeases             *DynamicSecretLeaseManager
	cacheManager                    *CacheManager
	authConfigBytes                 []byte
	authStrategy                    util.AuthStrategyType
	retryConfig                     *RetryConfig
	newAccessTokenNotificationChan  chan bool
	cachedUniversalAuthClientSecret string
	templateFirstRenderOnce         map[int]*sync.Once // Track first render per template
	exitAfterAuth                   bool
	revokeCredentialsOnShutdown     bool

	isShuttingDown atomic.Bool

	hookMutex    sync.Mutex
	lastHookDone map[int]chan struct{}

	infisicalClient infisicalSdk.InfisicalClientInterface
	cancelContext   context.CancelFunc
}

type NewAgentMangerOptions struct {
	FileDeposits []Sink
	Templates    []Template
	Certificates []AgentCertificateConfig
	RetryConfig  *RetryConfig

	AuthConfigBytes []byte
	AuthStrategy    util.AuthStrategyType

	NewAccessTokenNotificationChan chan bool
	ExitAfterAuth                  bool
	RevokeCredentialsOnShutdown    bool
}

func NewAgentManager(options NewAgentMangerOptions) *AgentManager {
	customHeaders, err := util.GetInfisicalCustomHeadersMap()
	if err != nil {
		util.HandleError(err, "Unable to get custom headers")
	}

	templates := make([]TemplateWithID, len(options.Templates))
	templateFirstRenderOnce := make(map[int]*sync.Once)
	for i, template := range options.Templates {
		templates[i] = TemplateWithID{ID: i + 1, Template: template}
		templateFirstRenderOnce[i+1] = &sync.Once{}
	}

	certificates := make([]CertificateWithID, len(options.Certificates))
	certificateStates := make(map[int]*CertificateState)
	for i, certificate := range options.Certificates {
		certificates[i] = CertificateWithID{ID: i + 1, Certificate: certificate}
		certificateStates[i+1] = &CertificateState{
			Status: "pending",
		}
	}

	agentManager := &AgentManager{
		filePaths:         options.FileDeposits,
		templates:         templates,
		certificates:      certificates,
		certificateStates: certificateStates,

		authConfigBytes: options.AuthConfigBytes,
		authStrategy:    options.AuthStrategy,
		retryConfig:     options.RetryConfig,

		newAccessTokenNotificationChan: options.NewAccessTokenNotificationChan,
		exitAfterAuth:                  options.ExitAfterAuth,
		revokeCredentialsOnShutdown:    options.RevokeCredentialsOnShutdown,
		templateFirstRenderOnce:        templateFirstRenderOnce,
	}

	retryConfig := agentManager.SdkRetryConfig()

	ctx, cancelContext := context.WithCancel(context.Background())

	agentManager.infisicalClient = infisicalSdk.NewInfisicalClient(ctx, infisicalSdk.Config{
		SiteUrl:             config.INFISICAL_URL,
		UserAgent:           api.USER_AGENT, // ? Should we perhaps use a different user agent for the Agent for better analytics?
		AutoTokenRefresh:    true,
		CustomHeaders:       customHeaders,
		RetryRequestsConfig: retryConfig,
	})

	agentManager.cancelContext = cancelContext

	return agentManager
}

func (tm *AgentManager) SetToken(token string, accessTokenTTL time.Duration, accessTokenMaxTTL time.Duration) {
	tm.tokenMutex.Lock()
	tm.accessToken = token
	tm.tokenMutex.Unlock()

	tm.mutex.Lock()
	defer tm.mutex.Unlock()

	tm.accessTokenTTL = accessTokenTTL
	tm.accessTokenMaxTTL = accessTokenMaxTTL

	tm.newAccessTokenNotificationChan <- true
}

func (tm *AgentManager) GetToken() string {
	tm.tokenMutex.RLock()
	defer tm.tokenMutex.RUnlock()

	return tm.accessToken
}

func (tm *AgentManager) waitForToken(ctx context.Context) bool {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if tm.GetToken() != "" {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}

func (tm *AgentManager) FetchUniversalAuthAccessToken() (credential infisicalSdk.MachineIdentityCredential, e error) {

	var universalAuthConfig UniversalAuth
	if err := ParseAuthConfig(tm.authConfigBytes, &universalAuthConfig); err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to parse auth config due to error: %v", err)
	}

	clientID, err := util.GetEnvVarOrFileContent(util.INFISICAL_UNIVERSAL_AUTH_CLIENT_ID_NAME, universalAuthConfig.ClientIDPath)
	if err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to get client id: %v", err)
	}

	clientSecret, err := util.GetEnvVarOrFileContent("INFISICAL_UNIVERSAL_CLIENT_SECRET", universalAuthConfig.ClientSecretPath)
	if err != nil {
		if len(tm.cachedUniversalAuthClientSecret) == 0 {
			return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to get client secret: %v", err)
		}
		clientSecret = tm.cachedUniversalAuthClientSecret
	}

	tm.cachedUniversalAuthClientSecret = clientSecret
	if universalAuthConfig.RemoveClientSecretOnRead {
		defer os.Remove(universalAuthConfig.ClientSecretPath)
	}

	log.Debug().Msgf("calling UniversalAuthLogin with clientID: %s", clientID)
	result, err := tm.infisicalClient.Auth().UniversalAuthLogin(clientID, clientSecret)
	if err != nil {
		log.Error().Msgf("UniversalAuthLogin failed: %v", err)
		return infisicalSdk.MachineIdentityCredential{}, err
	}
	log.Debug().Msg("UniversalAuthLogin succeeded")
	return result, nil
}

func (tm *AgentManager) FetchKubernetesAuthAccessToken() (credential infisicalSdk.MachineIdentityCredential, err error) {

	var kubernetesAuthConfig KubernetesAuth
	if err := ParseAuthConfig(tm.authConfigBytes, &kubernetesAuthConfig); err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to parse auth config due to error: %v", err)
	}

	identityId, err := util.GetEnvVarOrFileContent(util.INFISICAL_MACHINE_IDENTITY_ID_NAME, kubernetesAuthConfig.IdentityID)
	if err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to get identity id: %v", err)
	}

	serviceAccountTokenPath := os.Getenv(util.INFISICAL_KUBERNETES_SERVICE_ACCOUNT_TOKEN_NAME)
	if serviceAccountTokenPath == "" {
		serviceAccountTokenPath = kubernetesAuthConfig.ServiceAccountToken
		if serviceAccountTokenPath == "" {
			serviceAccountTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
		}
	}

	return tm.infisicalClient.Auth().KubernetesAuthLogin(identityId, serviceAccountTokenPath)

}

func (tm *AgentManager) FetchAzureAuthAccessToken() (credential infisicalSdk.MachineIdentityCredential, err error) {

	var azureAuthConfig AzureAuth
	if err := ParseAuthConfig(tm.authConfigBytes, &azureAuthConfig); err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to parse auth config due to error: %v", err)
	}

	identityId, err := util.GetEnvVarOrFileContent(util.INFISICAL_MACHINE_IDENTITY_ID_NAME, azureAuthConfig.IdentityID)
	if err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to get identity id: %v", err)
	}

	return tm.infisicalClient.Auth().AzureAuthLogin(identityId, "")

}

func (tm *AgentManager) FetchGcpIdTokenAuthAccessToken() (credential infisicalSdk.MachineIdentityCredential, err error) {

	var gcpIdTokenAuthConfig GcpIdTokenAuth
	if err := ParseAuthConfig(tm.authConfigBytes, &gcpIdTokenAuthConfig); err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to parse auth config due to error: %v", err)
	}

	identityId, err := util.GetEnvVarOrFileContent(util.INFISICAL_MACHINE_IDENTITY_ID_NAME, gcpIdTokenAuthConfig.IdentityID)
	if err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to get identity id: %v", err)
	}

	return tm.infisicalClient.Auth().GcpIdTokenAuthLogin(identityId)

}

func (tm *AgentManager) FetchGcpIamAuthAccessToken() (credential infisicalSdk.MachineIdentityCredential, err error) {

	var gcpIamAuthConfig GcpIamAuth
	if err := ParseAuthConfig(tm.authConfigBytes, &gcpIamAuthConfig); err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to parse auth config due to error: %v", err)
	}

	identityId, err := util.GetEnvVarOrFileContent(util.INFISICAL_MACHINE_IDENTITY_ID_NAME, gcpIamAuthConfig.IdentityID)
	if err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to get identity id: %v", err)
	}

	serviceAccountKeyPath := os.Getenv(util.INFISICAL_GCP_IAM_SERVICE_ACCOUNT_KEY_FILE_PATH_NAME)
	if serviceAccountKeyPath == "" {
		// we don't need to read this file, because the service account key path is directly read inside the sdk
		serviceAccountKeyPath = gcpIamAuthConfig.ServiceAccountKey
		if serviceAccountKeyPath == "" {
			return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("gcp service account key path not found")
		}
	}

	return tm.infisicalClient.Auth().GcpIamAuthLogin(identityId, serviceAccountKeyPath)

}

func (tm *AgentManager) FetchAwsIamAuthAccessToken() (credential infisicalSdk.MachineIdentityCredential, err error) {

	var awsIamAuthConfig AwsIamAuth
	if err := ParseAuthConfig(tm.authConfigBytes, &awsIamAuthConfig); err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to parse auth config due to error: %v", err)
	}

	identityId, err := util.GetEnvVarOrFileContent(util.INFISICAL_MACHINE_IDENTITY_ID_NAME, awsIamAuthConfig.IdentityID)

	if err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to get identity id: %v", err)
	}

	return tm.infisicalClient.Auth().AwsIamAuthLogin(identityId)

}

func (tm *AgentManager) FetchLdapAuthAccessToken() (credential infisicalSdk.MachineIdentityCredential, err error) {
	var ldapAuthConfig LdapAuth
	if err := ParseAuthConfig(tm.authConfigBytes, &ldapAuthConfig); err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to parse auth config due to error: %v", err)
	}

	identityId, err := util.GetEnvVarOrFileContent(util.INFISICAL_MACHINE_IDENTITY_ID_NAME, ldapAuthConfig.IdentityID)
	if err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to get identity id: %v", err)
	}

	username, err := util.GetEnvVarOrFileContent(util.INFISICAL_LDAP_USERNAME, ldapAuthConfig.LdapUsername)
	if err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to get ldap username: %v", err)
	}

	password, err := util.GetEnvVarOrFileContent(util.INFISICAL_LDAP_PASSWORD, ldapAuthConfig.LdapPassword)
	if err != nil {
		return infisicalSdk.MachineIdentityCredential{}, fmt.Errorf("unable to get ldap password: %v", err)
	}

	if ldapAuthConfig.RemovePasswordOnRead {
		defer os.Remove(ldapAuthConfig.LdapPassword)
	}

	return tm.infisicalClient.Auth().LdapAuthLogin(identityId, username, password)
}

// Fetches a new access token using client credentials
func (tm *AgentManager) FetchNewAccessToken() error {
	log.Debug().Msgf("FetchNewAccessToken: starting with auth strategy %s", tm.authStrategy)
	authStrategies := map[util.AuthStrategyType]func() (credential infisicalSdk.MachineIdentityCredential, e error){
		util.AuthStrategy.UNIVERSAL_AUTH:    tm.FetchUniversalAuthAccessToken,
		util.AuthStrategy.KUBERNETES_AUTH:   tm.FetchKubernetesAuthAccessToken,
		util.AuthStrategy.AZURE_AUTH:        tm.FetchAzureAuthAccessToken,
		util.AuthStrategy.GCP_ID_TOKEN_AUTH: tm.FetchGcpIdTokenAuthAccessToken,
		util.AuthStrategy.GCP_IAM_AUTH:      tm.FetchGcpIamAuthAccessToken,
		util.AuthStrategy.AWS_IAM_AUTH:      tm.FetchAwsIamAuthAccessToken,
		util.AuthStrategy.LDAP_AUTH:         tm.FetchLdapAuthAccessToken,
	}

	if _, ok := authStrategies[tm.authStrategy]; !ok {
		return fmt.Errorf("auth strategy %s not found", tm.authStrategy)
	}

	log.Debug().Msg("FetchNewAccessToken: calling auth strategy")
	credential, err := authStrategies[tm.authStrategy]()

	if err != nil {
		log.Debug().Msgf("FetchNewAccessToken: auth strategy returned error: %v", err)
		return err
	}
	log.Debug().Msg("FetchNewAccessToken: auth strategy succeeded, processing token")

	accessTokenTTL := time.Duration(credential.ExpiresIn * int64(time.Second))
	accessTokenMaxTTL := time.Duration(credential.AccessTokenMaxTTL * int64(time.Second))

	if accessTokenTTL <= time.Duration(30)*time.Second {
		util.PrintErrorMessageAndExit("At this time, agent does not support refresh of tokens with 30 seconds or less ttl. Please increase access token ttl and try again")
	}

	// Wall clock (Round(0)) so time the machine spends suspended counts toward
	// the token's TTL and max TTL; the monotonic clock pauses during sleep.
	tm.mutex.Lock()
	tm.accessTokenFetchedTime = time.Now().Round(0)
	tm.mutex.Unlock()

	log.Debug().Msg("FetchNewAccessToken: setting token")
	tm.SetToken(credential.AccessToken, accessTokenTTL, accessTokenMaxTTL)

	log.Debug().Msg("FetchNewAccessToken: completed successfully")
	return nil
}

func (tm *AgentManager) SdkRetryConfig() *infisicalSdk.RetryRequestsConfig {
	retryConfig := &infisicalSdk.RetryRequestsConfig{
		ExponentialBackoff: &infisicalSdk.ExponentialBackoffStrategy{
			BaseDelay:  200 * time.Millisecond,
			MaxDelay:   5 * time.Second,
			MaxRetries: 3,
		},
	}

	var baseDelay string
	var maxDelay string
	var maxRetries int

	if tm.retryConfig != nil {
		baseDelay = tm.retryConfig.BaseDelay
		maxDelay = tm.retryConfig.MaxDelay
		if tm.retryConfig.MaxRetries != nil {
			maxRetries = *tm.retryConfig.MaxRetries
		}
	}

	if envVarBaseDelay := os.Getenv(util.INFISICAL_RETRY_BASE_DELAY_NAME); envVarBaseDelay != "" {
		baseDelay = envVarBaseDelay
	}
	if envVarMaxDelay := os.Getenv(util.INFISICAL_RETRY_MAX_DELAY_NAME); envVarMaxDelay != "" {
		maxDelay = envVarMaxDelay
	}
	if envVarMaxRetries := os.Getenv(util.INFISICAL_RETRY_MAX_RETRIES_NAME); envVarMaxRetries != "" {
		maxRetriesInt, err := strconv.Atoi(envVarMaxRetries)
		if err != nil {
			log.Error().Msgf("unable to parse retry config max retries because %v", err)
			os.Exit(1)
		}

		maxRetries = maxRetriesInt
	}

	if baseDelay != "" {
		duration, err := util.ParseTimeDurationString(baseDelay, true)
		if err != nil {
			log.Error().Msgf("unable to parse retry config base delay because %v", err)
			os.Exit(1)
		}
		retryConfig.ExponentialBackoff.BaseDelay = duration
	}
	if maxDelay != "" {

		duration, err := util.ParseTimeDurationString(maxDelay, true)
		if err != nil {
			log.Error().Msgf("unable to parse retry config max delay because %v", err)
			os.Exit(1)
		}

		// MaxDelay is in milliseconds
		retryConfig.ExponentialBackoff.MaxDelay = duration
	}
	if maxRetries != 0 {
		retryConfig.ExponentialBackoff.MaxRetries = maxRetries
	}

	return retryConfig
}

func revokeDynamicSecretLease(accessToken, projectSlug, environment, secretPath, leaseID string, retryConfig *infisicalSdk.RetryRequestsConfig) error {
	customHeaders, err := util.GetInfisicalCustomHeadersMap()
	if err != nil {
		return fmt.Errorf("unable to get custom headers: %v", err)
	}

	temporaryInfisicalClient := infisicalSdk.NewInfisicalClient(context.Background(), infisicalSdk.Config{
		SiteUrl:             config.INFISICAL_URL,
		UserAgent:           api.USER_AGENT,
		AutoTokenRefresh:    false,
		CustomHeaders:       customHeaders,
		RetryRequestsConfig: retryConfig,
	})

	temporaryInfisicalClient.Auth().SetAccessToken(accessToken)

	_, err = temporaryInfisicalClient.DynamicSecrets().Leases().DeleteById(infisicalSdk.DeleteDynamicSecretLeaseOptions{
		LeaseId:         leaseID,
		ProjectSlug:     projectSlug,
		SecretPath:      secretPath,
		EnvironmentSlug: environment,
	})
	if err != nil {
		return fmt.Errorf("unable to revoke dynamic secret lease: %v", err)
	}

	return nil

}

func (tm *AgentManager) RevokeCredentials() error {
	var token string

	log.Info().Msg("revoking credentials...")

	token = tm.GetToken()

	if token == "" {
		return fmt.Errorf("no access token found")
	}
	// lock the dynamic secret leases to prevent renewals during the revoke process
	tm.dynamicSecretLeases.mutex.Lock()
	defer tm.dynamicSecretLeases.mutex.Unlock()

	dynamicSecretLeases := tm.dynamicSecretLeases.leases

	customHeaders, err := util.GetInfisicalCustomHeadersMap()
	if err != nil {
		return fmt.Errorf("unable to get custom headers: %v", err)
	}

	revokedLeasesChan := make(chan bool, len(dynamicSecretLeases))

	for _, lease := range dynamicSecretLeases {

		go func(lease DynamicSecretLeaseWithTTL) {

			err := revokeDynamicSecretLease(token, lease.ProjectSlug, lease.Environment, lease.SecretPath, lease.LeaseID, tm.SdkRetryConfig())

			if err != nil {

				if strings.Contains(err.Error(), "status-code=404") {
					log.Info().Msgf("dynamic secret lease %s not found, skipping", lease.LeaseID)
				} else {
					log.Error().Msgf("unable to revoke dynamic secret lease %s: %v", lease.LeaseID, err)
				}
				// we always send to the revokedLeasesChan to prevent the main thread from waiting forever
				revokedLeasesChan <- true
				return
			}

			// write to the lease file, and make it an empty file
			var erasedTemplatePaths []string

			for _, template := range tm.templates {
				log.Debug().Msgf("template '%s' is associated with multiple templates. IDs: %v. deleting lease from template file: %s", template.Template.DestinationPath, lease.TemplateIDs, template.Template.DestinationPath)
				if slices.Contains(lease.TemplateIDs, template.ID) {
					if erasedTemplatePaths != nil && slices.Contains(erasedTemplatePaths, template.Template.DestinationPath) {
						log.Debug().Msgf("template '%s' already erased, skipping", template.Template.DestinationPath)
						continue
					}
					if _, err := os.Stat(template.Template.DestinationPath); !os.IsNotExist(err) {
						if err := os.WriteFile(template.Template.DestinationPath, []byte(""), 0644); err != nil {
							log.Warn().Msgf("unable to erase lease from file '%s' because %v", template.Template.DestinationPath, err)
						}
					}
					erasedTemplatePaths = append(erasedTemplatePaths, template.Template.DestinationPath)
				}
			}

			revokedLeasesChan <- true
			log.Info().Msgf("successfully revoked dynamic secret lease [id=%s] [project-slug=%s]", lease.LeaseID, lease.ProjectSlug)
		}(lease)
	}

	// wait for one result per lease; with no leases there is nothing to wait for
	timeout := time.After(5 * time.Minute)
	for range dynamicSecretLeases {
		select {
		case <-revokedLeasesChan:
		case <-timeout:
			log.Warn().Msg("credential revocation timed out after 5 minutes, forcing exit")
			return fmt.Errorf("credential revocation timed out after 5 minutes")
		}
	}
	log.Info().Msg("all dynamic secret leases have been revoked")

	var deletedTokens []string

	for _, sink := range tm.filePaths {
		if sink.Type == "file" {
			tokenBytes, err := os.ReadFile(sink.Config.Path)
			if err != nil {
				log.Error().Msgf("unable to read token from file '%s' because %v", sink.Config.Path, err)
				continue
			}

			token := string(tokenBytes)
			if token != "" {
				log.Info().Msgf("revoking token from file '%s'", sink.Config.Path)

				temporaryInfisicalClient := infisicalSdk.NewInfisicalClient(context.Background(), infisicalSdk.Config{
					SiteUrl:          config.INFISICAL_URL,
					UserAgent:        api.USER_AGENT,
					AutoTokenRefresh: false,
					CustomHeaders:    customHeaders,
				})

				temporaryInfisicalClient.Auth().SetAccessToken(token)
				err := temporaryInfisicalClient.Auth().RevokeAccessToken()
				if err != nil {
					log.Error().Msgf("unable to revoke access token from file '%s' because %v", sink.Config.Path, err)
					continue
				}

				if _, err := os.Stat(sink.Config.Path); !os.IsNotExist(err) {
					if err := os.WriteFile(sink.Config.Path, []byte(""), 0644); err != nil {
						log.Warn().Msgf("unable to erase access token from file '%s' because %v", sink.Config.Path, err)
						continue
					}
				}

				log.Info().Msgf("successfully revoked access token from file '%s'", sink.Config.Path)

				deletedTokens = append(deletedTokens, token)
			}
		}
	}

	// check to see if the active token was already deleted, if not, delete it
	if !slices.Contains(deletedTokens, token) {
		temporaryInfisicalClient := infisicalSdk.NewInfisicalClient(context.Background(), infisicalSdk.Config{
			SiteUrl:          config.INFISICAL_URL,
			UserAgent:        api.USER_AGENT,
			AutoTokenRefresh: false,
			CustomHeaders:    customHeaders,
		})
		temporaryInfisicalClient.Auth().SetAccessToken(token)
		err := temporaryInfisicalClient.Auth().RevokeAccessToken()
		if err != nil {
			log.Error().Msgf("unable to revoke token because %v", err)
		}

		log.Info().Msgf("successfully revoked active access token")
		deletedTokens = append(deletedTokens, token)
	}

	log.Info().Msgf("successfully revoked %d access tokens", len(deletedTokens))

	return nil
}

// Refreshes the existing access token
func (tm *AgentManager) RefreshAccessToken(accessToken string) error {
	policy := util.AgentRetryPolicy()
	policy.ReplaySafe = true // renewal extends the presented token, so a replay cannot double-apply

	httpClient, err := util.GetRestyClientWithPolicy(policy)
	if err != nil {
		return err
	}

	response, err := api.CallMachineIdentityRefreshAccessToken(httpClient, api.UniversalAuthRefreshRequest{AccessToken: accessToken})
	if err != nil {
		return err
	}

	accessTokenTTL := time.Duration(response.AccessTokenTTL * int(time.Second))
	accessTokenMaxTTL := time.Duration(response.AccessTokenMaxTTL * int(time.Second))
	tm.mutex.Lock()
	tm.accessTokenRefreshedTime = time.Now().Round(0)
	tm.mutex.Unlock()

	tm.SetToken(response.AccessToken, accessTokenTTL, accessTokenMaxTTL)

	return nil
}

func (tm *AgentManager) ManageTokenLifecycle() {
	for {

		if tm.isShuttingDown.Load() {
			return
		}

		accessTokenMaxTTLExpiresInTime := tm.accessTokenFetchedTime.Add(tm.accessTokenMaxTTL - (5 * time.Second))
		accessTokenRefreshedTime := tm.accessTokenRefreshedTime

		if accessTokenRefreshedTime.IsZero() {
			accessTokenRefreshedTime = tm.accessTokenFetchedTime
		}

		if tm.accessTokenFetchedTime.IsZero() && tm.accessTokenRefreshedTime.IsZero() {
			// try to fetch token from sink files first
			// if token is found, refresh the token right away and continue from there
			isSavedTokenValid := false
			token := tm.FetchTokenFromFiles()
			if token != "" {

				log.Info().Msg("found existing token in file, attempting to refresh...")
				err := tm.RefreshAccessToken(token)
				isSavedTokenValid = err == nil

				if isSavedTokenValid {
					log.Info().Msg("token refreshed successfully from saved file")
					tm.mutex.Lock()
					tm.accessTokenFetchedTime = time.Now().Round(0)
					tm.mutex.Unlock()
				} else {
					log.Error().Msg("unable to refresh token from saved file")
				}
			}

			if !isSavedTokenValid {
				// case: init login to get access token
				log.Info().Msg("attempting to authenticate...")
				err := tm.FetchNewAccessToken()
				if err != nil {
					log.Error().Msgf("unable to authenticate because %v. Will retry in 30 seconds", err)

					// wait a bit before trying again
					time.Sleep((30 * time.Second))
					continue
				}
				log.Debug().Msgf("authentication successful, starting token lifecycle management with TTL: %s, Max TTL: %s", tm.accessTokenTTL, tm.accessTokenMaxTTL)
			}
		} else if time.Now().After(accessTokenMaxTTLExpiresInTime) {
			// case: token has reached max ttl and we should re-authenticate entirely (cannot refresh)
			log.Info().Msgf("token has reached max ttl, attempting to re authenticate...")
			err := tm.FetchNewAccessToken()
			if err != nil {
				log.Error().Msgf("unable to authenticate because %v. Will retry in 30 seconds", err)

				// wait a bit before trying again
				time.Sleep((30 * time.Second))
				continue
			}
		} else {
			// case: token ttl has expired, but the token is still within max ttl, so we can refresh
			log.Info().Msgf("attempting to refresh existing token...")
			err := tm.RefreshAccessToken(tm.GetToken())
			if err != nil {
				log.Error().Msgf("unable to refresh token because %v. Will retry in 30 seconds", err)

				// wait a bit before trying again
				time.Sleep((30 * time.Second))
				continue
			}
		}

		if accessTokenRefreshedTime.IsZero() {
			accessTokenRefreshedTime = tm.accessTokenFetchedTime
		} else {
			accessTokenRefreshedTime = tm.accessTokenRefreshedTime
		}

		// Recalculate next expiry time at 2/3 of the TTL
		nextAccessTokenExpiresInTime := accessTokenRefreshedTime.Add(tm.accessTokenTTL * 2 / 3)
		accessTokenMaxTTLExpiresInTime = tm.accessTokenFetchedTime.Add(tm.accessTokenMaxTTL - (5 * time.Second))

		if nextAccessTokenExpiresInTime.After(accessTokenMaxTTLExpiresInTime) {
			// case: Refreshed so close that the next refresh would occur beyond max ttl
			// Sleep until we're at 2/3 of the remaining time to max TTL
			sleepUntilWallClock(time.Now().Round(0).Add(time.Until(accessTokenMaxTTLExpiresInTime) * 2 / 3))
		} else {
			// Sleep until we're at 2/3 of the TTL
			sleepDuration := tm.accessTokenTTL * 2 / 3
			log.Debug().Msgf("sleeping for %s (2/3 of TTL %s) before next token refresh", sleepDuration, tm.accessTokenTTL)
			sleepUntilWallClock(time.Now().Round(0).Add(sleepDuration))
		}
	}
}

// tokenLifecycleMaxSleep bounds one monotonic wait inside the token lifecycle.
// Go's timers pause while the machine is suspended, so an unbounded
// time.Sleep would stay asleep for the whole suspend and the agent would keep
// an expired token long after wake; re-arming in chunks lets the loop observe
// a wall-clock deadline soon after the machine resumes.
const tokenLifecycleMaxSleep = 30 * time.Second

// sleepUntilWallClock sleeps until deadline, re-checking the wall clock every
// tokenLifecycleMaxSleep so a machine suspend cannot oversleep the deadline by
// more than one chunk.
func sleepUntilWallClock(deadline time.Time) {
	sleepUntilDeadline(deadline, time.Now, time.Sleep)
}

func sleepUntilDeadline(deadline time.Time, now func() time.Time, sleep func(time.Duration)) {
	for {
		remaining := deadline.Sub(now())
		if remaining <= 0 {
			return
		}
		if remaining > tokenLifecycleMaxSleep {
			remaining = tokenLifecycleMaxSleep
		}
		sleep(remaining)
	}
}

func (tm *AgentManager) WriteTokenToFiles() {
	token := tm.GetToken()

	for _, sinkFile := range tm.filePaths {
		if sinkFile.Type == "file" {
			err := ioutil.WriteFile(sinkFile.Config.Path, []byte(token), 0644)
			if err != nil {
				log.Error().Msgf("unable to write file sink to path '%s' because %v", sinkFile.Config.Path, err)
			}

			log.Info().Msgf("new access token saved to file at path '%s'", sinkFile.Config.Path)

		} else {
			log.Error().Msg("unsupported sink type. Only 'file' type is supported")
		}
	}
}

func (tm *AgentManager) FetchTokenFromFiles() string {
	for _, sinkFile := range tm.filePaths {
		if sinkFile.Type == "file" {
			tokenBytes, err := ioutil.ReadFile(sinkFile.Config.Path)
			if err != nil {
				log.Debug().Msgf("unable to read token from file '%s' because %v", sinkFile.Config.Path, err)
				continue
			}

			token := string(tokenBytes)
			if token != "" {
				return token
			}
		}
	}
	return ""
}

func (tm *AgentManager) WriteTemplateToFile(bytes *bytes.Buffer, template *Template, templateId int) {
	if err := WriteBytesToFile(bytes, template.DestinationPath); err != nil {
		log.Error().Msgf("template engine: unable to write secrets to path because %s. Will try again on next cycle", err)
		return
	}
	if template.SourcePath != "" {
		log.Info().Msgf("template engine: secret template at path %s has been rendered and saved to path %s [template-id=%d]", template.SourcePath, template.DestinationPath, templateId)
	} else {
		log.Info().Msgf("template engine: secret template has been rendered and saved to path %s [template-id=%d]", template.DestinationPath, templateId)
	}
}

func (tm *AgentManager) MonitorSecretChanges(ctx context.Context, secretTemplate Template, templateId int, sigChan chan os.Signal, monitoringChan chan bool) {

	pollingInterval := time.Duration(5 * time.Minute)

	if secretTemplate.Config.PollingInterval != "" {
		interval, err := util.ParseTimeDurationString(secretTemplate.Config.PollingInterval, false)

		if err != nil {
			log.Error().Msgf("unable to convert polling interval to time because %v", err)
			sigChan <- syscall.SIGINT
			return

		} else {
			pollingInterval = interval
		}
	}

	var existingEtag string
	var currentEtag string
	var firstRun = true

	execTimeout := secretTemplate.Config.Execute.Timeout
	execCommand := secretTemplate.Config.Execute.Command

	for {
		select {
		case <-ctx.Done():
			return
		default:
			{

				tm.dynamicSecretLeases.Prune()
				token := tm.GetToken()

				if token != "" {
					if tm.isShuttingDown.Load() {
						return
					}

					var processedTemplate *bytes.Buffer
					var err error

					// every fetch in the template folds its etag into currentEtag, so start each render from scratch
					currentEtag = ""

					if secretTemplate.SourcePath != "" {
						processedTemplate, err = ProcessTemplate(templateId, secretTemplate.SourcePath, nil, token, &currentEtag, tm.dynamicSecretLeases, tm)
					} else if secretTemplate.TemplateContent != "" {
						processedTemplate, err = ProcessLiteralTemplate(templateId, secretTemplate.TemplateContent, nil, token, &currentEtag, tm.dynamicSecretLeases, tm)
					} else {
						processedTemplate, err = ProcessBase64Template(templateId, secretTemplate.Base64TemplateContent, nil, token, &currentEtag, tm.dynamicSecretLeases, tm)
					}

					if err != nil {
						log.Error().Msgf("unable to process template because %v [template-id=%d]", err, templateId)

						// case: if exit-after-auth is true, it should exit the agent once an error on secret fetching occurs with the appropriate exit code (1)
						// previous behavior would exit after 25 sec with status code 0, even if this step errors
						if tm.exitAfterAuth {
							os.Exit(1)
						}

						// if polling interval is less than 1 minute, we sleep for the polling interval, otherwise we sleep for 1 minute

						sleepDuration := 30 * time.Second

						if pollingInterval < sleepDuration {
							sleepDuration = pollingInterval
						}

						log.Info().Msgf("template engine: retrying in %s [template-id=%d]", sleepDuration.String(), templateId)
						time.Sleep(sleepDuration)
						continue

					} else {
						if (existingEtag != currentEtag) || firstRun {

							if existingEtag != currentEtag {
								log.Debug().Msgf("template engine: etag mismatch, re-rendering template [template-id=%d]", templateId)
								log.Debug().Msgf("processed template: %+v", processedTemplate)
							}

							tm.WriteTemplateToFile(processedTemplate, &secretTemplate, templateId)

							existingEtag = currentEtag

							if !firstRun && execCommand != "" {
								log.Info().Msgf("executing command: %s", execCommand)
								err := ExecuteCommandWithTimeout(execCommand, execTimeout)

								if err != nil {
									log.Error().Msgf("unable to execute command because %v", err)
								}

							}
							if firstRun {
								firstRun = false
								// Signal that this template has completed its first render
								tm.templateFirstRenderOnce[templateId].Do(func() {
									monitoringChan <- true
								})
							}
						}
					}

					// now the idea is we pick the next sleep time in which the one shorter out of
					// - polling time
					// - first lease that's gonna get expired in the template
					firstLeaseExpiry, isValid := tm.dynamicSecretLeases.GetFirstExpiringLeaseTime()
					var waitTime = pollingInterval
					if isValid && time.Until(firstLeaseExpiry) < pollingInterval {
						waitTime = time.Until(firstLeaseExpiry)
					}

					time.Sleep(waitTime)
				} else {
					// It fails to get the access token. So we will re-try in 3 seconds. We do this because if we don't, the user will have to wait for the next polling interval to get the first secret render.
					time.Sleep(3 * time.Second)
				}
			}
		}
	}
}

func parseDurationWithDays(s string) (time.Duration, error) {
	if strings.HasSuffix(s, "d") {
		days := strings.TrimSuffix(s, "d")
		if daysInt, err := strconv.Atoi(days); err == nil {
			return time.Duration(daysInt*24) * time.Hour, nil
		} else {
			return 0, fmt.Errorf("invalid days format: %s", s)
		}
	}
	return time.ParseDuration(s)
}

func processCertificateCSRPaths(certificates *[]AgentCertificateConfig) error {
	for i := range *certificates {
		cert := &(*certificates)[i]

		if cert.HasCertificateID() {
			continue
		}

		if cert.CSRPath != "" {
			if cert.CSR != "" {
				return fmt.Errorf("certificate configuration cannot specify both 'csr' and 'csr-path' fields")
			}

			if err := cert.loadCSRFile(); err != nil {
				return fmt.Errorf("certificate %d: %v", i+1, err)
			}
		}
	}
	return nil
}

func validateCertificateLifecycleConfig(certificates *[]AgentCertificateConfig) error {
	for i, cert := range *certificates {
		if cert.Lifecycle.StatusCheckInterval != "" {
			if interval, err := parseDurationWithDays(cert.Lifecycle.StatusCheckInterval); err != nil || interval <= 0 {
				log.Warn().Msgf("certificate %d: status-check-interval is not a valid duration such as '5m'; checking every %s instead", i+1, DEFAULT_MONITORING_INTERVAL)
			}
		}
		if cert.Lifecycle.RenewBeforeExpiry == "" || cert.HasCertificateID() {
			continue
		}

		renewBeforeDuration, err := parseDurationWithDays(cert.Lifecycle.RenewBeforeExpiry)
		if err != nil {
			return fmt.Errorf("certificate %d: invalid renew-before-expiry format '%s': %v", i+1, cert.Lifecycle.RenewBeforeExpiry, err)
		}
		if renewBeforeDuration < 0 {
			return fmt.Errorf("certificate %d: renew-before-expiry '%s' cannot be negative", i+1, cert.Lifecycle.RenewBeforeExpiry)
		}
		if cert.Attributes == nil || cert.Attributes.TTL == "" {
			continue
		}

		ttl := cert.Attributes.TTL
		commonName := cert.Attributes.CommonName
		altNames := cert.Attributes.AltNames

		ttlDuration, err := parseDurationWithDays(ttl)
		if err != nil {
			return fmt.Errorf("certificate %d: invalid TTL format '%s': %v", i+1, ttl, err)
		}

		if renewBeforeDuration >= ttlDuration {
			certName := "certificate"
			if commonName != "" {
				certName = fmt.Sprintf("certificate '%s'", commonName)
			} else if len(altNames) > 0 {
				certName = fmt.Sprintf("certificate '%s'", altNames[0])
			} else if cert.ApplicationName != "" && cert.ProfileName != "" {
				certName = fmt.Sprintf("certificate '%s/%s'", cert.ApplicationName, cert.ProfileName)
			} else if cert.ProjectName != "" && cert.ProfileName != "" {
				certName = fmt.Sprintf("certificate '%s/%s'", cert.ProjectName, cert.ProfileName)
			}

			return fmt.Errorf("%s: renew-before-expiry (%v) must be less than TTL (%v). "+
				"Current configuration would attempt to renew the certificate before or immediately after it's issued, "+
				"which is not possible. Please adjust either the TTL or renew-before-expiry setting",
				certName, renewBeforeDuration, ttlDuration)
		}

		if renewBeforeDuration > time.Duration(float64(ttlDuration)*0.8) {
			certName := "certificate"
			if commonName != "" {
				certName = commonName
			}
			log.Warn().
				Str("certificate", certName).
				Dur("ttl", ttlDuration).
				Dur("renewBeforeExpiry", renewBeforeDuration).
				Msg("renew-before-expiry is more than 80% of TTL, which may result in very frequent renewal attempts")
		}
	}
	return nil
}

func resolveCertificateNameReferences(version string, certificates *[]AgentCertificateConfig, httpClient *resty.Client) error {
	for i := range *certificates {
		cert := &(*certificates)[i]

		if cert.HasCertificateID() {
			continue
		}

		switch version {
		case AgentConfigVersionV1:
			if err := resolveCertificateLegacyReferences(cert, httpClient); err != nil {
				return err
			}
		case AgentConfigVersionV2:
			if err := resolveCertificateApplicationReferences(cert, httpClient); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unsupported version: %s. Supported versions: v1, v2", version)
		}
	}
	return nil
}

func resolveCertificateLegacyReferences(cert *AgentCertificateConfig, httpClient *resty.Client) error {
	project, err := api.CallGetProjectBySlug(httpClient, cert.ProjectName)
	if err != nil {
		return fmt.Errorf("failed to resolve project slug '%s': %v", cert.ProjectName, err)
	}
	if project.ID == "" {
		return fmt.Errorf("project '%s' returned an empty ID", cert.ProjectName)
	}

	profile, err := api.CallGetCertificateProfileBySlug(httpClient, project.ID, cert.ProfileName)
	if err != nil {
		return fmt.Errorf("failed to resolve profile '%s' in project '%s': %v", cert.ProfileName, cert.ProjectName, err)
	}
	cert.ProfileID = profile.ID

	return nil
}

func resolveCertificateApplicationReferences(cert *AgentCertificateConfig, httpClient *resty.Client) error {
	if cert.ApplicationName == "" || cert.ProfileName == "" {
		return fmt.Errorf("certificate configuration must specify either 'certificate-id' or both 'application-name' and 'profile-name'")
	}

	application, err := api.CallGetPkiApplicationByName(httpClient, cert.ApplicationName)
	if err != nil {
		return fmt.Errorf("failed to resolve application '%s': %v", cert.ApplicationName, err)
	}
	if application.ID == "" {
		return fmt.Errorf("application '%s' returned an empty ID", cert.ApplicationName)
	}
	cert.ApplicationID = application.ID

	profiles, err := api.CallListPkiApplicationProfiles(httpClient, application.ID)
	if err != nil {
		return fmt.Errorf("failed to list profiles for application '%s': %v", cert.ApplicationName, err)
	}

	var matched *api.PkiApplicationProfile
	for j := range profiles {
		if profiles[j].ProfileSlug == cert.ProfileName {
			matched = &profiles[j]
			break
		}
	}
	if matched == nil {
		return fmt.Errorf("profile '%s' is not attached to application '%s'", cert.ProfileName, cert.ApplicationName)
	}

	cert.ProfileID = matched.ProfileID
	return nil
}

func validateCertificateSourceConfig(version string, certificates *[]AgentCertificateConfig) error {
	if len(*certificates) == 0 {
		return nil
	}

	switch version {
	case AgentConfigVersionV1, AgentConfigVersionV2:
	default:
		return fmt.Errorf("unsupported version: %s. Supported versions: v1, v2", version)
	}

	for i, cert := range *certificates {
		certIndex := i + 1

		if err := validatePrivateKeySource(certIndex, &cert); err != nil {
			return err
		}

		if cert.FileConfig.CombineCertificateChain && cert.FileConfig.Chain.Path != "" {
			log.Warn().Msgf("certificate %d: 'file-output.chain' is ignored when 'combine-certificate-chain' is true because the chain is written to 'certificate.path'. The agent will not update or remove %s", certIndex, cert.FileConfig.Chain.Path)
		}

		if cert.HasCertificateID() {
			if cert.ProjectName != "" {
				return fmt.Errorf("certificate %d: 'certificate-id' cannot be used together with 'project-slug'", certIndex)
			}
			if cert.ProfileName != "" {
				return fmt.Errorf("certificate %d: 'certificate-id' cannot be used together with 'profile-name'", certIndex)
			}
			if cert.ApplicationName != "" {
				return fmt.Errorf("certificate %d: 'certificate-id' cannot be used together with 'application-name'", certIndex)
			}
			if cert.CSR != "" || cert.CSRPath != "" {
				return fmt.Errorf("certificate %d: 'certificate-id' cannot be used together with 'csr' or 'csr-path'", certIndex)
			}
			if cert.Attributes != nil {
				return fmt.Errorf("certificate %d: 'attributes' is not supported when using 'certificate-id'", certIndex)
			}
			if cert.Lifecycle.RenewBeforeExpiry != "" {
				log.Warn().Msgf("certificate %d: 'lifecycle.renew-before-expiry' is ignored when using 'certificate-id' because the agent does not renew a certificate it only distributes. Set 'lifecycle.replace-on-renewals: true' if you want the agent to deliver renewals made on the server", certIndex)
			}
			continue
		}

		if cert.Lifecycle.ReplaceOnRenewals {
			return fmt.Errorf("certificate %d: 'lifecycle.replace-on-renewals' is only supported together with 'certificate-id'", certIndex)
		}

		switch version {
		case AgentConfigVersionV1:
			if cert.ApplicationName != "" {
				return fmt.Errorf("certificate %d (version v1): 'application-name' is not supported; use 'project-slug' + 'profile-name', or set 'version: v2' for the application-based flow", certIndex)
			}
			if cert.ProjectName == "" || cert.ProfileName == "" {
				return fmt.Errorf("certificate %d (version v1): must specify either 'certificate-id' or both 'project-slug' and 'profile-name'", certIndex)
			}
		case AgentConfigVersionV2:
			if cert.ProjectName != "" {
				return fmt.Errorf("certificate %d (version v2): 'project-slug' is not supported; use 'application-name' + 'profile-name', or set 'version: v1' for the legacy flow", certIndex)
			}
			if cert.ApplicationName == "" || cert.ProfileName == "" {
				return fmt.Errorf("certificate %d (version v2): must specify either 'certificate-id' or both 'application-name' and 'profile-name'", certIndex)
			}
		}
	}
	return checkLocalKeyPathsNotShared(*certificates)
}

func (tm *AgentManager) getCertificateTTL(certificate *AgentCertificateConfig) string {
	if certificate.Attributes != nil {
		return certificate.Attributes.TTL
	}
	return ""
}

func (tm *AgentManager) getCertificateDisplayName(certificateId int, certificate *AgentCertificateConfig) string {
	if certificate.Attributes != nil {
		if certificate.Attributes.CommonName != "" {
			return certificate.Attributes.CommonName
		}
		if len(certificate.Attributes.AltNames) > 0 {
			return certificate.Attributes.AltNames[0]
		}
	}
	if certificate.HasCertificateID() {
		return fmt.Sprintf("certificate %s", certificate.CertificateID)
	}
	if certificate.CSRPath != "" {
		return fmt.Sprintf("CSR-based certificate (%s)", certificate.CSRPath)
	}
	return fmt.Sprintf("certificate %d", certificateId)
}

func buildCertificateAttributes(certificate *AgentCertificateConfig) *api.CertificateAttributes {
	if certificate.Attributes == nil {
		return nil
	}

	attributes := &api.CertificateAttributes{}
	hasAny := false
	certAttrs := certificate.Attributes

	setString := func(dst *string, src string) {
		if src != "" {
			*dst = src
			hasAny = true
		}
	}
	setStringSlice := func(dst *[]string, src []string) {
		if len(src) > 0 {
			*dst = src
			hasAny = true
		}
	}

	setString(&attributes.TTL, certAttrs.TTL)
	setString(&attributes.NotBefore, certAttrs.NotBefore)
	setString(&attributes.NotAfter, certAttrs.NotAfter)

	// A locally made key's CSR carries the names, usages and algorithms; only the validity goes alongside it.
	if !certificate.generatesKeyLocally() {
		setString(&attributes.CommonName, certAttrs.CommonName)
		setString(&attributes.KeyAlgorithm, certAttrs.KeyAlgorithm)
		setString(&attributes.SignatureAlgorithm, certAttrs.SignatureAlgorithm)
		setStringSlice(&attributes.KeyUsages, certAttrs.KeyUsages)
		setStringSlice(&attributes.ExtendedKeyUsages, certAttrs.ExtendedKeyUsages)

		if len(certAttrs.AltNames) > 0 {
			altNames := make([]api.AltName, len(certAttrs.AltNames))
			for i, altName := range certAttrs.AltNames {
				altNames[i] = api.AltName{Type: "dns_name", Value: altName}
			}
			attributes.AltNames = altNames
			hasAny = true
		}
	}

	if !hasAny {
		return nil
	}
	return attributes
}

func (tm *AgentManager) createAuthenticatedClient() (*resty.Client, error) {
	return newAuthenticatedClient(tm.GetToken(), tm.certificateRetryPolicy())
}

func (tm *AgentManager) certificateRetryPolicy() util.RetryPolicy {
	backoff := tm.SdkRetryConfig().ExponentialBackoff
	policy := util.RetryPolicy{
		MaxRetries: backoff.MaxRetries,
		BaseDelay:  backoff.BaseDelay,
		MaxDelay:   backoff.MaxDelay,
	}
	if tm.retriesDisabled() {
		policy.MaxRetries = 0
	}
	return policy
}

// SdkRetryConfig reads 0 as unset, so an explicit 0 is checked here to let it turn retries off.
func (tm *AgentManager) retriesDisabled() bool {
	if raw := os.Getenv(util.INFISICAL_RETRY_MAX_RETRIES_NAME); raw != "" {
		maxRetries, err := strconv.Atoi(raw)
		return err == nil && maxRetries == 0
	}
	return tm.retryConfig != nil && tm.retryConfig.MaxRetries != nil && *tm.retryConfig.MaxRetries == 0
}

func newAuthenticatedClient(token string, policy util.RetryPolicy) (*resty.Client, error) {
	httpClient, err := util.GetRestyClientWithPolicy(policy)
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP client: %v", err)
	}

	if token == "" {
		return nil, fmt.Errorf("no access token available")
	}
	httpClient.SetAuthToken(token)
	return httpClient, nil
}

func statusCheckIntervalFor(certificate *AgentCertificateConfig, fallback time.Duration) time.Duration {
	if certificate.Lifecycle.StatusCheckInterval == "" {
		return fallback
	}
	if interval, err := parseDurationWithDays(certificate.Lifecycle.StatusCheckInterval); err == nil && interval > 0 {
		return interval
	}
	return DEFAULT_MONITORING_INTERVAL
}

func failureRetryIntervalFor(certificate *AgentCertificateConfig) time.Duration {
	if interval, err := parseDurationWithDays(certificate.Lifecycle.FailureRetryInterval); err == nil && interval > 0 {
		return interval
	}
	return statusCheckIntervalFor(certificate, DEFAULT_MONITORING_INTERVAL)
}

func failureRetryCooldownFor(certificate *AgentCertificateConfig) time.Duration {
	interval := failureRetryIntervalFor(certificate)
	cooldown := interval * FAILURE_COOLDOWN_MULTIPLIER
	if cooldown > MAX_FAILURE_COOLDOWN {
		cooldown = MAX_FAILURE_COOLDOWN
	}
	if cooldown < interval {
		return interval
	}
	return cooldown
}

func effectiveMaxFailureRetries(certificate *AgentCertificateConfig) int {
	if certificate.Lifecycle.MaxFailureRetries > 0 {
		return certificate.Lifecycle.MaxFailureRetries
	}
	return DEFAULT_MAX_FAILURE_RETRIES
}

func claimFailureRetry(state *CertificateState, certificate *AgentCertificateConfig, now time.Time, displayName string) bool {
	if state.RetryCount >= effectiveMaxFailureRetries(certificate) {
		if !state.LastRetry.IsZero() && now.Sub(state.LastRetry) < failureRetryCooldownFor(certificate) {
			return false
		}
		log.Warn().Str("Certificate", displayName).Msg("cooldown elapsed after exhausting the retry budget; resuming attempts")
		state.RetryCount = 0
	}
	return state.LastRetry.IsZero() || now.Sub(state.LastRetry) >= failureRetryIntervalFor(certificate)
}

func (tm *AgentManager) retrieveCertificate(certificateID string) (*api.RetrieveCertificateResponse, error) {
	httpClient, err := tm.createAuthenticatedClient()
	if err != nil {
		return nil, err
	}
	return api.CallRetrieveCertificate(context.Background(), httpClient, certificateID)
}

func isNotFoundError(err error) bool {
	var apiErr *api.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

func (tm *AgentManager) handleRevokedCertificate(certificateId int, certificate *AgentCertificateConfig, state *CertificateState) {
	displayName := tm.getCertificateDisplayName(certificateId, certificate)
	log.Error().Str("Certificate", displayName).Msg("certificate has been revoked - stopping renewal attempts")
	state.Status = "revoked"
	state.LastError = "certificate has been revoked"
	if certificate.PostHooks.OnFailure.Command != "" {
		log.Info().Str("Certificate", displayName).Msg("executing revocation post-hook")
		tm.ExecutePostHook(certificate.PostHooks.OnFailure.Command, certificate.PostHooks.OnFailure.Timeout, "revocation", certificateId, certificate)
	}
}

func markCertificateFailed(state *CertificateState, reason string) {
	state.Status = "failed"
	state.LastError = reason
	state.RetryCount++
	state.LastRetry = time.Now()
}

func renewalTime(certificate *AgentCertificateConfig, expiresAt time.Time) (time.Time, bool) {
	renewBefore, err := parseDurationWithDays(certificate.Lifecycle.RenewBeforeExpiry)
	if err != nil {
		return time.Time{}, false
	}
	return expiresAt.Add(-renewBefore), true
}

func nextCertificateCheck(certificate *AgentCertificateConfig, issuedAt, expiresAt, now time.Time) time.Time {
	statusInterval := statusCheckIntervalFor(certificate, DEFAULT_STATUS_CHECK_INTERVAL)
	next := now.Add(statusInterval)
	overdue := now.Add(min(DEFAULT_MONITORING_INTERVAL, statusInterval))
	if renewAt, ok := renewalTime(certificate, expiresAt); ok && !certificate.HasCertificateID() && renewAt.After(issuedAt) && renewAt.Before(next) {
		if renewAt.After(now) {
			return renewAt
		}
		return overdue
	}
	if expiresAt.After(now) && expiresAt.Before(next) {
		return expiresAt
	}
	return next
}

func rescheduleCertificateCheck(certificate *AgentCertificateConfig, state *CertificateState, lookupErr error) {
	now := time.Now()
	next := nextCertificateCheck(certificate, state.IssuedAt, state.ExpiresAt, now)
	retryAt := next
	switch {
	case certificate.HasCertificateID() && certificate.Lifecycle.ReplaceOnRenewals && state.Status == string(api.CertificateStatusExpired):
		retryAt = now.Add(failureRetryIntervalFor(certificate))
	case lookupErr != nil && state.Status == string(api.CertificateStatusActive):
		retryAt = now.Add(statusCheckIntervalFor(certificate, DEFAULT_MONITORING_INTERVAL))
	}
	if retryAt.Before(next) {
		next = retryAt
	}
	state.NextRenewalCheck = next
}

func (tm *AgentManager) recordIssuedCertificate(certificateId int, certificate *AgentCertificateConfig, state *CertificateState, certificatePEM string) {
	state.IssuedAt, state.ExpiresAt = tm.issuedCertificateValidity(certificate, certificatePEM, state.RequestedAt)
	state.NextRenewalCheck = nextCertificateCheck(certificate, state.IssuedAt, state.ExpiresAt, time.Now())
	if renewAt, ok := renewalTime(certificate, state.ExpiresAt); ok && !certificate.HasCertificateID() && !renewAt.After(state.IssuedAt) {
		tm.warnRenewalWindowExceedsLifetime(certificateId, certificate, state)
	}
}

func (tm *AgentManager) warnRenewalWindowExceedsLifetime(certificateId int, certificate *AgentCertificateConfig, state *CertificateState) {
	if state.renewalWindowWarnedFor == state.CertificateID {
		return
	}
	log.Warn().Str("Certificate", tm.getCertificateDisplayName(certificateId, certificate)).Msg("renew-before-expiry is longer than the certificate's lifetime; not renewing until it expires")
	state.renewalWindowWarnedFor = state.CertificateID
}

// A CA may backdate NotBefore and a poller may pick a certificate up late, so the lifetime the
// renewal guard measures starts at whichever is later: NotBefore or when the agent asked for it.
func (tm *AgentManager) issuedCertificateValidity(certificate *AgentCertificateConfig, certificatePEM string, requestedAt time.Time) (time.Time, time.Time) {
	if parsed, ok := parseLeafCertificate([]byte(certificatePEM)); ok {
		if requestedAt.After(parsed.NotBefore) {
			return requestedAt, parsed.NotAfter
		}
		return parsed.NotBefore, parsed.NotAfter
	}
	issuedAt := time.Now()
	if ttl, err := parseDurationWithDays(tm.getCertificateTTL(certificate)); err == nil {
		return issuedAt, issuedAt.Add(ttl)
	}
	return issuedAt, issuedAt.Add(24 * time.Hour)
}

func (tm *AgentManager) runDeliveryHook(replacing bool, certificateId int, certificate *AgentCertificateConfig) {
	if replacing {
		if certificate.PostHooks.OnRenewal.Command != "" {
			tm.ExecutePostHook(certificate.PostHooks.OnRenewal.Command, certificate.PostHooks.OnRenewal.Timeout, "renewal", certificateId, certificate)
		}
		return
	}
	if certificate.PostHooks.OnIssuance.Command != "" {
		tm.ExecutePostHook(certificate.PostHooks.OnIssuance.Command, certificate.PostHooks.OnIssuance.Timeout, "issuance", certificateId, certificate)
	}
}

func resolveCertificateFrom(httpClient *resty.Client, certConfig *AgentCertificateConfig, fromCertificateID string) (*api.RetrieveCertificateResponse, error) {
	certificate, err := api.CallRetrieveCertificate(context.Background(), httpClient, fromCertificateID)
	if err != nil {
		return nil, err
	}

	if !certConfig.Lifecycle.ReplaceOnRenewals {
		return certificate, nil
	}

	if certificate.Certificate.LatestRenewalCertificateID == "" {
		if certificate.Certificate.RenewedByCertificateID != "" {
			log.Warn().Msgf("certificate %s has been renewed but Infisical did not name a newer certificate to deliver, so the current one is being kept. This happens when the newer certificates have been revoked, or when the Infisical server predates 'lifecycle.replace-on-renewals'", fromCertificateID)
		}
		return certificate, nil
	}

	latestID := certificate.Certificate.LatestRenewalCertificateID
	latest, err := api.CallRetrieveCertificate(context.Background(), httpClient, latestID)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve certificate %s, the latest renewal of certificate %s: %v", latestID, fromCertificateID, err)
	}

	return latest, nil
}

func effectiveCertificateStatus(certificate *api.RetrieveCertificateResponse) api.CertificateStatus {
	status := api.CertificateStatus(certificate.Certificate.Status)
	if status == api.CertificateStatusActive && !certificate.Certificate.NotAfter.IsZero() &&
		time.Now().After(certificate.Certificate.NotAfter) {
		return api.CertificateStatusExpired
	}
	return status
}

func resolveCertificateToFetch(httpClient *resty.Client, certConfig *AgentCertificateConfig, fromCertificateID string) (*api.RetrieveCertificateResponse, error) {
	certificate, err := resolveCertificateFrom(httpClient, certConfig, fromCertificateID)
	if err == nil || fromCertificateID == certConfig.CertificateID {
		return certificate, err
	}

	log.Warn().Msgf("failed to resolve from the last delivered certificate %s (%v); retrying from the configured certificate-id %s", fromCertificateID, err, certConfig.CertificateID)
	return resolveCertificateFrom(httpClient, certConfig, certConfig.CertificateID)
}

func (tm *AgentManager) FetchCertificate(certificateId int, certificate *AgentCertificateConfig) error {
	log.Info().Str("Certificate", tm.getCertificateDisplayName(certificateId, certificate)).Msg("fetching certificate")
	return tm.fetchCertificate(certificateId, certificate)
}

func (tm *AgentManager) SyncFetchedCertificate(certificateId int, certificate *AgentCertificateConfig) error {
	return tm.fetchCertificate(certificateId, certificate)
}

func (tm *AgentManager) fetchCertificate(certificateId int, certConfig *AgentCertificateConfig) error {
	displayName := tm.getCertificateDisplayName(certificateId, certConfig)

	httpClient, err := tm.createAuthenticatedClient()
	if err != nil {
		return err
	}

	recordFailure := func(reason string) {
		tm.mutex.Lock()
		defer tm.mutex.Unlock()
		markCertificateFailed(tm.certificateStates[certificateId], reason)
	}

	tm.mutex.Lock()
	previousCertificateID := tm.certificateStates[certificateId].CertificateID
	tm.mutex.Unlock()

	fromCertificateID := certConfig.CertificateID
	if certConfig.Lifecycle.ReplaceOnRenewals && previousCertificateID != "" {
		fromCertificateID = previousCertificateID
	}

	certificate, err := resolveCertificateToFetch(httpClient, certConfig, fromCertificateID)
	if err != nil {
		recordFailure(err.Error())
		log.Error().Str("Certificate", displayName).Msgf("failed to fetch certificate certificate: %v", err)
		return fmt.Errorf("failed to fetch certificate: %v", err)
	}

	resolvedCertificateID := certificate.Certificate.ID

	certificateStatus := effectiveCertificateStatus(certificate)

	if certificateStatus != api.CertificateStatusActive {
		statusText := string(certificateStatus)
		statusChanged := false
		func() {
			tm.mutex.Lock()
			defer tm.mutex.Unlock()
			state := tm.certificateStates[certificateId]
			statusChanged = state.LastReportedStatus != statusText
			state.LastReportedStatus = statusText
			state.Status = statusText
			state.LastError = fmt.Sprintf("certificate is in '%s' state", statusText)
			state.LastRetry = time.Now()
		}()
		log.Error().Str("Certificate", displayName).Str("resolved", resolvedCertificateID).Str("status", statusText).Msg("certificate is not active; skipping fetch")

		if statusChanged && certConfig.PostHooks.OnFailure.Command != "" {
			tm.ExecutePostHook(certConfig.PostHooks.OnFailure.Command, certConfig.PostHooks.OnFailure.Timeout, statusText, certificateId, certConfig)
		}

		return fmt.Errorf("certificate %s is in '%s' state", resolvedCertificateID, statusText)
	}

	markActive := func() {
		tm.mutex.Lock()
		defer tm.mutex.Unlock()
		state := tm.certificateStates[certificateId]
		state.CertificateID = resolvedCertificateID
		state.SerialNumber = certificate.Certificate.SerialNumber
		state.CommonName = certificate.Certificate.CommonName
		state.Status = "active"
		state.LastReportedStatus = "active"
		state.ExpiresAt = certificate.Certificate.NotAfter
		state.LastError = ""
		state.RetryCount = 0
	}

	if previousCertificateID == resolvedCertificateID {
		markActive()
		return nil
	}

	serialOnDiskMatches := serialMatchesCertificateOnDisk(certConfig, certificate.Certificate.SerialNumber)
	onDiskAfterRestart := previousCertificateID == "" && serialOnDiskMatches
	combine := certConfig.FileConfig.CombineCertificateChain

	if onDiskAfterRestart && !combine && allConfiguredOutputsExist(certConfig) && certificateFileHoldsOnlyLeaf(certConfig) {
		markActive()
		return nil
	}

	bundle, err := api.CallGetCertificateBundle(httpClient, resolvedCertificateID)
	if err != nil {
		if onDiskAfterRestart && combine && privateKeyOnDisk(certConfig) {
			log.Warn().Str("Certificate", displayName).Msgf("could not fetch the certificate bundle to verify the files on disk, keeping them: %v", err)
			markActive()
			return nil
		}
		recordFailure(err.Error())
		log.Error().Str("Certificate", displayName).Msgf("failed to fetch certificate bundle: %v", err)
		return fmt.Errorf("failed to fetch certificate bundle: %v", err)
	}

	if bundle.Certificate == "" {
		reason := "certificate bundle did not include certificate content"
		recordFailure(reason)
		log.Error().Str("Certificate", displayName).Msg(reason)
		return fmt.Errorf("certificate %s: %s", resolvedCertificateID, reason)
	}

	if onDiskAfterRestart && certificateFilesMatch(certConfig, bundle) {
		markActive()
		return nil
	}

	isReplacement := isReplacementOnDisk(certConfig) && !serialOnDiskMatches
	isRenewal := (previousCertificateID != "" || isReplacement) && !serialOnDiskMatches
	if isRenewal {
		log.Info().Str("Certificate", displayName).Str("previous", previousCertificateID).Str("resolved", resolvedCertificateID).Msg("a more recent renewal is available; fetching it")
	}

	serialNumber := bundle.SerialNumber
	if serialNumber == "" {
		serialNumber = certificate.Certificate.SerialNumber
	}

	tm.mutex.Lock()
	defer tm.mutex.Unlock()

	state := tm.certificateStates[certificateId]

	certResponse := &api.CertificateResponse{
		Certificate: &api.CertificateData{
			Certificate:      bundle.Certificate,
			CertificateChain: bundle.CertificateChain,
			PrivateKey:       bundle.PrivateKey,
			SerialNumber:     serialNumber,
			CertificateID:    resolvedCertificateID,
		},
	}

	if err := tm.writeCertificateFiles(certConfig, certResponse, isReplacement); err != nil {
		log.Error().Str("Certificate", displayName).Msgf("failed to write certificate files: %v", err)
		markCertificateFailed(state, fmt.Sprintf("failed to write files: %v", err))
		return err
	}

	state.CertificateID = resolvedCertificateID
	state.SerialNumber = serialNumber
	state.CommonName = certificate.Certificate.CommonName
	state.IssuedAt = time.Now()
	state.ExpiresAt = certificate.Certificate.NotAfter
	state.Status = "active"
	state.LastReportedStatus = "active"
	state.LastError = ""
	state.RetryCount = 0
	state.NextRenewalCheck = nextCertificateCheck(certConfig, state.IssuedAt, state.ExpiresAt, time.Now())

	log.Info().Str("Certificate", displayName).Str("serial", serialNumber).Msg("certificate fetched successfully")

	tm.runDeliveryHook(isRenewal, certificateId, certConfig)

	return nil
}

func (tm *AgentManager) IssueCertificate(certificateId int, certificate *AgentCertificateConfig) error {
	displayName := tm.getCertificateDisplayName(certificateId, certificate)
	log.Info().Str("Certificate", displayName).Msg("issuing certificate")

	tm.mutex.Lock()
	defer tm.mutex.Unlock()

	state := tm.certificateStates[certificateId]

	request := api.IssueCertificateRequest{
		ProfileID:            certificate.ProfileID,
		ApplicationID:        certificate.ApplicationID,
		RemoveRootsFromChain: omitRootFromChain(certificate),
	}

	fail := func(err error) error {
		markCertificateFailed(state, err.Error())
		log.Error().Str("Certificate", displayName).Msgf("failed to issue certificate: %v", err)
		tm.runFailureHook(certificateId, certificate)
		return err
	}

	csr, localKey, err := tm.prepareSigningRequest(certificateId, certificate)
	if err != nil {
		return fail(err)
	}
	request.CSR = csr

	if attributes := buildCertificateAttributes(certificate); attributes != nil {
		request.Attributes = attributes
	}

	httpClient, err := tm.createAuthenticatedClient()
	if err != nil {
		return fail(err)
	}

	state.RequestedAt = time.Now()
	response, err := api.CallIssueCertificate(httpClient, request)
	if err != nil {
		return fmt.Errorf("failed to issue certificate: %v", fail(err))
	}

	setCommonName := func() {
		if certificate.Attributes != nil {
			state.CommonName = certificate.Attributes.CommonName
		}

		if state.CommonName == "" && request.Attributes != nil {
			state.CommonName = request.Attributes.CommonName
		}
	}

	replacing := state.Delivered

	if response.Certificate != nil {
		state.CertificateID = response.Certificate.CertificateID
		state.SerialNumber = response.Certificate.SerialNumber
		setCommonName()
		state.Status = "active"
		state.LastError = ""
	} else {
		state.CertificateRequestID = response.CertificateRequestID
		setCommonName()
		state.Status = "pending_issuance"
		state.LastError = ""

		go tm.PollCertificateRequest(certificateId, certificate, localKey)
		return nil
	}

	if localKey != "" {
		response.Certificate.PrivateKey = localKey
	}

	tm.recordIssuedCertificate(certificateId, certificate, state, response.Certificate.Certificate)

	err = tm.WriteCertificateFiles(certificate, response)
	if err != nil {
		displayName := tm.getCertificateDisplayName(certificateId, certificate)
		log.Error().Str("Certificate", displayName).Msgf("failed to write certificate files: %v", err)
		markCertificateFailed(state, fmt.Sprintf("failed to write files: %v", err))
		return err
	}
	state.RetryCount = 0
	state.Delivered = true

	log.Info().Str("Certificate", displayName).Str("serial", response.Certificate.SerialNumber).Msg("certificate issued successfully")

	tm.runDeliveryHook(replacing, certificateId, certificate)

	return nil
}

// localKey is the key the agent made for the request, or empty when Infisical makes the key.
func (tm *AgentManager) PollCertificateRequest(certificateId int, certificate *AgentCertificateConfig, localKey string) {
	displayName := tm.getCertificateDisplayName(certificateId, certificate)
	pollingInterval := EXTERNAL_CA_INITIAL_POLLING_INTERVAL

	for {
		if err := tm.checkCertificateRequestStatus(certificateId, certificate, localKey); err != nil {
			log.Error().Str("Certificate", displayName).Msgf("failed to check certificate request status: %v", err)
		}

		var status string
		func() {
			tm.mutex.Lock()
			defer tm.mutex.Unlock()
			state := tm.certificateStates[certificateId]
			status = state.Status
		}()

		if status == "active" {
			log.Info().Str("Certificate", displayName).Msg("certificate issued successfully by external CA")
			return
		} else if status == "failed" {
			log.Error().Str("Certificate", displayName).Msg("certificate issuance failed")
			return
		}

		log.Info().Str("Certificate", displayName).Msgf("waiting %s before next polling attempt", pollingInterval)
		time.Sleep(pollingInterval)

		pollingInterval *= 2
		if pollingInterval > EXTERNAL_CA_MAX_POLLING_INTERVAL {
			pollingInterval = EXTERNAL_CA_MAX_POLLING_INTERVAL
		}
	}
}

func (tm *AgentManager) checkCertificateRequestStatus(certificateId int, certificate *AgentCertificateConfig, localKey string) error {
	var requestID string
	func() {
		tm.mutex.Lock()
		defer tm.mutex.Unlock()

		state := tm.certificateStates[certificateId]
		if state.CertificateRequestID == "" {
			return
		}
		requestID = state.CertificateRequestID
	}()

	if requestID == "" {
		displayName := tm.getCertificateDisplayName(certificateId, certificate)
		return fmt.Errorf("no certificate request ID found for certificate %s", displayName)
	}

	response, err := tm.checkCertificateRequestStatusByID(certificate, requestID)
	if err != nil {
		return err
	}

	tm.mutex.Lock()
	defer tm.mutex.Unlock()

	state := tm.certificateStates[certificateId]

	switch response.Status {
	case api.CertificateRequestStatusIssued:
		certData, ok := response.IssuedCertificateData()
		if !ok {
			return nil
		}
		if localKey != "" {
			certData.PrivateKey = localKey
		}

		replacing := state.Delivered
		state.CertificateID = certData.CertificateID
		state.SerialNumber = certData.SerialNumber
		state.Status = "active"
		state.LastError = ""

		tm.recordIssuedCertificate(certificateId, certificate, state, certData.Certificate)

		if err := tm.WriteCertificateFiles(certificate, &api.CertificateResponse{Certificate: &certData}); err != nil {
			displayName := tm.getCertificateDisplayName(certificateId, certificate)
			log.Error().Str("Certificate", displayName).Msgf("failed to write certificate files: %v", err)
			markCertificateFailed(state, fmt.Sprintf("failed to write files: %v", err))
			return err
		}
		state.RetryCount = 0
		state.Delivered = true

		displayName := tm.getCertificateDisplayName(certificateId, certificate)
		log.Info().Str("Certificate", displayName).Str("serial", certData.SerialNumber).Msg("certificate issued successfully")

		tm.runDeliveryHook(replacing, certificateId, certificate)

	case api.CertificateRequestStatusFailed, api.CertificateRequestStatusRejected:
		errorMsg := "unknown error"
		if response.Status == api.CertificateRequestStatusRejected {
			errorMsg = "the request was rejected"
		}
		if message := errorMessage(response); message != "" {
			errorMsg = message
		}
		tm.handleFailedCertificateRequest(certificateId, errorMsg)

	default:
		if !isPendingRequestStatus(response.Status) {
			displayName := tm.getCertificateDisplayName(certificateId, certificate)
			log.Warn().Str("Certificate", displayName).Msg("unknown certificate request status")
		}
	}

	return nil
}

func (tm *AgentManager) handleFailedCertificateRequest(certificateId int, errorMsg string) {
	state := tm.certificateStates[certificateId]
	markCertificateFailed(state, errorMsg)

	var certificate *AgentCertificateConfig
	for _, cert := range tm.certificates {
		if cert.ID == certificateId {
			certificate = &cert.Certificate
			break
		}
	}

	displayName := tm.getCertificateDisplayName(certificateId, certificate)
	log.Error().Str("Certificate", displayName).Msgf("certificate request failed: %s", errorMsg)

	if certificate != nil {
		tm.runFailureHook(certificateId, certificate)
	}
}

func isReplacementOnDisk(certConfig *AgentCertificateConfig) bool {
	if certConfig.FileConfig.Certificate.Path == "" {
		return false
	}
	_, err := os.Stat(certConfig.FileConfig.Certificate.Path)
	return err == nil
}

func allConfiguredOutputsExist(certConfig *AgentCertificateConfig) bool {
	for _, path := range []string{
		certConfig.FileConfig.Certificate.Path,
		certConfig.FileConfig.Chain.Path,
		certConfig.FileConfig.PrivateKey.Path,
	} {
		if path == "" {
			continue
		}
		if _, err := os.Stat(path); err != nil {
			return false
		}
	}
	return true
}

func privateKeyOnDisk(certConfig *AgentCertificateConfig) bool {
	if certConfig.FileConfig.PrivateKey.Path == "" {
		return true
	}
	_, err := os.Stat(certConfig.FileConfig.PrivateKey.Path)
	return err == nil
}

func certificateFileHoldsOnlyLeaf(certConfig *AgentCertificateConfig) bool {
	contents, err := os.ReadFile(certConfig.FileConfig.Certificate.Path)
	return err == nil && len(pemCertificateBlocks(contents)) == 1
}

func omitRootFromChain(certConfig *AgentCertificateConfig) bool {
	return certConfig.FileConfig.Chain.OmitRoot == nil || *certConfig.FileConfig.Chain.OmitRoot
}

func chainToWrite(certConfig *AgentCertificateConfig, chain string) string {
	if !omitRootFromChain(certConfig) {
		return chain
	}
	return withoutRootCertificates(chain)
}

func withoutRootCertificates(chain string) string {
	var kept []byte
	removed := false
	rest := []byte(chain)
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		if block.Type == "CERTIFICATE" {
			if parsed, err := x509.ParseCertificate(block.Bytes); err == nil && isSelfSigned(parsed) {
				removed = true
				continue
			}
		}
		kept = append(kept, pem.EncodeToMemory(block)...)
	}
	if !removed {
		return chain
	}
	return string(kept)
}

func isSelfSigned(certificate *x509.Certificate) bool {
	return bytes.Equal(certificate.RawSubject, certificate.RawIssuer) && certificate.CheckSignatureFrom(certificate) == nil
}

func certificateFileContent(certConfig *AgentCertificateConfig, certificate, chain string) string {
	chain = chainToWrite(certConfig, chain)
	if !certConfig.FileConfig.CombineCertificateChain || chain == "" {
		return certificate
	}
	return strings.TrimSpace(certificate) + "\n" + strings.TrimSpace(chain) + "\n"
}

func certificateFilesMatch(certConfig *AgentCertificateConfig, bundle *api.CertificateBundleResponse) bool {
	if !fileHasCertificates(certConfig.FileConfig.Certificate.Path, certificateFileContent(certConfig, bundle.Certificate, bundle.CertificateChain)) {
		return false
	}
	if !certConfig.FileConfig.CombineCertificateChain && certConfig.FileConfig.Chain.Path != "" && chainToWrite(certConfig, bundle.CertificateChain) != "" {
		if _, err := os.Stat(certConfig.FileConfig.Chain.Path); err != nil {
			return false
		}
	}
	if certConfig.FileConfig.PrivateKey.Path != "" && bundle.PrivateKey != "" {
		if _, err := os.Stat(certConfig.FileConfig.PrivateKey.Path); err != nil {
			return false
		}
	}
	return true
}

func fileHasCertificates(path, expected string) bool {
	contents, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	want := pemCertificateBlocks([]byte(expected))
	return len(want) > 0 && slices.EqualFunc(pemCertificateBlocks(contents), want, bytes.Equal)
}

func pemCertificateBlocks(data []byte) [][]byte {
	var blocks [][]byte
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			return blocks
		}
		if block.Type == "CERTIFICATE" {
			blocks = append(blocks, block.Bytes)
		}
		data = rest
	}
}

func serialMatchesCertificateOnDisk(certConfig *AgentCertificateConfig, serialNumber string) bool {
	onDisk, ok := serialOfCertificateOnDisk(certConfig)
	return ok && serialEquals(onDisk, serialNumber)
}

func serialOfCertificateOnDisk(certConfig *AgentCertificateConfig) (*big.Int, bool) {
	if certConfig.FileConfig.Certificate.Path == "" {
		return nil, false
	}

	contents, err := os.ReadFile(certConfig.FileConfig.Certificate.Path)
	if err != nil {
		return nil, false
	}

	parsed, ok := parseLeafCertificate(contents)
	if !ok {
		return nil, false
	}
	return parsed.SerialNumber, true
}

func parseLeafCertificate(contents []byte) (*x509.Certificate, bool) {
	block, _ := pem.Decode(contents)
	if block == nil {
		return nil, false
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, false
	}
	return parsed, true
}

func serialEquals(serial *big.Int, serialNumber string) bool {
	if serialNumber == "" {
		return false
	}

	expected, ok := new(big.Int).SetString(strings.TrimPrefix(strings.ToLower(serialNumber), "0x"), 16)
	if !ok {
		return false
	}

	return serial.Cmp(expected) == 0
}

func outputFilePermission(permission string) os.FileMode {
	if permission != "" {
		if perms, err := strconv.ParseInt(permission, 8, 32); err == nil {
			return os.FileMode(perms)
		}
	}
	return os.FileMode(0600)
}

func (tm *AgentManager) WriteCertificateFiles(certificate *AgentCertificateConfig, response *api.CertificateResponse) error {
	return tm.writeCertificateFiles(certificate, response, false)
}

func (tm *AgentManager) writeCertificateFiles(certificate *AgentCertificateConfig, response *api.CertificateResponse, isReplacement bool) error {
	privateKeyPath := certificate.FileConfig.PrivateKey.Path
	privateKeyPerms := outputFilePermission(certificate.FileConfig.PrivateKey.Permission)

	certificatePath := certificate.FileConfig.Certificate.Path
	certificatePerms := outputFilePermission(certificate.FileConfig.Certificate.Permission)

	chainPath := certificate.FileConfig.Chain.Path
	chainPerms := outputFilePermission(certificate.FileConfig.Chain.Permission)

	if certificatePath == "" {
		return fmt.Errorf("certificate.path is required in file-output configuration")
	}

	if response.Certificate.PrivateKey != "" && privateKeyPath == "" {
		return fmt.Errorf("private-key.path is required when private key is present")
	}
	if response.Certificate.PrivateKey == "" && privateKeyPath != "" && isReplacement {
		if _, err := os.Stat(privateKeyPath); err == nil {
			return fmt.Errorf(
				"refusing to replace the certificate at %s: the new certificate has no private key in Infisical (expected for CSR or ACME issuance), so the existing key at %s would no longer match it. Remove 'private-key.path', or manage the key on this machine and reload the service yourself",
				certificatePath, privateKeyPath)
		}
	}

	if certificate.generatesKeyLocally() {
		if response.Certificate.PrivateKey == "" {
			return errors.New("refusing to write the certificate without its private key, which the agent makes on this machine")
		}
		if err := certificate.checkLocalKeyOutputsDistinct(); err != nil {
			return err
		}
	}

	// Drop the resume record before touching any output, so a write that fails or is
	// interrupted partway can never leave a record describing files that were replaced.
	if certificate.resumesOnRestart() {
		if err := removeCertificateStateFile(certificate); err != nil {
			return fmt.Errorf("failed to remove saved certificate state %s: %v", certificateStateFilePath(certificate), err)
		}
	}

	writtenFiles := map[string]string{}

	if response.Certificate.PrivateKey != "" {
		if err := os.MkdirAll(path.Dir(privateKeyPath), 0755); err != nil {
			return fmt.Errorf("failed to create directory for private key %s: %v", privateKeyPath, err)
		}
		var err error
		if certificate.generatesKeyLocally() {
			err = writeLocalPrivateKey(privateKeyPath, response.Certificate.PrivateKey, privateKeyPerms)
		} else {
			err = ioutil.WriteFile(privateKeyPath, []byte(response.Certificate.PrivateKey), privateKeyPerms)
		}
		if err != nil {
			return fmt.Errorf("failed to write private key to %s: %v", privateKeyPath, err)
		}
		writtenFiles[privateKeyPath] = contentHash(response.Certificate.PrivateKey)
		// Before the key existed, missing paths were compared by name, which a volume that ignores
		// letter case can join; the certificate must not replace the only copy of the key.
		if certificate.generatesKeyLocally() {
			if err := certificate.checkLocalKeyOutputsDistinct(); err != nil {
				return err
			}
		}
	} else if privateKeyPath != "" {
		log.Warn().Str("path", privateKeyPath).Msg("private-key.path is configured but the certificate response does not include a private key (this is expected for certificates issued via ACME or stored without a private key); skipping private key file write")
	}

	if err := os.MkdirAll(path.Dir(certificatePath), 0755); err != nil {
		return fmt.Errorf("failed to create directory for certificate %s: %v", certificatePath, err)
	}
	certificateContent := certificateFileContent(certificate, response.Certificate.Certificate, response.Certificate.CertificateChain)
	if err := ioutil.WriteFile(certificatePath, []byte(certificateContent), certificatePerms); err != nil {
		return fmt.Errorf("failed to write certificate to %s: %v", certificatePath, err)
	}
	writtenFiles[certificatePath] = contentHash(certificateContent)

	chain := chainToWrite(certificate, response.Certificate.CertificateChain)
	if !certificate.FileConfig.CombineCertificateChain && chainPath != "" {
		if err := os.MkdirAll(path.Dir(chainPath), 0755); err != nil {
			return fmt.Errorf("failed to create directory for certificate chain %s: %v", chainPath, err)
		}
		if err := ioutil.WriteFile(chainPath, []byte(chain), chainPerms); err != nil {
			return fmt.Errorf("failed to write certificate chain to %s: %v", chainPath, err)
		}
		writtenFiles[chainPath] = contentHash(chain)
	}

	if certificate.resumesOnRestart() {
		if err := writeCertificateStateFile(certificate, response.Certificate.CertificateID, response.Certificate.SerialNumber, writtenFiles); err != nil {
			log.Warn().Str("path", certificateStateFilePath(certificate)).Msgf("failed to save certificate state; the agent will issue a new certificate on its next start: %v", err)
		}
	}

	return nil
}

func (tm *AgentManager) ExecutePostHook(command string, timeoutSecs int64, hookType string, certificateId int, certificate *AgentCertificateConfig) {
	if command == "" {
		return
	}

	timeout := time.Duration(timeoutSecs) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	displayName := tm.getCertificateDisplayName(certificateId, certificate)
	log.Info().Str("Certificate", displayName).Msg("executing post-hook")

	tm.runHookInOrder(certificateId, func() {
		err := ExecuteCommandWithTimeout(command, int64(timeout.Seconds()))
		if err != nil {
			log.Error().Str("Certificate", displayName).Msgf("post-hook execution failed: %v", err)
		} else {
			log.Info().Str("Certificate", displayName).Msg("post-hook execution successful")
		}
	})
}

// Hooks run in the background so a slow command never stalls monitoring, but one certificate's
// hooks must finish in the order they fired: a failure hook must not land after the reload that
// follows a replacement.
func (tm *AgentManager) runHookInOrder(certificateId int, run func()) {
	tm.hookMutex.Lock()
	if tm.lastHookDone == nil {
		tm.lastHookDone = map[int]chan struct{}{}
	}
	previous := tm.lastHookDone[certificateId]
	done := make(chan struct{})
	tm.lastHookDone[certificateId] = done
	tm.hookMutex.Unlock()

	go func() {
		defer close(done)
		if previous != nil {
			<-previous
		}
		run()
	}()
}

func (tm *AgentManager) MonitorCertificates(ctx context.Context) {
	if len(tm.certificates) == 0 {
		return
	}

	log.Info().Msg("starting certificate monitoring")

	var monitoringInterval time.Duration = DEFAULT_MONITORING_INTERVAL
	for _, cert := range tm.certificates {
		monitoringInterval = min(monitoringInterval, statusCheckIntervalFor(&cert.Certificate, DEFAULT_MONITORING_INTERVAL))
	}

	if !tm.waitForToken(ctx) {
		return
	}

	for _, cert := range tm.certificates {
		if cert.Certificate.HasCertificateID() {
			if err := tm.FetchCertificate(cert.ID, &cert.Certificate); err != nil {
				displayName := tm.getCertificateDisplayName(cert.ID, &cert.Certificate)
				log.Error().Str("Certificate", displayName).Msgf("initial certificate fetch failed: %v", err)
			}
			continue
		}
		if tm.resumeCertificateFromDisk(cert.ID, &cert.Certificate) {
			continue
		}
		if err := tm.IssueCertificate(cert.ID, &cert.Certificate); err != nil {
			displayName := tm.getCertificateDisplayName(cert.ID, &cert.Certificate)
			log.Error().Str("Certificate", displayName).Msgf("initial certificate issuance failed: %v", err)
		}
	}

	ticker := time.NewTicker(monitoringInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Info().Msg("stopping certificate monitoring")
			return
		case <-ticker.C:
			tm.CheckCertificateRenewals()
		}
	}
}

func (tm *AgentManager) CheckCertificateRenewals() {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()

	now := time.Now()

	for _, cert := range tm.certificates {
		state := tm.certificateStates[cert.ID]

		if cert.Certificate.HasCertificateID() {
			referencedCert := &cert.Certificate
			displayName := tm.getCertificateDisplayName(cert.ID, referencedCert)

			if state.Status == "failed" {
				if !claimFailureRetry(state, referencedCert, now, displayName) {
					continue
				}
				log.Info().Str("Certificate", displayName).Msg("retrying certificate fetch")
				tm.mutex.Unlock()
				if err := tm.FetchCertificate(cert.ID, referencedCert); err != nil {
					log.Error().Str("Certificate", displayName).Msgf("certificate fetch retry failed: %v", err)
				}
				tm.mutex.Lock()
				continue
			}

			if !state.NextRenewalCheck.IsZero() && now.Add(CHECK_DUE_SLACK).Before(state.NextRenewalCheck) {
				continue
			}

			if referencedCert.Lifecycle.ReplaceOnRenewals {
				tm.mutex.Unlock()
				syncErr := tm.SyncFetchedCertificate(cert.ID, referencedCert)
				if syncErr != nil {
					log.Error().Str("Certificate", displayName).Msgf("failed to check for a renewed certificate: %v", syncErr)
				}
				tm.mutex.Lock()

				rescheduleCertificateCheck(referencedCert, state, syncErr)
				continue
			}

			if state.Status != "active" || state.CertificateID == "" {
				continue
			}

			tm.mutex.Unlock()
			statusErr := tm.CheckCertificateStatus(cert.ID, state.CertificateID)
			if statusErr != nil {
				log.Error().Str("Certificate", displayName).Msgf("failed to check certificate status: %v", statusErr)
			}
			tm.mutex.Lock()

			rescheduleCertificateCheck(referencedCert, state, statusErr)
			continue
		}

		displayName := tm.getCertificateDisplayName(cert.ID, &cert.Certificate)

		if state.Status == "failed" {
			if !claimFailureRetry(state, &cert.Certificate, now, displayName) {
				continue
			}
			certificateID := state.CertificateID
			reissue := certificateID == ""
			if !reissue {
				tm.mutex.Unlock()
				existing, err := tm.retrieveCertificate(certificateID)
				tm.mutex.Lock()
				switch {
				case err != nil && isNotFoundError(err):
					log.Warn().Str("Certificate", displayName).Str("certificateId", certificateID).Msg("certificate no longer exists in Infisical; issuing a new certificate")
					reissue = true
				case err != nil:
					log.Warn().Str("Certificate", displayName).Str("certificateId", certificateID).Msgf("unable to look up the certificate before retrying: %v", err)
					reissue = !state.Delivered || now.After(state.ExpiresAt)
				default:
					status := effectiveCertificateStatus(existing)
					if status == api.CertificateStatusRevoked {
						tm.handleRevokedCertificate(cert.ID, &cert.Certificate, state)
						continue
					}
					reissue = !state.Delivered || status == api.CertificateStatusExpired || existing.Certificate.RenewedByCertificateID != ""
				}
			}
			if reissue {
				log.Info().Str("Certificate", displayName).Msg("retrying certificate issuance")
				tm.mutex.Unlock()
				if err := tm.IssueCertificate(cert.ID, &cert.Certificate); err != nil {
					log.Error().Str("Certificate", displayName).Msgf("certificate issuance retry failed: %v", err)
				}
				tm.mutex.Lock()
				continue
			}
			log.Info().Str("Certificate", displayName).Msg("retrying certificate renewal")
			if err := tm.RenewCertificate(cert.ID, &cert.Certificate); err != nil {
				log.Error().Str("Certificate", displayName).Msgf("certificate renewal retry failed: %v", err)
				markCertificateFailed(state, err.Error())
			}
			continue
		}

		if state.Status != "active" || now.Add(CHECK_DUE_SLACK).Before(state.NextRenewalCheck) {
			continue
		}

		log.Info().Str("Certificate", displayName).Msg("checking certificate for renewal")

		var statusErr error
		if state.CertificateID != "" {
			tm.mutex.Unlock()
			statusErr = tm.CheckCertificateStatus(cert.ID, state.CertificateID)
			if statusErr != nil {
				log.Error().Str("Certificate", displayName).Msgf("failed to check status: %v", statusErr)
			}
			tm.mutex.Lock()
		}
		if _, renewalConfigured := renewalTime(&cert.Certificate, state.ExpiresAt); renewalConfigured && state.Status == "expired" {
			log.Warn().Str("Certificate", displayName).Msg("certificate expired before it was renewed; issuing a new certificate")
			tm.mutex.Unlock()
			if err := tm.IssueCertificate(cert.ID, &cert.Certificate); err != nil {
				log.Error().Str("Certificate", displayName).Msgf("failed to issue a replacement certificate: %v", err)
			}
			tm.mutex.Lock()
			continue
		}
		if !tm.ShouldRenewCertificate(cert.ID) {
			rescheduleCertificateCheck(&cert.Certificate, state, statusErr)
			continue
		}

		log.Info().Str("Certificate", displayName).Msg("renewing certificate")
		if err := tm.RenewCertificate(cert.ID, &cert.Certificate); err != nil {
			log.Error().Str("Certificate", displayName).Msgf("failed to renew certificate: %v", err)
			markCertificateFailed(state, err.Error())
		}
	}
}

func (tm *AgentManager) CheckCertificateStatus(certificateId int, infisicalCertId string) error {
	httpClient, err := tm.createAuthenticatedClient()
	if err != nil {
		return err
	}

	response, err := api.CallRetrieveCertificate(context.Background(), httpClient, infisicalCertId)
	if err != nil {
		return fmt.Errorf("failed to retrieve certificate status: %v", err)
	}

	tm.mutex.Lock()
	defer tm.mutex.Unlock()

	state := tm.certificateStates[certificateId]
	previousStatus := state.Status

	state.Status = string(effectiveCertificateStatus(response))
	state.ExpiresAt = response.Certificate.NotAfter

	if previousStatus != state.Status {
		var certificate *AgentCertificateConfig
		for _, cert := range tm.certificates {
			if cert.ID == certificateId {
				certificate = &cert.Certificate
				break
			}
		}
		displayName := tm.getCertificateDisplayName(certificateId, certificate)
		log.Info().Str("Certificate", displayName).Msg("certificate status changed")

		if state.Status == "revoked" {
			tm.handleRevokedCertificate(certificateId, certificate, state)
		} else if state.Status == "expired" {
			log.Error().Str("Certificate", displayName).Msg("certificate has expired - stopping renewal attempts")
			state.LastError = "certificate has expired"

			for _, cert := range tm.certificates {
				if cert.ID == certificateId {
					if cert.Certificate.PostHooks.OnFailure.Command != "" {
						displayName := tm.getCertificateDisplayName(certificateId, &cert.Certificate)
						log.Info().Str("Certificate", displayName).Msg("executing expiration post-hook")
						tm.ExecutePostHook(cert.Certificate.PostHooks.OnFailure.Command, cert.Certificate.PostHooks.OnFailure.Timeout, "expiration", certificateId, &cert.Certificate)
					}
					break
				}
			}
		}
	}

	return nil
}

func (tm *AgentManager) ShouldRenewCertificate(certificateId int) bool {
	state := tm.certificateStates[certificateId]

	var cert *AgentCertificateConfig
	for _, c := range tm.certificates {
		if c.ID == certificateId {
			cert = &c.Certificate
			break
		}
	}

	if state.Status != "active" {
		return false
	}

	if state.CertificateID == "" {
		return false
	}

	if cert == nil {
		return false
	}

	renewAt, ok := renewalTime(cert, state.ExpiresAt)
	if !ok || time.Now().Before(renewAt) {
		return false
	}
	if !renewAt.After(state.IssuedAt) {
		tm.warnRenewalWindowExceedsLifetime(certificateId, cert, state)
		return false
	}
	return true
}

func (tm *AgentManager) RenewCertificate(certificateId int, certificate *AgentCertificateConfig) error {
	return tm.renewCertificate(certificateId, certificate, true)
}

// runFailureHook is false only for the renewal tried at start, where a refusal is followed at once
// by a fresh issuance that runs the hook itself if it fails.
func (tm *AgentManager) renewCertificate(certificateId int, certificate *AgentCertificateConfig, runFailureHook bool) error {
	state := tm.certificateStates[certificateId]
	displayName := tm.getCertificateDisplayName(certificateId, certificate)

	if state.CertificateID == "" {
		return fmt.Errorf("no certificate ID found for certificate %s", displayName)
	}

	fail := func(err error) error {
		if runFailureHook {
			tm.runFailureHook(certificateId, certificate)
		}
		return err
	}

	httpClient, err := tm.createAuthenticatedClient()
	if err != nil {
		return fail(err)
	}

	request := api.RenewCertificateRequest{
		RemoveRootsFromChain: omitRootFromChain(certificate),
	}
	csr, localKey, err := tm.prepareSigningRequest(certificateId, certificate)
	if err != nil {
		return fail(err)
	}
	if csr != "" {
		log.Info().Str("Certificate", displayName).Msg("renewing the certificate from a signing request")
		request.RenewalKeySource, request.CSR = renewalKeySourceCSR, csr
	}

	state.RequestedAt = time.Now()
	response, err := api.CallRenewCertificate(httpClient, state.CertificateID, request)
	if err != nil {
		return fail(fmt.Errorf("failed to renew certificate: %v", err))
	}
	// Writing an empty reply would replace the working certificate, and the key for a local entry.
	if response.CertificateRequestID == "" && response.Certificate == "" {
		return fail(errors.New("failed to renew certificate: Infisical's reply had neither a certificate nor a request to wait for"))
	}
	if localKey != "" {
		response.PrivateKey = localKey
	}

	// The renew response omits the new private key, so the issued certificate is read from the request.
	if response.CertificateRequestID != "" {
		log.Info().Str("Certificate", displayName).Msg("certificate submitted for renewal to external CA")

		state.CertificateRequestID = response.CertificateRequestID
		state.Status = "renewing"
		state.LastError = ""

		go tm.PollCertificateRequestForRenewal(certificateId, certificate, response.CertificateRequestID, localKey)

		return nil
	}

	return tm.handleImmediateRenewalResponse(certificateId, certificate, response)
}

func (tm *AgentManager) handleImmediateRenewalResponse(certificateId int, certificate *AgentCertificateConfig, response *api.RenewCertificateResponse) error {
	state := tm.certificateStates[certificateId]

	state.CertificateID = response.CertificateID
	state.SerialNumber = response.SerialNumber
	state.Status = "active"
	state.LastError = ""
	tm.recordIssuedCertificate(certificateId, certificate, state, response.Certificate)

	certData := response.CertificateData()
	err := tm.WriteCertificateFiles(certificate, &api.CertificateResponse{Certificate: &certData})
	if err != nil {
		displayName := tm.getCertificateDisplayName(certificateId, certificate)
		log.Error().Str("Certificate", displayName).Msgf("failed to write renewed certificate files: %v", err)
		state.Status = "failed"
		state.LastError = fmt.Sprintf("failed to write files: %v", err)
		return err
	}
	state.RetryCount = 0
	state.Delivered = true

	displayName := tm.getCertificateDisplayName(certificateId, certificate)
	log.Info().Str("Certificate", displayName).Str("serial", response.SerialNumber).Msg("certificate renewed successfully")

	if certificate.PostHooks.OnRenewal.Command != "" {
		tm.ExecutePostHook(certificate.PostHooks.OnRenewal.Command, certificate.PostHooks.OnRenewal.Timeout, "renewal", certificateId, certificate)
	}

	return nil
}

// localKey is the key the agent made for the request, or empty when Infisical makes the key.
func (tm *AgentManager) PollCertificateRequestForRenewal(certificateId int, certificate *AgentCertificateConfig, requestID string, localKey string) {
	pollingInterval := EXTERNAL_CA_INITIAL_POLLING_INTERVAL
	displayName := tm.getCertificateDisplayName(certificateId, certificate)

	for {
		response, err := tm.checkCertificateRequestStatusByID(certificate, requestID)
		if err != nil {
			log.Error().Str("Certificate", displayName).Msgf("failed to check renewal status: %v", err)

			func() {
				tm.mutex.Lock()
				defer tm.mutex.Unlock()
				tm.certificateStates[certificateId].LastError = fmt.Sprintf("polling error: %v", err)
			}()

			log.Info().Str("Certificate", displayName).Msgf("waiting %s before next renewal polling attempt", pollingInterval)
			time.Sleep(pollingInterval)

			pollingInterval *= 2
			if pollingInterval > EXTERNAL_CA_MAX_POLLING_INTERVAL {
				pollingInterval = EXTERNAL_CA_MAX_POLLING_INTERVAL
			}
			continue
		}

		var certResponse *api.CertificateResponse
		var shouldReturn bool
		var shouldContinue bool

		func() {
			tm.mutex.Lock()
			defer tm.mutex.Unlock()

			state := tm.certificateStates[certificateId]

			switch response.Status {
			case api.CertificateRequestStatusIssued:
				certData, ok := response.IssuedCertificateData()
				if !ok {
					shouldContinue = true
					return
				}
				if localKey != "" {
					certData.PrivateKey = localKey
				}
				certResponse = &api.CertificateResponse{Certificate: &certData}

				log.Info().Str("Certificate", displayName).Msg("certificate renewed successfully")

				state.CertificateID = certData.CertificateID
				state.SerialNumber = certData.SerialNumber
				state.Status = "active"
				state.LastError = ""
				state.CertificateRequestID = requestID
				tm.recordIssuedCertificate(certificateId, certificate, state, certData.Certificate)

			case api.CertificateRequestStatusFailed, api.CertificateRequestStatusRejected:
				log.Error().Str("Certificate", displayName).Msg("certificate renewal failed")
				// Infisical's reason for a request that ended without a certificate, such as an expired approval.
				reason := "external CA renewal " + response.Status
				if message := errorMessage(response); message != "" {
					reason = message
				}
				tm.handleFailedCertificateRenewal(certificateId, certificate, reason)
				shouldReturn = true
				return

			default:
				if !isPendingRequestStatus(response.Status) {
					log.Warn().Str("Certificate", displayName).Msg("unknown renewal status")
				}
			}
		}()

		if shouldReturn {
			return
		}

		if shouldContinue {
			time.Sleep(pollingInterval)
			continue
		}

		if certResponse != nil {
			if err := tm.WriteCertificateFiles(certificate, certResponse); err != nil {
				log.Error().Str("Certificate", displayName).Msgf("failed to write renewed certificate files: %v", err)

				func() {
					tm.mutex.Lock()
					defer tm.mutex.Unlock()
					markCertificateFailed(tm.certificateStates[certificateId], fmt.Sprintf("failed to write files: %v", err))
				}()
				return
			}

			func() {
				tm.mutex.Lock()
				defer tm.mutex.Unlock()
				tm.certificateStates[certificateId].RetryCount = 0
				tm.certificateStates[certificateId].Delivered = true
			}()

			log.Info().Str("Certificate", displayName).Str("serial", certResponse.Certificate.SerialNumber).Msg("successfully renewed certificate")

			if certificate.PostHooks.OnRenewal.Command != "" {
				tm.ExecutePostHook(certificate.PostHooks.OnRenewal.Command, certificate.PostHooks.OnRenewal.Timeout, "renewal", certificateId, certificate)
			}
			return
		}

		log.Info().Str("Certificate", displayName).Msgf("waiting %s before next renewal polling attempt", pollingInterval)
		time.Sleep(pollingInterval)

		pollingInterval *= 2
		if pollingInterval > EXTERNAL_CA_MAX_POLLING_INTERVAL {
			pollingInterval = EXTERNAL_CA_MAX_POLLING_INTERVAL
		}
	}
}

func (tm *AgentManager) handleFailedCertificateRenewal(certificateId int, certificate *AgentCertificateConfig, reason string) {
	state := tm.certificateStates[certificateId]
	markCertificateFailed(state, fmt.Sprintf("renewal failed: %s", reason))
	state.CertificateRequestID = ""

	displayName := tm.getCertificateDisplayName(certificateId, certificate)
	log.Error().Str("Certificate", displayName).Msgf("renewal failed: %s", reason)

	tm.runFailureHook(certificateId, certificate)

	if state.RetryCount < effectiveMaxFailureRetries(certificate) {
		log.Info().Str("Certificate", displayName).Msg("scheduling retry for certificate renewal")
	} else {
		log.Error().Str("Certificate", displayName).Msg("max retries exceeded for certificate renewal")
	}
}

// The certificate request response carries no chain, so it is read from the issued certificate instead.
func fillCertificateRequestChain(httpClient *resty.Client, certConfig *AgentCertificateConfig, response *api.GetCertificateRequestResponse) error {
	chainNeeded := certConfig.FileConfig.CombineCertificateChain || certConfig.FileConfig.Chain.Path != ""
	if !chainNeeded || response.Status != "issued" || response.CertificateID == nil || (response.CertificateChain != nil && *response.CertificateChain != "") {
		return nil
	}
	body, err := api.CallGetCertificateBody(httpClient, *response.CertificateID)
	if err != nil {
		return fmt.Errorf("failed to fetch certificate chain: %v", err)
	}
	response.CertificateChain = &body.CertificateChain
	return nil
}

func (tm *AgentManager) checkCertificateRequestStatusByID(certConfig *AgentCertificateConfig, requestID string) (*api.GetCertificateRequestResponse, error) {
	httpClient, err := tm.createAuthenticatedClient()
	if err != nil {
		return nil, err
	}

	response, err := api.CallGetCertificateRequest(context.Background(), httpClient, requestID)
	if err != nil {
		return nil, fmt.Errorf("failed to get certificate request status: %v", err)
	}
	if err := fillCertificateRequestChain(httpClient, certConfig, response); err != nil {
		return nil, err
	}
	return response, nil
}

// runCmd represents the run command
var agentCmd = &cobra.Command{
	Example: `
	infisical agent
	`,
	Use:                   "agent",
	Short:                 "Used to launch a client daemon that streamlines authentication and secret retrieval processes in various environments",
	DisableFlagsInUseLine: true,
	Run: func(cmd *cobra.Command, args []string) {
		configPath, err := cmd.Flags().GetString("config")
		if err != nil {
			util.HandleError(err, "Unable to parse flag config")
		}

		if isService, exitCode := runAgentAsWindowsService(configPath); isService {
			os.Exit(exitCode)
		}

		// exit right away, as the agent always has, instead of waiting for a pending update check
		os.Exit(runAgent(configPath, nil, nil))
	},
}

// runAgent runs the agent until it gets a shutdown signal or stop is closed, and returns the exit code.
// Config errors are logged and return 0, as the agent always has. ready, when set, is called once the
// config is loaded and the agent's workers have started.
func runAgent(configPath string, stop <-chan struct{}, ready func()) int {
	log.Info().Msg("starting Infisical agent...")

	var agentConfigInBytes []byte

	agentConfigInBase64 := os.Getenv("INFISICAL_AGENT_CONFIG_BASE64")

	if agentConfigInBase64 == "" {
		data, err := ioutil.ReadFile(configPath)
		if err != nil {
			if !FileExists(configPath) {
				log.Error().Msgf("Unable to locate %s. The provided agent config file path is either missing or incorrect", configPath)
				return 0
			}
		} // pgrep -f "dev-agent"
		agentConfigInBytes = data
	}

	if agentConfigInBase64 != "" {
		decodedAgentConfig, err := base64.StdEncoding.DecodeString(agentConfigInBase64)
		if err != nil {
			log.Error().Msgf("Unable to decode base64 config file because %v", err)
			return 0
		}

		agentConfigInBytes = decodedAgentConfig
	}

	if !FileExists(configPath) && agentConfigInBase64 == "" {
		log.Error().Msgf("No agent config file provided at %v. Please provide a agent config file", configPath)
		return 0
	}

	agentConfig, err := ParseAgentConfig(agentConfigInBytes)
	if err != nil {
		log.Error().Msgf("Unable to parse %s because %v. Please ensure that it follows the Infisical Agent config structure", configPath, err)
		return 0
	}

	err = validateCertificateSourceConfig(agentConfig.Version, &agentConfig.Certificates)
	if err != nil {
		log.Error().Msgf("Certificate configuration validation failed: %v", err)
		return 0
	}

	err = processCertificateCSRPaths(&agentConfig.Certificates)
	if err != nil {
		log.Error().Msgf("Failed to load CSR files: %v", err)
		return 0
	}

	err = validateCertificateLifecycleConfig(&agentConfig.Certificates)
	if err != nil {
		log.Error().Msgf("Certificate lifecycle configuration validation failed: %v", err)
		return 0
	}

	authMethodValid, authStrategy := util.IsAuthMethodValid(agentConfig.Auth.Type, false)

	if !authMethodValid {
		util.PrintErrorMessageAndExit(fmt.Sprintf("The auth method '%s' is not supported.", agentConfig.Auth.Type))
	}

	ctx, cancel := context.WithCancel(context.Background())

	tokenRefreshNotifier := make(chan bool)
	monitoringChan := make(chan bool, len(agentConfig.Templates))
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)

	filePaths := agentConfig.Sinks

	configBytes, err := yaml.Marshal(agentConfig.Auth.Config)
	if err != nil {
		log.Error().Msgf("unable to marshal auth config because %v", err)
		cancel()
		return 0
	}

	var certificates []AgentCertificateConfig
	if agentConfig.Version != "" {
		certificates = agentConfig.Certificates
	}

	tm := NewAgentManager(NewAgentMangerOptions{
		FileDeposits:                   filePaths,
		Templates:                      agentConfig.Templates,
		Certificates:                   certificates,
		AuthConfigBytes:                configBytes,
		NewAccessTokenNotificationChan: tokenRefreshNotifier,
		ExitAfterAuth:                  agentConfig.Infisical.ExitAfterAuth,
		AuthStrategy:                   authStrategy,
		RevokeCredentialsOnShutdown:    agentConfig.Infisical.RevokeCredentialsOnShutdown,
		RetryConfig:                    agentConfig.Infisical.RetryConfig,
	})

	tm.cacheManager, err = NewCacheManager(ctx, &agentConfig.Cache)
	if err != nil {
		log.Error().Msgf("unable to setup cache manager: %v", err)
		cancel()
		return 0
	}
	tm.dynamicSecretLeases = NewDynamicSecretLeaseManager(tm.cacheManager, tm.SdkRetryConfig())

	// start a http server that returns a json object of the whole cache
	if util.IsDevelopmentMode() && tm.cacheManager != nil && tm.cacheManager.IsEnabled {

		go func() {
			http.HandleFunc("/cache", func(w http.ResponseWriter, r *http.Request) {

				all, err := tm.cacheManager.cacheStorage.GetAll()
				if err != nil {
					log.Error().Msgf("unable to get all cache: %v", err)
					json.NewEncoder(w).Encode(map[string]interface{}{"error": err.Error()})
					return
				}

				json.NewEncoder(w).Encode(all)

			})
			log.Info().Msg("starting cache http server on port 9000")
			http.ListenAndServe(":9000", nil)
		}()
	}

	go tm.ManageTokenLifecycle()

	var monitoredTemplatesFinished atomic.Int32

	// when all templates have finished rendering once, we delete the unused leases from the cache.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-monitoringChan:
				monitoredTemplatesFinished.Add(1)
				if monitoredTemplatesFinished.Load() == int32(len(tm.templates)) {
					if err := tm.dynamicSecretLeases.DeleteUnusedLeasesFromCache(); err != nil {
						log.Error().Msgf("[template monitor] failed to delete unused leases from cache: %v", err)
					}

					if tm.exitAfterAuth {
						log.Info().Msg("agent is exiting after all templates have finished rendering once...")
						os.Exit(0)
					}
				}
			}
		}
	}()

	for _, template := range tm.templates {
		log.Info().Msgf("template engine started for template %v...", template.ID)
		go tm.MonitorSecretChanges(ctx, template.Template, template.ID, sigChan, monitoringChan)
	}

	if len(tm.certificates) > 0 {
		go func() {
			if !tm.waitForToken(ctx) {
				return
			}

			httpClient, err := tm.createAuthenticatedClient()
			if err != nil {
				log.Error().Msgf("failed to create authenticated client for name resolution: %v", err)
				return
			}

			if err := resolveCertificateNameReferences(agentConfig.Version, &agentConfig.Certificates, httpClient); err != nil {
				log.Error().Msgf("failed to resolve certificate name references: %v", err)
				return
			}

			for i := range tm.certificates {
				for j := range agentConfig.Certificates {
					if tm.certificates[i].ID == j+1 {
						tm.certificates[i].Certificate = agentConfig.Certificates[j]
						break
					}
				}
			}

			log.Info().Msg("certificate management engine starting...")
			tm.MonitorCertificates(ctx)
		}()
	}

	// a service manager stops the agent through stop instead of sending it a signal
	if stop != nil {
		go func() {
			<-stop
			sigChan <- syscall.SIGTERM
		}()
	}

	// tell systemd (Type=notify) or the Windows service handler that the agent is up
	systemd.SdNotify(false, systemd.SdNotifyReady)
	if ready != nil {
		ready()
	}

	for {
		select {
		case <-tokenRefreshNotifier:
			go tm.WriteTokenToFiles()
		case <-sigChan:
			tm.isShuttingDown.Store(true)
			tm.cancelContext()
			log.Info().Msg("agent is gracefully shutting down...")
			cancel()

			exitCode := 0

			if !tm.exitAfterAuth && tm.revokeCredentialsOnShutdown {
				// 5 minute timeout to prevent any hanging edge cases
				revocationTimeout := 5 * time.Minute

				// systemd stops a service after 90s by default: ask it (Type=notify) to wait for the revocation instead
				systemd.SdNotify(false, fmt.Sprintf("EXTEND_TIMEOUT_USEC=%d", (revocationTimeout+30*time.Second).Microseconds()))

				done := make(chan error, 1)

				go func() {
					done <- tm.RevokeCredentials()
				}()

				select {
				case err := <-done:
					if err != nil {
						log.Error().Msgf("unable to revoke credentials [err=%v]", err)
						exitCode = 1
					}
				case <-time.After(revocationTimeout):
					log.Warn().Msg("credential revocation timed out after 5 minutes, forcing exit")
					exitCode = 1
				}
			}

			return exitCode
		}
	}
}

func validateCertificateOnlyMode(config *Config) error {
	if config.Version != AgentConfigVersionV1 && config.Version != AgentConfigVersionV2 {
		return fmt.Errorf("certificate management requires 'version: v1' or 'version: v2'")
	}

	if len(config.Certificates) == 0 {
		return fmt.Errorf("certificate management requires at least one certificate to be configured")
	}

	if len(config.Templates) > 0 {
		return fmt.Errorf("certificate-only mode does not support templates. Use regular 'infisical agent' for secrets management")
	}

	return nil
}

var certManagerCmd = &cobra.Command{
	Use:   "cert-manager",
	Short: "Certificate management commands",
	Long:  "Commands for managing certificates through the Infisical agent",
}

var certManagerAgentCmd = &cobra.Command{
	Example: `
	infisical cert-manager agent --config certificate-agent-config.yaml
	`,
	Use:                   "agent",
	Short:                 "Launch certificate management agent",
	Long:                  "Used to launch a client daemon specifically for certificate management and lifecycle automation",
	DisableFlagsInUseLine: true,
	Run: func(cmd *cobra.Command, args []string) {

		log.Info().Msg("starting Infisical certificate management agent...")

		configPath, err := cmd.Flags().GetString("config")
		if err != nil {
			util.HandleError(err, "Unable to parse flag config")
		}

		verbose, err := cmd.Flags().GetBool("verbose")
		if err != nil {
			util.HandleError(err, "Unable to parse flag verbose")
		}

		if verbose {
			zerolog.SetGlobalLevel(zerolog.DebugLevel)
		}

		var agentConfigInBytes []byte

		agentConfigInBase64 := os.Getenv("INFISICAL_AGENT_CONFIG_BASE64")

		if agentConfigInBase64 == "" {
			data, err := ioutil.ReadFile(configPath)
			if err != nil {
				if !FileExists(configPath) {
					log.Error().Msgf("Unable to locate %s. The provided agent config file path is either missing or incorrect", configPath)
					return
				}
			}
			agentConfigInBytes = data
		}

		if agentConfigInBase64 != "" {
			decodedAgentConfig, err := base64.StdEncoding.DecodeString(agentConfigInBase64)
			if err != nil {
				log.Error().Msgf("Unable to decode base64 config file because %v", err)
				return
			}

			agentConfigInBytes = decodedAgentConfig
		}

		if !FileExists(configPath) && agentConfigInBase64 == "" {
			log.Error().Msgf("No agent config file provided at %v. Please provide a agent config file", configPath)
			return
		}

		agentConfig, err := ParseAgentConfigForCertManager(agentConfigInBytes)
		if err != nil {
			log.Error().Msgf("Unable to parse %s because %v. Please ensure that it follows the Infisical Agent config structure", configPath, err)
			return
		}

		if err := validateCertificateOnlyMode(agentConfig); err != nil {
			log.Error().Msgf("Certificate-only mode validation failed: %v", err)
			return
		}

		err = validateCertificateSourceConfig(agentConfig.Version, &agentConfig.Certificates)
		if err != nil {
			log.Error().Msgf("Certificate configuration validation failed: %v", err)
			return
		}

		err = processCertificateCSRPaths(&agentConfig.Certificates)
		if err != nil {
			log.Error().Msgf("Failed to load CSR files: %v", err)
			return
		}

		err = validateCertificateLifecycleConfig(&agentConfig.Certificates)
		if err != nil {
			log.Error().Msgf("Certificate lifecycle configuration validation failed: %v", err)
			return
		}

		authMethodValid, authStrategy := util.IsAuthMethodValid(agentConfig.Auth.Type, false)

		if !authMethodValid {
			util.PrintErrorMessageAndExit(fmt.Sprintf("The auth method '%s' is not supported.", agentConfig.Auth.Type))
		}

		ctx, cancel := context.WithCancel(cmd.Context())

		tokenRefreshNotifier := make(chan bool)
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT)

		filePaths := agentConfig.Sinks

		configBytes, err := yaml.Marshal(agentConfig.Auth.Config)
		if err != nil {
			log.Error().Msgf("unable to marshal auth config because %v", err)
			cancel()
			return
		}

		tm := NewAgentManager(NewAgentMangerOptions{
			FileDeposits:                   filePaths,
			Templates:                      []Template{}, // No templates in cert-only mode
			Certificates:                   agentConfig.Certificates,
			AuthConfigBytes:                configBytes,
			NewAccessTokenNotificationChan: tokenRefreshNotifier,
			ExitAfterAuth:                  agentConfig.Infisical.ExitAfterAuth,
			AuthStrategy:                   authStrategy,
			RevokeCredentialsOnShutdown:    agentConfig.Infisical.RevokeCredentialsOnShutdown,
			RetryConfig:                    agentConfig.Infisical.RetryConfig,
		})

		tm.cacheManager, err = NewCacheManager(ctx, &agentConfig.Cache)
		if err != nil {
			log.Error().Msgf("unable to setup cache manager: %v", err)
			cancel()
			return
		}
		tm.dynamicSecretLeases = NewDynamicSecretLeaseManager(tm.cacheManager, tm.SdkRetryConfig())

		go tm.ManageTokenLifecycle()

		if len(tm.certificates) > 0 {
			go func() {
				if !tm.waitForToken(ctx) {
					return
				}

				httpClient, err := tm.createAuthenticatedClient()
				if err != nil {
					log.Error().Msgf("failed to create authenticated client for name resolution: %v", err)
					return
				}

				if err := resolveCertificateNameReferences(agentConfig.Version, &agentConfig.Certificates, httpClient); err != nil {
					log.Error().Msgf("failed to resolve certificate name references: %v", err)
					return
				}

				for i := range tm.certificates {
					for j := range agentConfig.Certificates {
						if tm.certificates[i].ID == j+1 {
							tm.certificates[i].Certificate = agentConfig.Certificates[j]
							break
						}
					}
				}

				log.Info().Msg("certificate management engine starting...")
				tm.MonitorCertificates(ctx)
			}()
		}

		for {
			select {
			case <-tokenRefreshNotifier:
				go tm.WriteTokenToFiles()
			case <-ctx.Done():
				tm.isShuttingDown.Store(true)
				tm.cancelContext()
				log.Info().Msg("certificate management agent context cancelled, shutting down...")
				cancel()
				return
			case <-sigChan:
				tm.isShuttingDown.Store(true)
				tm.cancelContext()
				log.Info().Msg("certificate management agent is gracefully shutting down...")
				cancel()

				exitCode := 0

				if !tm.exitAfterAuth && tm.revokeCredentialsOnShutdown {

					done := make(chan error, 1)

					go func() {
						done <- tm.RevokeCredentials()
					}()

					select {
					case err := <-done:
						if err != nil {
							log.Error().Msgf("unable to revoke credentials [err=%v]", err)
							exitCode = 1
						}
					case <-time.After(5 * time.Minute):
						log.Warn().Msg("credential revocation timed out after 5 minutes, forcing exit")
						exitCode = 1
					}

				}

				os.Exit(exitCode)
			}
		}

	},
}

const defaultAgentServiceName = "infisical-agent"

var agentServiceNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// the service name becomes a file name (<name>.log on Windows), and Windows reserves these device names, with or without an extension
var reservedServiceNamePattern = regexp.MustCompile(`(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)`)

func agentServiceNameFromArgs(args []string) string {
	if len(args) > 0 {
		return args[0]
	}
	return defaultAgentServiceName
}

func validateAgentServiceName(name string) error {
	if !agentServiceNamePattern.MatchString(name) {
		return fmt.Errorf("invalid service name %q: use up to 128 letters, digits, '.', '_' or '-', starting with a letter or digit", name)
	}
	if reservedServiceNamePattern.MatchString(name) {
		return fmt.Errorf("invalid service name %q: Windows reserves it as a device name", name)
	}
	return nil
}

// readAgentServiceConfig reads the config a service is installed with and reports its errors at install time rather
// than on the service's first start. Install copies exactly these bytes, so the service runs the config it checked.
func readAgentServiceConfig(configPath string) ([]byte, *Config, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to read the agent config: %w", err)
	}

	agentConfig, err := ParseAgentConfig(data)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to parse the agent config at %s: %w", configPath, err)
	}

	if valid, _ := util.IsAuthMethodValid(agentConfig.Auth.Type, false); !valid {
		return nil, nil, fmt.Errorf("the auth method '%s' in %s is not supported", agentConfig.Auth.Type, configPath)
	}

	if agentConfig.Infisical.ExitAfterAuth {
		return nil, nil, fmt.Errorf("%s sets 'exit-after-auth: true', so the agent would exit after its first render and the service would keep being restarted. Remove it to run the agent as a service", configPath)
	}

	return data, agentConfig, nil
}

// agentServiceSudo prefixes the examples of the service commands, which need root on Linux.
func agentServiceSudo() string {
	if runtime.GOOS == "windows" {
		return ""
	}
	return "sudo "
}

// newAgentServiceActionCmd builds the uninstall, start and stop commands of 'agent service'.
func newAgentServiceActionCmd(action string, short string, run func(name string) error) *cobra.Command {
	return &cobra.Command{
		Use:                   action + " [name]",
		Short:                 short,
		Example:               fmt.Sprintf("  %[1]sinfisical agent service %[2]s\n  %[1]sinfisical agent service %[2]s my-agent", agentServiceSudo(), action),
		DisableFlagsInUseLine: true,
		Args:                  cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			if err := checkAgentServiceSupport(); err != nil {
				util.HandleError(err)
			}

			name := agentServiceNameFromArgs(args)
			if err := validateAgentServiceName(name); err != nil {
				util.HandleError(err)
			}

			if err := run(name); err != nil {
				util.HandleError(err, fmt.Sprintf("Unable to %s the agent service", action))
			}
		},
	}
}

var agentStartCmd = &cobra.Command{
	Use:                   "start",
	Short:                 "Run the agent with the config from --config or the INFISICAL_AGENT_CONFIG_PATH environment variable",
	Long:                  "Run the agent, as 'infisical agent' does. This is what the agent's systemd service runs: the config comes from --config or INFISICAL_AGENT_CONFIG_PATH, and relative paths in it resolve from INFISICAL_AGENT_WORKING_DIR, or else the config's directory.",
	Example:               "  INFISICAL_AGENT_CONFIG_PATH=/etc/infisical/agents/my-agent.yaml infisical agent start",
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		configPath, err := util.GetCmdFlagOrEnvWithDefaultValue(cmd, "config", []string{agent.ConfigPathEnvName}, "agent-config.yaml")
		if err != nil {
			util.HandleError(err, "Unable to parse flag config")
		}

		configPath, err = filepath.Abs(configPath)
		if err != nil {
			util.HandleError(err, "Unable to resolve the config path")
		}

		// a service manager does not start the agent from the config's directory, and a service runs a copy of its
		// config, so install stores the directory relative paths resolve from: the original config's
		workingDir := os.Getenv(agent.WorkingDirEnvName)
		if workingDir == "" {
			workingDir = filepath.Dir(configPath)
		}
		if err := os.Chdir(workingDir); err != nil {
			util.HandleError(err, "Unable to change to the config directory")
		}

		// a service runs the config it was installed with, which INFISICAL_AGENT_CONFIG_BASE64 would replace
		os.Unsetenv("INFISICAL_AGENT_CONFIG_BASE64")

		os.Exit(runAgent(configPath, nil, nil))
	},
}

var agentServiceCmd = &cobra.Command{
	Use:   "service",
	Short: "Manage the agent as a service that starts on boot (systemd on Linux, a Windows service on Windows)",
	Long: `Install, start, stop and uninstall the agent as a service that starts on boot and restarts when it fails: a systemd service on Linux (run these commands with sudo), a Windows service on Windows (run them from an elevated prompt).

The service is named infisical-agent unless you pass a name, so several agents with different configs can run on one machine. It runs its own copy of the config that only administrators can change, and relative paths in the config resolve from the original config's directory.

On Linux the service logs to the systemd journal (journalctl -u <name>). It makes /home inaccessible and has its own /tmp and /var/tmp, so keep the config, templates and their output elsewhere, e.g. in /etc/infisical/agents.
On Windows it logs to %ProgramData%\Infisical\Agent\<name>.log, with errors also written to the Windows Event Log.`,
	Example: `  sudo infisical agent service install my-agent --config /etc/infisical/agents/my-agent.yaml
  infisical agent service install my-agent --config C:\infisical\agent-config.yaml
  infisical agent service start my-agent`,
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
}

var agentServiceInstallCmd = &cobra.Command{
	Use:   "install [name]",
	Short: "Install the agent as a service that starts on boot (requires sudo on Linux, Administrator on Windows)",
	Long: `Install the agent as a service that starts on boot and restarts when it fails. The config is checked before the service is created. The service is not started; run 'infisical agent service start' afterwards.

The service runs as root (Linux) or LocalSystem (Windows), so it runs its own copy of the config that only administrators can change: /etc/infisical/agents/<name>.service-config.yaml on Linux, and on Windows %ProgramFiles%\Infisical\Agent\<name>\service-config.yaml, next to its own copy of infisical.exe. Edit that copy and restart the service, or edit the original and install again (on Windows, also how to upgrade the service). Relative paths in the config still resolve from the original's directory.`,
	Example: `  sudo infisical agent service install my-agent --config /etc/infisical/agents/my-agent.yaml
  infisical agent service install my-agent --config C:\infisical\agent-config.yaml`,
	DisableFlagsInUseLine: true,
	Args:                  cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		if err := checkAgentServiceSupport(); err != nil {
			util.HandleError(err)
		}

		name := agentServiceNameFromArgs(args)
		if err := validateAgentServiceName(name); err != nil {
			util.HandleError(err)
		}

		configPath, err := cmd.Flags().GetString("config")
		if err != nil {
			util.HandleError(err, "Unable to parse flag config")
		}

		if err := installAgentService(name, configPath); err != nil {
			util.HandleError(err, "Unable to install the agent service")
		}
	},
}

func init() {
	agentCmd.SetHelpFunc(func(command *cobra.Command, strings []string) {
		command.Flags().MarkHidden("domain")
		// RootCmd, not command.Parent(): subcommands such as 'agent service install' inherit this
		// help func, and their parent resolves back to it
		RootCmd.HelpFunc()(command, strings)
	})
	agentCmd.Flags().String("config", "agent-config.yaml", "The path to agent config yaml file")

	agentStartCmd.Flags().String("config", "", "The path to agent config yaml file. Defaults to INFISICAL_AGENT_CONFIG_PATH, then agent-config.yaml")

	agentServiceInstallCmd.Flags().String("config", "agent-config.yaml", "The path to the agent config yaml file the service runs with")
	agentServiceCmd.AddCommand(agentServiceInstallCmd)
	agentServiceCmd.AddCommand(newAgentServiceActionCmd("uninstall", "Stop and remove the agent's service (requires sudo on Linux, Administrator on Windows)", uninstallAgentService))
	agentServiceCmd.AddCommand(newAgentServiceActionCmd("start", "Start the agent's service (requires sudo on Linux, Administrator on Windows)", startAgentService))
	agentServiceCmd.AddCommand(newAgentServiceActionCmd("stop", "Stop the agent's service (requires sudo on Linux, Administrator on Windows)", stopAgentService))

	agentCmd.AddCommand(agentStartCmd)
	agentCmd.AddCommand(agentServiceCmd)

	certManagerAgentCmd.Flags().String("config", "certificate-agent-config.yaml", "The path to certificate agent config yaml file")
	certManagerAgentCmd.Flags().BoolP("verbose", "v", false, "Enable verbose logging for certificate management agent")
	certManagerCmd.AddCommand(certManagerAgentCmd)

	RootCmd.AddCommand(agentCmd)
	RootCmd.AddCommand(certManagerCmd)
}
