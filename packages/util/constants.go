package util

import (
	"fmt"

	"github.com/Infisical/infisical-merge/packages/api"
)

const (
	CONFIG_FILE_NAME         = "infisical-config.json"
	CONFIG_FOLDER_NAME       = ".infisical"
	INFISICAL_DEFAULT_US_URL = "https://app.infisical.com"
	INFISICAL_DEFAULT_EU_URL = "https://eu.infisical.com"

	// Legacy workspace config file name, still supported for backwards compatibility.
	LEGACY_INFISICAL_WORKSPACE_CONFIG_FILE_NAME = ".infisical.json"
	INFISICAL_WORKSPACE_CONFIG_FILE_NAME        = ".infisical.yaml"

	INFISICAL_WORKSPACE_CONFIG_YAML_VERSION    = 1
	INFISICAL_TOKEN_NAME                       = "INFISICAL_TOKEN"
	INFISICAL_PROJECT_ID_NAME                  = "INFISICAL_PROJECT_ID"
	INFISICAL_ENVIRONMENT_NAME                 = "INFISICAL_ENVIRONMENT"
	INFISICAL_SECRET_PATH_NAME                 = "INFISICAL_SECRET_PATH"
	INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN_NAME = "INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN"

	// Agent proxy (connect)
	INFISICAL_AGENT_PROXY_ADDRESS_NAME                         = "INFISICAL_AGENT_PROXY_ADDRESS"
	INFISICAL_AGENT_PROXY_ALLOW_READABLE_BROKERED_SECRETS_NAME = "INFISICAL_AGENT_PROXY_ALLOW_READABLE_BROKERED_SECRETS"
	INFISICAL_AGENT_VAULT_CA_FILE_NAME                         = "INFISICAL_AGENT_VAULT_CA_FILE"
	INFISICAL_VAULT_FILE_PASSPHRASE_ENV_NAME                   = "INFISICAL_VAULT_FILE_PASSPHRASE" // This works because we've forked the keyring package and added support for this env variable. This explains why you won't find any occurrences of it in the CLI codebase.

	INFISICAL_BOOTSTRAP_EMAIL_NAME        = "INFISICAL_ADMIN_EMAIL"
	INFISICAL_BOOTSTRAP_PASSWORD_NAME     = "INFISICAL_ADMIN_PASSWORD"
	INFISICAL_BOOTSTRAP_ORGANIZATION_NAME = "INFISICAL_ADMIN_ORGANIZATION"
	INFISICAL_BOOTSTRAP_SETUP_TOKEN_NAME  = "INSTANCE_SETUP_TOKEN"

	// agent retry config
	INFISICAL_RETRY_BASE_DELAY_NAME  = "INFISICAL_RETRY_BASE_DELAY"
	INFISICAL_RETRY_MAX_DELAY_NAME   = "INFISICAL_RETRY_MAX_DELAY"
	INFISICAL_RETRY_MAX_RETRIES_NAME = "INFISICAL_RETRY_MAX_RETRIES"

	// telemetry opt-outs; DO_NOT_TRACK is the cross-tool convention, not ours
	INFISICAL_DISABLE_TELEMETRY_NAME = "INFISICAL_DISABLE_TELEMETRY"
	DO_NOT_TRACK_NAME                = "DO_NOT_TRACK"

	VAULT_BACKEND_AUTO_MODE = "auto"
	VAULT_BACKEND_FILE_MODE = "file"

	INFISICAL_AUTH_METHOD_NAME = "INFISICAL_AUTH_METHOD"

	// Universal Auth
	INFISICAL_UNIVERSAL_AUTH_CLIENT_ID_NAME     = "INFISICAL_UNIVERSAL_AUTH_CLIENT_ID"
	INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET_NAME = "INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET"

	// Kubernetes auth
	INFISICAL_KUBERNETES_SERVICE_ACCOUNT_TOKEN_NAME = "INFISICAL_KUBERNETES_SERVICE_ACCOUNT_TOKEN_PATH"

	// GCP Auth
	INFISICAL_GCP_IAM_SERVICE_ACCOUNT_KEY_FILE_PATH_NAME = "INFISICAL_GCP_IAM_SERVICE_ACCOUNT_KEY_FILE_PATH"

	// OIDC Auth
	INFISICAL_OIDC_AUTH_JWT_NAME = "INFISICAL_OIDC_AUTH_JWT" // deprecated in favor of INFISICAL_JWT

	// JWT AUTH
	INFISICAL_JWT_NAME = "INFISICAL_JWT"
	// LDAP AUTH
	INFISICAL_LDAP_USERNAME   = "INFISICAL_LDAP_USERNAME"
	INFISICAL_LDAP_PASSWORD   = "INFISICAL_LDAP_PASSWORD"
	INFISICAL_ORGANIZATION_ID = "INFISICAL_ORGANIZATION_ID"

	INFISICAL_GATEWAY_TOKEN_NAME_LEGACY = "TOKEN" // backwards compatibility with gateway helm chart, where token was the only supported auth method

	// Selects the login profile for a single shell/invocation without changing
	// the global default (mirrors AWS_PROFILE / OP_ACCOUNT semantics).
	INFISICAL_PROFILE_ENV_NAME = "INFISICAL_PROFILE"

	// Selects the organization for a single shell/invocation without changing
	// the profile's default organization (mirrors kubectl's namespace scoping).
	INFISICAL_ORG_ENV_NAME = "INFISICAL_ORG"

	// Generic env variable used for auth methods that require a machine identity ID
	INFISICAL_MACHINE_IDENTITY_ID_NAME = "INFISICAL_MACHINE_IDENTITY_ID"
	INFISICAL_DOMAIN_ENV_NAME          = "INFISICAL_DOMAIN"
	LEGACY_INFISICAL_API_URL_ENV_NAME  = "INFISICAL_API_URL" // superseded by INFISICAL_DOMAIN; kept for backwards compatibility

	SECRET_TYPE_PERSONAL          = "personal"
	SECRET_TYPE_SHARED            = "shared"
	WORKSPACE_TYPE_SECRET_MANAGER = "secret-manager"
	KEYRING_SERVICE_NAME          = "infisical"
	PERSONAL_SECRET_TYPE_NAME     = "personal"
	SHARED_SECRET_TYPE_NAME       = "shared"

	SERVICE_TOKEN_IDENTIFIER        = "service-token"
	UNIVERSAL_AUTH_TOKEN_IDENTIFIER = "universal-auth-token"

	INFISICAL_BACKUP_SECRET                = "infisical-backup-secrets" // akhilmhdh: @depreciated remove in version v0.30
	INFISICAL_BACKUP_SECRET_ENCRYPTION_KEY = "infisical-backup-secret-encryption-key"

	KUBERNETES_SERVICE_HOST_ENV_NAME        = "KUBERNETES_SERVICE_HOST"
	KUBERNETES_SERVICE_PORT_HTTPS_ENV_NAME  = "KUBERNETES_SERVICE_PORT_HTTPS"
	KUBERNETES_SERVICE_ACCOUNT_CA_CERT_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	KUBERNETES_SERVICE_ACCOUNT_TOKEN_PATH   = "/var/run/secrets/kubernetes.io/serviceaccount/token"

	UPDATE_CHECK_CACHE_FILE_NAME = "update-check.json"
)

var (
	CLI_VERSION = "devel"
)

func init() {
	api.USER_AGENT = fmt.Sprintf("cli/%s", CLI_VERSION)
}
