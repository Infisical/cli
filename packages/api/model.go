package api

import (
	"time"

	"github.com/Infisical/infisical-merge/packages/models"
)

// Stores info for login one
type LoginOneRequest struct {
	Email           string `json:"email"`
	ClientPublicKey string `json:"clientPublicKey"`
}

type LoginOneResponse struct {
	ServerPublicKey string `json:"serverPublicKey"`
	ServerSalt      string `json:"salt"`
}

// Stores info for login two

type LoginTwoRequest struct {
	Email       string `json:"email"`
	ClientProof string `json:"clientProof"`
}

type LoginTwoResponse struct {
	JTWToken            string `json:"token"`
	RefreshToken        string `json:"refreshToken"`
	PublicKey           string `json:"publicKey"`
	EncryptedPrivateKey string `json:"encryptedPrivateKey"`
	IV                  string `json:"iv"`
	Tag                 string `json:"tag"`
}

type PullSecretsRequest struct {
	Environment string `json:"environment"`
}

type PullSecretsResponse struct {
	Secrets []struct {
		ID                    string    `json:"_id"`
		Workspace             string    `json:"workspace"`
		Type                  string    `json:"type"`
		Environment           string    `json:"environment"`
		SecretKeyCiphertext   string    `json:"secretKeyCiphertext"`
		SecretKeyIV           string    `json:"secretKeyIV"`
		SecretKeyTag          string    `json:"secretKeyTag"`
		SecretKeyHash         string    `json:"secretKeyHash"`
		SecretValueCiphertext string    `json:"secretValueCiphertext"`
		SecretValueIV         string    `json:"secretValueIV"`
		SecretValueTag        string    `json:"secretValueTag"`
		SecretValueHash       string    `json:"secretValueHash"`
		V                     int       `json:"__v"`
		CreatedAt             time.Time `json:"createdAt"`
		UpdatedAt             time.Time `json:"updatedAt"`
		User                  string    `json:"user,omitempty"`
	} `json:"secrets"`
	Key struct {
		ID           string `json:"_id"`
		EncryptedKey string `json:"encryptedKey"`
		Nonce        string `json:"nonce"`
		Sender       struct {
			ID         string    `json:"_id"`
			Email      string    `json:"email"`
			CustomerID string    `json:"customerId"`
			CreatedAt  time.Time `json:"createdAt"`
			UpdatedAt  time.Time `json:"updatedAt"`
			V          int       `json:"__v"`
			FirstName  string    `json:"firstName"`
			LastName   string    `json:"lastName"`
			PublicKey  string    `json:"publicKey"`
		} `json:"sender"`
		Receiver  string    `json:"receiver"`
		Workspace string    `json:"workspace"`
		V         int       `json:"__v"`
		CreatedAt time.Time `json:"createdAt"`
		UpdatedAt time.Time `json:"updatedAt"`
	} `json:"key"`
}

type PullSecretsByInfisicalTokenResponse struct {
	Secrets []struct {
		ID          string `json:"_id"`
		Workspace   string `json:"workspace"`
		Type        string `json:"type"`
		Environment string `json:"environment"`
		SecretKey   struct {
			Workspace  string `json:"workspace"`
			Ciphertext string `json:"ciphertext"`
			Iv         string `json:"iv"`
			Tag        string `json:"tag"`
			Hash       string `json:"hash"`
		} `json:"secretKey"`
		SecretValue struct {
			Workspace  string `json:"workspace"`
			Ciphertext string `json:"ciphertext"`
			Iv         string `json:"iv"`
			Tag        string `json:"tag"`
			Hash       string `json:"hash"`
		} `json:"secretValue"`
	} `json:"secrets"`
	Key struct {
		EncryptedKey string `json:"encryptedKey"`
		Nonce        string `json:"nonce"`
		Sender       struct {
			PublicKey string `json:"publicKey"`
		} `json:"sender"`
		Receiver struct {
			RefreshVersion int       `json:"refreshVersion"`
			ID             string    `json:"_id"`
			Email          string    `json:"email"`
			CustomerID     string    `json:"customerId"`
			CreatedAt      time.Time `json:"createdAt"`
			UpdatedAt      time.Time `json:"updatedAt"`
			V              int       `json:"__v"`
			FirstName      string    `json:"firstName"`
			LastName       string    `json:"lastName"`
			PublicKey      string    `json:"publicKey"`
		} `json:"receiver"`
		Workspace string `json:"workspace"`
	} `json:"key"`
}

type GetWorkSpacesResponse struct {
	Workspaces []struct {
		ID             string `json:"_id"`
		Name           string `json:"name"`
		Plan           string `json:"plan,omitempty"`
		V              int    `json:"__v"`
		OrganizationId string `json:"orgId"`
		Type           string `json:"type"`
	} `json:"workspaces"`
}

type GetProjectByIdResponse struct {
	Project Project `json:"workspace"`
}

type PkiApplication struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
}

type ListPkiApplicationsResponse struct {
	Applications []PkiApplication `json:"applications"`
	Total        int              `json:"total"`
}

type GetPkiApplicationResponse struct {
	Application PkiApplication `json:"application"`
}

type CertificateProfile struct {
	ID          string `json:"id"`
	Slug        string `json:"slug"`
	ProjectID   string `json:"projectId,omitempty"`
	Description string `json:"description,omitempty"`
}

type GetCertificateProfileResponse struct {
	CertificateProfile CertificateProfile `json:"certificateProfile"`
}

type PkiApplicationProfile struct {
	ApplicationID      string  `json:"applicationId"`
	ProfileID          string  `json:"profileId"`
	ProfileSlug        string  `json:"profileSlug"`
	ProfileDescription *string `json:"profileDescription"`
	APIConfigID        *string `json:"apiConfigId"`
}

type ListPkiApplicationProfilesResponse struct {
	Profiles []PkiApplicationProfile `json:"profiles"`
}

type Organization struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type GetOrganizationsResponse struct {
	Organizations []Organization `json:"organizations"`
}

type SubOrganization struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

type OrganizationWithSubOrgs struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Slug             string            `json:"slug"`
	SubOrganizations []SubOrganization `json:"subOrganizations"`
}

type GetOrganizationsWithSubOrgsResponse struct {
	Organizations []OrganizationWithSubOrgs `json:"organizations"`
}

type SelectOrganizationResponse struct {
	Token      string `json:"token"`
	MfaEnabled bool   `json:"isMfaEnabled"`
	MfaMethod  string `json:"mfaMethod"`
}

type SelectOrganizationRequest struct {
	OrganizationId string `json:"organizationId"`
}

type Secret struct {
	SecretKeyCiphertext     string `json:"secretKeyCiphertext,omitempty"`
	SecretKeyIV             string `json:"secretKeyIV,omitempty"`
	SecretKeyTag            string `json:"secretKeyTag,omitempty"`
	SecretKeyHash           string `json:"secretKeyHash,omitempty"`
	SecretValueCiphertext   string `json:"secretValueCiphertext,omitempty"`
	SecretValueIV           string `json:"secretValueIV,omitempty"`
	SecretValueTag          string `json:"secretValueTag,omitempty"`
	SecretValueHash         string `json:"secretValueHash,omitempty"`
	SecretCommentCiphertext string `json:"secretCommentCiphertext,omitempty"`
	SecretCommentIV         string `json:"secretCommentIV,omitempty"`
	SecretCommentTag        string `json:"secretCommentTag,omitempty"`
	SecretCommentHash       string `json:"secretCommentHash,omitempty"`
	Type                    string `json:"type,omitempty"`
	ID                      string `json:"id,omitempty"`
	PlainTextKey            string `json:"plainTextKey"`
}

type Project struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

type ProjectEnvironment struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

// ProjectDetails is a project as the /v1/projects endpoints return it, with its environments.
type ProjectDetails struct {
	ID           string               `json:"id"`
	Name         string               `json:"name"`
	Slug         string               `json:"slug"`
	Description  string               `json:"description,omitempty"`
	Type         string               `json:"type"`
	OrgID        string               `json:"orgId"`
	Environments []ProjectEnvironment `json:"environments"`
}

type ListProjectsResponse struct {
	Projects []ProjectDetails `json:"projects"`
}

type GetProjectResponse struct {
	Project ProjectDetails `json:"project"`
}

type CreateProjectRequest struct {
	ProjectName        string `json:"projectName"`
	ProjectDescription string `json:"projectDescription,omitempty"`
	Slug               string `json:"slug,omitempty"`
	Type               string `json:"type"`
}

type CreateProjectResponse struct {
	Project ProjectDetails `json:"project"`
}

// ProjectSettings adds what a delete has to respect to ProjectDetails. It is a separate type so
// `projects get -o json` keeps its shape.
type ProjectSettings struct {
	ProjectDetails
	HasDeleteProtection bool `json:"hasDeleteProtection"`
}

// UpdateProjectRequest sends only the fields that are set. An empty Description clears it.
type UpdateProjectRequest struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	Slug        *string `json:"slug,omitempty"`
}

type UpdateProjectResponse struct {
	Project ProjectDetails `json:"project"`
}

type DeleteProjectResponse struct {
	Project ProjectDetails `json:"project"`
}

// Environment is a project environment as the /v1/projects/:projectId/environments endpoints return
// it. DeleteAfter is set once it is soft-deleted, and is when it will be permanently deleted.
type Environment struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	Position    int    `json:"position,omitempty"`
	ProjectID   string `json:"projectId"`
	DeleteAfter string `json:"deleteAfter,omitempty"`
}

type EnvironmentResponse struct {
	Environment Environment `json:"environment"`
}

type DeletedEnvironment struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	DeleteAfter string `json:"deleteAfter"`
}

// ProjectEnvironments is a project with its active environments, in position order, and the ones
// pending deletion. It is decoded from the same response as ProjectDetails, which leaves out
// deletedEnvironments so `projects get -o json` keeps its shape.
type ProjectEnvironments struct {
	ProjectDetails
	DeletedEnvironments []DeletedEnvironment `json:"deletedEnvironments"`
}

type GetProjectEnvironmentsResponse struct {
	Project ProjectEnvironments `json:"project"`
}

type CreateEnvironmentRequest struct {
	Name string `json:"name"`
	Slug string `json:"slug"`
}

type UpdateEnvironmentRequest struct {
	Name *string `json:"name,omitempty"`
	Slug *string `json:"slug,omitempty"`
}

type RawSecret struct {
	SecretKey     string   `json:"secretKey,omitempty"`
	SecretValue   string   `json:"secretValue,omitempty"`
	Type          string   `json:"type,omitempty"`
	SecretComment string   `json:"secretComment,omitempty"`
	ID            string   `json:"id,omitempty"`
	TagIDs        []string `json:"tagIds,omitempty"`
}

type GetEncryptedWorkspaceKeyRequest struct {
	WorkspaceId string `json:"workspaceId"`
}

type GetEncryptedWorkspaceKeyResponse struct {
	ID           string `json:"_id"`
	EncryptedKey string `json:"encryptedKey"`
	Nonce        string `json:"nonce"`
	Sender       struct {
		ID             string    `json:"_id"`
		Email          string    `json:"email"`
		RefreshVersion int       `json:"refreshVersion"`
		CreatedAt      time.Time `json:"createdAt"`
		UpdatedAt      time.Time `json:"updatedAt"`
		V              int       `json:"__v"`
		FirstName      string    `json:"firstName"`
		LastName       string    `json:"lastName"`
		PublicKey      string    `json:"publicKey"`
	} `json:"sender"`
	Receiver  string    `json:"receiver"`
	Workspace string    `json:"workspace"`
	V         int       `json:"__v"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type GetSecretsByWorkspaceIdAndEnvironmentRequest struct {
	EnvironmentName string `json:"environmentName"`
	WorkspaceId     string `json:"workspaceId"`
}

type GetServiceTokenDetailsResponse struct {
	ID           string    `json:"_id"`
	Name         string    `json:"name"`
	Workspace    string    `json:"workspace"`
	ExpiresAt    time.Time `json:"expiresAt"`
	EncryptedKey string    `json:"encryptedKey"`
	Iv           string    `json:"iv"`
	Tag          string    `json:"tag"`
	CreatedAt    time.Time `json:"createdAt"`
	UpdatedAt    time.Time `json:"updatedAt"`
	Scopes       []struct {
		Environment string `json:"environment"`
		SecretPath  string `json:"secretPath"`
	} `json:"scopes"`
}

type GetAccessibleEnvironmentsRequest struct {
	WorkspaceId string `json:"workspaceId"`
}

type GetAccessibleEnvironmentsResponse struct {
	AccessibleEnvironments []struct {
		Name          string `json:"name"`
		Slug          string `json:"slug"`
		IsWriteDenied bool   `json:"isWriteDenied"`
	} `json:"accessibleEnvironments"`
}

type GetLoginOneV2Request struct {
	Email           string `json:"email"`
	ClientPublicKey string `json:"clientPublicKey"`
}

type GetLoginOneV2Response struct {
	ServerPublicKey string `json:"serverPublicKey"`
	Salt            string `json:"salt"`
}

type GetLoginTwoV2Request struct {
	Email       string `json:"email"`
	ClientProof string `json:"clientProof"`
	Password    string `json:"password"`
}

type GetLoginTwoV2Response struct {
	MfaEnabled          bool   `json:"mfaEnabled"`
	EncryptionVersion   int    `json:"encryptionVersion"`
	Token               string `json:"token"`
	PublicKey           string `json:"publicKey"`
	EncryptedPrivateKey string `json:"encryptedPrivateKey"`
	Iv                  string `json:"iv"`
	Tag                 string `json:"tag"`
	ProtectedKey        string `json:"protectedKey"`
	ProtectedKeyIV      string `json:"protectedKeyIV"`
	ProtectedKeyTag     string `json:"protectedKeyTag"`
	RefreshToken        string `json:"RefreshToken"`
}

type VerifyMfaTokenRequest struct {
	Email     string `json:"email"`
	MFAToken  string `json:"mfaToken"`
	MFAMethod string `json:"mfaMethod"`
}

type VerifyMfaTokenResponse struct {
	EncryptionVersion   int    `json:"encryptionVersion"`
	Token               string `json:"token"`
	PublicKey           string `json:"publicKey"`
	EncryptedPrivateKey string `json:"encryptedPrivateKey"`
	Iv                  string `json:"iv"`
	Tag                 string `json:"tag"`
	ProtectedKey        string `json:"protectedKey"`
	ProtectedKeyIV      string `json:"protectedKeyIV"`
	ProtectedKeyTag     string `json:"protectedKeyTag"`
	RefreshToken        string `json:"refreshToken"`
}

type VerifyMfaTokenErrorResponse struct {
	Type    string `json:"type"`
	Message string `json:"message"`
	Context struct {
		Code      string `json:"code"`
		TriesLeft int    `json:"triesLeft"`
	} `json:"context"`
	Level       int           `json:"level"`
	LevelName   string        `json:"level_name"`
	StatusCode  int           `json:"status_code"`
	DatetimeIso time.Time     `json:"datetime_iso"`
	Application string        `json:"application"`
	Extra       []interface{} `json:"extra"`
}

type GetNewAccessTokenWithRefreshTokenResponse struct {
	Token string `json:"token"`
}

type GetEncryptedSecretsV3Request struct {
	Environment   string `json:"environment"`
	WorkspaceId   string `json:"workspaceId"`
	SecretPath    string `json:"secretPath"`
	IncludeImport bool   `json:"include_imports"`
	Recursive     bool   `json:"recursive"`
}

type Folder struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	CreatedAt   string `json:"createdAt,omitempty"`
	UpdatedAt   string `json:"updatedAt,omitempty"`
}

type ListFoldersResponse struct {
	Folders []Folder `json:"folders"`
}

type FolderResponse struct {
	Folder Folder `json:"folder"`
}

type CreateFolderRequest struct {
	ProjectID   string  `json:"projectId"`
	Environment string  `json:"environment"`
	Name        string  `json:"name"`
	Path        string  `json:"path"`
	Description *string `json:"description,omitempty"`
}

// UpdateFolderRequest always carries a name, which the route requires even when only the description
// changes. A nil Description leaves it as it is.
type UpdateFolderRequest struct {
	ProjectID   string  `json:"projectId"`
	Environment string  `json:"environment"`
	Name        string  `json:"name"`
	Path        string  `json:"path"`
	Description *string `json:"description,omitempty"`
}

type DeleteFolderRequest struct {
	ProjectID   string `json:"projectId"`
	Environment string `json:"environment"`
	Path        string `json:"path"`
	ForceDelete bool   `json:"forceDelete"`
}

type GetFoldersV1Request struct {
	Environment string `json:"environment"`
	WorkspaceId string `json:"workspaceId"`
	FoldersPath string `json:"foldersPath"`
}

type GetFoldersV1Response struct {
	Folders []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"folders"`
}

type CreateFolderV1Request struct {
	FolderName  string `json:"name"`
	WorkspaceId string `json:"workspaceId"`
	Environment string `json:"environment"`
	Path        string `json:"path"`
}

type CreateFolderV1Response struct {
	Folder struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"folder"`
}

type DeleteFolderV1Request struct {
	FolderName  string `json:"folderName"`
	WorkspaceId string `json:"workspaceId"`
	Environment string `json:"environment"`
	Directory   string `json:"directory"`
}

type DeleteFolderV1Response struct {
	Folders []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"folders"`
}

type EncryptedSecretV3 struct {
	ID        string `json:"_id"`
	Version   int    `json:"version"`
	Workspace string `json:"workspace"`
	Type      string `json:"type"`
	Tags      []struct {
		ID        string `json:"_id"`
		Name      string `json:"name"`
		Slug      string `json:"slug"`
		Workspace string `json:"workspace"`
	} `json:"tags"`
	Environment             string    `json:"environment"`
	SecretKeyCiphertext     string    `json:"secretKeyCiphertext"`
	SecretKeyIV             string    `json:"secretKeyIV"`
	SecretKeyTag            string    `json:"secretKeyTag"`
	SecretValueCiphertext   string    `json:"secretValueCiphertext"`
	SecretValueIV           string    `json:"secretValueIV"`
	SecretValueTag          string    `json:"secretValueTag"`
	SecretCommentCiphertext string    `json:"secretCommentCiphertext"`
	SecretCommentIV         string    `json:"secretCommentIV"`
	SecretCommentTag        string    `json:"secretCommentTag"`
	Algorithm               string    `json:"algorithm"`
	KeyEncoding             string    `json:"keyEncoding"`
	Folder                  string    `json:"folder"`
	V                       int       `json:"__v"`
	CreatedAt               time.Time `json:"createdAt"`
	UpdatedAt               time.Time `json:"updatedAt"`
}

type ImportedSecretV3 struct {
	Environment string              `json:"environment"`
	FolderId    string              `json:"folderId"`
	SecretPath  string              `json:"secretPath"`
	Secrets     []EncryptedSecretV3 `json:"secrets"`
}

type ImportedRawSecretV3 struct {
	SecretPath  string `json:"secretPath"`
	Environment string `json:"environment"`
	FolderId    string `json:"folderId"`
	Secrets     []struct {
		ID                string `json:"id"`
		Workspace         string `json:"workspace"`
		Environment       string `json:"environment"`
		Version           int    `json:"version"`
		Type              string `json:"type"`
		SecretKey         string `json:"secretKey"`
		SecretValue       string `json:"secretValue"`
		SecretComment     string `json:"secretComment"`
		SecretValueHidden bool   `json:"secretValueHidden"`
	} `json:"secrets"`
}

type GetEncryptedSecretsV3Response struct {
	Secrets         []EncryptedSecretV3 `json:"secrets"`
	ImportedSecrets []ImportedSecretV3  `json:"imports,omitempty"`
}

type CreateSecretV3Request struct {
	SecretName              string `json:"secretName"`
	WorkspaceID             string `json:"workspaceId"`
	Type                    string `json:"type"`
	Environment             string `json:"environment"`
	SecretKeyCiphertext     string `json:"secretKeyCiphertext"`
	SecretKeyIV             string `json:"secretKeyIV"`
	SecretKeyTag            string `json:"secretKeyTag"`
	SecretValueCiphertext   string `json:"secretValueCiphertext"`
	SecretValueIV           string `json:"secretValueIV"`
	SecretValueTag          string `json:"secretValueTag"`
	SecretCommentCiphertext string `json:"secretCommentCiphertext"`
	SecretCommentIV         string `json:"secretCommentIV"`
	SecretCommentTag        string `json:"secretCommentTag"`
	SecretPath              string `json:"secretPath"`
}

type CreateRawSecretV3Request struct {
	SecretName            string   `json:"-"`
	WorkspaceID           string   `json:"workspaceId"`
	Type                  string   `json:"type,omitempty"`
	Environment           string   `json:"environment"`
	SecretPath            string   `json:"secretPath,omitempty"`
	SecretValue           string   `json:"secretValue"`
	SecretComment         string   `json:"secretComment,omitempty"`
	SkipMultilineEncoding bool     `json:"skipMultilineEncoding,omitempty"`
	TagIDs                []string `json:"tagIds,omitempty"`
}

type DeleteSecretV3Request struct {
	SecretName  string `json:"secretName"`
	WorkspaceId string `json:"workspaceId"`
	Environment string `json:"environment"`
	Type        string `json:"type,omitempty"`
	SecretPath  string `json:"secretPath,omitempty"`
}

type UpdateSecretByNameV3Request struct {
	WorkspaceID           string `json:"workspaceId"`
	Environment           string `json:"environment"`
	Type                  string `json:"type"`
	SecretPath            string `json:"secretPath"`
	SecretValueCiphertext string `json:"secretValueCiphertext"`
	SecretValueIV         string `json:"secretValueIV"`
	SecretValueTag        string `json:"secretValueTag"`
}

type UpdateRawSecretByNameV3Request struct {
	SecretName  string   `json:"-"`
	WorkspaceID string   `json:"workspaceId"`
	Environment string   `json:"environment"`
	SecretPath  string   `json:"secretPath,omitempty"`
	SecretValue string   `json:"secretValue"`
	Type        string   `json:"type,omitempty"`
	TagIDs      []string `json:"tagIds,omitempty"`
}

type GetSingleSecretByNameV3Request struct {
	SecretName  string `json:"secretName"`
	WorkspaceId string `json:"workspaceId"`
	Environment string `json:"environment"`
	Type        string `json:"type"`
	SecretPath  string `json:"secretPath"`
}

type GetSingleSecretByNameSecretResponse struct {
	Secrets []struct {
		ID                      string    `json:"_id"`
		Version                 int       `json:"version"`
		Workspace               string    `json:"workspace"`
		Type                    string    `json:"type"`
		Environment             string    `json:"environment"`
		SecretKeyCiphertext     string    `json:"secretKeyCiphertext"`
		SecretKeyIV             string    `json:"secretKeyIV"`
		SecretKeyTag            string    `json:"secretKeyTag"`
		SecretValueCiphertext   string    `json:"secretValueCiphertext"`
		SecretValueIV           string    `json:"secretValueIV"`
		SecretValueTag          string    `json:"secretValueTag"`
		SecretCommentCiphertext string    `json:"secretCommentCiphertext"`
		SecretCommentIV         string    `json:"secretCommentIV"`
		SecretCommentTag        string    `json:"secretCommentTag"`
		Algorithm               string    `json:"algorithm"`
		KeyEncoding             string    `json:"keyEncoding"`
		Folder                  string    `json:"folder"`
		V                       int       `json:"__v"`
		CreatedAt               time.Time `json:"createdAt"`
		UpdatedAt               time.Time `json:"updatedAt"`
	} `json:"secrets"`
}

type ScopePermission struct {
	Environment string `json:"environment"`
	SecretPath  string `json:"secretPath"`
}

type CreateServiceTokenRequest struct {
	Name         string            `json:"name"`
	WorkspaceId  string            `json:"workspaceId"`
	Scopes       []ScopePermission `json:"scopes"`
	ExpiresIn    int               `json:"expiresIn"`
	EncryptedKey string            `json:"encryptedKey"`
	Iv           string            `json:"iv"`
	Tag          string            `json:"tag"`
	RandomBytes  string            `json:"randomBytes"`
	Permissions  []string          `json:"permissions"`
}

type ServiceTokenData struct {
	ID          string        `json:"_id"`
	Name        string        `json:"name"`
	Workspace   string        `json:"workspace"`
	Scopes      []interface{} `json:"scopes"`
	User        string        `json:"user"`
	LastUsed    time.Time     `json:"lastUsed"`
	Permissions []string      `json:"permissions"`
	CreatedAt   time.Time     `json:"createdAt"`
	UpdatedAt   time.Time     `json:"updatedAt"`
}

type CreateServiceTokenResponse struct {
	ServiceToken     string           `json:"serviceToken"`
	ServiceTokenData ServiceTokenData `json:"serviceTokenData"`
}

type UniversalAuthLoginRequest struct {
	ClientSecret string `json:"clientSecret"`
	ClientId     string `json:"clientId"`
}

type UniversalAuthLoginResponse struct {
	AccessToken       string `json:"accessToken"`
	AccessTokenTTL    int    `json:"expiresIn"`
	TokenType         string `json:"tokenType"`
	AccessTokenMaxTTL int    `json:"accessTokenMaxTTL"`
}

type UniversalAuthRefreshRequest struct {
	AccessToken string `json:"accessToken"`
}

type UniversalAuthRefreshResponse struct {
	AccessToken       string `json:"accessToken"`
	AccessTokenTTL    int    `json:"expiresIn"`
	TokenType         string `json:"tokenType"`
	AccessTokenMaxTTL int    `json:"accessTokenMaxTTL"`
}

type CreateDynamicSecretLeaseV1Request struct {
	Environment       string                 `json:"environmentSlug"`
	ProjectSlug       string                 `json:"projectSlug"`
	SecretPath        string                 `json:"path,omitempty"`
	DynamicSecretName string                 `json:"dynamicSecretName"`
	TTL               string                 `json:"ttl,omitempty"`
	Config            map[string]interface{} `json:"config,omitempty"`
}

type RevokeDynamicSecretLeaseV1Request struct {
	LeaseID     string `json:"-"`
	Environment string `json:"environmentSlug"`
	ProjectSlug string `json:"projectSlug"`
	SecretPath  string `json:"path,omitempty"`
}

type RevokeDynamicSecretLeaseV1Response struct {
	Lease struct {
		Id string `json:"id"`
	} `json:"lease"`
}

type CreateDynamicSecretLeaseV1Response struct {
	Lease struct {
		Id       string    `json:"id"`
		ExpireAt time.Time `json:"expireAt"`
	} `json:"lease"`
	DynamicSecret struct {
		Id         string `json:"id"`
		DefaultTTL string `json:"defaultTTL"`
		MaxTTL     string `json:"maxTTL"`
		Type       string `json:"type"`
	} `json:"dynamicSecret"`
	Data map[string]interface{} `json:"data"`
}

type GetDynamicSecretLeaseV1Request struct {
	LeaseID     string
	Environment string
	ProjectSlug string
	SecretPath  string
}

type GetDynamicSecretLeaseV1Response struct {
	Lease struct {
		Id       string    `json:"id"`
		ExpireAt time.Time `json:"expireAt"`
	} `json:"lease"`
	DynamicSecret models.DynamicSecret `json:"dynamicSecret"`
}

type GetLoginV3Request struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type GetLoginV3Response struct {
	AccessToken string `json:"accessToken"`
}

type GetSecretsV4Request struct {
	Environment              string `json:"environment"`
	WorkspaceId              string `json:"projectId"`
	SecretPath               string `json:"secretPath"`
	IncludeImport            bool   `json:"includeImports"`
	Recursive                bool   `json:"recursive"`
	TagSlugs                 string `json:"tagSlugs,omitempty"`
	ExpandSecretReferences   bool   `json:"expandSecretReferences"`
	IncludePersonalOverrides bool   `json:"includePersonalOverrides"`
	ViewSecretValue          *bool  `json:"viewSecretValue,omitempty"`
}

type GetSecretsV4Response struct {
	Secrets []struct {
		ID                    string       `json:"_id"`
		Version               int          `json:"version"`
		Workspace             string       `json:"workspace"`
		Type                  string       `json:"type"`
		Environment           string       `json:"environment"`
		SecretKey             string       `json:"secretKey"`
		SecretValue           string       `json:"secretValue"`
		SecretComment         string       `json:"secretComment"`
		SecretPath            string       `json:"secretPath"`
		SkipMultilineEncoding bool         `json:"skipMultilineEncoding"`
		Tags                  []models.Tag `json:"tags"`
		SecretValueHidden     bool         `json:"secretValueHidden"`
	} `json:"secrets"`
	Imports []ImportedRawSecretV3 `json:"imports"`
	ETag    string
}

type GetSecretV4ByNameRequest struct {
	SecretName  string `json:"secretName"`
	WorkspaceID string `json:"workspaceId"`
	Type        string `json:"type,omitempty"`
	Environment string `json:"environment"`
	SecretPath  string `json:"secretPath,omitempty"`
}

type GetSecretV4ByNameResponse struct {
	Secret struct {
		ID                    string `json:"_id"`
		Version               int    `json:"version"`
		Workspace             string `json:"workspace"`
		Type                  string `json:"type"`
		Environment           string `json:"environment"`
		SecretKey             string `json:"secretKey"`
		SecretValue           string `json:"secretValue"`
		SecretComment         string `json:"secretComment"`
		SecretPath            string `json:"secretPath"`
		SkipMultilineEncoding bool   `json:"skipMultilineEncoding"`
	} `json:"secret"`
	ETag string
}

type BootstrapInstanceRequest struct {
	Email        string `json:"email"`
	Password     string `json:"password"`
	Organization string `json:"organization"`
	Domain       string `json:"domain"`
	SetupToken   string `json:"setupToken,omitempty"`
}

type BootstrapInstanceResponse struct {
	Message      string                `json:"message"`
	Identity     BootstrapIdentity     `json:"identity"`
	Organization BootstrapOrganization `json:"organization"`
	User         BootstrapUser         `json:"user"`
}

type BootstrapIdentity struct {
	ID          string                       `json:"id"`
	Name        string                       `json:"name"`
	Credentials BootstrapIdentityCredentials `json:"credentials"`
}

type BootstrapIdentityCredentials struct {
	Token string `json:"token"`
}

type BootstrapOrganization struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

type BootstrapUser struct {
	ID         string `json:"id"`
	Email      string `json:"email"`
	FirstName  string `json:"firstName"`
	LastName   string `json:"lastName"`
	Username   string `json:"username"`
	SuperAdmin bool   `json:"superAdmin"`
}

type RegisterRelayRequest struct {
	Host string `json:"host"`
	Name string `json:"name"`
}

type RegisterRelayResponse struct {
	PKI struct {
		ServerCertificate      string `json:"serverCertificate"`
		ServerPrivateKey       string `json:"serverPrivateKey"`
		ClientCertificateChain string `json:"clientCertificateChain"`
	} `json:"pki"`
	SSH struct {
		ServerCertificate string `json:"serverCertificate"`
		ServerPrivateKey  string `json:"serverPrivateKey"`
		ClientCAPublicKey string `json:"clientCAPublicKey"`
	} `json:"ssh"`
}

type Relay struct {
	ID              string    `json:"id"`
	CreatedAt       time.Time `json:"createdAt"`
	UpdatedAt       time.Time `json:"updatedAt"`
	OrgId           *string   `json:"orgId"`
	IdentityId      *string   `json:"identityId"`
	Name            string    `json:"name"`
	Host            string    `json:"host"`
	Heartbeat       time.Time `json:"heartbeat"`
	HealthAlertedAt time.Time `json:"healthAlertedAt"`
}

type GetRelaysResponse []Relay

type RegisterGatewayRequest struct {
	RelayName     string `json:"relayName,omitempty"`
	DirectAddress string `json:"directAddress,omitempty"`
	Name          string `json:"name,omitempty"`
}

type ConnectGatewayRequest struct {
	RelayName     string `json:"relayName,omitempty"`
	DirectAddress string `json:"directAddress,omitempty"`
}

type EnrollGatewayRequest struct {
	Token string `json:"token"`
}

type EnrollGatewayResponse struct {
	AccessToken string `json:"accessToken"`
	GatewayID   string `json:"gatewayId"`
}

// Every gateway login method posts to the same endpoint and gets the same body back.
type GatewayLoginResponse struct {
	AccessToken string `json:"accessToken"`
	TokenType   string `json:"tokenType"`
}

type AwsAuthLoginGatewayRequest struct {
	Method            string `json:"method"`
	GatewayID         string `json:"gatewayId"`
	HTTPRequestMethod string `json:"iamHttpRequestMethod"`
	IamRequestBody    string `json:"iamRequestBody"`
	IamRequestHeaders string `json:"iamRequestHeaders"`
}

type KubernetesAuthLoginGatewayRequest struct {
	Method    string `json:"method"`
	GatewayID string `json:"gatewayId"`
	JWT       string `json:"jwt"`
}

type GcpAuthLoginGatewayRequest struct {
	Method    string `json:"method"`
	GatewayID string `json:"gatewayId"`
	JWT       string `json:"jwt"`
}

type RegisterGatewayResponse struct {
	GatewayID     string `json:"gatewayId"`
	DirectAddress string `json:"directAddress,omitempty"`
	RelayHost     string `json:"relayHost,omitempty"`
	PKI           struct {
		ServerCertificate      string `json:"serverCertificate"`
		ServerPrivateKey       string `json:"serverPrivateKey"`
		ClientCertificateChain string `json:"clientCertificateChain"`
	} `json:"pki"`
	SSH struct {
		ClientCertificate string `json:"clientCertificate"`
		ClientPrivateKey  string `json:"clientPrivateKey"`
		ServerCAPublicKey string `json:"serverCAPublicKey"`
	} `json:"ssh"`
}

type PAMAccessRequest struct {
	// New path-based fields (PAM revamp)
	Path string `json:"path,omitempty"`

	// Legacy resource-based fields (kept so we can temporarily keep the other proxy files for furtherr revamp)
	ResourceName string `json:"resourceName,omitempty"`
	AccountName  string `json:"accountName,omitempty"`
	ProjectId    string `json:"projectId,omitempty"`
	MfaSessionId string `json:"mfaSessionId,omitempty"`

	// Common fields
	Duration             string `json:"duration,omitempty"`
	Reason               string `json:"reason,omitempty"`
	TargetHost           string `json:"targetHost,omitempty"`
	DeviceVerificationId string `json:"deviceVerificationId,omitempty"`
}

type PAMAccessResponse struct {
	SessionId                     string            `json:"sessionId"`
	AccountType                   string            `json:"accountType"`
	ResourceType                  string            `json:"resourceType"`
	GatewayId                     string            `json:"gatewayId,omitempty"`
	RelayHost                     string            `json:"relayHost"`
	DirectAddress                 string            `json:"directAddress,omitempty"`
	RelayClientCertificate        string            `json:"relayClientCertificate"`
	RelayClientPrivateKey         string            `json:"relayClientPrivateKey"`
	RelayServerCertificateChain   string            `json:"relayServerCertificateChain"`
	GatewayClientCertificate      string            `json:"gatewayClientCertificate"`
	GatewayClientPrivateKey       string            `json:"gatewayClientPrivateKey"`
	GatewayServerCertificateChain string            `json:"gatewayServerCertificateChain"`
	Metadata                      map[string]string `json:"metadata,omitempty"`
}

type PAMAccessApprovalRequestPayloadRequestData struct {
	ResourceName   string `json:"resourceName,omitempty"`
	AccountName    string `json:"accountName,omitempty"`
	AccessDuration string `json:"accessDuration"`
}

type PAMAccessApprovalRequest struct {
	ProjectId   string                                     `json:"projectId"`
	RequestData PAMAccessApprovalRequestPayloadRequestData `json:"requestData"`
}

type PAMAccessApprovalRequestResponse struct {
	Request struct {
		ID        string `json:"id"`
		ProjectId string `json:"projectId"`
		OrgId     string `json:"organizationId"`
		Status    string `json:"status"`
	} `json:"request"`
}

type PAMCreateAccessRequestBody struct {
	Path                 string `json:"path"`
	Reason               string `json:"reason,omitempty"`
	Duration             string `json:"duration"`
	DeviceVerificationId string `json:"deviceVerificationId,omitempty"`
}

type PAMDeviceInfo struct {
	SerialNumber string `json:"serialNumber"`
	Platform     string `json:"platform"`
	Model        string `json:"model,omitempty"`
	OSName       string `json:"osName,omitempty"`
	OSVersion    string `json:"osVersion,omitempty"`
	Hostname     string `json:"hostname,omitempty"`
}

const (
	PAMDeviceVerificationPending = "pending"
	PAMDeviceVerificationPassed  = "passed"
	PAMDeviceVerificationFailed  = "failed"
	PAMDeviceVerificationError   = "error"
	PAMDeviceVerificationExpired = "expired"
)

type PAMDeviceVerification struct {
	Id          string   `json:"id"`
	Status      string   `json:"status"`
	Message     string   `json:"message,omitempty"`
	AccountName string   `json:"accountName"`
	Providers   []string `json:"providers"`
}

type PAMCheckDeviceRequest struct {
	AccountId  string         `json:"accountId"`
	AccessType string         `json:"accessType,omitempty"`
	ForRequest bool           `json:"forRequest,omitempty"`
	Device     *PAMDeviceInfo `json:"device,omitempty"`
}

type PAMCheckDeviceResponse struct {
	Verification *PAMDeviceVerification `json:"verification"`
	AppliesTo    []string               `json:"appliesTo"`
}

type PAMCompleteDeviceVerificationRequest struct {
	Code   string        `json:"code"`
	Device PAMDeviceInfo `json:"device"`
}

type PAMDeviceVerificationResponse struct {
	Verification PAMDeviceVerification `json:"verification"`
}

type PAMCreateAccessRequestResponse struct {
	Request struct {
		ID        string `json:"id"`
		ProjectId string `json:"projectId"`
		OrgId     string `json:"organizationId"`
		Status    string `json:"status"`
	} `json:"request"`
}

// PAMAccessibleAccount is one entry from the accessible-accounts listing. It carries everything
// needed to decide whether a session could be launched, without creating one.
type PAMAccessibleAccount struct {
	Id               string     `json:"id"`
	Name             string     `json:"name"`
	Description      string     `json:"description"`
	FolderName       string     `json:"folderName"`
	AccountType      string     `json:"accountType"`
	CanLaunch        bool       `json:"canLaunch"`
	RequiresApproval bool       `json:"requiresApproval"`
	RequireReason    bool       `json:"requireReason"`
	RequireMfa       bool       `json:"requireMfa"`
	AccessStatus     string     `json:"accessStatus"` // none | pending | granted
	GrantExpiresAt   *time.Time `json:"grantExpiresAt"`
	DisabledReason   *string    `json:"disabledReason"`
}

type PAMAccessibleAccountsResponse struct {
	Accounts   []PAMAccessibleAccount `json:"accounts"`
	TotalCount int                    `json:"totalCount"`
}

type PAMPolicyRuleConfig struct {
	Patterns []string `json:"patterns"`
}

// An older backend omits builtInDetection, which decodes as false.
type PAMSessionLogMaskingConfig struct {
	Patterns         []string `json:"patterns"`
	BuiltInDetection bool     `json:"builtInDetection"`
}

type PAMOutputMaskingConfig struct {
	Patterns           []string `json:"patterns"`
	AccountCredentials bool     `json:"accountCredentials"`
	CreditCards        bool     `json:"creditCards"`
}

type PAMPolicyRules struct {
	CommandBlocking   *PAMPolicyRuleConfig        `json:"command-blocking,omitempty"`
	OutputMasking     *PAMOutputMaskingConfig     `json:"output-masking,omitempty"`
	SessionLogMasking *PAMSessionLogMaskingConfig `json:"session-log-masking,omitempty"`
}

type PAMSessionCredentialsResponse struct {
	Credentials PAMSessionCredentials `json:"credentials"`
	PolicyRules *PAMPolicyRules       `json:"policyRules,omitempty"`
	Recording   *PAMRecordingResponse `json:"recording,omitempty"`
}

type PAMRecordingResponse struct {
	SessionKey     string `json:"sessionKey"`
	UploadToken    string `json:"uploadToken"`
	StorageBackend string `json:"storageBackend"`
	ProjectId      string `json:"projectId"`
	SessionId      string `json:"sessionId"`
}

type ChunkPresignedPutRequest struct {
	ChunkIndex      int   `json:"chunkIndex"`
	CiphertextBytes int64 `json:"ciphertextBytes"`
	IsKeyframe      bool  `json:"isKeyframe,omitempty"`
}

type ChunkPresignedPutResponse struct {
	URL              string            `json:"url"`
	ObjectKey        string            `json:"objectKey"`
	Method           string            `json:"method"`
	Headers          map[string]string `json:"headers,omitempty"`
	ExpiresInSeconds int               `json:"expiresInSeconds"`
}

type ChunkMetadataRequest struct {
	ChunkIndex        int    `json:"chunkIndex"`
	StartElapsedMs    int64  `json:"startElapsedMs"`
	EndElapsedMs      int64  `json:"endElapsedMs"`
	CiphertextSha256  string `json:"ciphertextSha256"`
	CiphertextBytes   int64  `json:"ciphertextBytes"`
	IV                string `json:"iv"`
	KeyframeObjectKey string `json:"keyframeObjectKey,omitempty"`
	KeyframeSizeBytes int64  `json:"keyframeSizeBytes,omitempty"`
	Ciphertext        string `json:"ciphertext,omitempty"`
}

type PAMSessionCredentials struct {
	Host                  string            `json:"host"`
	Port                  int               `json:"port"`
	NativePort            int               `json:"nativePort,omitempty"`
	Database              string            `json:"database"`
	ConnectionString      string            `json:"connectionString,omitempty"` // MongoDB: full URI (mongodb[+srv]://...)
	SSLEnabled            bool              `json:"sslEnabled"`
	SSLRejectUnauthorized bool              `json:"sslRejectUnauthorized"`
	SSLCertificate        string            `json:"sslCertificate,omitempty"`
	Username              string            `json:"username"`
	Password              string            `json:"password"`
	AuthMethod            string            `json:"authMethod,omitempty"`
	PrivateKey            string            `json:"privateKey,omitempty"`
	Certificate           string            `json:"certificate,omitempty"`
	Url                   string            `json:"url,omitempty"`
	ServiceAccountToken   string            `json:"serviceAccountToken,omitempty"`
	ServiceAccountName    string            `json:"serviceAccountName,omitempty"`
	Namespace             string            `json:"namespace,omitempty"`
	Domain                string            `json:"domain,omitempty"`
	Realm                 string            `json:"realm,omitempty"`
	KDCAddress            string            `json:"kdcAddress,omitempty"`
	SPN                   string            `json:"spn,omitempty"`
	Token                 string            `json:"token,omitempty"`
	Tokens                map[string]string `json:"tokens,omitempty"`
	ServiceAccountEmail   string            `json:"serviceAccountEmail,omitempty"`
	Account               string            `json:"account,omitempty"`
	Warehouse             string            `json:"warehouse,omitempty"`
	Schema                string            `json:"schema,omitempty"`
	Role                  string            `json:"role,omitempty"`
	PrivateKeyPassphrase  string            `json:"privateKeyPassphrase,omitempty"`
	AccessKeyId           string            `json:"accessKeyId,omitempty"`
	SecretAccessKey       string            `json:"secretAccessKey,omitempty"`
	SessionToken          string            `json:"sessionToken,omitempty"`
	ExpiresAt             string            `json:"expiresAt,omitempty"`
}

type MFASessionStatus string

const (
	MFASessionStatusPending MFASessionStatus = "PENDING"
	MFASessionStatusActive  MFASessionStatus = "ACTIVE"
)

type MFASessionStatusResponse struct {
	Status    MFASessionStatus `json:"status"`
	MfaMethod string           `json:"mfaMethod"`
}

type UploadSessionLogEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Input     string    `json:"input"`
	Output    string    `json:"output"`
}

type UploadSessionEvent struct {
	Timestamp   time.Time `json:"timestamp"`
	EventType   string    `json:"eventType"`
	ChannelType string    `json:"channelType,omitempty"`
	Data        []byte    `json:"data"`
	ElapsedTime float64   `json:"elapsedTime"`
}

type UploadHttpEvent struct {
	Timestamp time.Time           `json:"timestamp"`
	EventType string              `json:"eventType"`
	RequestId string              `json:"requestId"`
	Method    string              `json:"method,omitempty"`
	Url       string              `json:"url,omitempty"`
	Status    string              `json:"status,omitempty"`
	Headers   map[string][]string `json:"headers,omitempty"`
	Body      []byte              `json:"body,omitempty"`
}

type UploadPAMSessionLogsRequest struct {
	Logs interface{} `json:"logs"` // Can be []UploadSessionLogEntry or []UploadSessionEvent
}

type RelayHeartbeatRequest struct {
	Name string `json:"name"`
}

type GatewayHeartbeatRequest struct {
	Capabilities map[string]any           `json:"capabilities,omitempty"`
	AutoUpdate   *GatewayAutoUpdateReport `json:"autoUpdate,omitempty"`
}

type GatewayAutoUpdateReport struct {
	Status  string `json:"status"`
	Version string `json:"version,omitempty"`
	Message string `json:"message,omitempty"`
}

// Platforms older than gateway auto-update leave out AutoUpdate.
type GatewayHeartbeatResponse struct {
	AutoUpdate *GatewayAutoUpdateDirective `json:"autoUpdate"`
}

type GatewayAutoUpdateDirective struct {
	// Empty when the gateway should stay on its version.
	TargetVersion string `json:"targetVersion"`
	Pinned        bool   `json:"pinned"`
}

type GatewayMetricsReportRequest struct {
	ActiveChannels int64 `json:"activeChannels"`
	// Set while the gateway waits to restart into an update, so gateway pools send new work to their other members.
	// Platforms that don't know the field ignore it.
	Draining bool `json:"draining,omitempty"`
}

type RelayLoginRequest struct {
	Method            string `json:"method"`
	Token             string `json:"token,omitempty"`
	RelayID           string `json:"relayId,omitempty"`
	HTTPRequestMethod string `json:"iamHttpRequestMethod,omitempty"`
	IamRequestBody    string `json:"iamRequestBody,omitempty"`
	IamRequestHeaders string `json:"iamRequestHeaders,omitempty"`
}

type RelayLoginResponse struct {
	AccessToken string `json:"accessToken"`
	RelayID     string `json:"relayId"`
	TokenType   string `json:"tokenType"`
}

type KmipServerLoginRequest struct {
	Method            string `json:"method"`
	Token             string `json:"token,omitempty"`
	KmipServerID      string `json:"kmipServerId,omitempty"`
	HTTPRequestMethod string `json:"iamHttpRequestMethod,omitempty"`
	IamRequestBody    string `json:"iamRequestBody,omitempty"`
	IamRequestHeaders string `json:"iamRequestHeaders,omitempty"`
}

type KmipServerLoginResponse struct {
	AccessToken  string `json:"accessToken"`
	KmipServerID string `json:"kmipServerId"`
	TokenType    string `json:"tokenType"`
}

type RelayConnectResponse struct {
	RelayID string `json:"relayId"`
	PKI     struct {
		ServerCertificate      string `json:"serverCertificate"`
		ServerPrivateKey       string `json:"serverPrivateKey"`
		ClientCertificateChain string `json:"clientCertificateChain"`
	} `json:"pki"`
	SSH struct {
		ServerCertificate string `json:"serverCertificate"`
		ServerPrivateKey  string `json:"serverPrivateKey"`
		ClientCAPublicKey string `json:"clientCAPublicKey"`
	} `json:"ssh"`
}

type AltName struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

const (
	AltNameTypeDNS   = "dns_name"
	AltNameTypeIP    = "ip_address"
	AltNameTypeEmail = "email"
	AltNameTypeURI   = "uri"
)

type CertificateAttributes struct {
	TTL                string    `json:"ttl,omitempty"`
	SignatureAlgorithm string    `json:"signatureAlgorithm,omitempty"`
	KeyAlgorithm       string    `json:"keyAlgorithm,omitempty"`
	CommonName         string    `json:"commonName,omitempty"`
	KeyUsages          []string  `json:"keyUsages,omitempty"`
	ExtendedKeyUsages  []string  `json:"extendedKeyUsages,omitempty"`
	NotBefore          string    `json:"notBefore,omitempty"`
	NotAfter           string    `json:"notAfter,omitempty"`
	AltNames           []AltName `json:"altNames,omitempty"`

	Organization       string                       `json:"organization,omitempty"`
	OrganizationalUnit string                       `json:"organizationalUnit,omitempty"`
	Country            string                       `json:"country,omitempty"`
	State              string                       `json:"state,omitempty"`
	Locality           string                       `json:"locality,omitempty"`
	DomainComponents   []string                     `json:"domainComponents,omitempty"`
	BasicConstraints   *CertificateBasicConstraints `json:"basicConstraints,omitempty"`
	CustomExtensions   []CertificateCustomExtension `json:"customExtensions,omitempty"`
}

type CertificateBasicConstraints struct {
	IsCA       bool `json:"isCA"`
	PathLength *int `json:"pathLength,omitempty"`
}

type CertificateCustomExtension struct {
	OID      string `json:"oid"`
	Value    string `json:"value,omitempty"`
	Critical bool   `json:"critical,omitempty"`
}

type CertificateMetadataEntry struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type IssueCertificateRequest struct {
	ProfileID            string                     `json:"profileId"`
	ApplicationID        string                     `json:"applicationId,omitempty"`
	CSR                  string                     `json:"csr,omitempty"`
	Attributes           *CertificateAttributes     `json:"attributes,omitempty"`
	RemoveRootsFromChain bool                       `json:"removeRootsFromChain,omitempty"`
	Metadata             []CertificateMetadataEntry `json:"metadata,omitempty"`
}

type CertificateData struct {
	Certificate          string `json:"certificate"`
	IssuingCaCertificate string `json:"issuingCaCertificate"`
	CertificateChain     string `json:"certificateChain"`
	PrivateKey           string `json:"privateKey,omitempty"`
	SerialNumber         string `json:"serialNumber"`
	CertificateID        string `json:"certificateId"`
}

type CertificateResponse struct {
	Certificate          *CertificateData `json:"certificate,omitempty"`
	CertificateRequestID string           `json:"certificateRequestId"`
	Status               string           `json:"status,omitempty"`
	Message              string           `json:"message,omitempty"`
}

type CertificateStatus string

const (
	CertificateStatusActive  CertificateStatus = "active"
	CertificateStatusRevoked CertificateStatus = "revoked"
	CertificateStatusExpired CertificateStatus = "expired"
	CertificateStatusRenewed CertificateStatus = "renewed"
)

const (
	CertificateRequestStatusPendingApproval   = "pending_approval"
	CertificateRequestStatusPending           = "pending"
	CertificateRequestStatusPendingValidation = "pending_validation"
	CertificateRequestStatusIssued            = "issued"
	CertificateRequestStatusFailed            = "failed"
	CertificateRequestStatusRejected          = "rejected"
)

type RetrieveCertificateResponse struct {
	Certificate RetrievedCertificate `json:"certificate"`
}

type RetrievedCertificate struct {
	ID                         string    `json:"id"`
	CreatedAt                  time.Time `json:"createdAt"`
	UpdatedAt                  time.Time `json:"updatedAt"`
	Status                     string    `json:"status"`
	SerialNumber               string    `json:"serialNumber"`
	CommonName                 string    `json:"commonName"`
	NotBefore                  time.Time `json:"notBefore"`
	NotAfter                   time.Time `json:"notAfter"`
	CaId                       string    `json:"caId"`
	KeyUsages                  []string  `json:"keyUsages"`
	ExtendedKeyUsages          []string  `json:"extendedKeyUsages"`
	Certificate                string    `json:"certificate,omitempty"`
	CertificateChain           string    `json:"certificateChain,omitempty"`
	PrivateKey                 string    `json:"privateKey,omitempty"`
	RenewedByCertificateID     string    `json:"renewedByCertificateId,omitempty"`
	LatestRenewalCertificateID string    `json:"latestRenewalCertificateId,omitempty"`

	ApplicationID            *string    `json:"applicationId"`
	ApplicationName          *string    `json:"applicationName"`
	ProfileID                *string    `json:"profileId"`
	ProfileName              *string    `json:"profileName"`
	CaName                   *string    `json:"caName"`
	KeyAlgorithm             *string    `json:"keyAlgorithm"`
	SignatureAlgorithm       *string    `json:"signatureAlgorithm"`
	HasPrivateKey            bool       `json:"hasPrivateKey"`
	RevokedAt                *time.Time `json:"revokedAt"`
	RevocationReason         *int       `json:"revocationReason"`
	RenewedFromCertificateID *string    `json:"renewedFromCertificateId"`

	Subject          *CertificateSubject          `json:"subject"`
	BasicConstraints *CertificateBasicConstraints `json:"basicConstraints"`
	Metadata         []CertificateMetadataEntry   `json:"metadata"`
}

type CertificateSubject struct {
	Organization       string   `json:"organization"`
	OrganizationalUnit string   `json:"organizationalUnit"`
	Country            string   `json:"country"`
	State              string   `json:"state"`
	Locality           string   `json:"locality"`
	DomainComponents   []string `json:"domainComponents"`
}

type CertificateBundleResponse struct {
	Certificate      string `json:"certificate"`
	CertificateChain string `json:"certificateChain"`
	PrivateKey       string `json:"privateKey,omitempty"`
	SerialNumber     string `json:"serialNumber"`
}

type CertificateBodyResponse struct {
	Certificate      string `json:"certificate"`
	CertificateChain string `json:"certificateChain"`
	SerialNumber     string `json:"serialNumber"`
}

type RenewCertificateRequest struct {
	RemoveRootsFromChain bool                   `json:"removeRootsFromChain,omitempty"`
	RenewalKeySource     string                 `json:"renewalKeySource,omitempty"`
	CSR                  string                 `json:"csr,omitempty"`
	Attributes           *CertificateAttributes `json:"attributes,omitempty"`
}

type RenewCertificateResponse struct {
	Certificate          string `json:"certificate"`
	IssuingCaCertificate string `json:"issuingCaCertificate"`
	CertificateChain     string `json:"certificateChain"`
	PrivateKey           string `json:"privateKey"`
	SerialNumber         string `json:"serialNumber"`
	CertificateID        string `json:"certificateId"`
	CertificateRequestID string `json:"certificateRequestId,omitempty"`
	Status               string `json:"status,omitempty"`
}

func (r RenewCertificateResponse) CertificateData() CertificateData {
	return CertificateData{Certificate: r.Certificate, IssuingCaCertificate: r.IssuingCaCertificate,
		CertificateChain: r.CertificateChain, PrivateKey: r.PrivateKey, SerialNumber: r.SerialNumber,
		CertificateID: r.CertificateID}
}

type GetCertificateRequestResponse struct {
	Status               string    `json:"status"` // "pending", "issued", "failed"
	CreatedAt            time.Time `json:"createdAt"`
	UpdatedAt            time.Time `json:"updatedAt"`
	CommonName           string    `json:"commonName,omitempty"`
	ProfileID            string    `json:"profileId,omitempty"`
	Certificate          *string   `json:"certificate,omitempty"`
	IssuingCaCertificate *string   `json:"issuingCaCertificate,omitempty"`
	CertificateChain     *string   `json:"certificateChain,omitempty"`
	PrivateKey           *string   `json:"privateKey,omitempty"`
	SerialNumber         *string   `json:"serialNumber,omitempty"`
	CertificateID        *string   `json:"certificateId,omitempty"`
	ErrorMessage         *string   `json:"errorMessage,omitempty"`
	PendingMessage       *string   `json:"pendingMessage,omitempty"`
	ApplicationID        *string   `json:"applicationId,omitempty"`
	ApplicationName      *string   `json:"applicationName,omitempty"`
	ProfileName          *string   `json:"profileName,omitempty"`
}

// IssuedCertificateData is the certificate an issued request holds, or false when the request has none,
// such as when its certificate was deleted.
func (r *GetCertificateRequestResponse) IssuedCertificateData() (CertificateData, bool) {
	if r.Certificate == nil || r.SerialNumber == nil || r.CertificateID == nil {
		return CertificateData{}, false
	}
	data := CertificateData{Certificate: *r.Certificate, SerialNumber: *r.SerialNumber, CertificateID: *r.CertificateID}
	if r.IssuingCaCertificate != nil {
		data.IssuingCaCertificate = *r.IssuingCaCertificate
	}
	if r.CertificateChain != nil {
		data.CertificateChain = *r.CertificateChain
	}
	if r.PrivateKey != nil {
		data.PrivateKey = *r.PrivateKey
	}
	return data, true
}

type SearchCertificatesRequest struct {
	ApplicationIDs []string `json:"applicationIds"`
	ProfileIDs     []string `json:"profileIds,omitempty"`
	Status         []string `json:"status,omitempty"`
	NotAfterFrom   string   `json:"notAfterFrom,omitempty"`
	NotAfterTo     string   `json:"notAfterTo,omitempty"`
	Offset         int      `json:"offset"`
	Limit          int      `json:"limit"`
}

type CertificateSearchResult struct {
	ID            string    `json:"id"`
	CommonName    string    `json:"commonName"`
	SerialNumber  string    `json:"serialNumber"`
	Status        string    `json:"status"`
	ProfileName   *string   `json:"profileName"`
	NotBefore     time.Time `json:"notBefore"`
	NotAfter      time.Time `json:"notAfter"`
	KeyAlgorithm  *string   `json:"keyAlgorithm"`
	HasPrivateKey bool      `json:"hasPrivateKey"`
}

type SearchCertificatesResponse struct {
	Certificates []CertificateSearchResult `json:"certificates"`
	TotalCount   int                       `json:"totalCount"`
}

type SearchCertificateRequestsRequest struct {
	ApplicationID string `json:"applicationId"`
	Status        string `json:"status,omitempty"`
	SortBy        string `json:"sortBy,omitempty"`
	SortOrder     string `json:"sortOrder,omitempty"`
	Offset        int    `json:"offset"`
	Limit         int    `json:"limit"`
}

type CertificateRequestSearchResult struct {
	ID            string    `json:"id"`
	Status        string    `json:"status"`
	CommonName    *string   `json:"commonName"`
	ProfileName   *string   `json:"profileName"`
	CertificateID *string   `json:"certificateId"`
	CreatedAt     time.Time `json:"createdAt"`
}

type SearchCertificateRequestsResponse struct {
	CertificateRequests []CertificateRequestSearchResult `json:"certificateRequests"`
	TotalCount          int                              `json:"totalCount"`
}

type RevokeCertificateRequest struct {
	RevocationReason string `json:"revocationReason"`
}

type RevokeCertificateResponse struct {
	Status            string     `json:"status"`
	SerialNumber      string     `json:"serialNumber"`
	RevokedAt         *time.Time `json:"revokedAt"`
	ApprovalRequestID *string    `json:"approvalRequestId"`
	CrlWarning        *string    `json:"crlWarning"`
}

type SecretTag struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type GetTagBySlugResponse struct {
	Tag SecretTag `json:"tag"`
}

type CreateTagRequest struct {
	Slug  string `json:"slug"`
	Color string `json:"color"`
}

type CreateTagResponse struct {
	Tag SecretTag `json:"tag"`
}

type ApprovalRequestStatus struct {
	Status                      string     `json:"status"`
	ExpiresAt                   *time.Time `json:"expiresAt"`
	ApproversCanNoLongerApprove bool       `json:"approversCanNoLongerApprove"`
}

type GetApprovalRequestResponse struct {
	Request ApprovalRequestStatus `json:"request"`
}
