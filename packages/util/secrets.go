package util

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"unicode"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/crypto"
	"github.com/Infisical/infisical-merge/packages/models"
	"github.com/go-resty/resty/v2"
	"github.com/rs/zerolog/log"
	"github.com/zalando/go-keyring"
	"gopkg.in/yaml.v3"
)

func serviceTokenClient(fullServiceToken string) (*resty.Client, api.GetServiceTokenDetailsResponse, error) {
	serviceTokenParts := strings.SplitN(fullServiceToken, ".", 4)
	if len(serviceTokenParts) < 4 {
		return nil, api.GetServiceTokenDetailsResponse{}, fmt.Errorf("invalid service token entered. Please double check your service token and try again")
	}

	serviceToken := fmt.Sprintf("%v.%v.%v", serviceTokenParts[0], serviceTokenParts[1], serviceTokenParts[2])

	httpClient, err := GetRestyClientWithCustomHeaders()
	if err != nil {
		return nil, api.GetServiceTokenDetailsResponse{}, fmt.Errorf("unable to get client with custom headers [err=%v]", err)
	}

	httpClient.SetAuthToken(serviceToken).
		SetHeader("Accept", "application/json")

	serviceTokenDetails, err := api.CallGetServiceTokenDetailsV2(httpClient)
	if err != nil {
		return nil, api.GetServiceTokenDetailsResponse{}, fmt.Errorf("unable to get service token details. [err=%w]", err)
	}
	return httpClient, serviceTokenDetails, nil
}

func GetServiceTokenProjectID(fullServiceToken string) (string, error) {
	_, details, err := serviceTokenClient(fullServiceToken)
	return details.Workspace, err
}

func GetPlainTextSecretsViaServiceToken(fullServiceToken string, environment string, secretPath string, includeImports bool, recursive bool, tagSlugs string, expandSecretReferences bool, includePersonalOverrides bool, viewSecretValue *bool) ([]models.SingleEnvironmentVariable, error) {
	httpClient, serviceTokenDetails, err := serviceTokenClient(fullServiceToken)
	if err != nil {
		return nil, err
	}

	// if multiple scopes are there then user needs to specify which environment and secret path
	if environment == "" {
		if len(serviceTokenDetails.Scopes) != 1 {
			return nil, fmt.Errorf("you need to provide the --env for multiple environment scoped token")
		} else {
			environment = serviceTokenDetails.Scopes[0].Environment
		}
	}

	rawSecrets, err := api.CallGetSecretsV4(httpClient, api.GetSecretsV4Request{
		WorkspaceId:              serviceTokenDetails.Workspace,
		Environment:              environment,
		SecretPath:               secretPath,
		IncludeImport:            includeImports,
		Recursive:                recursive,
		TagSlugs:                 tagSlugs,
		ExpandSecretReferences:   expandSecretReferences,
		IncludePersonalOverrides: includePersonalOverrides,
		ViewSecretValue:          viewSecretValue,
	})

	if err != nil {
		return nil, err
	}

	plainTextSecrets := []models.SingleEnvironmentVariable{}

	for _, secret := range rawSecrets.Secrets {
		plainTextSecrets = append(plainTextSecrets, models.SingleEnvironmentVariable{Key: secret.SecretKey, Value: secret.SecretValue, Comment: secret.SecretComment, Type: secret.Type, WorkspaceId: secret.Workspace, SkipMultilineEncoding: secret.SkipMultilineEncoding, Tags: secret.Tags, SecretValueHidden: secret.SecretValueHidden})
	}

	if includeImports {
		plainTextSecrets, err = InjectRawImportedSecret(plainTextSecrets, rawSecrets.Imports)
		if err != nil {
			return nil, err
		}
	}

	return plainTextSecrets, nil

}

func GetPlainTextSecretsV4(
	accessToken string,
	workspaceId string,
	environmentName string,
	secretsPath string,
	includeImports bool,
	recursive bool,
	tagSlugs string,
	expandSecretReferences bool,
	includePersonalOverrides bool,
	viewSecretValue *bool,
) (models.PlaintextSecretResult, error) {
	httpClient, err := GetRestyClientWithCustomHeaders()
	if err != nil {
		return models.PlaintextSecretResult{}, err
	}

	httpClient.SetAuthToken(accessToken).
		SetHeader("Accept", "application/json")

	getSecretsRequest := api.GetSecretsV4Request{
		WorkspaceId:              workspaceId,
		Environment:              environmentName,
		IncludeImport:            includeImports,
		Recursive:                recursive,
		TagSlugs:                 tagSlugs,
		ExpandSecretReferences:   expandSecretReferences,
		IncludePersonalOverrides: includePersonalOverrides,
		ViewSecretValue:          viewSecretValue,
	}

	if secretsPath != "" {
		getSecretsRequest.SecretPath = secretsPath
	}

	rawSecrets, err := api.CallGetSecretsV4(httpClient, getSecretsRequest)

	if err != nil {
		return models.PlaintextSecretResult{}, err
	}

	plainTextSecrets := []models.SingleEnvironmentVariable{}

	for _, secret := range rawSecrets.Secrets {
		plainTextSecrets = append(plainTextSecrets, models.SingleEnvironmentVariable{
			Key:                   secret.SecretKey,
			Value:                 secret.SecretValue,
			Comment:               secret.SecretComment,
			Type:                  secret.Type,
			WorkspaceId:           secret.Workspace,
			SecretPath:            secret.SecretPath,
			SkipMultilineEncoding: secret.SkipMultilineEncoding,
			Tags:                  secret.Tags,
			SecretValueHidden:     secret.SecretValueHidden,
		})
	}

	if includeImports {
		plainTextSecrets, err = InjectRawImportedSecret(plainTextSecrets, rawSecrets.Imports)
		if err != nil {
			return models.PlaintextSecretResult{}, err
		}
	}

	return models.PlaintextSecretResult{
		Secrets: plainTextSecrets,
		Etag:    rawSecrets.ETag,
	}, nil
}

func GetSinglePlainTextSecretByNameV3(accessToken string, workspaceId string, environmentName string, secretsPath string, secretName string) (models.SingleEnvironmentVariable, string, error) {
	httpClient, err := GetRestyClientWithCustomHeaders()
	if err != nil {
		return models.SingleEnvironmentVariable{}, "", err
	}

	httpClient.SetAuthToken(accessToken).
		SetHeader("Accept", "application/json")

	getSecretsRequest := api.GetSecretV4ByNameRequest{
		WorkspaceID: workspaceId,
		Environment: environmentName,
		SecretName:  secretName,
		SecretPath:  secretsPath,
	}

	rawSecret, err := api.CallFetchSingleSecretByName(httpClient, getSecretsRequest)

	if err != nil {
		return models.SingleEnvironmentVariable{}, "", err
	}

	formattedSecrets := models.SingleEnvironmentVariable{
		Key:                   rawSecret.Secret.SecretKey,
		WorkspaceId:           rawSecret.Secret.Workspace,
		Value:                 rawSecret.Secret.SecretValue,
		Type:                  rawSecret.Secret.Type,
		ID:                    rawSecret.Secret.ID,
		Comment:               rawSecret.Secret.SecretComment,
		SecretPath:            rawSecret.Secret.SecretPath,
		SkipMultilineEncoding: rawSecret.Secret.SkipMultilineEncoding,
	}

	return formattedSecrets, rawSecret.ETag, nil
}

func GetDynamicSecretLease(accessToken string, projectSlug string, environmentSlug string, secretsPath string, leaseID string) (models.DynamicSecretLeaseWithoutData, error) {
	httpClient, err := GetRestyClientWithCustomHeaders()
	if err != nil {
		return models.DynamicSecretLeaseWithoutData{}, err
	}

	httpClient.SetAuthToken(accessToken).
		SetHeader("Accept", "application/json")

	dynamicSecret, err := api.CallGetDynamicSecretLeaseV1(httpClient, api.GetDynamicSecretLeaseV1Request{
		LeaseID:     leaseID,
		Environment: environmentSlug,
		ProjectSlug: projectSlug,
		SecretPath:  secretsPath,
	})

	if err != nil {
		return models.DynamicSecretLeaseWithoutData{}, err
	}

	return models.DynamicSecretLeaseWithoutData{
		Lease:         dynamicSecret.Lease,
		DynamicSecret: dynamicSecret.DynamicSecret,
	}, nil
}

func CreateDynamicSecretLease(accessToken string, projectSlug string, environmentSlug string, secretsPath string, dynamicSecretName string, ttl string) (models.DynamicSecretLease, error) {
	httpClient, err := GetRestyClientWithCustomHeaders()
	if err != nil {
		return models.DynamicSecretLease{}, err
	}

	httpClient.SetAuthToken(accessToken).
		SetHeader("Accept", "application/json")

	dynamicSecretRequest := api.CreateDynamicSecretLeaseV1Request{
		ProjectSlug:       projectSlug,
		Environment:       environmentSlug,
		SecretPath:        secretsPath,
		DynamicSecretName: dynamicSecretName,
		TTL:               ttl,
	}

	dynamicSecret, err := api.CallCreateDynamicSecretLeaseV1(httpClient, dynamicSecretRequest)
	if err != nil {
		return models.DynamicSecretLease{}, err
	}

	return models.DynamicSecretLease{
		Lease:         dynamicSecret.Lease,
		Data:          dynamicSecret.Data,
		DynamicSecret: dynamicSecret.DynamicSecret,
	}, nil
}

func InjectRawImportedSecret(secrets []models.SingleEnvironmentVariable, importedSecrets []api.ImportedRawSecretV3) ([]models.SingleEnvironmentVariable, error) {
	if importedSecrets == nil {
		return secrets, nil
	}

	hasOverriden := make(map[string]bool)
	for _, sec := range secrets {
		hasOverriden[sec.Key] = true
	}

	for i := len(importedSecrets) - 1; i >= 0; i-- {
		importSec := importedSecrets[i]
		plainTextImportedSecrets := importSec.Secrets

		for _, sec := range plainTextImportedSecrets {
			if _, ok := hasOverriden[sec.SecretKey]; !ok {
				secrets = append(secrets, models.SingleEnvironmentVariable{
					Key:               sec.SecretKey,
					WorkspaceId:       sec.Workspace,
					Value:             sec.SecretValue,
					Type:              sec.Type,
					ID:                sec.ID,
					Comment:           sec.SecretComment,
					SecretValueHidden: sec.SecretValueHidden,
				})
				hasOverriden[sec.SecretKey] = true
			}
		}
	}
	return secrets, nil
}

func FilterSecretsByTag(plainTextSecrets []models.SingleEnvironmentVariable, tagSlugs string) []models.SingleEnvironmentVariable {
	if tagSlugs == "" {
		return plainTextSecrets
	}

	tagSlugsMap := make(map[string]bool)
	tagSlugsList := strings.Split(tagSlugs, ",")
	for _, slug := range tagSlugsList {
		tagSlugsMap[slug] = true
	}

	filteredSecrets := []models.SingleEnvironmentVariable{}
	for _, secret := range plainTextSecrets {
		for _, tag := range secret.Tags {
			if tagSlugsMap[tag.Slug] {
				filteredSecrets = append(filteredSecrets, secret)
				break
			}
		}
	}

	return filteredSecrets
}

func GetAllEnvironmentVariables(params models.GetAllSecretsParameters, projectConfigFilePath string) ([]models.SingleEnvironmentVariable, error) {
	var secretsToReturn []models.SingleEnvironmentVariable
	// var serviceTokenDetails api.GetServiceTokenDetailsResponse
	var errorToReturn error

	if params.InfisicalToken == "" && params.UniversalAuthAccessToken == "" {
		if params.WorkspaceId == "" {
			if projectConfigFilePath == "" {
				_, err := GetWorkSpaceFromFile()
				if err != nil {
					PrintErrorMessageAndExit("Please either run infisical init to connect to a project or pass in project id with --projectId flag")
				}
			} else {
				ValidateWorkspaceFile(projectConfigFilePath)
			}
		}

		RequireLogin()

		log.Debug().Msg("GetAllEnvironmentVariables: Trying to fetch secrets using logged in details")

		loggedInUserDetails, err := GetCurrentLoggedInUserDetails(true)
		isConnected := ValidateInfisicalAPIConnection()

		if isConnected {
			log.Debug().Msg("GetAllEnvironmentVariables: Connected to Infisical instance, checking logged in creds")
		}

		if err != nil {
			return nil, err
		}

		if isConnected && loggedInUserDetails.LoginExpired {
			loggedInUserDetails = EstablishUserLoginSession()
		}

		if params.WorkspaceId == "" {
			var infisicalDotJson models.WorkspaceConfigFile

			if projectConfigFilePath == "" {
				projectConfig, err := GetWorkSpaceFromFile()
				if err != nil {
					PrintErrorMessageAndExit("Please either run infisical init to connect to a project or pass in project id with --projectId flag")
				}

				infisicalDotJson = projectConfig
			} else {
				projectConfig, err := GetWorkSpaceFromFilePath(projectConfigFilePath)
				if err != nil {
					return nil, err
				}

				infisicalDotJson = projectConfig
			}
			params.WorkspaceId = infisicalDotJson.WorkspaceId
		}

		res, err := GetPlainTextSecretsV4(
			loggedInUserDetails.UserCredentials.JTWToken,
			params.WorkspaceId,
			params.Environment,
			params.SecretsPath,
			params.IncludeImport,
			params.Recursive,
			params.TagSlugs,
			params.ExpandSecretReferences,
			params.IncludePersonalOverrides,
			params.ViewSecretValue,
		)
		log.Debug().Msgf("GetAllEnvironmentVariables: Trying to fetch secrets JTW token [err=%s]", err)

		if err == nil && (params.ViewSecretValue == nil || *params.ViewSecretValue) {
			backupEncryptionKey, err := GetBackupEncryptionKey()
			if err != nil {
				return nil, err
			}
			WriteBackupSecrets(params.WorkspaceId, params.Environment, params.SecretsPath, params.ExpandSecretReferences, backupEncryptionKey, res.Secrets)
		}

		secretsToReturn = res.Secrets
		errorToReturn = err
		// only attempt to serve cached secrets if no internet connection and if at least one secret cached
		if !isConnected {
			backupEncryptionKey, _ := GetBackupEncryptionKey()
			if backupEncryptionKey != nil {
				backedUpSecrets, err := ReadBackupSecrets(params.WorkspaceId, params.Environment, params.SecretsPath, params.ExpandSecretReferences, backupEncryptionKey)
				if len(backedUpSecrets) > 0 {
					PrintWarning("Unable to fetch the latest secret(s) due to connection error, serving secrets from last successful fetch. For more info, run with --debug")
					secretsToReturn = backedUpSecrets
					errorToReturn = err
				}
			}
		}

	} else {
		if params.InfisicalToken != "" {
			log.Debug().Msg("Trying to fetch secrets using service token")
			secretsToReturn, errorToReturn = GetPlainTextSecretsViaServiceToken(params.InfisicalToken, params.Environment, params.SecretsPath, params.IncludeImport, params.Recursive, params.TagSlugs, params.ExpandSecretReferences, params.IncludePersonalOverrides, params.ViewSecretValue)
		} else if params.UniversalAuthAccessToken != "" {

			if params.WorkspaceId == "" {
				PrintErrorMessageAndExit("Project ID is required when using machine identity")
			}

			log.Debug().Msg("Trying to fetch secrets using universal auth")
			res, err := GetPlainTextSecretsV4(params.UniversalAuthAccessToken, params.WorkspaceId, params.Environment, params.SecretsPath, params.IncludeImport, params.Recursive, params.TagSlugs, params.ExpandSecretReferences, params.IncludePersonalOverrides, params.ViewSecretValue)

			errorToReturn = err
			secretsToReturn = res.Secrets
		}
	}

	return secretsToReturn, errorToReturn
}

func GetBackupEncryptionKey() ([]byte, error) {
	encryptionKey, err := GetValueInKeyring(INFISICAL_BACKUP_SECRET_ENCRYPTION_KEY)
	if err != nil {
		if err == keyring.ErrUnsupportedPlatform {
			return nil, errors.New("your OS does not support keyring. Consider using a service token https://infisical.com/docs/documentation/platform/token")
		} else if err == keyring.ErrNotFound {
			// generate a new key
			randomizedKey := make([]byte, 16)
			rand.Read(randomizedKey)
			encryptionKey = hex.EncodeToString(randomizedKey)
			if err := SetValueInKeyring(INFISICAL_BACKUP_SECRET_ENCRYPTION_KEY, encryptionKey); err != nil {
				return nil, err
			}
			return []byte(encryptionKey), nil
		} else {
			return nil, fmt.Errorf("something went wrong, failed to retrieve value from system keyring [error=%v]", err)
		}
	}
	return []byte(encryptionKey), nil
}

// backupSecretsFileName names the offline backup for one fetch. Expanded and raw (--expand=false)
// fetches return different values for the same secrets, so they are backed up separately;
func backupSecretsFileName(workspace string, environment string, secretsPath string, expanded bool) string {
	formattedPath := strings.ReplaceAll(secretsPath, "/", "-")
	if expanded {
		return fmt.Sprintf("project_secrets_%s_%s_%s.json", workspace, environment, formattedPath)
	}
	return fmt.Sprintf("raw_project_secrets_%s_%s_%s.json", workspace, environment, formattedPath)
}

func WriteBackupSecrets(workspace string, environment string, secretsPath string, expanded bool, encryptionKey []byte, secrets []models.SingleEnvironmentVariable) error {
	fileName := backupSecretsFileName(workspace, environment, secretsPath, expanded)
	secrets_backup_folder_name := "secrets-backup"

	_, fullConfigFileDirPath, err := GetFullConfigFilePath()
	if err != nil {
		return fmt.Errorf("WriteBackupSecrets: unable to get full config folder path [err=%s]", err)
	}

	// create secrets backup directory
	fullPathToSecretsBackupFolder := fmt.Sprintf("%s/%s", fullConfigFileDirPath, secrets_backup_folder_name)
	if _, err := os.Stat(fullPathToSecretsBackupFolder); errors.Is(err, os.ErrNotExist) {
		err := os.Mkdir(fullPathToSecretsBackupFolder, os.ModePerm)
		if err != nil {
			return err
		}
	}
	marshaledSecrets, _ := json.Marshal(secrets)
	result, err := crypto.EncryptSymmetric(marshaledSecrets, encryptionKey)
	if err != nil {
		return fmt.Errorf("WriteBackupSecrets: Unable to encrypt local secret backup to file [err=%s]", err)
	}
	listOfSecretsMarshalled, _ := json.Marshal(result)
	err = os.WriteFile(fmt.Sprintf("%s/%s", fullPathToSecretsBackupFolder, fileName), listOfSecretsMarshalled, 0600)
	if err != nil {
		return fmt.Errorf("WriteBackupSecrets: Unable to write backup secrets to file [err=%s]", err)
	}

	return nil
}

func ReadBackupSecrets(workspace string, environment string, secretsPath string, expanded bool, encryptionKey []byte) ([]models.SingleEnvironmentVariable, error) {
	fileName := backupSecretsFileName(workspace, environment, secretsPath, expanded)
	secrets_backup_folder_name := "secrets-backup"

	_, fullConfigFileDirPath, err := GetFullConfigFilePath()
	if err != nil {
		return nil, fmt.Errorf("ReadBackupSecrets: unable to write config file because an error occurred when getting config file path [err=%s]", err)
	}

	fullPathToSecretsBackupFolder := fmt.Sprintf("%s/%s", fullConfigFileDirPath, secrets_backup_folder_name)
	if _, err := os.Stat(fullPathToSecretsBackupFolder); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	encryptedBackupSecretsFilePath := fmt.Sprintf("%s/%s", fullPathToSecretsBackupFolder, fileName)

	encryptedBackupSecretsAsBytes, err := os.ReadFile(encryptedBackupSecretsFilePath)
	if err != nil {
		return nil, err
	}

	var encryptedBackUpSecrets models.SymmetricEncryptionResult
	err = json.Unmarshal(encryptedBackupSecretsAsBytes, &encryptedBackUpSecrets)
	if err != nil {
		return nil, fmt.Errorf("ReadBackupSecrets: unable to parse encrypted backup secrets. The secrets backup may be malformed [err=%s]", err)
	}

	result, err := crypto.DecryptSymmetric(encryptionKey, encryptedBackUpSecrets.CipherText, encryptedBackUpSecrets.AuthTag, encryptedBackUpSecrets.Nonce)
	if err != nil {
		return nil, fmt.Errorf("ReadBackupSecrets: unable to decrypt encrypted backup secrets [err=%s]", err)
	}
	var plainTextSecrets []models.SingleEnvironmentVariable
	_ = json.Unmarshal(result, &plainTextSecrets)

	return plainTextSecrets, nil

}

func DeleteBackupSecrets() error {
	secrets_backup_folder_name := "secrets-backup"

	_, fullConfigFileDirPath, err := GetFullConfigFilePath()
	if err != nil {
		return fmt.Errorf("ReadBackupSecrets: unable to write config file because an error occurred when getting config file path [err=%s]", err)
	}

	fullPathToSecretsBackupFolder := fmt.Sprintf("%s/%s", fullConfigFileDirPath, secrets_backup_folder_name)
	DeleteValueInKeyring(INFISICAL_BACKUP_SECRET)
	DeleteValueInKeyring(INFISICAL_BACKUP_SECRET_ENCRYPTION_KEY)

	return os.RemoveAll(fullPathToSecretsBackupFolder)
}

func environmentForGitBranch(workspaceFile models.WorkspaceConfigFile) (env, branch string) {
	if len(workspaceFile.GitBranchToEnvironmentMapping) == 0 {
		return "", ""
	}
	branch, err := getCurrentBranch()
	if err != nil {
		log.Debug().Msgf("environmentForGitBranch: [err=%s]", err)
		return "", ""
	}
	env, ok := workspaceFile.GitBranchToEnvironmentMapping[branch]
	log.Debug().Msgf("environmentForGitBranch: [env=%s] [ok=%t]", env, ok)
	if !ok {
		return "", ""
	}
	return env, branch
}

func isYAMLSecretsFile(fileName string) bool {
	return strings.HasSuffix(fileName, ".yaml") || strings.HasSuffix(fileName, ".yml")
}

// repeatedDotenvKey is the first key that appears twice in a .env file, read the way parseSecrets
// reads it, or "" when there's none.
func repeatedDotenvKey(content string) string {
	seen := map[string]bool{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		key, _, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		key = strings.TrimSpace(key)
		if seen[key] {
			return key
		}
		seen[key] = true
	}
	return ""
}

func parseSecrets(fileName string, content string) (map[string]string, error) {
	secrets := make(map[string]string)

	if isYAMLSecretsFile(fileName) {
		// Handle YAML secrets
		var yamlData map[string]interface{}
		if err := yaml.Unmarshal([]byte(content), &yamlData); err != nil {
			return nil, fmt.Errorf("failed to parse YAML file: %v", err)
		}

		for key, value := range yamlData {
			if strValue, ok := value.(string); ok {
				secrets[key] = strValue
			} else {
				return nil, fmt.Errorf("YAML secret '%s' must be a string", key)
			}
		}
	} else {
		// Handle .env files
		lines := strings.Split(content, "\n")

		for _, line := range lines {
			line = strings.TrimSpace(line)

			// Ignore empty lines and comments
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
				continue
			}

			// Ensure it's a valid key=value pair
			splitKeyValue := strings.SplitN(line, "=", 2)
			if len(splitKeyValue) != 2 {
				return nil, fmt.Errorf("invalid format, expected key=value in line: %s", line)
			}

			key, value := strings.TrimSpace(splitKeyValue[0]), strings.TrimSpace(splitKeyValue[1])

			// Handle quoted values
			if (strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`)) ||
				(strings.HasPrefix(value, `'`) && strings.HasSuffix(value, `'`)) {
				value = value[1 : len(value)-1] // Remove surrounding quotes
			}

			secrets[key] = value
		}
	}

	return secrets, nil
}

func validateSecretKey(key string) error {
	if key == "" {
		return errors.New("secret keys cannot be empty")
	}
	if unicode.IsNumber(rune(key[0])) {
		return fmt.Errorf("secret key '%s' cannot start with a number", key)
	}
	if strings.Contains(key, " ") {
		return fmt.Errorf("secret key '%s' cannot contain spaces", key)
	}
	return nil
}

// SecretWriteMode says which keys a write accepts: any (secrets set), only new ones (secrets create)
// or only existing ones (secrets update).
type SecretWriteMode int

const (
	SecretWriteUpsert SecretWriteMode = iota
	SecretWriteCreateOnly
	SecretWriteUpdateOnly
)

// SecretWriteConflict is returned before anything is written when keys are on the wrong side of a
// create-only or update-only write: Keys already exist for a create, or don't for an update.
type SecretWriteConflict struct {
	Mode SecretWriteMode
	Keys []string
}

func (e *SecretWriteConflict) Error() string {
	if e.Mode == SecretWriteCreateOnly {
		return fmt.Sprintf("secrets already exist: %s", strings.Join(e.Keys, ", "))
	}
	return fmt.Sprintf("secrets don't exist: %s", strings.Join(e.Keys, ", "))
}

// SecretWriteRepeated is returned before anything is written when a create-only or update-only write
// names the same key twice, which would otherwise write the first value and then fail on the second.
type SecretWriteRepeated struct {
	Key string
}

func (e *SecretWriteRepeated) Error() string {
	return fmt.Sprintf("secret %s is given more than once", e.Key)
}

// SecretArgProblem is what's wrong with one NAME=value argument.
type SecretArgProblem int

const (
	SecretArgNoName SecretArgProblem = iota
	SecretArgNoValue
	SecretArgNameStartsWithNumber
)

type SecretArgInvalid struct {
	Position int // 1-based, among the arguments, before the secrets read from a file
	Key      string
	Problem  SecretArgProblem
}

func (e *SecretArgInvalid) Error() string {
	if e.Problem == SecretArgNameStartsWithNumber {
		return "keys of secrets cannot start with a number. Modify the key name(s) and try again"
	}
	return "ensure that each secret has a none empty key and value. Modify the input and try again"
}

type SecretFileProblem int

const (
	SecretFileNotFound SecretFileProblem = iota
	SecretFileUnreadable
	SecretFileUnparsable
	SecretFileInvalidKey
	SecretFileEmptyValue
	SecretFileNoSecrets
)

// SecretFileInvalid is a --file whose secrets can't be written. Error returns the message set has
// always printed for it.
type SecretFileInvalid struct {
	File    string
	Key     string
	Problem SecretFileProblem
	message string
}

func (e *SecretFileInvalid) Error() string { return e.message }

// CollectSecretArgs checks the NAME=value arguments and adds the secrets in file to them, so
// WriteRawSecrets gets only secrets it can write. For create and update it also refuses a repeated
// name. It reads only local input, so a command runs it before any request
func CollectSecretArgs(mode SecretWriteMode, secretArgs []string, file string) ([]string, error) {
	for i, arg := range secretArgs {
		key, value, _ := strings.Cut(arg, "=")
		switch {
		case key == "":
			return nil, &SecretArgInvalid{Position: i + 1, Problem: SecretArgNoName}
		case value == "":
			return nil, &SecretArgInvalid{Position: i + 1, Key: key, Problem: SecretArgNoValue}
		case unicode.IsNumber(rune(key[0])):
			return nil, &SecretArgInvalid{Position: i + 1, Key: key, Problem: SecretArgNameStartsWithNumber}
		}
	}

	if file != "" {
		content, err := os.ReadFile(file)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, &SecretFileInvalid{File: file, Problem: SecretFileNotFound, message: "File does not exist"}
			}
			return nil, &SecretFileInvalid{File: file, Problem: SecretFileUnreadable, message: fmt.Sprintf("unable to process file [err=%v]", err)}
		}

		// parseSecrets keeps the last of repeated .env keys, as set always has. YAML rejects them itself.
		if mode != SecretWriteUpsert && !isYAMLSecretsFile(file) {
			if key := repeatedDotenvKey(string(content)); key != "" {
				return nil, &SecretWriteRepeated{Key: key}
			}
		}

		parsedSecrets, err := parseSecrets(file, string(content))
		if err != nil {
			return nil, &SecretFileInvalid{File: file, Problem: SecretFileUnparsable, message: fmt.Sprintf("error parsing secrets: %v", err)}
		}

		// Step 2: Validate secrets
		for key, value := range parsedSecrets {
			if err := validateSecretKey(key); err != nil {
				return nil, &SecretFileInvalid{File: file, Key: key, Problem: SecretFileInvalidKey, message: err.Error()}
			}
			if strings.TrimSpace(value) == "" {
				return nil, &SecretFileInvalid{File: file, Key: key, Problem: SecretFileEmptyValue, message: fmt.Sprintf("Secret key '%s' has an empty value", key)}
			}
			secretArgs = append(secretArgs, fmt.Sprintf("%s=%s", key, value))
		}

		if len(secretArgs) == 0 {
			return nil, &SecretFileInvalid{File: file, Problem: SecretFileNoSecrets, message: "no valid secrets found in the file"}
		}
	}

	if mode != SecretWriteUpsert {
		seen := make(map[string]bool, len(secretArgs))
		for _, arg := range secretArgs {
			key, _, _ := strings.Cut(arg, "=")
			if seen[key] {
				return nil, &SecretWriteRepeated{Key: key}
			}
			seen[key] = true
		}
	}

	return secretArgs, nil
}

// WriteRawSecrets writes secretArgs and returns what it did to each. With dryRun it sends only reads:
// it returns the same operations without creating a secret, changing one, or creating a tag.
func WriteRawSecrets(mode SecretWriteMode, secretArgs []string, secretType string, environmentName string, secretsPath string, projectId string, tokenDetails *models.TokenDetails, tagSlugs []string, dryRun bool) ([]models.SecretSetOperation, error) {
	if tokenDetails == nil {
		return nil, fmt.Errorf("unable to process set secret operations, token details are missing")
	}

	getAllEnvironmentVariablesRequest := models.GetAllSecretsParameters{Environment: environmentName, SecretsPath: secretsPath, WorkspaceId: projectId, IncludePersonalOverrides: secretType == "personal"}
	if tokenDetails.Type == UNIVERSAL_AUTH_TOKEN_IDENTIFIER {
		getAllEnvironmentVariablesRequest.UniversalAuthAccessToken = tokenDetails.Token
	}

	if tokenDetails.Type == SERVICE_TOKEN_IDENTIFIER {
		getAllEnvironmentVariablesRequest.InfisicalToken = tokenDetails.Token
	}

	httpClient, err := GetRestyClientWithCustomHeaders()
	if err != nil {
		return nil, fmt.Errorf("unable to get client with custom headers [err=%v]", err)
	}
	httpClient.SetAuthToken(tokenDetails.Token)
	httpClient.SetHeader("Accept", "application/json")

	// pull current secrets
	secrets, err := GetAllEnvironmentVariables(getAllEnvironmentVariablesRequest, "")
	if err != nil {
		// on 403, retry without secret values so users with only write + describe permissions can still set secrets
		var apiErr *api.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden {
			viewSecretValue := false
			getAllEnvironmentVariablesRequest.ViewSecretValue = &viewSecretValue

			secrets, err = GetAllEnvironmentVariables(getAllEnvironmentVariablesRequest, "")
		}
	}

	if err != nil {
		return nil, fmt.Errorf("unable to retrieve secrets [err=%w]", err)
	}

	sharedSecretMapByName := make(map[string]models.SingleEnvironmentVariable, len(secrets))
	personalSecretMapByName := make(map[string]models.SingleEnvironmentVariable, len(secrets))

	for _, secret := range secrets {
		if secret.Type == SECRET_TYPE_PERSONAL {
			personalSecretMapByName[secret.Key] = secret
		} else {
			sharedSecretMapByName[secret.Key] = secret
		}
	}

	// Checked before tags are created, so a refused create or update writes nothing at all.
	if mode != SecretWriteUpsert {
		existing := sharedSecretMapByName
		if secretType != SECRET_TYPE_SHARED {
			existing = personalSecretMapByName
		}
		conflict := &SecretWriteConflict{Mode: mode}
		for _, arg := range secretArgs {
			key, _, _ := strings.Cut(arg, "=")
			if _, exists := existing[key]; exists == (mode == SecretWriteCreateOnly) && !slices.Contains(conflict.Keys, key) {
				conflict.Keys = append(conflict.Keys, key)
			}
		}
		if len(conflict.Keys) > 0 {
			return nil, conflict
		}
	}

	uniqueSlugs := make(map[string]struct{}, len(tagSlugs))
	var cliProvidedTagIds []string
	for _, slug := range tagSlugs {
		if _, seen := uniqueSlugs[slug]; seen {
			continue
		}
		uniqueSlugs[slug] = struct{}{}
		if dryRun {
			tagID, err := lookUpTagID(httpClient, projectId, slug)
			if err != nil {
				return nil, err
			}
			cliProvidedTagIds = append(cliProvidedTagIds, tagID)
			continue
		}
		tag, err := GetOrCreateTag(httpClient, projectId, slug)
		if err != nil {
			return nil, err
		}
		cliProvidedTagIds = append(cliProvidedTagIds, tag.ID)
	}

	secretsToCreate := []api.RawSecret{}
	secretsToModify := []api.RawSecret{}
	secretOperations := []models.SecretSetOperation{}

	for _, arg := range secretArgs {
		key, value, _ := strings.Cut(arg, "=")

		var existingSecret models.SingleEnvironmentVariable
		var doesSecretExist bool

		if secretType == SECRET_TYPE_SHARED {
			existingSecret, doesSecretExist = sharedSecretMapByName[key]
		} else {
			existingSecret, doesSecretExist = personalSecretMapByName[key]
		}

		if doesSecretExist {
			// case: secret exists in project so it needs to be modified
			encryptedSecretDetails := api.RawSecret{
				ID:          existingSecret.ID,
				SecretValue: value,
				SecretKey:   key,
				Type:        existingSecret.Type,
				TagIDs:      cliProvidedTagIds,
			}

			existingTagIds := make(map[string]struct{}, len(existingSecret.Tags))
			for _, tag := range existingSecret.Tags {
				existingTagIds[tag.ID] = struct{}{}
			}

			tagsChanged := len(cliProvidedTagIds) > 0 && len(cliProvidedTagIds) != len(existingTagIds)
			if !tagsChanged {
				for _, id := range cliProvidedTagIds {
					if _, found := existingTagIds[id]; !found {
						tagsChanged = true
						break
					}
				}
			}

			// Only add to modifications if the value is different
			if existingSecret.Value != value || tagsChanged || existingSecret.SecretValueHidden {
				secretsToModify = append(secretsToModify, encryptedSecretDetails)
				message := "SECRET VALUE MODIFIED"
				if existingSecret.Value == value && !existingSecret.SecretValueHidden {
					// We only display SECRET TAGS UPDATED if the value has not changed
					// otherwise value changes should take precedence
					message = "SECRET TAGS MODIFIED"
				}
				secretOperations = append(secretOperations, models.SecretSetOperation{
					SecretKey:       key,
					SecretValue:     value,
					SecretOperation: message,
				})
			} else {
				// Current value is same as existing so no change
				secretOperations = append(secretOperations, models.SecretSetOperation{
					SecretKey:       key,
					SecretValue:     value,
					SecretOperation: "SECRET VALUE UNCHANGED",
				})
			}

		} else {
			// case: secret doesn't exist in project so it needs to be created
			encryptedSecretDetails := api.RawSecret{
				SecretKey:   key,
				SecretValue: value,
				Type:        secretType,
				TagIDs:      cliProvidedTagIds,
			}
			secretsToCreate = append(secretsToCreate, encryptedSecretDetails)
			secretOperations = append(secretOperations, models.SecretSetOperation{
				SecretKey:       key,
				SecretValue:     value,
				SecretOperation: "SECRET CREATED",
			})
		}
	}

	if dryRun {
		return secretOperations, nil
	}

	for _, secret := range secretsToCreate {
		createSecretRequest := api.CreateRawSecretV3Request{
			SecretName:  secret.SecretKey,
			SecretValue: secret.SecretValue,
			Type:        secret.Type,
			SecretPath:  secretsPath,
			WorkspaceID: projectId,
			Environment: environmentName,
			TagIDs:      secret.TagIDs,
		}

		err = api.CallCreateRawSecretsV3(httpClient, createSecretRequest)
		if err != nil {
			return nil, fmt.Errorf("unable to process new secret creations [err=%w]", err)
		}
	}

	for _, secret := range secretsToModify {
		updateSecretRequest := api.UpdateRawSecretByNameV3Request{
			SecretName:  secret.SecretKey,
			SecretValue: secret.SecretValue,
			SecretPath:  secretsPath,
			WorkspaceID: projectId,
			Environment: environmentName,
			Type:        secret.Type,
			TagIDs:      secret.TagIDs,
		}

		err = api.CallUpdateRawSecretsV3(httpClient, updateSecretRequest)
		if err != nil {
			return nil, fmt.Errorf("unable to process secret update request [err=%w]", err)
		}
	}

	return secretOperations, nil

}

// lookUpTagID is GetOrCreateTag for a dry run, which must not create the tag. A tag that doesn't exist
// yet gets an ID no secret can have, so a secret given it still reports its tags as modified.
func lookUpTagID(client *resty.Client, projectId string, slug string) (string, error) {
	tag, err := api.GetTagBySlug(client, projectId, slug)
	if err == nil {
		return tag.ID, nil
	}
	var apiErr *api.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		return "new-tag:" + slug, nil
	}
	return "", fmt.Errorf("unable to resolve tag slug %q [err=%w]", slug, err)
}

func GetOrCreateTag(client *resty.Client, projectId string, slug string) (api.SecretTag, error) {
	tag, err := api.GetTagBySlug(client, projectId, slug)
	if err == nil {
		return tag, nil
	}

	var apiErr *api.APIError
	if errors.As(err, &apiErr) {
		if apiErr.StatusCode == http.StatusNotFound {
			newTag, createErr := api.CreateTag(client, projectId, api.CreateTagRequest{
				Slug:  slug,
				Color: "",
			})
			if createErr != nil {
				return api.SecretTag{}, fmt.Errorf("could not create tag %q: [err=%w]", slug, createErr)
			}

			return newTag, nil
		}
	}

	return api.SecretTag{}, fmt.Errorf("unable to resolve tag slug %q [err=%w]", slug, err)
}
