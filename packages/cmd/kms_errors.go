package cmd

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
)

const (
	errCodeKeyNotFound       = "key_not_found"
	errCodeSignatureInvalid  = "signature_invalid"
	kmsPrefix                = "infisical kms"
	kmsProjectIDEnv          = "INFISICAL_KMS_PROJECT_ID"
	kmsProjectType           = "kms"
	kmsProjectsGetCommand    = kmsPrefix + " projects get"
	kmsProjectsGetPurpose    = "To see your KMS projects and their IDs"
	kmsPermissionAdminTarget = "an admin of the KMS project"
)

var kmsErrorCodes = []string{errCodeKeyNotFound, errCodeSignatureInvalid}

// classifyKmsError is classifyAPIError for KMS: the project errors classifyAPIError builds suggest
// secrets-manager commands, which can't list or fix a KMS project.
func classifyKmsError(err error, notFound func(cause error) *util.CLIError) error {
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) {
		return err
	}
	switch {
	case apiErr.StatusCode == 401, apiErr.StatusCode == 403 && apiErr.Name == "TokenError":
		return errAuthRequired(err)
	case apiErr.StatusCode == 403 && (apiErr.Name == "ForbiddenError" || apiErr.Name == "PermissionDenied"):
		return &util.CLIError{Code: errCodePermissionDenied, Cause: err,
			Message: fmt.Sprintf("You don't have permission to do this (%s). Ask %s for access.", util.SanitizeDisplay(strings.TrimSuffix(apiErr.ErrorMessage, ".")), kmsPermissionAdminTarget)}
	case notFound != nil && !isInfisicalRouteMissing(err) && (apiErr.StatusCode == 404 || apiErr.StatusCode == 403 && apiErr.Name == "ProjectMembershipNotFound"):
		return notFound(err)
	}
	return err
}

func kmsProjectNext() []util.NextStep {
	return []util.NextStep{{Purpose: kmsProjectsGetPurpose, Command: kmsProjectsGetCommand}}
}

func errKmsProjectRequired(forKeyName bool) *util.CLIError {
	message := fmt.Sprintf("No KMS project is set: pass --project-id, or set %s.", kmsProjectIDEnv)
	if forKeyName {
		message = fmt.Sprintf("A key name needs a KMS project: pass --project-id, set %s, or pass the key's ID instead of its name.", kmsProjectIDEnv)
	}
	return &util.CLIError{Code: errCodeProjectRequired, Message: message, Next: kmsProjectNext()}
}

// errKmsDeleteProjectRequired is for a delete by name without --project-id: a delete never uses the
// variable (CLI.md), so it can't act on a project the user didn't type.
func errKmsDeleteProjectRequired() *util.CLIError {
	return &util.CLIError{Code: errCodeProjectRequired,
		Message: fmt.Sprintf("Deleting a key by name needs --project-id: a delete never uses %s. Pass --project-id, or the key's ID instead of its name.", kmsProjectIDEnv),
		Next:    kmsProjectNext()}
}

// allowEnv is false for a delete, which never reads the variable.
func errKmsEmptyProjectID(allowEnv bool) *util.CLIError {
	message := fmt.Sprintf("--project-id was given but is empty: pass the KMS project's ID, or drop the flag and set %s.", kmsProjectIDEnv)
	if !allowEnv {
		message = "--project-id was given but is empty: pass the KMS project's ID, or the key's ID instead of its name."
	}
	return &util.CLIError{Code: errCodeInvalidFlagValue, Message: message, Next: kmsProjectNext()}
}

func errKmsInvalidProjectID(value, source string) *util.CLIError {
	return &util.CLIError{Code: errCodeInvalidProjectID,
		Message: fmt.Sprintf("%s from %s is not a project ID: pass the ID of a KMS project, not its name or slug.", quoted(value, "project ID"), source),
		Next:    kmsProjectNext()}
}

func errKmsProjectNotFound(project string, cause error) *util.CLIError {
	return &util.CLIError{Code: errCodeProjectNotFound, Cause: cause,
		Message: fmt.Sprintf("KMS project %s doesn't exist, or you don't have access to it.", quoted(project, "project")),
		Next:    kmsProjectNext()}
}

func errKmsProjectTypeNotSupported(projectName, projectType string) *util.CLIError {
	return &util.CLIError{Code: errCodeProjectTypeNotSupported,
		Message: fmt.Sprintf("%s is a %s project, and kms commands only work with KMS projects.", quoted(projectName, "project"), util.SanitizeDisplay(projectType)),
		Next:    kmsProjectNext()}
}

// projectID is "" for a key given by ID, whose project the CLI doesn't know.
func errKmsKeyNotFound(key, projectID string, cause error) *util.CLIError {
	where := ""
	next := kmsProjectNext()
	if projectID != "" {
		where = " in project " + quoted(projectID, "project-id")
		next = append([]util.NextStep{{Purpose: "To see the project's keys", Command: kmsPrefix + " keys get --project-id " + util.SuggestedValue(projectID, "project-id")}}, kmsProjectNext()...)
	}
	return &util.CLIError{Code: errCodeKeyNotFound, Cause: cause,
		Message: fmt.Sprintf("Key %s doesn't exist%s, or you don't have access to it.", quoted(key, "key"), where),
		Next:    next}
}

// what is "signature" or "MAC".
func errKmsSignatureInvalid(what, key string) *util.CLIError {
	return &util.CLIError{Code: errCodeSignatureInvalid,
		Message: fmt.Sprintf("The %s doesn't match the data for key %s. Check that the data, the %s and the key are the ones used to create it.", what, quoted(key, "key"), what)}
}

func errKmsInvalidKey(value string) *util.CLIError {
	return &util.CLIError{Code: errCodeInvalidArgument,
		Message: fmt.Sprintf("%s isn't a key name or ID: pass the key's ID, or its name with --project-id. Nothing was sent.", quoted(value, "key"))}
}
