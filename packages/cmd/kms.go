package cmd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/go-resty/resty/v2"
	"github.com/posthog/posthog-go"
	"github.com/spf13/cobra"
)

const kmsListPageSize = 100

var kmsCmd = &cobra.Command{
	Use:   "kms",
	Short: "Manage KMS keys and projects, and run a KMIP server",
	Long: `Create and manage KMS keys, use them to encrypt, decrypt, sign, verify and compute MACs, and run a
KMIP server for clients that speak KMIP.

Pass a key's ID, or its name together with --project-id or INFISICAL_KMS_PROJECT_ID.`,
	Example: `infisical kms projects get
infisical kms keys get --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e`,
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		cmd.Help()
	},
}

// kmsKeysCmd and kmsProjectsCmd never start a login when stdout is saved (kmsStdoutIsSaved), and
// kmsKmipCmd's domain error names only --domain (resolveDomain).
var kmsKeysCmd, kmsProjectsCmd, kmsKmipCmd *cobra.Command

func init() {
	kmsKeysCmd = buildKmsKeysCmd()
	kmsProjectsCmd = buildKmsProjectsCmd()
	kmsCmd.AddCommand(kmsKeysCmd)
	kmsCmd.AddCommand(kmsProjectsCmd)
	kmsKmipCmd = buildKmipCmd(kmsPrefix+" kmip", false)
	kmsCmd.AddCommand(kmsKmipCmd)
	RootCmd.AddCommand(kmsCmd)

	legacyKmip := buildKmipCmd("infisical kmip", true)
	legacyKmip.Hidden = true
	RootCmd.AddCommand(legacyKmip)
}

func addKmsCommonFlags(cmd *cobra.Command, outputDescription string) {
	addProductCommonFlags(cmd, outputDescription)
}

// kmsKeyProjectHelp is the --project-id help of a command that takes one key.
const kmsKeyProjectHelp = "ID of the KMS project, required to pass a key by its name. A key ID passed with this flag is refused when the key isn't in this project"

func addKmsProjectFlag(cmd *cobra.Command, help string) {
	cmd.Flags().String("project-id", "", fmt.Sprintf("%s. Defaults to %s", help, kmsProjectIDEnv))
}

// kmsHTTPClient is a variable so tests can see whether a command built the client.
var kmsHTTPClient = func(cmd *cobra.Command) *resty.Client {
	return secretsManagerHTTPClient(cmd, "use KMS keys")
}

// kmsStdoutIsSaved says a KMS command can't log in: the login prints to stdout, so its banner would
// land in front of the plaintext, ciphertext or signature being saved.
func kmsStdoutIsSaved(cmd *cobra.Command) bool {
	return (isUnder(cmd, kmsKeysCmd) || isUnder(cmd, kmsProjectsCmd)) && !stdoutIsTerminal()
}

func captureKmsEvent(command string, properties posthog.Properties) {
	captureProductEvent("kms", command, properties)
}

// printKmsFormatted is printFormattedOutput that fails the command when stdout can't take the whole
// result, so a script never reads a cut-off one.
func printKmsFormatted[T any](cmd *cobra.Command, outputFormat string, value T) {
	output, err := util.FormatOutput(outputFormat, value, nil)
	if err != nil {
		exitKmsError(cmd, err, "Unable to format output")
	}
	if _, err := util.GetStdoutWriter().Write([]byte(output)); err != nil {
		exitKmsError(cmd, fmt.Errorf("unable to write to stdout: %w", err))
	}
}

func exitKmsError(cmd *cobra.Command, err error, messages ...string) {
	exitWithInstanceError(cmd, kmsPrefix, err, messages...)
}

// resolveKmsProjectID reads --project-id, then INFISICAL_KMS_PROJECT_ID when allowEnv is set. It
// never reads INFISICAL_PROJECT_ID or .infisical.yaml, which name Secrets Management projects.
// forKeyName says the project is for looking up a key by name, which a key ID would also do.
func resolveKmsProjectID(cmd *cobra.Command, allowEnv, forKeyName bool) (string, *util.CLIError) {
	if cmd.Flags().Changed("project-id") {
		value, _ := cmd.Flags().GetString("project-id")
		if value = strings.TrimSpace(value); value == "" {
			return "", errKmsEmptyProjectID(allowEnv)
		}
		return kmsProjectIDFrom(value, "--project-id")
	}
	if !allowEnv {
		return "", errKmsDeleteProjectRequired()
	}
	if value := strings.TrimSpace(os.Getenv(kmsProjectIDEnv)); value != "" {
		return kmsProjectIDFrom(value, kmsProjectIDEnv)
	}
	return "", errKmsProjectRequired(forKeyName)
}

func kmsProjectIDFrom(value, source string) (string, *util.CLIError) {
	id, ok := pkiID(value)
	if !ok {
		return "", errKmsInvalidProjectID(value, source)
	}
	return id, nil
}

// kmsKeyName matches what the backend accepts as a key name. Anything else is refused before it's
// sent, so a value pasted by mistake, such as a token, never reaches a request URL.
var kmsKeyName = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// resolveKmsKey finds the key a command acts on: by ID with no project needed, or by name in the
// project from resolveKmsProjectID.
func resolveKmsKey(cmd *cobra.Command, client *resty.Client, nameOrID string, allowEnv bool) api.KmsKey {
	key, err := lookupKmsKey(cmd, client, nameOrID, allowEnv)
	if err != nil {
		exitKmsError(cmd, err, "Unable to get the key")
	}
	return key
}

// A key passed by its ID together with --project-id is refused when it is in another project, so a
// stale ID can't act on a key the user didn't mean, such as a production key in a staging cleanup.
func lookupKmsKey(cmd *cobra.Command, client *resty.Client, nameOrID string, allowEnv bool) (api.KmsKey, error) {
	nameOrID = strings.TrimSpace(nameOrID)
	if id, ok := pkiID(nameOrID); ok {
		projectID, invalid := kmsProjectFlag(cmd, allowEnv)
		if invalid != nil {
			return api.KmsKey{}, invalid
		}
		key, err := api.CallGetKmsKey(client, id)
		if err != nil {
			return key, classifyKmsError(err, func(cause error) *util.CLIError {
				return errKmsKeyNotFound(id, projectID, cause)
			})
		}
		if projectID != "" && key.ProjectID != projectID {
			return api.KmsKey{}, errKmsKeyNotFound(id, projectID, nil)
		}
		return key, nil
	}
	if !kmsKeyName.MatchString(nameOrID) {
		projectID, _ := resolveKmsProjectID(cmd, allowEnv, true)
		return api.KmsKey{}, errKmsInvalidKey(nameOrID, projectID)
	}
	projectID, invalid := resolveKmsProjectID(cmd, allowEnv, true)
	if invalid != nil {
		return api.KmsKey{}, invalid
	}
	key, err := api.CallGetKmsKeyByName(client, projectID, nameOrID)
	if err != nil {
		return key, classifyKmsError(err, func(cause error) *util.CLIError {
			return errKmsKeyNotFound(nameOrID, projectID, cause)
		})
	}
	return key, nil
}

// checkKmsKeyArg refuses a key that lookupKmsKey would refuse before any request. Commands call it
// before building the client, which can already ask Infisical about the organization, so these
// errors stay true when they say nothing was sent.
func checkKmsKeyArg(cmd *cobra.Command, nameOrID string, allowEnv bool) {
	nameOrID = strings.TrimSpace(nameOrID)
	var invalid *util.CLIError
	if _, ok := pkiID(nameOrID); ok {
		_, invalid = kmsProjectFlag(cmd, allowEnv)
	} else if !kmsKeyName.MatchString(nameOrID) {
		projectID, _ := resolveKmsProjectID(cmd, allowEnv, true)
		invalid = errKmsInvalidKey(nameOrID, projectID)
	} else {
		_, invalid = resolveKmsProjectID(cmd, allowEnv, true)
	}
	if invalid != nil {
		exitKmsError(cmd, invalid)
	}
}

// kmsProjectFlag is the project in --project-id, or "" when the flag isn't passed.
func kmsProjectFlag(cmd *cobra.Command, allowEnv bool) (string, *util.CLIError) {
	if !cmd.Flags().Changed("project-id") {
		return "", nil
	}
	return resolveKmsProjectID(cmd, allowEnv, true)
}

// kmsKeyIDOnly returns the key ID to act on without reading the key, so a role that may rotate,
// update or delete a key but not read it can still do so by ID. ok is false when the key has to be
// read: it is passed by name, or --project-id was passed and the key must be checked against it.
func kmsKeyIDOnly(cmd *cobra.Command, nameOrID string) (id string, ok bool) {
	if cmd.Flags().Changed("project-id") {
		return "", false
	}
	return pkiID(strings.TrimSpace(nameOrID))
}

// classifyKmsKeyError is classifyKmsError for a call about the key with this ID. It is nil for a nil err.
func classifyKmsKeyError(err error, keyID string) error {
	if err == nil {
		return nil
	}
	return classifyKmsError(err, func(cause error) *util.CLIError {
		return errKmsKeyNotFound(keyID, "", cause)
	})
}

func addKmsOutputFileFlags(cmd *cobra.Command, flag, description string) {
	cmd.Flags().String(flag, "", description+" (a new file gets mode 0600)")
	cmd.Flags().Bool("force", false, "Replace the file if it already exists")
}

// writeKmsOutputFile writes contents to the path in --<flag>. A new file gets mode 0600, and an
// existing one is replaced only with --force, through a temporary file in its directory, so it is
// never left half written and ends up 0600 too.
func writeKmsOutputFile(cmd *cobra.Command, flag, path string, contents []byte) error {
	force, _ := cmd.Flags().GetBool("force")
	resolved, err := osPath(path)
	if err != nil {
		return outputFileError(flag, path, err)
	}
	info, err := os.Stat(resolved)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		created, writeErr := writeNewFile(path, string(contents))
		if writeErr != nil {
			if created {
				if removeErr := removeIfThere(resolved); removeErr != nil {
					return outputFileError(flag, path, fmt.Errorf("%s, and the partly written file couldn't be removed (%s)", pathErrorReason(writeErr), pathErrorReason(removeErr)))
				}
			}
			if errors.Is(writeErr, fs.ErrExist) {
				return errKmsOutputFileAppeared(flag, path, true)
			}
			return outputFileError(flag, path, writeErr)
		}
		return nil
	case err != nil:
		return outputFileError(flag, path, err)
	case !info.Mode().IsRegular():
		return errKmsOutputFileAppeared(flag, path, false)
	case !force:
		return errKmsOutputFileAppeared(flag, path, true)
	}

	target, err := forcedTarget(path)
	if err != nil {
		return outputFileError(flag, path, err)
	}
	if err := util.WriteFileAtomic(target, contents, 0600); err != nil {
		return outputFileError(flag, path, err)
	}
	return nil
}

// errKmsOutputFileAppeared is for a file created while the request ran, after checkKmsOutputFile
// found the path free: unlike errOutputFileExists, the request was sent.
func errKmsOutputFileAppeared(flag, path string, file bool) *util.CLIError {
	advice := "run the command again with --force to overwrite it, or with another path"
	if !file {
		advice = "it isn't a file, so run the command again with another path"
	}
	return &util.CLIError{Code: errCodeInvalidFlagValue,
		Message: fmt.Sprintf("--%s %s was created while the request ran, so the result wasn't written: %s.", flag, quotedPath(path), advice)}
}

// checkKmsOutputFile refuses, before anything is sent, a path that can't be written as a file, and an
// existing file without --force.
func checkKmsOutputFile(cmd *cobra.Command, flag, path string) error {
	force, _ := cmd.Flags().GetBool("force")
	if err := checkOutputFile(flag, path, force); err != nil {
		return err
	}
	// Only an existing file is replaced through forcedTarget; a missing one is created with its directory.
	if _, err := os.Lstat(path); err == nil && force {
		if _, err := forcedTarget(path); err != nil {
			return errUnwritableOutput(flag, path, err)
		}
	}
	return nil
}
