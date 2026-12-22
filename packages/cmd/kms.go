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
const kmsKeyProjectHelp = "ID of the KMS project, required to pass a key by its name (defaults to " + kmsProjectIDEnv + "). A key ID passed with this flag is refused when the key isn't in this project, which takes permission to read the key"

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

// kmsKeyRef is a key argument checked before any input is read or any request is made: a key ID, or
// a key name with its project. A key ID's ProjectID comes only from --project-id, and asks for the
// key to be read and checked against that project.
type kmsKeyRef struct {
	ID, Name, ProjectID string
}

// readsKey says the key is read before it is used: it is named by its name, or its ID came with
// --project-id. A key ID alone is used as it is, so a role that may use or change a key but not read
// it, such as Cryptographic Operator, can pass its ID.
func (r kmsKeyRef) readsKey() bool {
	return r.ID == "" || r.ProjectID != ""
}

// parseKmsKeyRef is the one place a key argument and its project are checked. Commands call it before
// reading their input and before building the client, which can already ask Infisical about the
// organization, so its errors stay true when they say nothing was sent.
func parseKmsKeyRef(cmd *cobra.Command, arg string, allowEnv bool) kmsKeyRef {
	arg = strings.TrimSpace(arg)
	var ref kmsKeyRef
	var invalid *util.CLIError
	if id, ok := pkiID(arg); ok {
		ref.ID = id
		if cmd.Flags().Changed("project-id") {
			value, _ := cmd.Flags().GetString("project-id")
			if value = strings.TrimSpace(value); value == "" {
				invalid = errKmsEmptyKeyIDProject()
			} else {
				ref.ProjectID, invalid = kmsProjectIDFrom(value, "--project-id")
			}
		}
	} else if !kmsKeyName.MatchString(arg) {
		projectID, _ := resolveKmsProjectID(cmd, allowEnv, true)
		invalid = errKmsInvalidKey(arg, projectID)
	} else {
		ref.Name = arg
		ref.ProjectID, invalid = resolveKmsProjectID(cmd, allowEnv, true)
	}
	if invalid != nil {
		exitKmsError(cmd, invalid)
	}
	return ref
}

func resolveKmsKey(cmd *cobra.Command, client *resty.Client, ref kmsKeyRef) api.KmsKey {
	key, err := lookupKmsKey(client, ref)
	if err != nil {
		exitKmsError(cmd, err, "Unable to get the key")
	}
	return key
}

// A key ID with --project-id is refused when the key is in another project, so a stale ID can't act
// on a key the user didn't mean, such as a production key in a staging cleanup. A key found by name is
// checked too, so an answer for another key or project is never used.
func lookupKmsKey(client *resty.Client, ref kmsKeyRef) (api.KmsKey, error) {
	keyName := ref.Name
	var key api.KmsKey
	var err error
	if ref.ID != "" {
		keyName = ref.ID
		key, err = api.CallGetKmsKey(client, ref.ID)
	} else {
		key, err = api.CallGetKmsKeyByName(client, ref.ProjectID, ref.Name)
	}
	if err != nil {
		return key, classifyKmsError(err, func(cause error) *util.CLIError {
			return errKmsKeyNotFound(keyName, ref.ProjectID, cause)
		})
	}
	if (ref.ProjectID != "" && key.ProjectID != ref.ProjectID) || (ref.ID == "" && key.Name != ref.Name) {
		return api.KmsKey{}, errKmsKeyNotFound(keyName, ref.ProjectID, nil)
	}
	return key, nil
}

// classifyKmsKeyError is classifyKmsError for a call about the key with this ID. It is nil for a nil err.
// exitIfKmsChangeTimedOut stops with the command that checks the key when a change got no answer in
// time: it may have been made, and running it again can make it twice, such as a second rotation.
// projectID is only for a key passed by its name.
func exitIfKmsChangeTimedOut(cmd *cobra.Command, err error, key, projectID string) {
	if timedOut := kmsChangeTimedOut(cmd, err, key, projectID); timedOut != nil {
		exitKmsError(cmd, timedOut)
	}
}

func kmsChangeTimedOut(cmd *cobra.Command, err error, key, projectID string) error {
	var timeout *api.KmsTimeoutError
	if !errors.As(err, &timeout) {
		return nil
	}
	check := kmsPrefix + " keys get " + util.SuggestedValue(key, "key")
	if projectID != "" {
		check += " --project-id " + util.SuggestedValue(projectID, "project-id")
	}
	return fmt.Errorf("Infisical didn't answer within %s, so the change may have been made. Run %s -o json%s to check the key before you run the command again", timeout.Timeout, check, instanceFlags(cmd))
}

func classifyKmsKeyError(err error, keyID, projectID string) error {
	if err == nil {
		return nil
	}
	return classifyKmsError(err, func(cause error) *util.CLIError {
		return errKmsKeyNotFound(keyID, projectID, cause)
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
