package cmd

import (
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strconv"
	"strings"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/Infisical/infisical-merge/packages/visualize"
	"github.com/go-resty/resty/v2"
	"github.com/posthog/posthog-go"
	"github.com/spf13/cobra"
)

const (
	kmsUsageEncryptDecrypt = "encrypt-decrypt"
	kmsUsageSignVerify     = "sign-verify"
	kmsUsageMac            = "generate-verify-mac"
	kmsUsageEncapsulate    = "encapsulate-decapsulate"
)

// kmsKeyAlgorithms is every algorithm the API takes for a new key, with the one usage it allows
// (cmek-router.ts, the create key route).
var kmsKeyAlgorithms = []struct{ Name, Usage string }{
	{"aes-256-gcm", kmsUsageEncryptDecrypt},
	{"aes-128-gcm", kmsUsageEncryptDecrypt},
	{"RSA_2048", kmsUsageSignVerify},
	{"RSA_4096", kmsUsageSignVerify},
	{"ECC_NIST_P256", kmsUsageSignVerify},
	{"ECC_NIST_P384", kmsUsageSignVerify},
	{"ECC_NIST_P521", kmsUsageSignVerify},
	{"ED25519", kmsUsageSignVerify},
	{"ML_DSA_44", kmsUsageSignVerify},
	{"ML_DSA_65", kmsUsageSignVerify},
	{"ML_DSA_87", kmsUsageSignVerify},
	{"HMAC_SHA_1", kmsUsageMac},
	{"HMAC_SHA_224", kmsUsageMac},
	{"HMAC_SHA_256", kmsUsageMac},
	{"HMAC_SHA_384", kmsUsageMac},
	{"HMAC_SHA_512", kmsUsageMac},
}

func kmsKeyAlgorithmNames() []string {
	names := make([]string, len(kmsKeyAlgorithms))
	for i, algorithm := range kmsKeyAlgorithms {
		names[i] = algorithm.Name
	}
	return names
}

// kmsKeyAlgorithm takes the algorithm in any letter case and returns it as the API spells it.
func kmsKeyAlgorithm(value string) (name, usage string, ok bool) {
	for _, algorithm := range kmsKeyAlgorithms {
		if strings.EqualFold(algorithm.Name, strings.TrimSpace(value)) {
			return algorithm.Name, algorithm.Usage, true
		}
	}
	return "", "", false
}

const kmsKeyArgHelp = `Pass the key's ID, or its name together with --project-id or INFISICAL_KMS_PROJECT_ID.`

func buildKmsKeysCmd() *cobra.Command {
	keysCmd := &cobra.Command{
		Use:   "keys",
		Short: "Manage KMS keys and use them on data",
		Long: `Create, update, rotate and delete KMS keys, and use them on data.

` + kmsKeyArgHelp,
		Example: `infisical kms keys get --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e
infisical kms keys create payments --algorithm aes-256-gcm --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			cmd.Help()
		},
	}

	getCmd := &cobra.Command{
		Use:   "get [key]",
		Short: "List the keys of a project, or show one key",
		Long: `List the keys of a KMS project, or show one key.

` + kmsKeyArgHelp + `

With a sign-verify or encapsulate-decapsulate key, --output-public-key-file writes its public key to a file as PEM.`,
		Example: `# The keys of a project
infisical kms keys get --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e

# One key, by name
infisical kms keys get payments --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e -o json

# The public key of a signing key, by ID
infisical kms keys get 9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e --output-public-key-file signing.pub.pem`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.MaximumNArgs(1),
		Run:                   runKmsKeysGet,
		Annotations:           serviceTokenUnsupported,
	}
	addKmsProjectFlag(getCmd, "ID of the KMS project, required to list its keys or to pass a key by its name. A key ID passed with this flag is refused when the key isn't in this project")
	addKmsOutputFileFlags(getCmd, "output-public-key-file", "Write the key's public key to this file as PEM. Only for a sign-verify or encapsulate-decapsulate key")
	addKmsCommonFlags(getCmd, "The output to format the keys in")
	keysCmd.AddCommand(getCmd)

	createCmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a key",
		Long: `Create a key in a KMS project.

The algorithm sets what the key is for:
  aes-256-gcm, aes-128-gcm                    encrypt and decrypt
  RSA_*, ECC_NIST_*, ED25519, ML_DSA_*        sign and verify
  HMAC_SHA_*                                  generate and verify MACs`,
		Example: `infisical kms keys create payments --algorithm aes-256-gcm --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e
infisical kms keys create release-signing --algorithm ECC_NIST_P256 --description "Signs release artifacts" --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.ExactArgs(1),
		Run:                   runKmsKeysCreate,
		Annotations:           serviceTokenUnsupported,
	}
	createCmd.Flags().String("algorithm", "", "Algorithm of the key, required: "+strings.Join(kmsKeyAlgorithmNames(), ", "))
	createCmd.Flags().String("description", "", "Description of the key")
	createCmd.Flags().Bool("exportable", true, "Let the key material be exported. Pass --exportable=false for a key whose material never leaves KMS; it can't be changed later")
	addKmsProjectFlag(createCmd, "ID of the KMS project to create the key in, required")
	addKmsCommonFlags(createCmd, "The output to format the created key in")
	keysCmd.AddCommand(createCmd)

	updateCmd := &cobra.Command{
		Use:   "update <key>",
		Short: "Rename a key, change its description, or turn it on or off",
		Long: `Rename a key, change its description, or turn it on or off. A disabled key can't be used on data.

` + kmsKeyArgHelp,
		Example: `infisical kms keys update payments --description "Payment card data" --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e
infisical kms keys update 9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e --enabled=false`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.ExactArgs(1),
		Run:                   runKmsKeysUpdate,
		Annotations:           serviceTokenUnsupported,
	}
	updateCmd.Flags().String("name", "", "New name of the key")
	updateCmd.Flags().String("description", "", "New description of the key. Pass an empty value to clear it")
	updateCmd.Flags().Bool("enabled", true, "Turn the key on (--enabled) or off (--enabled=false)")
	updateCmd.Flags().String("project-id", "", kmsKeyProjectHelp)
	addKmsCommonFlags(updateCmd, "The output to format the updated key in")
	keysCmd.AddCommand(updateCmd)

	deleteCmd := &cobra.Command{
		Use:   "delete <key>",
		Short: "Delete a key",
		Long: `Delete a key permanently. Data it encrypted can't be decrypted any more, and signatures it made can't be verified with it.

Pass the key's ID, or its name together with --project-id. A delete never uses INFISICAL_KMS_PROJECT_ID.`,
		Example: `infisical kms keys delete payments --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e
infisical kms keys delete 9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e --yes`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.ExactArgs(1),
		Run:                   runKmsKeysDelete,
		Annotations:           serviceTokenUnsupported,
	}
	deleteCmd.Flags().String("project-id", "", "ID of the KMS project, required to pass the key by its name. A key ID passed with this flag is refused when the key isn't in this project")
	addConfirmFlags(deleteCmd)
	addKmsCommonFlags(deleteCmd, "The output to format the deleted key in")
	keysCmd.AddCommand(deleteCmd)

	rotateCmd := &cobra.Command{
		Use:   "rotate <key>",
		Short: "Give an encrypt-decrypt key new key material",
		Long: `Give an encrypt-decrypt key new key material. New data uses the new version, and data from earlier versions still decrypts.

` + kmsKeyArgHelp,
		Example:               `infisical kms keys rotate payments --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.ExactArgs(1),
		Run:                   runKmsKeysRotate,
		Annotations:           serviceTokenUnsupported,
	}
	rotateCmd.Flags().String("project-id", "", kmsKeyProjectHelp)
	addKmsCommonFlags(rotateCmd, "The output to format the rotated key in")
	keysCmd.AddCommand(rotateCmd)

	addKmsCryptoCmds(keysCmd)

	return keysCmd
}

var kmsKeyHeaders = []string{"NAME", "ID", "ALGORITHM", "USAGE", "VERSION", "STATUS"}

func kmsKeyRow(key api.KmsKey) []string {
	status := "enabled"
	if key.IsDisabled {
		status = "disabled"
	}
	return []string{util.SanitizeDisplay(key.Name), util.SanitizeDisplay(key.ID), util.SanitizeDisplay(key.Algorithm),
		util.SanitizeDisplay(key.KeyUsage), strconv.Itoa(key.Version), status}
}

func printKmsKey(cmd *cobra.Command, outputFormat string, key api.KmsKey) {
	if outputFormat != "" {
		printKmsFormatted(cmd, outputFormat, key)
		return
	}
	visualize.GenericTable(kmsKeyHeaders, [][]string{kmsKeyRow(key)})
}

func kmsOutputFormat(cmd *cobra.Command) string {
	return crudOutputFormat(cmd, "keys")
}

func runKmsKeysGet(cmd *cobra.Command, args []string) {
	outputFormat := kmsOutputFormat(cmd)
	publicKeyFile, _ := cmd.Flags().GetString("output-public-key-file")
	if cmd.Flags().Changed("output-public-key-file") && strings.TrimSpace(publicKeyFile) == "" {
		exitKmsError(cmd, errEmptyCertFlag("output-public-key-file"))
	}

	if len(args) == 0 {
		rejectFlagsWithoutID(cmd, []string{"output-public-key-file", "force"}, "needs one key: pass the key's name or ID")
		listKmsKeys(cmd, outputFormat)
		return
	}

	if publicKeyFile != "" {
		if err := checkKmsOutputFile(cmd, "output-public-key-file", publicKeyFile); err != nil {
			exitKmsError(cmd, err)
		}
	}
	ref := parseKmsKeyRef(cmd, args[0], true)
	client := kmsHTTPClient(cmd)
	// The Cryptographic Operator role may fetch a public key but not read the key, so a file-only
	// export by ID skips the read.
	if !ref.readsKey() && publicKeyFile != "" && outputFormat == "" {
		writeKmsPublicKey(cmd, client, ref.ID, ref.ProjectID, publicKeyFile)
		printProjectsTip(cmd, fmt.Sprintf("Wrote the public key to %s.", quotedPath(publicKeyFile)))
		captureKmsEvent("keys get", posthog.NewProperties().Set("publicKeyFile", true))
		return
	}
	key := resolveKmsKey(cmd, client, ref)

	if publicKeyFile != "" {
		if key.KeyUsage != kmsUsageSignVerify && key.KeyUsage != kmsUsageEncapsulate {
			exitKmsError(cmd, &util.CLIError{Code: errCodeInvalidFlagValue,
				Message: fmt.Sprintf("--output-public-key-file only works with a sign-verify or encapsulate-decapsulate key, and key %s is for %s. No file was written.", quoted(key.Name, "key"), util.SanitizeDisplay(key.KeyUsage))})
		}
		writeKmsPublicKey(cmd, client, key.ID, key.ProjectID, publicKeyFile)
	}

	printKmsKey(cmd, outputFormat, key)
	if publicKeyFile != "" && outputFormat == "" {
		printProjectsTip(cmd, fmt.Sprintf("Wrote the public key to %s.", quotedPath(publicKeyFile)))
	}
	captureKmsEvent("keys get", posthog.NewProperties().Set("publicKeyFile", publicKeyFile != ""))
}

func writeKmsPublicKey(cmd *cobra.Command, client *resty.Client, keyID, projectID, path string) {
	publicKey, err := api.CallGetKmsPublicKey(client, keyID)
	if err != nil {
		exitKmsError(cmd, classifyKmsKeyError(err, keyID, projectID), "Unable to get the public key")
	}
	der, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil {
		exitKmsError(cmd, fmt.Errorf("the public key Infisical returned isn't base64: %w", err))
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if err := writeKmsOutputFile(cmd, "output-public-key-file", path, encoded); err != nil {
		exitKmsError(cmd, err)
	}
}

func listKmsKeys(cmd *cobra.Command, outputFormat string) {
	projectID, invalid := resolveKmsProjectID(cmd, true, false)
	if invalid != nil {
		exitKmsError(cmd, invalid)
	}
	client := kmsHTTPClient(cmd)
	keys, err := collectPages(func(offset int) ([]api.KmsKey, int, error) {
		return api.CallListKmsKeys(client, projectID, offset, kmsListPageSize)
	})
	if err != nil {
		exitKmsError(cmd, classifyKmsError(err, func(cause error) *util.CLIError {
			return errKmsProjectNotFound(projectID, cause)
		}), "Unable to list the keys")
	}

	switch {
	case outputFormat != "":
		if keys == nil {
			keys = []api.KmsKey{}
		}
		printKmsFormatted(cmd, outputFormat, keys)
	case len(keys) == 0:
		printProjectsTip(cmd, fmt.Sprintf("No keys in this project. Create one with [%s keys create <name> --algorithm aes-256-gcm --project-id %s%s].", kmsPrefix, projectID, instanceFlags(cmd)))
	default:
		rows := make([][]string, len(keys))
		for i, key := range keys {
			rows[i] = kmsKeyRow(key)
		}
		visualize.GenericTable(kmsKeyHeaders, rows)
	}
	captureKmsEvent("keys get", posthog.NewProperties().Set("keyCount", len(keys)))
}

func runKmsKeysCreate(cmd *cobra.Command, args []string) {
	outputFormat := kmsOutputFormat(cmd)
	name := strings.TrimSpace(args[0])
	if name == "" {
		exitKmsError(cmd, &util.CLIError{Code: errCodeInvalidArgument, Message: "The key name can't be empty: pass the name of the new key. Nothing was sent."})
	}
	value, _ := cmd.Flags().GetString("algorithm")
	if strings.TrimSpace(value) == "" {
		exitKmsError(cmd, errFlagRequired("algorithm", "the key's algorithm, one of "+strings.Join(kmsKeyAlgorithmNames(), ", ")))
	}
	algorithm, usage, ok := kmsKeyAlgorithm(value)
	if !ok {
		exitKmsError(cmd, errInvalidChoice("algorithm", value, kmsKeyAlgorithmNames()))
	}
	description, _ := cmd.Flags().GetString("description")
	projectID, invalid := resolveKmsProjectID(cmd, true, false)
	if invalid != nil {
		exitKmsError(cmd, invalid)
	}
	request := api.CreateKmsKeyRequest{
		ProjectID:           projectID,
		Name:                name,
		Description:         strings.TrimSpace(description),
		KeyUsage:            usage,
		Algorithm:           algorithm,
		EncryptionAlgorithm: algorithm,
	}
	if cmd.Flags().Changed("exportable") {
		exportable, _ := cmd.Flags().GetBool("exportable")
		request.IsExportable = &exportable
	}

	key, err := api.CallCreateKmsKey(kmsHTTPClient(cmd), request)
	if err != nil {
		exitIfKmsChangeTimedOut(cmd, err, request.Name, projectID)
		exitKmsError(cmd, classifyKmsError(err, func(cause error) *util.CLIError {
			return errKmsProjectNotFound(projectID, cause)
		}), "Unable to create the key")
	}
	if request.IsExportable != nil && !*request.IsExportable && (key.IsExportable == nil || *key.IsExportable) {
		exitKmsError(cmd, errKmsExportableNotSupported(key))
	}

	if outputFormat == "" {
		printSuccessNotice(cmd, fmt.Sprintf("Created key %s", util.SanitizeDisplay(key.Name)))
	}
	printKmsKey(cmd, outputFormat, key)
	captureKmsEvent("keys create", posthog.NewProperties().Set("algorithm", algorithm))
}

func runKmsKeysUpdate(cmd *cobra.Command, args []string) {
	outputFormat := kmsOutputFormat(cmd)
	var request api.UpdateKmsKeyRequest
	if cmd.Flags().Changed("name") {
		name, _ := cmd.Flags().GetString("name")
		if name = strings.TrimSpace(name); name == "" {
			exitKmsError(cmd, errEmptyFlag("name"))
		}
		request.Name = &name
	}
	if cmd.Flags().Changed("description") {
		description, _ := cmd.Flags().GetString("description")
		description = strings.TrimSpace(description)
		request.Description = &description
	}
	if cmd.Flags().Changed("enabled") {
		enabled, _ := cmd.Flags().GetBool("enabled")
		disabled := !enabled
		request.IsDisabled = &disabled
	}
	if request.Name == nil && request.Description == nil && request.IsDisabled == nil {
		exitKmsError(cmd, errNothingToUpdate([]string{"name", "description", "enabled"}))
	}

	ref := parseKmsKeyRef(cmd, args[0], true)
	client := kmsHTTPClient(cmd)
	keyID := kmsKeyIDToChange(cmd, client, ref)
	updated, err := api.CallUpdateKmsKey(client, keyID, request)
	if err != nil {
		exitIfKmsChangeTimedOut(cmd, err, keyID, "")
		exitKmsError(cmd, classifyKmsKeyError(err, keyID, ref.ProjectID), "Unable to update the key")
	}

	if outputFormat == "" {
		printSuccessNotice(cmd, fmt.Sprintf("Updated key %s", util.SanitizeDisplay(updated.Name)))
	}
	printKmsKey(cmd, outputFormat, updated)
	captureKmsEvent("keys update", posthog.NewProperties())
}

// kmsKeyIDToChange is the ID of the key update or rotate acts on, read only when ref.readsKey says so.
func kmsKeyIDToChange(cmd *cobra.Command, client *resty.Client, ref kmsKeyRef) string {
	if !ref.readsKey() {
		return ref.ID
	}
	return resolveKmsKey(cmd, client, ref).ID
}

func runKmsKeysDelete(cmd *cobra.Command, args []string) {
	outputFormat := kmsOutputFormat(cmd)
	ref := parseKmsKeyRef(cmd, args[0], false)
	client := kmsHTTPClient(cmd)
	// The confirmation shows the key's name, so only a delete with --yes skips reading the key.
	if yes, _ := cmd.Flags().GetBool("yes"); yes && !ref.readsKey() {
		deleteKmsKey(cmd, client, outputFormat, ref.ID, ref.ProjectID)
		return
	}
	key := resolveKmsKey(cmd, client, ref)

	// A key can have an empty name, and an empty answer must never confirm a delete.
	expected, label := key.Name, "the key name"
	if strings.TrimSpace(expected) == "" {
		expected, label = key.ID, "the key ID"
	}
	if err := confirmDestructive(cmd, args, destructiveAction{
		Target:       "key " + quoted(key.Name, "key"),
		Expected:     expected,
		Label:        label,
		ShowExpected: true,
		Description:  fmt.Sprintf("key %q (%s) permanently: data it encrypted can't be decrypted any more", key.Name, key.ID),
	}); err != nil {
		exitKmsError(cmd, err)
	}

	deleteKmsKey(cmd, client, outputFormat, key.ID, key.ProjectID)
}

func deleteKmsKey(cmd *cobra.Command, client *resty.Client, outputFormat, keyID, projectID string) {
	deleted, err := api.CallDeleteKmsKey(client, keyID)
	if err != nil {
		exitIfKmsChangeTimedOut(cmd, err, keyID, "")
		exitKmsError(cmd, classifyKmsKeyError(err, keyID, projectID), "Unable to delete the key")
	}

	if outputFormat != "" {
		printKmsFormatted(cmd, outputFormat, deleted)
	} else {
		printSuccessNotice(cmd, fmt.Sprintf("Permanently deleted key %s.", util.SanitizeDisplay(deleted.Name)))
	}
	captureKmsEvent("keys delete", posthog.NewProperties())
}

func runKmsKeysRotate(cmd *cobra.Command, args []string) {
	outputFormat := kmsOutputFormat(cmd)
	ref := parseKmsKeyRef(cmd, args[0], true)
	client := kmsHTTPClient(cmd)
	keyID := kmsKeyIDToChange(cmd, client, ref)
	rotated, err := api.CallRotateKmsKey(client, keyID)
	if err != nil {
		exitIfKmsChangeTimedOut(cmd, err, keyID, "")
		exitKmsError(cmd, classifyKmsKeyError(err, keyID, ref.ProjectID), "Unable to rotate the key")
	}

	if outputFormat == "" {
		printSuccessNotice(cmd, fmt.Sprintf("Rotated key %s to version %d", util.SanitizeDisplay(rotated.Name), rotated.Version))
	}
	printKmsKey(cmd, outputFormat, rotated)
	captureKmsEvent("keys rotate", posthog.NewProperties())
}
