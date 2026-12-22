package cmd

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/go-resty/resty/v2"
	"github.com/posthog/posthog-go"
	"github.com/spf13/cobra"
)

// kmsMaxPayloadBytes is the API's limit on the data one request takes (MAX_KMS_PAYLOAD_BYTES).
const kmsMaxPayloadBytes = 1024 * 1024

// kmsMaxCiphertextBytes is over the base64 of the largest payload plus its envelope, so a real
// ciphertext always fits, and an endless pipe to decrypt doesn't grow memory without end.
const kmsMaxCiphertextBytes = 2 * 1024 * 1024

var kmsSigningAlgorithms = []string{
	"RSASSA_PSS_SHA_256", "RSASSA_PSS_SHA_384", "RSASSA_PSS_SHA_512",
	"RSASSA_PKCS1_V1_5_SHA_256", "RSASSA_PKCS1_V1_5_SHA_384", "RSASSA_PKCS1_V1_5_SHA_512",
	"ECDSA_SHA_256", "ECDSA_SHA_384", "ECDSA_SHA_512",
	"ED25519", "ML_DSA_44", "ML_DSA_65", "ML_DSA_87",
}

// The API signs a precomputed hash only with ECDSA and RSA PKCS#1 v1.5 (signing.ts): PSS, Ed25519
// and ML-DSA hash the message themselves.
func kmsSigningAlgorithmTakesDigest(algorithm string) bool {
	return strings.HasPrefix(algorithm, "ECDSA_") || strings.HasPrefix(algorithm, "RSASSA_PKCS1_V1_5_")
}

const kmsDataHelp = `The data comes from --file, or from stdin.`

func addKmsCryptoCmds(keysCmd *cobra.Command) {
	encryptCmd := &cobra.Command{
		Use:   "encrypt <key>",
		Short: "Encrypt data with an encrypt-decrypt key",
		Long: `Encrypt up to 1 MB of data with an encrypt-decrypt key, and print the ciphertext as base64.

` + kmsDataHelp + ` The ciphertext records the key version, so it still decrypts after the key is rotated.

` + kmsKeyArgHelp,
		Example: `infisical kms keys encrypt payments --file card.json --output-file card.json.enc --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e
infisical kms keys encrypt 9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e --file card.json`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.ExactArgs(1),
		Run:                   runKmsEncrypt,
		Annotations:           serviceTokenUnsupported,
	}
	addKmsDataFlags(encryptCmd, "Write the ciphertext to this file instead of stdout")
	keysCmd.AddCommand(encryptCmd)

	decryptCmd := &cobra.Command{
		Use:   "decrypt <key>",
		Short: "Decrypt data that a key encrypted",
		Long: `Decrypt the base64 ciphertext that encrypt printed, with the key that encrypted it, and write the plaintext as it was.
With -o, the plaintext field of the result is base64 instead.

The ciphertext comes from --file, or from stdin.

` + kmsKeyArgHelp,
		Example: `infisical kms keys decrypt payments --file card.json.enc --output-file card.json --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e
infisical kms keys decrypt 9b1d2c3e-4f5a-4b6c-8d7e-9f0a1b2c3d4e --file card.json.enc`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.ExactArgs(1),
		Run:                   runKmsDecrypt,
		Annotations:           serviceTokenUnsupported,
	}
	addKmsDataFlags(decryptCmd, "Write the plaintext to this file instead of stdout")
	keysCmd.AddCommand(decryptCmd)

	signCmd := &cobra.Command{
		Use:   "sign <key>",
		Short: "Sign data with a sign-verify key",
		Long: `Sign up to 1 MB of data with a sign-verify key, and print the signature as base64.

` + kmsDataHelp + ` To sign a bigger file, hash it and sign the hash with --digest. --digest works with the
ECDSA and RSASSA_PKCS1_V1_5 algorithms:

  openssl dgst -sha256 -binary release.tar.gz | infisical kms keys sign release-signing --signing-algorithm ECDSA_SHA_256 --digest --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e

` + kmsKeyArgHelp,
		Example: `infisical kms keys sign release-signing --signing-algorithm ECDSA_SHA_256 --file release.tar.gz --output-file release.sig --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e

# A big file: sign its SHA-256 hash, written by openssl dgst -sha256 -binary
infisical kms keys sign release-signing --signing-algorithm ECDSA_SHA_256 --digest --file release.sha256 --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.ExactArgs(1),
		Run:                   runKmsSign,
		Annotations:           serviceTokenUnsupported,
	}
	addKmsSigningFlags(signCmd)
	addKmsDataFlags(signCmd, "Write the signature to this file instead of stdout")
	keysCmd.AddCommand(signCmd)

	verifyCmd := &cobra.Command{
		Use:   "verify <key>",
		Short: "Check a signature with a sign-verify key",
		Long: `Check that a signature matches the data. It exits 1 with the signature_invalid error when it doesn't.

` + kmsDataHelp + ` Pass --digest when the signature was made over a hash.

` + kmsKeyArgHelp,
		Example:               `infisical kms keys verify release-signing --signing-algorithm ECDSA_SHA_256 --signature "$(cat release.sig)" --file release.tar.gz --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.ExactArgs(1),
		Run:                   runKmsVerify,
		Annotations:           serviceTokenUnsupported,
	}
	addKmsSigningFlags(verifyCmd)
	verifyCmd.Flags().String("signature", "", "The signature to check, as base64, required")
	addKmsDataFlags(verifyCmd, "")
	keysCmd.AddCommand(verifyCmd)

	generateMacCmd := &cobra.Command{
		Use:   "generate-mac <key>",
		Short: "Compute a MAC of data with an HMAC key",
		Long: `Compute a MAC of up to 1 MB of data with a generate-verify-mac key, and print it as base64.

` + kmsDataHelp + `

` + kmsKeyArgHelp,
		Example:               `infisical kms keys generate-mac webhooks --file payload.json --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.ExactArgs(1),
		Run:                   runKmsGenerateMac,
		Annotations:           serviceTokenUnsupported,
	}
	addKmsDataFlags(generateMacCmd, "Write the MAC to this file instead of stdout")
	keysCmd.AddCommand(generateMacCmd)

	verifyMacCmd := &cobra.Command{
		Use:   "verify-mac <key>",
		Short: "Check a MAC with an HMAC key",
		Long: `Check that a MAC matches the data. It exits 1 with the signature_invalid error when it doesn't.

` + kmsDataHelp + `

` + kmsKeyArgHelp,
		Example:               `infisical kms keys verify-mac webhooks --mac "$MAC" --file payload.json --project-id 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.ExactArgs(1),
		Run:                   runKmsVerifyMac,
		Annotations:           serviceTokenUnsupported,
	}
	verifyMacCmd.Flags().String("mac", "", "The MAC to check, as base64, required")
	addKmsDataFlags(verifyMacCmd, "")
	keysCmd.AddCommand(verifyMacCmd)
}

// addKmsDataFlags adds --file, --project-id, --token and -o, and --output-file with --force unless
// outputHelp is empty.
func addKmsDataFlags(cmd *cobra.Command, outputHelp string) {
	cmd.Flags().String("file", "", "Read the data from this file instead of stdin")
	if outputHelp != "" {
		addKmsOutputFileFlags(cmd, "output-file", outputHelp)
	}
	cmd.Flags().String("project-id", "", kmsKeyProjectHelp)
	addKmsCommonFlags(cmd, "Print the API result as an object in this format instead of the bare value")
}

func addKmsSigningFlags(cmd *cobra.Command) {
	cmd.Flags().String("signing-algorithm", "", "Signing algorithm, required: "+strings.Join(kmsSigningAlgorithms, ", "))
	cmd.Flags().Bool("digest", false, "The data is a hash of the message, not the message. Only with ECDSA and RSASSA_PKCS1_V1_5")
}

// kmsSigning reads --signing-algorithm and --digest, and refuses --digest where the API would.
func kmsSigning(cmd *cobra.Command) (string, bool) {
	value, _ := cmd.Flags().GetString("signing-algorithm")
	if value = strings.TrimSpace(value); value == "" {
		exitKmsError(cmd, errFlagRequired("signing-algorithm", "one of "+strings.Join(kmsSigningAlgorithms, ", ")))
	}
	algorithm := strings.ToUpper(value)
	if !slices.Contains(kmsSigningAlgorithms, algorithm) {
		exitKmsError(cmd, errInvalidChoice("signing-algorithm", value, kmsSigningAlgorithms))
	}
	digest, _ := cmd.Flags().GetBool("digest")
	if digest && !kmsSigningAlgorithmTakesDigest(algorithm) {
		exitKmsError(cmd, errInvalidFlag("digest", fmt.Sprintf("can't be used with %s, which hashes the message itself: pass the message without --digest", algorithm)))
	}
	return algorithm, digest
}

// kmsOutputFile reads --output-file and refuses it with -o, or when the file exists without --force,
// before anything is sent.
func kmsOutputFile(cmd *cobra.Command, outputFormat string) string {
	path, _ := cmd.Flags().GetString("output-file")
	if cmd.Flags().Changed("output-file") && strings.TrimSpace(path) == "" {
		exitKmsError(cmd, errEmptyCertFlag("output-file"))
	}
	if path == "" {
		return ""
	}
	if outputFormat != "" {
		exitKmsError(cmd, errFlagsConflict("output-file", "output", "the file gets the bare value, and -o prints the API result instead"))
	}
	if err := checkKmsOutputFile(cmd, "output-file", path); err != nil {
		exitKmsError(cmd, err)
	}
	return path
}

// readKmsInput reads --file or stdin, at most limit bytes; a limit of 0 reads it all. tooLarge is the
// error for more than limit.
func readKmsInput(cmd *cobra.Command, limit int64, tooLarge func() *util.CLIError) []byte {
	var reader io.Reader
	path, _ := cmd.Flags().GetString("file")
	switch {
	case cmd.Flags().Changed("file") && strings.TrimSpace(path) == "":
		exitKmsError(cmd, errEmptyCertFlag("file"))
	case path != "":
		file, err := os.Open(path)
		if err != nil {
			exitKmsError(cmd, errInvalidFlag("file", fmt.Sprintf("%s can't be read: %s", quotedPath(path), util.SanitizeDisplay(pathErrorReason(err)))))
		}
		defer file.Close()
		reader = file
	case stdinIsTerminal():
		exitKmsError(cmd, &util.CLIError{Code: errCodeInvalidFlagValue,
			Message: "No data to read: pass --file, or pipe the data on stdin. Nothing was sent."})
	default:
		reader = os.Stdin
	}
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		if path != "" {
			exitKmsError(cmd, errInvalidFlag("file", fmt.Sprintf("%s can't be read: %s", quotedPath(path), util.SanitizeDisplay(pathErrorReason(err)))))
		}
		exitKmsError(cmd, fmt.Errorf("unable to read the data: %w", err))
	}
	if int64(len(data)) > limit {
		exitKmsError(cmd, tooLarge())
	}
	return data
}

func errKmsCiphertextTooLarge() *util.CLIError {
	return &util.CLIError{Code: errCodeInvalidFlagValue,
		Message: "The ciphertext is over 2 MB, more than a KMS key ever returns. Nothing was sent."}
}

func errKmsDataTooLarge() *util.CLIError {
	return &util.CLIError{Code: errCodeInvalidFlagValue,
		Message: "The data is over 1 MB, the most a KMS key takes in one request. Nothing was sent."}
}

// verb is "sign" or "verify".
func errKmsSignDataTooLarge(algorithm, verb string) *util.CLIError {
	if !kmsSigningAlgorithmTakesDigest(algorithm) {
		advice := "Sign less data, or use an RSA or ECC key, which can sign a file's hash with --digest."
		if strings.HasPrefix(algorithm, "RSASSA_PSS_") {
			advice = fmt.Sprintf("Sign less data, or keep this key and sign the file's hash with --digest and %s, if your verifiers accept PKCS#1 v1.5 signatures.", strings.Replace(algorithm, "RSASSA_PSS_", "RSASSA_PKCS1_V1_5_", 1))
		}
		if verb == "verify" {
			advice = "A signature over more data can't be checked with this algorithm."
		}
		return &util.CLIError{Code: errCodeInvalidFlagValue,
			Message: fmt.Sprintf("The data is over 1 MB, the most a KMS key can %s in one request, and %s can't work on a hash instead. %s Nothing was sent.", verb, algorithm, advice)}
	}
	hash := strings.ReplaceAll(strings.ToLower(algorithm[strings.LastIndex(algorithm, "SHA_"):]), "_", "")
	advice := fmt.Sprintf("hash it, such as with openssl dgst -%s -binary, and sign the hash with --digest", hash)
	if verb == "verify" {
		advice = "if the signature was made over its hash, pass that hash with --digest"
	}
	return &util.CLIError{Code: errCodeInvalidFlagValue,
		Message: fmt.Sprintf("The data is over 1 MB, the most a KMS key can %s in one request: %s. Nothing was sent.", verb, advice)}
}

// kmsKeyFor finds the key for an operation on data. A key ID alone is used as it is: the
// Cryptographic Operator role may use a key without reading it, so the API checks the key's usage
// instead. A key named by its name, or an ID with --project-id, is read, checked against its project,
// and refused here when its usage can't do the operation.
func kmsKeyFor(cmd *cobra.Command, ref kmsKeyRef, usage, operation string) (*resty.Client, api.KmsKey, func(error) error) {
	client := kmsHTTPClient(cmd)
	key := api.KmsKey{ID: ref.ID, Name: ref.ID}
	if ref.readsKey() {
		var err error
		key, err = lookupKmsKey(client, ref)
		var cliErr *util.CLIError
		if errors.As(err, &cliErr) && cliErr.Code == errCodePermissionDenied {
			if ref.ID != "" {
				cliErr.Message = strings.TrimSuffix(cliErr.Message, " Ask "+kmsPermissionAdminTarget+" for access.") +
					" Checking the key against --project-id needs permission to read the key: ask " + kmsPermissionAdminTarget + " to confirm the key's project or to grant that access."
			} else {
				cliErr.Message += " A role that can use keys but not read them, such as Cryptographic Operator, needs the key's ID instead of its name, without --project-id."
			}
		}
		if err != nil {
			exitKmsError(cmd, err, "Unable to get the key")
		}
		if key.KeyUsage != usage {
			exitKmsError(cmd, &util.CLIError{Code: errCodeInvalidArgument,
				Message: fmt.Sprintf("Key %s is for %s, so it can't %s: use a %s key. No data was sent.", quoted(key.Name, "key"), util.SanitizeDisplay(key.KeyUsage), operation, usage)})
		}
	}
	return client, key, func(err error) error { return classifyKmsKeyError(err, key.ID, key.ProjectID) }
}

func writeKmsResult(cmd *cobra.Command, outputFile string, contents []byte) {
	if outputFile != "" {
		if err := writeKmsOutputFile(cmd, "output-file", outputFile, contents); err != nil {
			exitKmsError(cmd, err)
		}
		return
	}
	if _, err := util.GetStdoutWriter().Write(contents); err != nil {
		exitKmsError(cmd, fmt.Errorf("unable to write to stdout: %w", err))
	}
}

func runKmsEncrypt(cmd *cobra.Command, args []string) {
	outputFormat := kmsOutputFormat(cmd)
	ref := parseKmsKeyRef(cmd, args[0], true)
	outputFile := kmsOutputFile(cmd, outputFormat)
	data := readKmsInput(cmd, kmsMaxPayloadBytes, errKmsDataTooLarge)
	client, key, classify := kmsKeyFor(cmd, ref, kmsUsageEncryptDecrypt, "encrypt")

	ciphertext, err := api.CallKmsEncrypt(client, key.ID, base64.StdEncoding.EncodeToString(data))
	if err != nil {
		exitKmsError(cmd, classify(err), "Unable to encrypt the data")
	}
	if outputFormat != "" {
		printKmsFormatted(cmd, outputFormat, map[string]string{"ciphertext": ciphertext})
	} else {
		writeKmsResult(cmd, outputFile, []byte(ciphertext+"\n"))
	}
	captureKmsEvent("keys encrypt", posthog.NewProperties())
}

func runKmsDecrypt(cmd *cobra.Command, args []string) {
	outputFormat := kmsOutputFormat(cmd)
	ref := parseKmsKeyRef(cmd, args[0], true)
	outputFile := kmsOutputFile(cmd, outputFormat)
	ciphertext := strings.TrimSpace(string(readKmsInput(cmd, kmsMaxCiphertextBytes, errKmsCiphertextTooLarge)))
	if ciphertext == "" {
		exitKmsError(cmd, &util.CLIError{Code: errCodeInvalidFlagValue,
			Message: "The ciphertext is empty: pass the base64 text that encrypt printed. Nothing was sent."})
	}
	client, key, classify := kmsKeyFor(cmd, ref, kmsUsageEncryptDecrypt, "decrypt")

	plaintext, err := api.CallKmsDecrypt(client, key.ID, ciphertext)
	if err != nil {
		exitKmsError(cmd, classify(err), "Unable to decrypt the data")
	}
	if outputFormat != "" {
		printKmsFormatted(cmd, outputFormat, map[string]string{"plaintext": plaintext})
	} else {
		decoded, err := base64.StdEncoding.DecodeString(plaintext)
		if err != nil {
			exitKmsError(cmd, fmt.Errorf("the plaintext Infisical returned isn't base64: %w", err))
		}
		writeKmsResult(cmd, outputFile, decoded)
	}
	captureKmsEvent("keys decrypt", posthog.NewProperties())
}

func runKmsSign(cmd *cobra.Command, args []string) {
	outputFormat := kmsOutputFormat(cmd)
	ref := parseKmsKeyRef(cmd, args[0], true)
	algorithm, digest := kmsSigning(cmd)
	outputFile := kmsOutputFile(cmd, outputFormat)
	data := readKmsInput(cmd, kmsMaxPayloadBytes, func() *util.CLIError { return errKmsSignDataTooLarge(algorithm, "sign") })
	client, key, classify := kmsKeyFor(cmd, ref, kmsUsageSignVerify, "sign")

	result, err := api.CallKmsSign(client, key.ID, api.KmsSignRequest{
		Data:             base64.StdEncoding.EncodeToString(data),
		SigningAlgorithm: algorithm,
		IsDigest:         digest,
	})
	if err != nil {
		exitKmsError(cmd, classify(err), "Unable to sign the data")
	}
	if outputFormat != "" {
		printKmsFormatted(cmd, outputFormat, result)
	} else {
		writeKmsResult(cmd, outputFile, []byte(result.Signature+"\n"))
	}
	captureKmsEvent("keys sign", posthog.NewProperties().Set("signingAlgorithm", algorithm).Set("digest", digest))
}

func kmsRequiredFlag(cmd *cobra.Command, flag, value string) string {
	got, _ := cmd.Flags().GetString(flag)
	if got = strings.TrimSpace(got); got == "" {
		exitKmsError(cmd, errFlagRequired(flag, value))
	}
	return got
}

func runKmsVerify(cmd *cobra.Command, args []string) {
	outputFormat := kmsOutputFormat(cmd)
	ref := parseKmsKeyRef(cmd, args[0], true)
	algorithm, digest := kmsSigning(cmd)
	signature := kmsRequiredFlag(cmd, "signature", "the signature to check, as base64")
	data := readKmsInput(cmd, kmsMaxPayloadBytes, func() *util.CLIError { return errKmsSignDataTooLarge(algorithm, "verify") })
	client, key, classify := kmsKeyFor(cmd, ref, kmsUsageSignVerify, "verify")

	result, err := api.CallKmsVerify(client, key.ID, api.KmsVerifyRequest{
		Data:             base64.StdEncoding.EncodeToString(data),
		Signature:        signature,
		SigningAlgorithm: algorithm,
		IsDigest:         digest,
	})
	if err != nil {
		exitKmsError(cmd, classify(err), "Unable to verify the signature")
	}
	captureKmsEvent("keys verify", posthog.NewProperties().Set("signingAlgorithm", algorithm).Set("digest", digest).Set("valid", result.SignatureValid))
	printKmsCheck(cmd, outputFormat, result, result.SignatureValid, "signature", key.Name)
}

func runKmsGenerateMac(cmd *cobra.Command, args []string) {
	outputFormat := kmsOutputFormat(cmd)
	ref := parseKmsKeyRef(cmd, args[0], true)
	outputFile := kmsOutputFile(cmd, outputFormat)
	data := readKmsInput(cmd, kmsMaxPayloadBytes, errKmsDataTooLarge)
	client, key, classify := kmsKeyFor(cmd, ref, kmsUsageMac, "generate a MAC")

	result, err := api.CallKmsGenerateMac(client, key.ID, base64.StdEncoding.EncodeToString(data))
	if err != nil {
		exitKmsError(cmd, classify(err), "Unable to generate the MAC")
	}
	if outputFormat != "" {
		printKmsFormatted(cmd, outputFormat, result)
	} else {
		writeKmsResult(cmd, outputFile, []byte(result.Mac+"\n"))
	}
	captureKmsEvent("keys generate-mac", posthog.NewProperties())
}

func runKmsVerifyMac(cmd *cobra.Command, args []string) {
	outputFormat := kmsOutputFormat(cmd)
	ref := parseKmsKeyRef(cmd, args[0], true)
	mac := kmsRequiredFlag(cmd, "mac", "the MAC to check, as base64")
	data := readKmsInput(cmd, kmsMaxPayloadBytes, errKmsDataTooLarge)
	client, key, classify := kmsKeyFor(cmd, ref, kmsUsageMac, "verify a MAC")

	result, err := api.CallKmsVerifyMac(client, key.ID, base64.StdEncoding.EncodeToString(data), mac)
	if err != nil {
		exitKmsError(cmd, classify(err), "Unable to verify the MAC")
	}
	captureKmsEvent("keys verify-mac", posthog.NewProperties().Set("valid", result.MacValid))
	printKmsCheck(cmd, outputFormat, result, result.MacValid, "MAC", key.Name)
}

// printKmsCheck prints a verify result. A mismatch still prints the result with -o, so a script
// reading stdout gets it, and then exits 1 with signature_invalid on stderr.
func printKmsCheck[T any](cmd *cobra.Command, outputFormat string, result T, valid bool, what, keyName string) {
	if outputFormat != "" {
		printKmsFormatted(cmd, outputFormat, result)
	} else if valid {
		util.PrintlnStdout(fmt.Sprintf("The %s is valid.", what))
	}
	if !valid {
		exitKmsError(cmd, errKmsSignatureInvalid(what, keyName))
	}
}
