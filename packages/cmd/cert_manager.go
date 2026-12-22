/*
Copyright (c) 2026 Infisical Inc.
*/
package cmd

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/go-resty/resty/v2"
	"github.com/google/uuid"
	"github.com/posthog/posthog-go"
	"github.com/spf13/cobra"
)

var (
	certKeyUsages         = certUsageFlagNames(certKeyUsageSpellings)
	certExtendedKeyUsages = certUsageFlagNames(certExtendedKeyUsageSpellings)
	// The post-quantum algorithms name both the key and the signature.
	certPostQuantumAlgorithms = []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s",
		"SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHA2-256s", "SLH-DSA-SHAKE-128f",
		"SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-256f", "SLH-DSA-SHAKE-256s"}
	certClassicalKeyAlgorithms = []string{"RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1",
		"EC_secp521r1"}
	certKeyAlgorithms       = slices.Concat(certClassicalKeyAlgorithms, certPostQuantumAlgorithms)
	certSignatureAlgorithms = slices.Concat([]string{"RSA-SHA256", "RSA-SHA384", "RSA-SHA512", "ECDSA-SHA256",
		"ECDSA-SHA384", "ECDSA-SHA512"}, certPostQuantumAlgorithms)
	certStatuses = []string{string(api.CertificateStatusActive), string(api.CertificateStatusExpired),
		string(api.CertificateStatusRevoked), string(api.CertificateStatusRenewed)}
	certRequestStatuses = []string{api.CertificateRequestStatusPendingApproval, api.CertificateRequestStatusPending,
		api.CertificateRequestStatusPendingValidation, api.CertificateRequestStatusIssued,
		api.CertificateRequestStatusFailed, api.CertificateRequestStatusRejected}
)

// crlReasons are the backend's revocation reasons in the order --reason lists them, with the RFC 5280
// code it stores on a revoked certificate. They're shown lower-case and sent upper-case.
type crlReason struct {
	Code int
	Name string
}

var crlReasons = []crlReason{{1, "key_compromise"}, {4, "superseded"}, {5, "cessation_of_operation"}, {3, "affiliation_changed"},
	{2, "ca_compromise"}, {6, "certificate_hold"}, {9, "privilege_withdrawn"}, {10, "a_a_compromise"}, {0, "unspecified"}}

// certUsageSpelling pairs the spelling --key-usage and --extended-key-usage take with the one the
// certificate GET returns, so values copy from the output to a renew. The lists are in help order.
type certUsageSpelling struct{ flag, returned string }

var (
	certKeyUsageSpellings = []certUsageSpelling{{"digital_signature", "digitalSignature"}, {"key_encipherment", "keyEncipherment"},
		{"non_repudiation", "nonRepudiation"}, {"data_encipherment", "dataEncipherment"}, {"key_agreement", "keyAgreement"},
		{"key_cert_sign", "keyCertSign"}, {"crl_sign", "cRLSign"}, {"encipher_only", "encipherOnly"}, {"decipher_only", "decipherOnly"}}
	certExtendedKeyUsageSpellings = []certUsageSpelling{{"client_auth", "clientAuth"}, {"server_auth", "serverAuth"},
		{"code_signing", "codeSigning"}, {"email_protection", "emailProtection"}, {"ocsp_signing", "ocspSigning"},
		{"smart_card_logon", "smartCardLogon"}, {"time_stamping", "timeStamping"}, {"any_purpose", "anyExtendedKeyUsage"}}
)

func certUsageFlagNames(spellings []certUsageSpelling) []string {
	names := make([]string, 0, len(spellings))
	for _, spelling := range spellings {
		names = append(names, spelling.flag)
	}
	return names
}

func certRevocationReasons() []string {
	names := make([]string, 0, len(crlReasons))
	for _, reason := range crlReasons {
		names = append(names, reason.Name)
	}
	return names
}

const (
	certPollInterval    = 5 * time.Second
	certMaxPollInterval = 30 * time.Second
	certDefaultTimeout  = 5 * time.Minute
	certListPageSize    = 100
)

func init() {
	certManagerCmd.Long = "Issue, fetch, renew and revoke certificates in your Certificate Manager applications, and run the certificate agent."
	certManagerCmd.AddCommand(buildCertManagerApplicationsCmd())
	certManagerCmd.AddCommand(buildCertManagerCertificatesCmd())
}

func buildCertManagerApplicationsCmd() *cobra.Command {
	applicationsCmd := &cobra.Command{
		Use:   "applications",
		Short: "Show the Certificate Manager applications you can access",
		Example: `infisical cert-manager applications get
infisical cert-manager applications get payments-api`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			cmd.Help()
		},
	}

	getCmd := &cobra.Command{
		Use:   "get [name-or-id]",
		Short: "List your applications, or show one and its profiles with API enrollment",
		Long: `List the Certificate Manager applications you can access, or show one.

For one application, it lists the attached profiles that have API enrollment, the ones the CLI can
issue from. In the certificates commands, use the application's name or ID as --application, and a
profile's name as --certificate-profile.`,
		Example: `# The applications you can access
infisical cert-manager applications get

# One application and its profiles with API enrollment
infisical cert-manager applications get payments-api -o json`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.MaximumNArgs(1),
		Run:                   runCertApplicationsGet,
		Annotations:           serviceTokenUnsupported,
	}
	addCertCommonFlags(getCmd, "The output to format the applications in")
	applicationsCmd.AddCommand(getCmd)

	return applicationsCmd
}

func buildCertManagerCertificatesCmd() *cobra.Command {
	certificatesCmd := &cobra.Command{
		Use:   "certificates",
		Short: "Issue, fetch, renew and revoke certificates in an application",
		Long: `Issue, fetch, renew and revoke certificates in a Certificate Manager application.

Every command acts inside the application you pass with --application, by name or ID. To find
your applications and their profiles with API enrollment, run: infisical cert-manager applications get`,
		Example: `infisical cert-manager certificates issue --application payments-api --certificate-profile web --common-name app.example.com --output-certificate-file cert.pem --output-private-key-file key.pem --output-chain-file chain.pem
infisical cert-manager certificates get --application payments-api
infisical cert-manager certificates renew <certificate-id> --application payments-api --output-certificate-file cert.pem --output-private-key-file key.pem --force
infisical cert-manager certificates revoke <certificate-id> --application payments-api --reason key_compromise`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			cmd.Help()
		},
	}

	issueCmd := &cobra.Command{
		Use:   "issue",
		Short: "Issue a certificate from one of the application's profiles",
		Long: `Issue a certificate from one of the application's profiles.

By default Infisical generates the private key. With --csr, Infisical issues the certificate for
the key in your CSR and returns no key. Flags you leave out take the profile's defaults.

When the application requires approval, or the CA issues later, the command waits up to --timeout,
then writes the files. If the timeout passes first, it exits with certificate_request_pending and
prints the command that picks the certificate up later:
'infisical cert-manager certificates requests get <request-id> --application <name-or-id> --wait'.
With --no-wait it doesn't wait: a certificate issued at once is written as usual, and a pending one
prints its request ID and exits 0.`,
		Example: `# Issue with a key from Infisical and write the files
infisical cert-manager certificates issue --application payments-api --certificate-profile web --common-name app.example.com --subject-alternative-name app.example.com --output-certificate-file cert.pem --output-private-key-file key.pem --output-chain-file chain.pem

# Issue for your own key
infisical cert-manager certificates issue --application payments-api --certificate-profile web --csr request.csr --output-certificate-file cert.pem

# Print the result as JSON without waiting for an approval
infisical cert-manager certificates issue --application payments-api --common-name app.example.com --no-wait -o json`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.NoArgs,
		Run:                   runCertIssue,
		Annotations:           serviceTokenUnsupported,
	}
	addCertApplicationFlag(issueCmd)
	issueCmd.Flags().String("certificate-profile", "", "Name of the certificate profile to issue from (default: the application's only profile with API enrollment)")
	addCertAttributeFlags(issueCmd)
	addCertWaitFlags(issueCmd, true)
	addCertFileFlags(issueCmd)
	issueCmd.Flags().StringArray("metadata", nil, "Metadata to store on the certificate, as key=value (repeatable)")
	addCertCommonFlags(issueCmd, "The output to format the certificate in")
	certificatesCmd.AddCommand(issueCmd)

	getCmd := &cobra.Command{
		Use:   "get [certificate-id]",
		Short: "List the application's certificates, or show and download one",
		Long: `List the application's certificates, or show one.

With a certificate ID and file flags, it writes the certificate, its chain and its private key.
The private key is printed only with --include-private-key.`,
		Example: `infisical cert-manager certificates get --application payments-api
infisical cert-manager certificates get --application payments-api --certificate-profile web --status active --expires-within 30d -o json
infisical cert-manager certificates get <certificate-id> --application payments-api
infisical cert-manager certificates get <certificate-id> --application payments-api --output-certificate-file cert.pem --output-private-key-file key.pem --output-chain-file chain.pem`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.MaximumNArgs(1),
		Run:                   runCertGet,
		Annotations:           serviceTokenUnsupported,
	}
	addCertApplicationFlag(getCmd)
	getCmd.Flags().String("certificate-profile", "", "List only certificates issued from this certificate profile")
	getCmd.Flags().String("status", "", "List only certificates with this status: "+strings.Join(certStatuses, ", "))
	getCmd.Flags().String("expires-within", "", "List only certificates that haven't expired and expire within this duration, such as 30d or 12h, up to 36500d")
	addCertFileFlags(getCmd)
	addCertCommonFlags(getCmd, "The output to format the certificates in")
	certificatesCmd.AddCommand(getCmd)

	renewCmd := &cobra.Command{
		Use:   "renew <certificate-id>",
		Short: "Renew a certificate, with a new key from Infisical or from your CSR",
		Long: `Renew a certificate.

Without --csr, Infisical generates a new private key. With --csr, the renewed certificate is for
the key in your CSR. The attribute flags change only the fields you pass; everything else comes from
the request the certificate was issued from, or from the certificate itself when Infisical has no such
request. With --csr, the subject and names come from the CSR. Approvals are waited for as with issue.`,
		Example: `infisical cert-manager certificates renew <certificate-id> --application payments-api --output-certificate-file cert.pem --output-private-key-file key.pem --output-chain-file chain.pem --force
infisical cert-manager certificates renew <certificate-id> --application payments-api --ttl 30d --subject-alternative-name new.example.com -o json
infisical cert-manager certificates renew <certificate-id> --application payments-api --csr request.csr --output-certificate-file cert.pem --force`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.ExactArgs(1),
		Run:                   runCertRenew,
		Annotations:           serviceTokenUnsupported,
	}
	addCertApplicationFlag(renewCmd)
	addCertAttributeFlags(renewCmd)
	addCertWaitFlags(renewCmd, true)
	addCertFileFlags(renewCmd)
	addCertCommonFlags(renewCmd, "The output to format the renewed certificate in")
	certificatesCmd.AddCommand(renewCmd)

	revokeCmd := &cobra.Command{
		Use:   "revoke <certificate-id>",
		Short: "Revoke a certificate",
		Long: `Revoke a certificate, asking first. --yes skips the question.

When the application requires approval to revoke, the certificate isn't revoked until the request is
approved: the command waits up to --timeout for the revocation. With --no-wait it returns the approval
request ID at once; follow it under Approval Requests in Certificate Manager.`,
		Example: `infisical cert-manager certificates revoke <certificate-id> --application payments-api --reason key_compromise

# Without asking, for scripts and agents
infisical cert-manager certificates revoke <certificate-id> --application payments-api --reason superseded --yes`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.ExactArgs(1),
		Run:                   runCertRevoke,
		Annotations:           serviceTokenUnsupported,
	}
	addCertApplicationFlag(revokeCmd)
	revokeCmd.Flags().String("reason", "", "Why the certificate is revoked, required: "+strings.Join(certRevocationReasons(), ", "))
	addConfirmFlagsFor(revokeCmd, "Revoke")
	addCertWaitFlags(revokeCmd, true)
	addCertCommonFlags(revokeCmd, "The output to format the revocation in")
	certificatesCmd.AddCommand(revokeCmd)

	requestsCmd := &cobra.Command{
		Use:   "requests",
		Short: "List and pick up the application's certificate requests",
		Example: `infisical cert-manager certificates requests get --application payments-api
infisical cert-manager certificates requests get <request-id> --application payments-api --output-certificate-file cert.pem --wait`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			cmd.Help()
		},
	}
	requestsGetCmd := &cobra.Command{
		Use:   "get [request-id]",
		Short: "List the application's certificate requests, or show one and pick up its certificate",
		Long: `List the application's certificate requests, newest first, or show one.

For a request that's issued, it writes or prints the certificate, like certificates get. For one
that's still pending, it writes nothing and exits 1; --wait waits up to --timeout for it instead.`,
		Example: `infisical cert-manager certificates requests get --application payments-api --status pending_approval
infisical cert-manager certificates requests get <request-id> --application payments-api
infisical cert-manager certificates requests get <request-id> --application payments-api --output-certificate-file cert.pem --output-private-key-file key.pem --output-chain-file chain.pem --wait --timeout 10m`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.MaximumNArgs(1),
		Run:                   runCertRequestsGet,
		Annotations:           serviceTokenUnsupported,
	}
	addCertApplicationFlag(requestsGetCmd)
	requestsGetCmd.Flags().String("status", "", "List only requests with this status ("+api.CertificateRequestStatusPending+" also matches the other pending statuses): "+strings.Join(certRequestStatuses, ", "))
	requestsGetCmd.Flags().Bool("wait", false, "Wait for a pending request to be issued or rejected, up to --timeout")
	requestsGetCmd.Flags().Bool("remove-roots-from-chain", false, "Leave the root CA certificates out of the chain")
	addCertWaitFlags(requestsGetCmd, false)
	addCertFileFlags(requestsGetCmd)
	addCertCommonFlags(requestsGetCmd, "The output to format the requests in")
	requestsCmd.AddCommand(requestsGetCmd)
	certificatesCmd.AddCommand(requestsCmd)

	return certificatesCmd
}

func addCertCommonFlags(cmd *cobra.Command, outputDescription string) {
	cmd.Flags().String("token", "", "Authenticate with a machine identity access token instead of your login")
	addProjectsOutputFlag(cmd, outputDescription)
}

func addCertApplicationFlag(cmd *cobra.Command) {
	cmd.Flags().String("application", "", "Name or ID of the application, required. To find it, run: infisical cert-manager applications get")
}

func addCertWaitFlags(cmd *cobra.Command, noWait bool) {
	if !noWait {
		cmd.Flags().Duration("timeout", certDefaultTimeout, "How long --wait waits for a pending certificate. Requires --wait")
		return
	}
	cmd.Flags().Duration("timeout", certDefaultTimeout, "How long to wait for an approval or a pending certificate. Can't be used with --no-wait")
	cmd.Flags().Bool("no-wait", false, "Don't wait for an approval or a pending certificate: if the operation is pending, print its request ID and exit. Can't be used with --timeout")
}

func addCertFileFlags(cmd *cobra.Command) {
	if cmd.Name() == "renew" {
		cmd.Flags().String("output-certificate-file", "", "Write the certificate to this file. Without --csr, the renewed certificate has a new key, so also pass --output-private-key-file or --include-private-key")
	} else {
		cmd.Flags().String("output-certificate-file", "", "Write the certificate to this file")
	}
	cmd.Flags().String("output-private-key-file", "", "Write the private key to this file (mode 0600)")
	cmd.Flags().String("output-chain-file", "", "Write the certificate chain to this file")
	cmd.Flags().Bool("force", false, "Overwrite files that already exist. A symlink in an output path must lead to an existing file or directory. A replaced certificate or chain keeps its mode, and outside Windows its owner and group, so run as a user allowed to set them, such as root")
	cmd.Flags().Bool("include-private-key", false, "Print the private key, and include it as privateKey in -o json or yaml")
}

func addCertAttributeFlags(cmd *cobra.Command) {
	cmd.Flags().String("common-name", "", "Subject common name (CN)")
	cmd.Flags().String("organization", "", "Subject organization (O)")
	cmd.Flags().String("organizational-unit", "", "Subject organizational unit (OU)")
	cmd.Flags().String("country", "", "Subject country (C), as a two-letter ISO 3166 code such as US")
	cmd.Flags().String("state", "", "Subject state or province (ST)")
	cmd.Flags().String("locality", "", "Subject locality (L)")
	// Renewal replaces each list it is given rather than adding to it.
	replaces := func(help, list, item string) string {
		if cmd.Name() == "renew" {
			return help + ". Replaces the certificate's " + list + ", so pass every " + item + " to keep"
		}
		return help
	}
	cmd.Flags().StringArray("domain-component", nil, replaces("Subject domain component (DC) (repeatable)", "domain components", "one"))
	cmd.Flags().StringArray("subject-alternative-name", nil, replaces("Subject alternative name: an IP address, an email, a URI, or a DNS name (repeatable)", "names", "name"))
	// Renewal takes no validity range: the backend's renew attributes have only a TTL.
	if cmd.Name() == "renew" {
		cmd.Flags().String("ttl", "", "Validity, such as 90d or 12h")
	} else {
		cmd.Flags().String("ttl", "", "Validity, such as 90d or 12h. Can't be used with --not-before or --not-after")
		cmd.Flags().String("not-before", "", "Start of validity, in RFC 3339 (2026-01-02T15:04:05Z)")
		cmd.Flags().String("not-after", "", "End of validity, in RFC 3339 (2027-01-02T15:04:05Z)")
	}
	cmd.Flags().String("key-algorithm", "", "Key algorithm: "+strings.Join(certKeyAlgorithms, ", "))
	cmd.Flags().String("signature-algorithm", "", "Signature algorithm: "+strings.Join(certSignatureAlgorithms, ", "))
	cmd.Flags().StringArray("key-usage", nil, replaces("Key usage (repeatable): "+strings.Join(certKeyUsages, ", "), "key usages", "one"))
	cmd.Flags().StringArray("extended-key-usage", nil, replaces("Extended key usage (repeatable): "+strings.Join(certExtendedKeyUsages, ", "), "extended key usages", "one"))
	cmd.Flags().String("csr", "", "Path to a PEM certificate signing request; Infisical issues the certificate for its key")
	cmd.Flags().Bool("is-ca", false, "Issue a CA certificate (basic constraints cA), if the profile's policy allows it")
	if cmd.Name() == "renew" {
		cmd.Flags().Int("path-length", 0, "Path length constraint of a CA certificate (needs --is-ca, unless the certificate renewed is a CA)")
	} else {
		cmd.Flags().Int("path-length", 0, "Path length constraint of a CA certificate (needs --is-ca)")
	}
	cmd.Flags().StringArray("custom-extension", nil, replaces("Custom extension, as <oid>=<value> (repeatable)", "custom extensions", "one"))
	if cmd.Name() == "renew" {
		cmd.Flags().StringArray("critical-extension", nil, "Mark the custom extension with this OID critical (repeatable). It sets no value, so also pass the extension with --custom-extension. Replaces the certificate's custom extensions, so pass every one to keep with --custom-extension")
	} else {
		cmd.Flags().StringArray("critical-extension", nil, "Mark the custom extension with this OID critical (repeatable)")
	}
	cmd.Flags().Bool("remove-roots-from-chain", false, "Leave the root CA certificates out of the chain")
}

func certHTTPClient(cmd *cobra.Command) *resty.Client {
	return secretsManagerHTTPClient(cmd, "manage certificates")
}

func certNotice(cmd *cobra.Command, message string) {
	if !isStructuredOutputRequested(cmd) {
		printProjectsTip(cmd, message)
	}
}

func captureCertEvent(command string, properties posthog.Properties) {
	Telemetry.CaptureEvent("cli-command:cert-manager "+command, properties.Set("version", util.CLI_VERSION))
}

// certApplicationFlag reads --application. There's no environment or .infisical.yaml fallback:
// revoke is destructive, and one rule for every certificate command is easier to predict.
func certApplicationFlag(cmd *cobra.Command) (string, *util.CLIError) {
	application, _ := cmd.Flags().GetString("application")
	if application = strings.TrimSpace(application); application == "" {
		return "", errApplicationRequired()
	}
	return application, nil
}

// pkiID reads a UUID in any letter case as the canonical lower-case ID the API stores.
func pkiID(value string) (string, bool) {
	parsed, err := uuid.Parse(value)
	if err != nil || len(value) != len(parsed.String()) {
		return "", false
	}
	return parsed.String(), true
}

// certApplicationName matches what the backend accepts as an application name. Anything else is
// refused before it's sent, so a value pasted by mistake, such as a token, never reaches a request URL.
var certApplicationName = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

func resolveCertApplication(cmd *cobra.Command, client *resty.Client, nameOrID string) api.PkiApplication {
	var application api.PkiApplication
	var err error
	if id, ok := pkiID(nameOrID); ok {
		application, err = api.CallGetPkiApplicationByID(client, id)
	} else if certApplicationName.MatchString(nameOrID) {
		application, err = api.CallGetPkiApplicationByName(client, nameOrID)
	} else {
		exitCertError(cmd, errApplicationNotFound(nameOrID, nil))
	}
	if err != nil {
		exitCertError(cmd, applicationLookupError(err, nameOrID), "Unable to get the application")
	}
	// A reply that isn't an application, such as a proxy's 200 HTML page, decodes as one without an ID.
	if application.ID == "" {
		exitCertError(cmd, errors.New("the reply had no application ID"), fmt.Sprintf("Unable to get application %s. Check that --domain points at Infisical", quoted(nameOrID, "application")))
	}
	return application
}

// applicationLookupError reports an application the caller isn't a member of with the same code and
// message as one that doesn't exist. The backend answers 403 ForbiddenError for it, and structured
// output still carries that status.
func applicationLookupError(err error, nameOrID string) error {
	var apiErr *api.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == 403 && apiErr.Name == "ForbiddenError" {
		return errApplicationNotFound(nameOrID, err)
	}
	return classifyCertError(err, func(cause error) *util.CLIError {
		return errApplicationNotFound(nameOrID, cause)
	})
}

func listCertApplicationProfiles(cmd *cobra.Command, client *resty.Client, application api.PkiApplication) []api.PkiApplicationProfile {
	profiles, err := api.CallListPkiApplicationProfiles(client, application.ID)
	if err != nil {
		exitCertError(cmd, classifyCertError(err, func(cause error) *util.CLIError {
			return errApplicationNotFound(application.Name, cause)
		}), "Unable to list the application's profiles")
	}
	return profiles
}

func hasAPIEnrollment(profile api.PkiApplicationProfile) bool {
	return profile.APIConfigID != nil && *profile.APIConfigID != ""
}

func findCertProfile(profiles []api.PkiApplicationProfile, name string) int {
	return slices.IndexFunc(profiles, func(p api.PkiApplicationProfile) bool { return p.ProfileSlug == name })
}

// selectIssuanceProfile picks the profile to issue from: the named one when it's attached with API
// enrollment, or the application's only API-enabled profile when none is named.
func selectIssuanceProfile(profiles []api.PkiApplicationProfile, name, application string) (api.PkiApplicationProfile, *util.CLIError) {
	if name != "" {
		if index := findCertProfile(profiles, name); index >= 0 {
			if !hasAPIEnrollment(profiles[index]) {
				return api.PkiApplicationProfile{}, errProfileNotAPIEnabled(name, application)
			}
			return profiles[index], nil
		}
	}
	var enabled []api.PkiApplicationProfile
	var names []string
	for _, profile := range profiles {
		if hasAPIEnrollment(profile) {
			enabled = append(enabled, profile)
			names = append(names, profile.ProfileSlug)
		}
	}
	if name != "" {
		return api.PkiApplicationProfile{}, errProfileNotFound(name, application, names)
	}
	if len(enabled) != 1 {
		return api.PkiApplicationProfile{}, errProfileRequired(application, names)
	}
	return enabled[0], nil
}

// subjectAlternativeName detects a SAN's type from its value. A URI is checked before an email
// because a URI can hold an @.
func subjectAlternativeName(value string) api.AltName {
	if net.ParseIP(value) != nil {
		return api.AltName{Type: api.AltNameTypeIP, Value: value}
	}
	if parsed, err := url.Parse(value); err == nil && parsed.IsAbs() {
		return api.AltName{Type: api.AltNameTypeURI, Value: value}
	}
	switch {
	case strings.Contains(value, "@"):
		return api.AltName{Type: api.AltNameTypeEmail, Value: value}
	default:
		return api.AltName{Type: api.AltNameTypeDNS, Value: value}
	}
}

func validateChoices(flag string, values, choices []string) *util.CLIError {
	for _, value := range values {
		if !slices.Contains(choices, value) {
			return errInvalidChoice(flag, value, choices)
		}
	}
	return nil
}

func parseRevocationReason(reason string) (string, *util.CLIError) {
	normalized := strings.ToLower(strings.TrimSpace(reason))
	names := certRevocationReasons()
	if normalized == "" {
		return "", errFlagRequired("reason", "why the certificate is revoked, one of "+strings.Join(names, ", "))
	}
	if !slices.Contains(names, normalized) {
		return "", errInvalidChoice("reason", reason, names)
	}
	return strings.ToUpper(normalized), nil
}

// csrConflicts are the flags a CSR already carries, or that the backend ignores when it signs one.
// Renewal applies custom extensions over a CSR, but issuance refuses them.
var (
	csrConflicts = []string{"common-name", "organization", "organizational-unit", "country", "state", "locality",
		"domain-component", "subject-alternative-name", "key-algorithm", "signature-algorithm", "key-usage",
		"extended-key-usage", "output-private-key-file", "include-private-key"}
	csrIssueConflicts = []string{"custom-extension", "critical-extension"}
)

// certCSRMaxBytes is the backend's limit on a CSR.
const certCSRMaxBytes = 128 * 1024

type certRequestInput struct {
	CSR        string
	Attributes *api.CertificateAttributes
	RemoveRoot bool
}

func readCSRFile(path string) (string, *util.CLIError) {
	block, err := readCSROnly(path)
	if err != nil {
		return "", errInvalidFlag("csr", quotedPath(path)+" "+err.Error())
	}
	return string(pem.EncodeToMemory(block)), nil
}

// readCSROnly reads a CSR file and returns only its certificate signing request block, so nothing
// else in the file (such as the private key the CSR was made with) is ever sent. An error says what
// is wrong with the file, and the caller names the file.
func readCSROnly(path string) (*pem.Block, error) {
	unreadable := func(err error) error {
		cause := err
		if unwrapped := errors.Unwrap(err); unwrapped != nil {
			cause = unwrapped
		}
		return fmt.Errorf("can't be read (%s)", util.SanitizeDisplay(cause.Error()))
	}
	// Opening a FIFO would block until a writer appears, and the agent reads this file again while it
	// holds its lock, so the open doesn't block and the type is checked on the file it opened.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, unreadable(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, unreadable(err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("isn't a regular file")
	}
	contents, err := io.ReadAll(io.LimitReader(file, certCSRMaxBytes+1))
	if err != nil {
		return nil, unreadable(err)
	}
	if len(contents) > certCSRMaxBytes {
		return nil, errors.New("is larger than a certificate signing request can be (128 KiB)")
	}
	trimmed := bytes.TrimSpace(contents)
	block, rest := pem.Decode(trimmed)
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") {
		return nil, errors.New("isn't a PEM certificate signing request")
	}
	// pem.Decode skips text, and a damaged block, before the block it returns, so the file must start
	// with its block and hold no other begin line. A begin marker inside a header line isn't one.
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN")) || bytes.Contains(trimmed, []byte("\n-----BEGIN")) || len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("holds more than a certificate signing request: pass a file with only the CSR, so nothing else, such as a private key, is sent")
	}
	return &pem.Block{Type: block.Type, Bytes: block.Bytes}, nil
}

// readCertRequestInput reads and checks the attribute flags and --csr, before anything is sent.
// Flags are checked in a fixed order, so the same invalid input always reports the same flag.
func readCertRequestInput(cmd *cobra.Command) (certRequestInput, *util.CLIError) {
	flags := cmd.Flags()
	var input certRequestInput
	input.RemoveRoot, _ = flags.GetBool("remove-roots-from-chain")

	if flags.Changed("csr") {
		csrPath, _ := flags.GetString("csr")
		if csrPath = strings.TrimSpace(csrPath); csrPath == "" {
			return input, errEmptyCertFlag("csr")
		}
		conflicts := csrConflicts
		if cmd.Name() != "renew" {
			conflicts = slices.Concat(csrConflicts, csrIssueConflicts)
		}
		for _, other := range conflicts {
			if flags.Changed(other) {
				return input, errFlagsConflict(other, "csr", "with a CSR, the subject, names and key come from the CSR")
			}
		}
		csr, invalid := readCSRFile(csrPath)
		if invalid != nil {
			return input, invalid
		}
		input.CSR = csr
	}

	attributes := &api.CertificateAttributes{}
	supplied := false
	stringFlags := []struct {
		flag    string
		field   *string
		choices []string
	}{
		{"common-name", &attributes.CommonName, nil}, {"organization", &attributes.Organization, nil},
		{"organizational-unit", &attributes.OrganizationalUnit, nil}, {"country", &attributes.Country, nil},
		{"state", &attributes.State, nil}, {"locality", &attributes.Locality, nil}, {"ttl", &attributes.TTL, nil},
		{"not-before", &attributes.NotBefore, nil}, {"not-after", &attributes.NotAfter, nil},
		{"key-algorithm", &attributes.KeyAlgorithm, certKeyAlgorithms},
		{"signature-algorithm", &attributes.SignatureAlgorithm, certSignatureAlgorithms},
	}
	for _, f := range stringFlags {
		if !flags.Changed(f.flag) {
			continue
		}
		value, _ := flags.GetString(f.flag)
		if value = strings.TrimSpace(value); value == "" {
			return input, errEmptyCertFlag(f.flag)
		}
		if f.choices != nil {
			if invalid := validateChoices(f.flag, []string{value}, f.choices); invalid != nil {
				return input, invalid
			}
		}
		if f.flag == "not-before" || f.flag == "not-after" {
			if _, err := time.Parse(time.RFC3339, value); err != nil {
				return input, errInvalidFlag(f.flag, fmt.Sprintf("%s isn't an RFC 3339 time such as 2027-01-02T15:04:05Z", quoted(value, f.flag)))
			}
		}
		*f.field = value
		supplied = true
	}
	if attributes.TTL != "" && (attributes.NotBefore != "" || attributes.NotAfter != "") {
		other := "not-before"
		if attributes.NotAfter != "" {
			other = "not-after"
		}
		return input, errFlagsConflict("ttl", other, "pass either a TTL or a validity range")
	}

	arrayFlag := func(flag string) []string {
		values, _ := flags.GetStringArray(flag)
		if len(values) == 0 {
			return nil
		}
		supplied = true
		return values
	}
	attributes.DomainComponents = arrayFlag("domain-component")
	attributes.KeyUsages = arrayFlag("key-usage")
	if invalid := validateChoices("key-usage", attributes.KeyUsages, certKeyUsages); invalid != nil {
		return input, invalid
	}
	attributes.ExtendedKeyUsages = arrayFlag("extended-key-usage")
	if invalid := validateChoices("extended-key-usage", attributes.ExtendedKeyUsages, certExtendedKeyUsages); invalid != nil {
		return input, invalid
	}
	for _, san := range arrayFlag("subject-alternative-name") {
		if san = strings.TrimSpace(san); san == "" {
			return input, errEmptyCertFlag("subject-alternative-name")
		}
		attributes.AltNames = append(attributes.AltNames, subjectAlternativeName(san))
	}

	// renew can take --path-length alone for a CA certificate; runCertRenew checks that it is one.
	isCA, _ := flags.GetBool("is-ca")
	if flags.Changed("path-length") {
		if !isCA && (cmd.Name() != "renew" || flags.Changed("is-ca")) {
			return input, errInvalidFlag("path-length", "needs --is-ca: a path length only applies to a CA certificate")
		}
		pathLength, _ := flags.GetInt("path-length")
		if pathLength < 0 || pathLength > 255 {
			return input, errInvalidFlag("path-length", "must be between 0 and 255")
		}
		attributes.BasicConstraints = &api.CertificateBasicConstraints{IsCA: isCA, PathLength: &pathLength}
		supplied = true
	}
	if flags.Changed("is-ca") {
		supplied = true
		if attributes.BasicConstraints == nil {
			attributes.BasicConstraints = &api.CertificateBasicConstraints{IsCA: isCA}
		}
	}

	extensions, invalid := readCustomExtensions(cmd)
	if invalid != nil {
		return input, invalid
	}
	attributes.CustomExtensions = extensions

	if supplied || len(extensions) > 0 {
		input.Attributes = attributes
	}
	return input, nil
}

func readCustomExtensions(cmd *cobra.Command) ([]api.CertificateCustomExtension, *util.CLIError) {
	values, _ := cmd.Flags().GetStringArray("custom-extension")
	criticalFlags, _ := cmd.Flags().GetStringArray("critical-extension")
	var critical []string
	for _, oid := range criticalFlags {
		if oid = strings.TrimSpace(oid); oid == "" {
			return nil, errEmptyCertFlag("critical-extension")
		}
		if !slices.Contains(critical, oid) {
			critical = append(critical, oid)
		}
	}
	var extensions []api.CertificateCustomExtension
	for _, value := range values {
		oid, extensionValue, ok := strings.Cut(value, "=")
		oid = strings.TrimSpace(oid)
		if !ok || oid == "" || strings.TrimSpace(extensionValue) == "" {
			return nil, errInvalidFlag("custom-extension", "must be <oid>=<value>, such as 1.3.6.1.4.1.311.25.2=<value>")
		}
		if slices.ContainsFunc(extensions, func(e api.CertificateCustomExtension) bool { return e.OID == oid }) {
			return nil, errInvalidFlag("custom-extension", fmt.Sprintf("names OID %s more than once", quoted(oid, "oid")))
		}
		extensions = append(extensions, api.CertificateCustomExtension{OID: oid, Value: extensionValue, Critical: slices.Contains(critical, oid)})
	}
	for _, oid := range critical {
		if !slices.ContainsFunc(extensions, func(e api.CertificateCustomExtension) bool { return e.OID == oid }) {
			extensions = append(extensions, api.CertificateCustomExtension{OID: oid, Critical: true})
		}
	}
	return extensions, nil
}

func readCertMetadata(cmd *cobra.Command) ([]api.CertificateMetadataEntry, *util.CLIError) {
	values, _ := cmd.Flags().GetStringArray("metadata")
	var entries []api.CertificateMetadataEntry
	for _, value := range values {
		key, entryValue, ok := strings.Cut(value, "=")
		if key = strings.TrimSpace(key); !ok || key == "" {
			return nil, errInvalidFlag("metadata", "must be key=value")
		}
		entries = append(entries, api.CertificateMetadataEntry{Key: key, Value: entryValue})
	}
	return entries, nil
}

func readWaitFlags(cmd *cobra.Command) (time.Duration, bool, *util.CLIError) {
	timeout, _ := cmd.Flags().GetDuration("timeout")
	if timeout <= 0 {
		return 0, false, errInvalidFlag("timeout", "must be a positive duration, such as 5m")
	}
	noWait, _ := cmd.Flags().GetBool("no-wait")
	if noWait && cmd.Flags().Changed("timeout") {
		return 0, false, errFlagsConflict("timeout", "no-wait", "--no-wait returns without waiting, so there's nothing to time out")
	}
	return timeout, noWait, nil
}

// optionalFlag reads a string flag that may be left out, but not passed empty: an empty value usually
// comes from an unset shell variable, and treating it as left out would drop a filter or a choice.
func optionalFlag(cmd *cobra.Command, flag string) (string, *util.CLIError) {
	value, _ := cmd.Flags().GetString(flag)
	value = strings.TrimSpace(value)
	if cmd.Flags().Changed(flag) && value == "" {
		return "", errEmptyCertFlag(flag)
	}
	return value, nil
}

// pollUntil calls check until it returns true or an error, or ctx ends. The interval doubles from
// certPollInterval up to certMaxPollInterval, since every read of a request or an approval is audited
// and a decision can take minutes.
func pollUntil(ctx context.Context, check func() (bool, error)) (bool, error) {
	interval := certPollInterval
	for {
		done, err := check()
		if done || err != nil {
			return done, err
		}
		select {
		case <-ctx.Done():
			return false, nil
		case <-time.After(interval):
		}
		interval = min(interval*2, certMaxPollInterval)
	}
}

// isTransientPollError is a failure a wait keeps polling through: a dropped connection, a rate limit
// or a server error during a deploy. Anything else, such as an expired token, ends the wait.
func isTransientPollError(err error) bool {
	var apiErr *api.APIError
	if !errors.As(err, &apiErr) {
		return true
	}
	return apiErr.StatusCode == 429 || apiErr.StatusCode >= 500
}

// pollFailure is a failed read during a wait: nil when the wait ran out or should keep polling, the
// error when it should end. lastErr keeps the latest transient failure, to report if the wait runs out.
func pollFailure(ctx context.Context, err error, lastErr *error) error {
	if ctx.Err() != nil {
		return nil
	}
	if isTransientPollError(err) {
		*lastErr = err
		return nil
	}
	return err
}

// waitDetail is what a wait that ran out last learned: the request's pending message, and the failure
// that kept the last checks from reading it.
func waitDetail(message string, lastErr error) string {
	var detail []string
	if message = strings.TrimSpace(message); message != "" {
		detail = append(detail, fmt.Sprintf("Infisical reports: %s.", strings.TrimSuffix(message, ".")))
	}
	if lastErr != nil {
		detail = append(detail, fmt.Sprintf("The last check failed: %s.", lastErr.Error()))
	}
	return util.SanitizeDisplay(strings.Join(detail, " "))
}

func rfc3339(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	formatted := t.UTC().Format(time.RFC3339)
	return &formatted
}

func optional(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func display(value *string) string {
	if value == nil {
		return "-"
	}
	return util.SanitizeDisplay(*value)
}

func isDisplayablePath(path string) bool {
	return displayablePath.MatchString(path) && util.RedactCredentials(path) == path
}

var displayablePath = regexp.MustCompile(`^[A-Za-z0-9._~/-]{1,64}$`)

// quotedPath is how a message names a file. quoted() would hide almost every real path, since it
// accepts only identifiers. Anything beyond a plain path stays hidden, because a value pasted into
// the wrong flag can be a secret, and errors that aren't a CLIError reach util.HandleError, which
// doesn't redact.
func quotedPath(path string) string {
	if !isDisplayablePath(path) {
		return "<file>"
	}
	return strconv.Quote(path)
}

// exitCertError is exitWithError for the cert-manager commands: the commands an error suggests repeat
// the instance flags, so they reach the same Infisical as the command that failed.
func exitCertError(cmd *cobra.Command, err error, messages ...string) {
	var cliErr *util.CLIError
	if instance := instanceFlags(cmd); instance != "" && errors.As(err, &cliErr) {
		for i, next := range cliErr.Next {
			if strings.HasPrefix(next.Command, certManagerPrefix) && !strings.Contains(next.Command, instance) {
				cliErr.Next[i].Command += instance
			}
		}
	}
	exitWithError(cmd, err, messages...)
}

// withContext puts what had already happened in front of an error's message: exitWithError prints a
// CLIError on its own, without extra messages.
func withContext(err error, context string) error {
	var cliErr *util.CLIError
	if errors.As(err, &cliErr) {
		cliErr.Message = context + ". " + cliErr.Message
		return cliErr
	}
	return fmt.Errorf("%s: %w", context, err)
}

// collectPages reads every page of an offset-paged list. An empty page ends it too, so a total that
// moves while paging can't loop forever.
func collectPages[T any](fetch func(offset int) ([]T, int, error)) ([]T, error) {
	var items []T
	for {
		page, total, err := fetch(len(items))
		if err != nil {
			return nil, err
		}
		items = append(items, page...)
		if len(page) == 0 || len(items) >= total {
			return items, nil
		}
	}
}
