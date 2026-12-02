package cmd

import (
	"context"
	"crypto/x509"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/Infisical/infisical-merge/packages/visualize"
	"github.com/go-resty/resty/v2"
	"github.com/posthog/posthog-go"
	"github.com/spf13/cobra"
)

// certificateIssueResult is the structured output of issue and renew. Fields are never renamed or
// removed (CLI.md); certificate fields are null while the request is pending.
type certificateIssueResult struct {
	Status               string  `json:"status"`
	CertificateRequestID string  `json:"certificateRequestId"`
	CertificateID        *string `json:"certificateId"`
	SerialNumber         *string `json:"serialNumber"`
	CommonName           *string `json:"commonName"`
	NotBefore            *string `json:"notBefore"`
	NotAfter             *string `json:"notAfter"`
	Certificate          *string `json:"certificate"`
	CertificateChain     *string `json:"certificateChain"`
	Message              *string `json:"message"`
	PrivateKey           *string `json:"privateKey,omitempty"`
	// Only renew sets it.
	RenewedFromCertificateID *string `json:"renewedFromCertificateId,omitempty"`
}

// fillFromLeaf fills the fields the backend response may lack from the issued certificate itself.
func fillFromLeaf(certificatePEM string, commonName, notBefore, notAfter **string) {
	leaf, ok := parseLeafCertificate([]byte(certificatePEM))
	if !ok {
		return
	}
	if *commonName == nil {
		*commonName = optional(leaf.Subject.CommonName)
	}
	if *notBefore == nil {
		*notBefore = rfc3339(leaf.NotBefore)
	}
	if *notAfter == nil {
		*notAfter = rfc3339(leaf.NotAfter)
	}
}

func (result *certificateIssueResult) fillIssued(bundle api.CertificateData, includeKey bool) {
	result.Status = api.CertificateRequestStatusIssued
	result.CertificateID = optional(bundle.CertificateID)
	result.SerialNumber = optional(bundle.SerialNumber)
	result.Certificate = optional(bundle.Certificate)
	result.CertificateChain = optional(bundle.CertificateChain)
	fillFromLeaf(bundle.Certificate, &result.CommonName, &result.NotBefore, &result.NotAfter)
	if includeKey {
		result.PrivateKey = optional(bundle.PrivateKey)
	}
}

func printIssueResult(outputFormat string, result certificateIssueResult) {
	if outputFormat != "" {
		printFormattedOutput(outputFormat, result)
		return
	}
	visualize.GenericTable(
		[]string{"STATUS", "CERTIFICATE ID", "SERIAL NUMBER", "COMMON NAME", "NOT AFTER", "REQUEST ID"},
		[][]string{{result.Status, display(result.CertificateID), display(result.SerialNumber), display(result.CommonName), display(result.NotAfter), util.SanitizeDisplay(result.CertificateRequestID)}})
}

// issuanceOptions are what issue and renew asked for, beyond the request itself.
type issuanceOptions struct {
	files        certOutputFiles
	outputFormat string
	timeout      time.Duration
	noWait       bool
	removeRoot   bool
}

// pickupFlags are the flags a suggested pickup command repeats, so it reaches the same instance and
// delivers the files and chain the original command asked for.
func (o issuanceOptions) pickupFlags(cmd *cobra.Command) string {
	flags := instanceFlags(cmd)
	if o.removeRoot {
		flags += " --remove-roots-from-chain"
	}
	return flags + o.files.flags()
}

// withKey fills a private key the issue or renew response left out. The backend withholds it from a
// caller who can't read private keys; the bundle endpoint reports that as permission_denied.
func withKey(cmd *cobra.Command, client *resty.Client, bundle api.CertificateData) api.CertificateData {
	if bundle.PrivateKey != "" || bundle.CertificateID == "" {
		return bundle
	}
	full, err := api.CallGetCertificateBundle(client, bundle.CertificateID)
	if err != nil {
		exitCertError(cmd, withContext(classifyCertError(err, nil), fmt.Sprintf("Certificate %s was issued, but its private key couldn't be read", util.SanitizeDisplay(bundle.CertificateID))))
	}
	bundle.PrivateKey = full.PrivateKey
	return bundle
}

// finishIssuance handles a response from issue or renew: delivers an issued certificate, or waits
// for a pending one (unless noWait), then prints the result.
func finishIssuance(cmd *cobra.Command, client *resty.Client, application string, options issuanceOptions, result certificateIssueResult, issued *api.CertificateData) {
	requestID := result.CertificateRequestID
	// The request may have been made even though its reply can't be read, so it isn't reported as rejected.
	if issued == nil && !isKnownRequestStatus(result.Status) {
		err := unreadableRequestReply(result.Status)
		if requestID != "" {
			exitWithPickup(cmd, err, requestID, application, options.pickupFlags(cmd), "Unable to read the reply")
		}
		exitCertError(cmd, err, fmt.Sprintf("Unable to read the reply, so the certificate may have been issued. Check that --domain points at Infisical, then look for the certificate with: %s certificates get%s%s", certManagerPrefix, applicationFlag(application), instanceFlags(cmd)))
	}
	if issued == nil && isPendingRequestStatus(result.Status) && !options.noWait {
		request, lastErr, err := waitForCertificateRequest(cmd, client, &api.GetCertificateRequestResponse{Status: result.Status, PendingMessage: result.Message}, requestID, options.timeout)
		if err != nil {
			exitWithPickup(cmd, err, requestID, application, options.pickupFlags(cmd), "Unable to check the request")
		}
		switch {
		case request.Status == api.CertificateRequestStatusIssued:
			bundle := requestBundle(cmd, client, request, application, requestID, options.pickupFlags(cmd), options.files.wantsKey())
			// The chain read after the wait is the stored one, which keeps the root.
			if options.removeRoot {
				bundle.CertificateChain = withoutRootCertificates(bundle.CertificateChain)
			}
			issued = &bundle
			result.Message = nil
		case isPendingRequestStatus(request.Status):
			exitCertError(cmd, errCertificateRequestPending(requestID, request.Status, application, options.pickupFlags(cmd), waitDetail(pendingMessage(request), lastErr)))
		default:
			exitCertError(cmd, errCertificateRequestRejected(requestID, request.Status, errorMessage(request), cmd.Name()))
		}
	} else if issued != nil && options.files.wantsKey() {
		bundle := withKey(cmd, client, *issued)
		issued = &bundle
	}

	if issued == nil {
		if !isPendingRequestStatus(result.Status) {
			message := ""
			if result.Message != nil {
				message = *result.Message
			}
			exitCertError(cmd, errCertificateRequestRejected(requestID, result.Status, message, cmd.Name()))
		}
		printIssueResult(options.outputFormat, result)
		certNotice(cmd, fmt.Sprintf("Certificate request %s is %s.%s To pick up the certificate once it's issued, run: %s --wait", util.SanitizeDisplay(requestID), result.Status, pendingValidationHint(result.Status), certificateRequestPickup(requestID, application, options.pickupFlags(cmd))))
		return
	}

	requireMaterial(cmd, options.files, *issued)
	retry := certificateDownload(cmd, issued.CertificateID, application, options.files)
	if requestID != "" {
		retry = certificateRequestPickup(requestID, application, options.pickupFlags(cmd))
	}
	writeCertificateFiles(cmd, options.files, *issued, retry)
	result.fillIssued(*issued, options.files.IncludeKey)
	printIssueResult(options.outputFormat, result)
	printCertificateOutput(cmd, options.files, *issued, options.outputFormat)
}

func runCertIssue(cmd *cobra.Command, args []string) {
	outputFormat := crudOutputFormat(cmd, "certificates")
	applicationName, invalid := certApplicationFlag(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	input, invalid := readCertRequestInput(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	metadata, invalid := readCertMetadata(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	timeout, noWait, invalid := readWaitFlags(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	files, invalid := readCertOutputFiles(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	profileName, invalid := optionalFlag(cmd, "certificate-profile")
	if invalid != nil {
		exitCertError(cmd, invalid)
	}

	client := certHTTPClient(cmd)
	application := resolveCertApplication(cmd, client, applicationName)
	profile, invalid := selectIssuanceProfile(listCertApplicationProfiles(cmd, client, application), profileName, application.Name)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}

	response, err := api.CallIssueCertificate(client, api.IssueCertificateRequest{
		ProfileID:            profile.ProfileID,
		ApplicationID:        application.ID,
		CSR:                  input.CSR,
		Attributes:           input.Attributes,
		RemoveRootsFromChain: input.RemoveRoot,
		Metadata:             metadata,
	})
	if err != nil {
		exitCertError(cmd, classifyCertError(err, nil), "Unable to issue the certificate")
	}

	issued := response.Certificate
	status := response.Status
	if status == "" && issued != nil {
		status = api.CertificateRequestStatusIssued
	}
	captureCertEvent("certificates issue", posthog.NewProperties().Set("csr", input.CSR != "").Set("status", status))
	finishIssuance(cmd, client, application.Name, issuanceOptions{files, outputFormat, timeout, noWait, input.RemoveRoot},
		certificateIssueResult{Status: status, CertificateRequestID: response.CertificateRequestID, Message: optional(response.Message)}, issued)
}

// certificateInApplication reads a certificate and refuses one from another application with
// certificate_not_found, so a mistyped ID can't act on a certificate elsewhere.
func certificateInApplication(cmd *cobra.Command, client *resty.Client, certificateID string, application api.PkiApplication) *api.RetrieveCertificateResponse {
	certificate, err := api.CallRetrieveCertificate(context.Background(), client, certificateID)
	if err != nil {
		exitCertError(cmd, classifyCertError(err, func(cause error) *util.CLIError {
			return errCertificateNotFound(certificateID, application.Name, cause)
		}), "Unable to get the certificate")
	}
	if certificate.Certificate.ApplicationID == nil || *certificate.Certificate.ApplicationID != application.ID {
		exitCertError(cmd, errCertificateNotFound(certificateID, application.Name, nil))
	}
	return certificate
}

func certificateIDArg(cmd *cobra.Command, value string) string {
	id, ok := pkiID(value)
	if !ok {
		exitCertError(cmd, errNotAnID("certificate", value))
	}
	return id
}

func runCertRenew(cmd *cobra.Command, args []string) {
	outputFormat := crudOutputFormat(cmd, "certificates")
	certificateID := certificateIDArg(cmd, args[0])
	applicationName, invalid := certApplicationFlag(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	input, invalid := readCertRequestInput(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	timeout, noWait, invalid := readWaitFlags(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	files, invalid := readCertOutputFiles(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	if input.CSR == "" && files.Cert != "" && !files.wantsKey() {
		exitCertError(cmd, errInvalidFlag("output-certificate-file", "needs --output-private-key-file or --include-private-key without --csr: Infisical generates a new key for the renewed certificate, and the certificate is no use without it"))
	}

	client := certHTTPClient(cmd)
	application := resolveCertApplication(cmd, client, applicationName)
	existing := certificateInApplication(cmd, client, certificateID, application).Certificate
	if invalid := keepPathLength(cmd, input.Attributes, existing); invalid != nil {
		exitCertError(cmd, invalid)
	}

	request := api.RenewCertificateRequest{RemoveRootsFromChain: input.RemoveRoot, RenewalKeySource: "new", Attributes: input.Attributes}
	if input.CSR != "" {
		request.RenewalKeySource, request.CSR = "csr", input.CSR
	}
	response, err := api.CallRenewCertificate(client, certificateID, request)
	if err != nil {
		if refused, ok := refusedAs(err, errCertificateNotRenewable); ok {
			exitCertError(cmd, refused)
		}
		exitCertError(cmd, classifyCertError(err, func(cause error) *util.CLIError {
			return errCertificateNotFound(certificateID, application.Name, cause)
		}), "Unable to renew the certificate")
	}

	var issued *api.CertificateData
	if response.Certificate != "" {
		data := response.CertificateData()
		issued = &data
	}
	status := response.Status
	if status == "" && issued != nil {
		status = api.CertificateRequestStatusIssued
	}
	captureCertEvent("certificates renew", posthog.NewProperties().Set("csr", input.CSR != "").Set("status", status))
	finishIssuance(cmd, client, application.Name, issuanceOptions{files, outputFormat, timeout, noWait, input.RemoveRoot},
		certificateIssueResult{Status: status, CertificateRequestID: response.CertificateRequestID, RenewedFromCertificateID: &certificateID}, issued)
}

// keepPathLength applies renew's basic constraints to a CA certificate: the backend replaces them
// whole, so --is-ca alone keeps the certificate's path length, and --path-length alone keeps it a CA.
func keepPathLength(cmd *cobra.Command, attributes *api.CertificateAttributes, existing api.RetrievedCertificate) *util.CLIError {
	if attributes == nil || attributes.BasicConstraints == nil {
		return nil
	}
	constraints := attributes.BasicConstraints
	existingCA := existing.BasicConstraints != nil && existing.BasicConstraints.IsCA
	if !cmd.Flags().Changed("is-ca") {
		if !existingCA {
			return errInvalidFlag("path-length", "needs --is-ca: the certificate isn't a CA certificate, and a path length only applies to one")
		}
		constraints.IsCA = true
	}
	if constraints.IsCA && constraints.PathLength == nil && existingCA {
		constraints.PathLength = existing.BasicConstraints.PathLength
	}
	return nil
}

func runCertGet(cmd *cobra.Command, args []string) {
	outputFormat := crudOutputFormat(cmd, "certificates")
	applicationName, invalid := certApplicationFlag(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	if len(args) == 0 {
		rejectFlagsWithoutID(cmd, certFileFlags, "needs a certificate ID: pass the ID of the certificate to download")
		listCertificates(cmd, applicationName, outputFormat)
		return
	}

	certificateID := certificateIDArg(cmd, args[0])
	for _, flag := range []string{"certificate-profile", "status", "expires-within"} {
		if cmd.Flags().Changed(flag) {
			exitCertError(cmd, errInvalidFlag(flag, "only filters the list: leave out the certificate ID, or this flag"))
		}
	}
	files, invalid := readCertOutputFiles(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}

	client := certHTTPClient(cmd)
	application := resolveCertApplication(cmd, client, applicationName)
	certificate := certificateInApplication(cmd, client, certificateID, application).Certificate
	if files.wantsKey() && !certificate.HasPrivateKey {
		exitCertError(cmd, errPrivateKeyUnavailable(certificateID))
	}

	bundle := api.CertificateData{CertificateID: certificateID}
	notFound := func(cause error) *util.CLIError {
		return errCertificateNotFound(certificateID, application.Name, cause)
	}
	if files.wantsKey() {
		full, err := api.CallGetCertificateBundle(client, certificateID)
		if err != nil {
			exitCertError(cmd, classifyCertError(err, notFound), "Unable to get the certificate's private key")
		}
		bundle.Certificate, bundle.CertificateChain, bundle.PrivateKey = full.Certificate, full.CertificateChain, full.PrivateKey
	} else {
		body, err := api.CallGetCertificateBody(client, certificateID)
		if err != nil {
			exitCertError(cmd, classifyCertError(err, notFound), "Unable to get the certificate")
		}
		bundle.Certificate, bundle.CertificateChain = body.Certificate, body.CertificateChain
	}

	requireMaterial(cmd, files, bundle)
	writeCertificateFiles(cmd, files, bundle, certificateDownload(cmd, bundle.CertificateID, application.Name, files))
	details := certificateDetailsFrom(certificate, bundle, files.IncludeKey, time.Now())
	if outputFormat != "" {
		printFormattedOutput(outputFormat, details)
	} else {
		visualize.GenericTable([]string{"CERTIFICATE ID", "COMMON NAME", "STATUS", "SERIAL NUMBER", "PROFILE", "NOT AFTER"},
			[][]string{{util.SanitizeDisplay(details.CertificateID), display(details.CommonName), util.SanitizeDisplay(details.Status), util.SanitizeDisplay(details.SerialNumber), display(details.ProfileName), display(details.NotAfter)}})
	}
	printCertificateOutput(cmd, files, bundle, outputFormat)
	captureCertEvent("certificates get", posthog.NewProperties().Set("download", files.any()))
}

type certificateDetails struct {
	CertificateID            string                         `json:"certificateId"`
	ApplicationID            *string                        `json:"applicationId"`
	ApplicationName          *string                        `json:"applicationName"`
	ProfileID                *string                        `json:"profileId"`
	ProfileName              *string                        `json:"profileName"`
	Status                   string                         `json:"status"`
	SerialNumber             string                         `json:"serialNumber"`
	CommonName               *string                        `json:"commonName"`
	SubjectAlternativeNames  []api.AltName                  `json:"subjectAlternativeNames"`
	Organization             *string                        `json:"organization"`
	OrganizationalUnit       *string                        `json:"organizationalUnit"`
	Country                  *string                        `json:"country"`
	State                    *string                        `json:"state"`
	Locality                 *string                        `json:"locality"`
	DomainComponents         []string                       `json:"domainComponents"`
	NotBefore                *string                        `json:"notBefore"`
	NotAfter                 *string                        `json:"notAfter"`
	KeyAlgorithm             *string                        `json:"keyAlgorithm"`
	SignatureAlgorithm       *string                        `json:"signatureAlgorithm"`
	KeyUsages                []string                       `json:"keyUsages"`
	ExtendedKeyUsages        []string                       `json:"extendedKeyUsages"`
	IsCA                     *bool                          `json:"isCA"`
	PathLength               *int                           `json:"pathLength"`
	CaName                   *string                        `json:"caName"`
	HasPrivateKey            bool                           `json:"hasPrivateKey"`
	RevokedAt                *string                        `json:"revokedAt"`
	RevocationReason         *string                        `json:"revocationReason"`
	RenewedFromCertificateID *string                        `json:"renewedFromCertificateId"`
	RenewedByCertificateID   *string                        `json:"renewedByCertificateId"`
	Metadata                 []api.CertificateMetadataEntry `json:"metadata"`
	CreatedAt                *string                        `json:"createdAt"`
	Certificate              *string                        `json:"certificate"`
	CertificateChain         *string                        `json:"certificateChain"`
	PrivateKey               *string                        `json:"privateKey,omitempty"`
}

// currentCertificateStatus is the status certificate search reports: the stored status doesn't change
// when a certificate expires or is renewed. The order follows the backend's CURRENT_STATUS_SQL.
func currentCertificateStatus(certificate api.RetrievedCertificate, now time.Time) string {
	switch {
	case certificate.Status == string(api.CertificateStatusRevoked):
		return certificate.Status
	case !certificate.NotAfter.IsZero() && !certificate.NotAfter.After(now):
		return string(api.CertificateStatusExpired)
	case certificate.RenewedByCertificateID != "":
		return string(api.CertificateStatusRenewed)
	}
	return certificate.Status
}

func certUsageFlags(usages []string) []string {
	values := make([]string, 0, len(usages))
	for _, usage := range usages {
		matches := func(s certUsageSpelling) bool { return s.returned == usage }
		if index := slices.IndexFunc(certKeyUsageSpellings, matches); index >= 0 {
			usage = certKeyUsageSpellings[index].flag
		} else if index := slices.IndexFunc(certExtendedKeyUsageSpellings, matches); index >= 0 {
			usage = certExtendedKeyUsageSpellings[index].flag
		}
		values = append(values, usage)
	}
	return values
}

func certificateDetailsFrom(certificate api.RetrievedCertificate, bundle api.CertificateData, includeKey bool, now time.Time) certificateDetails {
	details := certificateDetails{
		CertificateID:            certificate.ID,
		ApplicationID:            certificate.ApplicationID,
		ApplicationName:          certificate.ApplicationName,
		ProfileID:                certificate.ProfileID,
		ProfileName:              certificate.ProfileName,
		Status:                   currentCertificateStatus(certificate, now),
		SerialNumber:             certificate.SerialNumber,
		CommonName:               optional(certificate.CommonName),
		SubjectAlternativeNames:  []api.AltName{},
		DomainComponents:         []string{},
		NotBefore:                rfc3339(certificate.NotBefore),
		NotAfter:                 rfc3339(certificate.NotAfter),
		KeyAlgorithm:             certificate.KeyAlgorithm,
		SignatureAlgorithm:       certificate.SignatureAlgorithm,
		KeyUsages:                certUsageFlags(certificate.KeyUsages),
		ExtendedKeyUsages:        certUsageFlags(certificate.ExtendedKeyUsages),
		CaName:                   certificate.CaName,
		HasPrivateKey:            certificate.HasPrivateKey,
		RenewedFromCertificateID: certificate.RenewedFromCertificateID,
		RenewedByCertificateID:   optional(certificate.RenewedByCertificateID),
		Metadata:                 []api.CertificateMetadataEntry{},
		CreatedAt:                rfc3339(certificate.CreatedAt),
		Certificate:              optional(bundle.Certificate),
		CertificateChain:         optional(bundle.CertificateChain),
	}
	if certificate.RevokedAt != nil {
		details.RevokedAt = rfc3339(*certificate.RevokedAt)
	}
	if certificate.RevocationReason != nil {
		if index := slices.IndexFunc(crlReasons, func(r crlReason) bool { return r.Code == *certificate.RevocationReason }); index >= 0 {
			details.RevocationReason = &crlReasons[index].Name
		}
	}
	if includeKey {
		details.PrivateKey = optional(bundle.PrivateKey)
	}
	if subject := certificate.Subject; subject != nil {
		details.Organization = optional(subject.Organization)
		details.OrganizationalUnit = optional(subject.OrganizationalUnit)
		details.Country = optional(subject.Country)
		details.State = optional(subject.State)
		details.Locality = optional(subject.Locality)
		if subject.DomainComponents != nil {
			details.DomainComponents = subject.DomainComponents
		}
	}
	if certificate.Metadata != nil {
		details.Metadata = certificate.Metadata
	}
	if constraints := certificate.BasicConstraints; constraints != nil {
		details.IsCA = &constraints.IsCA
		details.PathLength = constraints.PathLength
	}
	// The server stores SANs as one untyped string, so their types come from the certificate itself.
	if leaf, ok := parseLeafCertificate([]byte(bundle.Certificate)); ok {
		details.SubjectAlternativeNames = leafSANs(leaf)
	}
	return details
}

func leafSANs(leaf *x509.Certificate) []api.AltName {
	sans := []api.AltName{}
	for _, name := range leaf.DNSNames {
		sans = append(sans, api.AltName{Type: api.AltNameTypeDNS, Value: name})
	}
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, api.AltName{Type: api.AltNameTypeIP, Value: ip.String()})
	}
	for _, email := range leaf.EmailAddresses {
		sans = append(sans, api.AltName{Type: api.AltNameTypeEmail, Value: email})
	}
	for _, uri := range leaf.URIs {
		sans = append(sans, api.AltName{Type: api.AltNameTypeURI, Value: uri.String()})
	}
	return sans
}

const maxExpiresWithinDays = 36500

const maxExpiresWithin = maxExpiresWithinDays * 24 * time.Hour

func listCertificates(cmd *cobra.Command, applicationName, outputFormat string) {
	status, invalid := optionalFlag(cmd, "status")
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	if status != "" {
		if invalid := validateChoices("status", []string{status}, certStatuses); invalid != nil {
			exitCertError(cmd, invalid)
		}
	}
	expiresWithin, invalid := optionalFlag(cmd, "expires-within")
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	request := api.SearchCertificatesRequest{Limit: certListPageSize}
	if expiresWithin != "" {
		within, err := parseDurationWithDays(expiresWithin)
		// parseDurationWithDays wraps around past about 292 years either way, so a day count is clamped
		// before it's multiplied.
		if days, isDays := strings.CutSuffix(expiresWithin, "d"); isDays && err == nil {
			n, _ := strconv.Atoi(days)
			within = time.Duration(min(max(n, -1), maxExpiresWithinDays+1)) * 24 * time.Hour
		}
		if err != nil || within <= 0 {
			exitCertError(cmd, errInvalidFlag("expires-within", fmt.Sprintf("%s isn't a duration such as 30d or 12h", quoted(expiresWithin, "expires-within"))))
		}
		if within > maxExpiresWithin {
			exitCertError(cmd, errInvalidFlag("expires-within", fmt.Sprintf("can be at most %dd", maxExpiresWithinDays)))
		}
		now := time.Now().UTC()
		request.NotAfterFrom, request.NotAfterTo = now.Format(time.RFC3339), now.Add(within).Format(time.RFC3339)
	}
	profileName, invalid := optionalFlag(cmd, "certificate-profile")
	if invalid != nil {
		exitCertError(cmd, invalid)
	}

	client := certHTTPClient(cmd)
	application := resolveCertApplication(cmd, client, applicationName)
	request.ApplicationIDs = []string{application.ID}
	if status != "" {
		request.Status = []string{status}
	}
	if profileName != "" {
		profiles := listCertApplicationProfiles(cmd, client, application)
		index := findCertProfile(profiles, profileName)
		if index < 0 {
			var attached []string
			for _, profile := range profiles {
				attached = append(attached, profile.ProfileSlug)
			}
			// Any attached profile filters the list, and the message names them all; applications get, which
			// the error suggests, lists only the ones to issue from.
			notFound := errProfileNotFound(profileName, application.Name, attached)
			notFound.Next = nil
			exitCertError(cmd, notFound)
		}
		request.ProfileIDs = []string{profiles[index].ProfileID}
	}

	certificates, err := collectPages(func(offset int) ([]api.CertificateSearchResult, int, error) {
		request.Offset = offset
		page, err := api.CallSearchCertificates(client, request)
		return page.Certificates, page.TotalCount, err
	})
	if err != nil {
		exitCertError(cmd, classifyCertError(err, nil), "Unable to list the certificates")
	}

	type certificateItem struct {
		CertificateID string  `json:"certificateId"`
		CommonName    *string `json:"commonName"`
		SerialNumber  string  `json:"serialNumber"`
		Status        string  `json:"status"`
		ProfileName   *string `json:"profileName"`
		NotBefore     *string `json:"notBefore"`
		NotAfter      *string `json:"notAfter"`
		KeyAlgorithm  *string `json:"keyAlgorithm"`
		HasPrivateKey bool    `json:"hasPrivateKey"`
	}
	items := make([]certificateItem, 0, len(certificates))
	rows := make([][]string, 0, len(certificates))
	for _, c := range certificates {
		item := certificateItem{c.ID, optional(c.CommonName), c.SerialNumber, c.Status, c.ProfileName, rfc3339(c.NotBefore), rfc3339(c.NotAfter), c.KeyAlgorithm, c.HasPrivateKey}
		items = append(items, item)
		rows = append(rows, []string{util.SanitizeDisplay(c.ID), display(item.CommonName), util.SanitizeDisplay(c.Status), display(c.ProfileName), display(item.NotAfter)})
	}
	switch {
	case outputFormat != "":
		printFormattedOutput(outputFormat, items)
	case len(items) == 0 && (status != "" || expiresWithin != "" || profileName != ""):
		printProjectsTip(cmd, fmt.Sprintf("No certificates in application %s match the filters. To see them all, run [%s certificates get%s%s].", util.SanitizeDisplay(application.Name), certManagerPrefix, applicationFlag(application.Name), instanceFlags(cmd)))
	case len(items) == 0:
		printProjectsTip(cmd, fmt.Sprintf("No certificates found in application %s. Issue one with [%s certificates issue%s%s].", util.SanitizeDisplay(application.Name), certManagerPrefix, applicationFlag(application.Name), instanceFlags(cmd)))
	default:
		visualize.GenericTable([]string{"CERTIFICATE ID", "COMMON NAME", "STATUS", "PROFILE", "NOT AFTER"}, rows)
	}
	captureCertEvent("certificates get", posthog.NewProperties().Set("certificateCount", len(items)))
}

// revokeConfirmation asks for the certificate's common name, which Infisical returned, so a declined
// confirmation repeats it in full; a wildcard name would otherwise show as a placeholder.
func revokeConfirmation(certificateID string, certificate api.RetrievedCertificate, application, reason string) destructiveAction {
	expected, label, names := certificate.CommonName, "the certificate's common name", certificate.CommonName+", "
	if expected == "" {
		expected, label, names = certificateID, "the certificate ID", ""
	}
	return destructiveAction{
		Target:       "certificate " + quoted(certificateID, "certificate-id"),
		Expected:     expected,
		ShowExpected: certificate.CommonName != "",
		Label:        label,
		Description:  fmt.Sprintf("certificate %s (%sserial %s) in application %s, for reason %s", certificateID, names, certificate.SerialNumber, application, strings.ToLower(reason)),
		Verb:         verbRevoke,
		// The rerun repeats only typed flags, so it would otherwise lose the login the environment picked.
		Scope: []scopeFlag{{Name: "profile", Value: strings.TrimSpace(os.Getenv(util.INFISICAL_PROFILE_ENV_NAME))},
			{Name: "org", Value: strings.TrimSpace(os.Getenv(util.INFISICAL_ORG_ENV_NAME))}},
	}
}

func runCertRevoke(cmd *cobra.Command, args []string) {
	outputFormat := crudOutputFormat(cmd, "certificates")
	certificateID := certificateIDArg(cmd, args[0])
	applicationName, invalid := certApplicationFlag(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	reasonFlag, _ := cmd.Flags().GetString("reason")
	reason, invalid := parseRevocationReason(reasonFlag)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	timeout, noWait, invalid := readWaitFlags(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}

	client := certHTTPClient(cmd)
	application := resolveCertApplication(cmd, client, applicationName)
	certificate := certificateInApplication(cmd, client, certificateID, application).Certificate

	if err := confirmDestructive(cmd, args, revokeConfirmation(certificateID, certificate, application.Name, reason)); err != nil {
		// The rerun it suggests repeats the instance flags: the typed ones, and the action's Scope for the
		// environment's.
		exitWithError(cmd, err)
	}
	// The certificate could have moved to another application while the question was open.
	if yes, _ := cmd.Flags().GetBool("yes"); !yes {
		certificateInApplication(cmd, client, certificateID, application)
	}

	response, err := api.CallRevokeCertificate(client, certificateID, api.RevokeCertificateRequest{RevocationReason: reason})
	if err != nil {
		if refused, ok := refusedAs(err, func(serverMessage string, cause error) *util.CLIError {
			return &util.CLIError{Code: errCodePermissionDenied, Cause: cause, Message: serverSentence(serverMessage)}
		}); ok {
			exitCertError(cmd, refused)
		}
		exitCertError(cmd, classifyCertError(err, func(cause error) *util.CLIError {
			return errCertificateNotFound(certificateID, application.Name, cause)
		}), "Unable to revoke the certificate")
	}

	// An answer that is neither, such as a proxy's page decoded as nothing, must not read as revoked.
	if response.Status != string(api.CertificateStatusRevoked) &&
		(response.Status != api.CertificateRequestStatusPendingApproval || response.ApprovalRequestID == nil) {
		exitCertError(cmd, fmt.Errorf("unexpected revocation status %s", quoted(response.Status, "status")),
			fmt.Sprintf("Unable to confirm the revocation of certificate %s. Check its status with %s certificates get %s%s%s", certificateID, certManagerPrefix, util.SuggestedValue(certificateID, "certificate-id"), applicationFlag(application.Name), instanceFlags(cmd)))
	}

	result := struct {
		CertificateID     string  `json:"certificateId"`
		SerialNumber      string  `json:"serialNumber"`
		Status            string  `json:"status"`
		RevocationReason  string  `json:"revocationReason"`
		RevokedAt         *string `json:"revokedAt"`
		ApprovalRequestID *string `json:"approvalRequestId"`
		CrlWarning        *string `json:"crlWarning"`
	}{certificateID, response.SerialNumber, response.Status, strings.ToLower(reason), nil, response.ApprovalRequestID, response.CrlWarning}
	if response.RevokedAt != nil {
		result.RevokedAt = rfc3339(*response.RevokedAt)
	}
	if result.SerialNumber == "" {
		result.SerialNumber = certificate.SerialNumber
	}
	captureCertEvent("certificates revoke", posthog.NewProperties().Set("status", response.Status))

	if response.Status == api.CertificateRequestStatusPendingApproval {
		approvalRequestID := display(response.ApprovalRequestID)
		if noWait {
			certNotice(cmd, fmt.Sprintf("The revocation of certificate %s is waiting for approval (approval request %s). Follow it under Approval Requests in Certificate Manager, and check the certificate with: %s certificates get %s%s%s", certificateID, approvalRequestID, certManagerPrefix, util.SuggestedValue(certificateID, "certificate-id"), applicationFlag(application.Name), instanceFlags(cmd)))
		} else {
			revokedAt, err := waitForRevocation(cmd, client, certificateID, approvalRequestID, application.Name, timeout)
			if err != nil {
				exitCertError(cmd, err)
			}
			result.Status, result.RevokedAt = string(api.CertificateStatusRevoked), revokedAt
		}
	}

	if result.CrlWarning != nil {
		util.PrintWarning(util.SanitizeDisplay(*result.CrlWarning))
	}
	if outputFormat != "" {
		printFormattedOutput(outputFormat, result)
	} else {
		visualize.GenericTable([]string{"CERTIFICATE ID", "SERIAL NUMBER", "STATUS", "APPROVAL REQUEST ID"},
			[][]string{{certificateID, util.SanitizeDisplay(result.SerialNumber), result.Status, display(result.ApprovalRequestID)}})
	}
}

// revocationApprovalOutcome reads one check of a revocation's approval request: whether it's approved,
// or the error that ends the wait.
func revocationApprovalOutcome(approval api.ApprovalRequestStatus, certificateID, approvalRequestID string, now time.Time) (bool, error) {
	status := approval.Status
	// Expiry is applied lazily, so a request can still read pending after it has expired.
	if status == "pending" && approval.ExpiresAt != nil && now.After(*approval.ExpiresAt) {
		status = "expired"
	}
	switch {
	case status == "rejected" || status == "expired" || status == "cancelled":
		return false, errCertificateRevocationRejected(certificateID, approvalRequestID, status)
	case status == "approved":
		return true, nil
	case approval.ApproversCanNoLongerApprove:
		return false, errCertificateRevocationUndecidable(certificateID, approvalRequestID)
	}
	return false, nil
}

// waitForRevocation polls the approval request of a pending revocation until it's decided or the
// timeout passes, and returns when the certificate was revoked. An error ends the wait.
func waitForRevocation(cmd *cobra.Command, client *resty.Client, certificateID, approvalRequestID, application string, timeout time.Duration) (*string, error) {
	certNotice(cmd, fmt.Sprintf("The revocation of certificate %s needs approval (approval request %s); the certificate isn't revoked until it's approved. Waiting up to %s...", certificateID, approvalRequestID, timeout))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var revokedAt *string
	var lastErr error
	approved := false
	revoked, err := pollUntil(ctx, func() (bool, error) {
		if !approved {
			approval, err := api.CallGetCertificateRevocationApproval(ctx, client, approvalRequestID)
			if err != nil {
				if err := pollFailure(ctx, err, &lastErr); err != nil {
					return false, withContext(classifyCertError(err, nil), fmt.Sprintf("Unable to check approval request %s for the revocation of certificate %s", approvalRequestID, certificateID))
				}
				return false, nil
			}
			lastErr = nil
			if approved, err = revocationApprovalOutcome(approval, certificateID, approvalRequestID, time.Now()); !approved {
				return false, err
			}
		}
		// The certificate is revoked once the approval is applied, which can trail the decision.
		certificate, err := api.CallRetrieveCertificate(ctx, client, certificateID)
		if err != nil {
			if err := pollFailure(ctx, err, &lastErr); err != nil {
				return false, withContext(classifyCertError(err, nil), fmt.Sprintf("Approval request %s for the revocation of certificate %s was approved, but the certificate couldn't be read", approvalRequestID, certificateID))
			}
			return false, nil
		}
		lastErr = nil
		if certificate.Certificate.Status != string(api.CertificateStatusRevoked) {
			return false, nil
		}
		if certificate.Certificate.RevokedAt != nil {
			revokedAt = rfc3339(*certificate.Certificate.RevokedAt)
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	if !revoked {
		return nil, errCertificateRevocationPending(certificateID, approvalRequestID, application, instanceFlags(cmd), approved, waitDetail("", lastErr))
	}
	return revokedAt, nil
}

func certificateDownload(cmd *cobra.Command, certificateID, application string, files certOutputFiles) string {
	return certManagerPrefix + " certificates get " + util.SuggestedValue(certificateID, "certificate-id") + applicationFlag(application) + instanceFlags(cmd) + files.flags()
}
