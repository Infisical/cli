package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/Infisical/infisical-merge/packages/visualize"
	"github.com/go-resty/resty/v2"
	"github.com/posthog/posthog-go"
	"github.com/spf13/cobra"
)

func runCertRequestsGet(cmd *cobra.Command, args []string) {
	outputFormat := crudOutputFormat(cmd, "certificate requests")
	applicationName, invalid := certApplicationFlag(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	if len(args) == 0 {
		rejectFlagsWithoutID(cmd, slices.Concat(certFileFlags, []string{"wait", "timeout", "remove-roots-from-chain"}),
			"needs a request ID: pass the ID of the certificate request to pick up")
		listCertificateRequests(cmd, applicationName, outputFormat)
		return
	}

	requestID, ok := pkiID(args[0])
	if !ok {
		exitCertError(cmd, errNotAnID("certificate request", args[0]))
	}
	if cmd.Flags().Changed("status") {
		exitCertError(cmd, errInvalidFlag("status", "only filters the list: leave out the request ID, or this flag"))
	}
	wait, _ := cmd.Flags().GetBool("wait")
	if cmd.Flags().Changed("timeout") && !wait {
		exitCertError(cmd, errInvalidFlag("timeout", "only applies with --wait: pass --wait too, or leave out --timeout"))
	}
	timeout, _, invalid := readWaitFlags(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	files, invalid := readCertOutputFiles(cmd)
	if invalid != nil {
		exitCertError(cmd, invalid)
	}

	client := certHTTPClient(cmd)
	application := resolveCertApplication(cmd, client, applicationName)
	request, err := api.CallGetCertificateRequest(context.Background(), client, requestID)
	if err != nil {
		exitCertError(cmd, classifyCertError(err, func(cause error) *util.CLIError {
			return errCertificateRequestNotFound(requestID, application.Name, cause)
		}), "Unable to get the certificate request")
	}
	if !isKnownRequestStatus(request.Status) {
		exitCertError(cmd, unreadableRequestReply(request.Status), fmt.Sprintf("Unable to read certificate request %s. Check that --domain points at Infisical", util.SanitizeDisplay(requestID)))
	}
	if request.ApplicationID == nil {
		exitCertError(cmd, errCertificateRequestWithoutApplication(requestID, application.Name))
	}
	if *request.ApplicationID != application.ID {
		exitCertError(cmd, errCertificateRequestNotFound(requestID, application.Name, nil))
	}
	removeRoot, _ := cmd.Flags().GetBool("remove-roots-from-chain")
	pickupFlags := issuanceOptions{files: files, removeRoot: removeRoot}.pickupFlags(cmd)
	var lastErr error
	if wait && isPendingRequestStatus(request.Status) {
		request, lastErr, err = waitForCertificateRequest(cmd, client, request, requestID, timeout)
		if err != nil {
			exitWithPickup(cmd, err, requestID, application.Name, pickupFlags, "Unable to check the request")
		}
	}

	result := certificateRequestDetails{
		CertificateRequestID: requestID,
		ApplicationID:        request.ApplicationID,
		ApplicationName:      request.ApplicationName,
		Status:               request.Status,
		ProfileName:          request.ProfileName,
		CommonName:           optional(request.CommonName),
		CertificateID:        request.CertificateID,
		Message:              optional(cmp.Or(errorMessage(request), pendingMessage(request))),
		CreatedAt:            rfc3339(request.CreatedAt),
		UpdatedAt:            rfc3339(request.UpdatedAt),
	}
	captureCertEvent("certificates requests get", posthog.NewProperties().Set("status", request.Status))

	if request.Status != api.CertificateRequestStatusIssued {
		printCertificateRequest(outputFormat, result)
		if isPendingRequestStatus(request.Status) {
			exitCertError(cmd, errCertificateRequestPending(requestID, request.Status, application.Name, pickupFlags, waitDetail(pendingMessage(request), lastErr)))
		}
		exitCertError(cmd, errCertificateRequestRejected(requestID, request.Status, errorMessage(request), "issue or renew"))
	}

	bundle := requestBundle(cmd, client, request, application.Name, requestID, pickupFlags, files.wantsKey())
	if removeRoot {
		bundle.CertificateChain = withoutRootCertificates(bundle.CertificateChain)
	}
	requireMaterial(cmd, files, bundle)
	writeCertificateFiles(cmd, files, bundle, certificateRequestPickup(requestID, application.Name, pickupFlags))
	result.SerialNumber = request.SerialNumber
	result.Certificate, result.CertificateChain = optional(bundle.Certificate), optional(bundle.CertificateChain)
	fillFromLeaf(bundle.Certificate, &result.CommonName, &result.NotBefore, &result.NotAfter)
	if files.IncludeKey {
		result.PrivateKey = optional(bundle.PrivateKey)
	}
	printCertificateRequest(outputFormat, result)
	printCertificateOutput(cmd, files, bundle, outputFormat)
}

type certificateRequestDetails struct {
	CertificateRequestID string  `json:"certificateRequestId"`
	ApplicationID        *string `json:"applicationId"`
	ApplicationName      *string `json:"applicationName"`
	Status               string  `json:"status"`
	ProfileName          *string `json:"profileName"`
	CommonName           *string `json:"commonName"`
	CertificateID        *string `json:"certificateId"`
	Message              *string `json:"message"`
	CreatedAt            *string `json:"createdAt"`
	UpdatedAt            *string `json:"updatedAt"`
	SerialNumber         *string `json:"serialNumber,omitempty"`
	NotBefore            *string `json:"notBefore,omitempty"`
	NotAfter             *string `json:"notAfter,omitempty"`
	Certificate          *string `json:"certificate,omitempty"`
	CertificateChain     *string `json:"certificateChain,omitempty"`
	PrivateKey           *string `json:"privateKey,omitempty"`
}

func printCertificateRequest(outputFormat string, result certificateRequestDetails) {
	if outputFormat != "" {
		printFormattedOutput(outputFormat, result)
		return
	}
	visualize.GenericTable([]string{"REQUEST ID", "STATUS", "COMMON NAME", "PROFILE", "CERTIFICATE ID", "MESSAGE"},
		[][]string{{result.CertificateRequestID, result.Status, display(result.CommonName), display(result.ProfileName), display(result.CertificateID), display(result.Message)}})
}

func listCertificateRequests(cmd *cobra.Command, applicationName, outputFormat string) {
	status, invalid := optionalFlag(cmd, "status")
	if invalid != nil {
		exitCertError(cmd, invalid)
	}
	if status != "" {
		if invalid := validateChoices("status", []string{status}, certRequestStatuses); invalid != nil {
			exitCertError(cmd, invalid)
		}
	}
	client := certHTTPClient(cmd)
	application := resolveCertApplication(cmd, client, applicationName)
	request := api.SearchCertificateRequestsRequest{ApplicationID: application.ID, Status: status, SortBy: "createdAt", SortOrder: "desc", Limit: certListPageSize}

	requests, err := collectPages(func(offset int) ([]api.CertificateRequestSearchResult, int, error) {
		request.Offset = offset
		page, err := api.CallSearchCertificateRequests(client, request)
		return page.CertificateRequests, page.TotalCount, err
	})
	if err != nil {
		exitCertError(cmd, classifyCertError(err, nil), "Unable to list the certificate requests")
	}

	type requestItem struct {
		CertificateRequestID string  `json:"certificateRequestId"`
		Status               string  `json:"status"`
		CommonName           *string `json:"commonName"`
		ProfileName          *string `json:"profileName"`
		CertificateID        *string `json:"certificateId"`
		CreatedAt            *string `json:"createdAt"`
	}
	items := make([]requestItem, 0, len(requests))
	rows := make([][]string, 0, len(requests))
	for _, r := range requests {
		item := requestItem{r.ID, r.Status, r.CommonName, r.ProfileName, r.CertificateID, rfc3339(r.CreatedAt)}
		items = append(items, item)
		rows = append(rows, []string{util.SanitizeDisplay(r.ID), util.SanitizeDisplay(r.Status), display(r.CommonName), display(r.ProfileName), display(r.CertificateID), display(item.CreatedAt)})
	}
	switch {
	case outputFormat != "":
		printFormattedOutput(outputFormat, items)
	case len(items) == 0 && status != "":
		printProjectsTip(cmd, fmt.Sprintf("No certificate requests in application %s match the filters. To see them all, run [%s certificates requests get%s%s].", util.SanitizeDisplay(application.Name), certManagerPrefix, applicationFlag(application.Name), instanceFlags(cmd)))
	case len(items) == 0:
		printProjectsTip(cmd, fmt.Sprintf("No certificate requests found in application %s.", util.SanitizeDisplay(application.Name)))
	default:
		visualize.GenericTable([]string{"REQUEST ID", "STATUS", "COMMON NAME", "PROFILE", "CERTIFICATE ID", "CREATED AT"}, rows)
	}
	captureCertEvent("certificates requests get", posthog.NewProperties().Set("requestCount", len(items)))
}

func isPendingRequestStatus(status string) bool {
	return status == api.CertificateRequestStatusPendingApproval || status == api.CertificateRequestStatusPending ||
		status == api.CertificateRequestStatusPendingValidation
}

func isKnownRequestStatus(status string) bool {
	return slices.Contains(certRequestStatuses, status)
}

// unreadableRequestReply is for a reply that isn't a request, such as a proxy's 200 HTML page, which
// decodes without a status.
func unreadableRequestReply(status string) error {
	if status == "" {
		return errors.New("the reply had no request status")
	}
	return fmt.Errorf("the reply had status %s", quoted(status, "status"))
}

func requestBundle(cmd *cobra.Command, client *resty.Client, request *api.GetCertificateRequestResponse, application, requestID, pickupFlags string, wantKey bool) api.CertificateData {
	bundle, ok := request.IssuedCertificateData()
	if !ok {
		exitCertError(cmd, errCertificateUnavailable(requestID))
	}
	// The request endpoint returns the key only to callers who can read private keys; the bundle
	// endpoint tells a missing permission apart from a certificate that has no key.
	if wantKey && bundle.PrivateKey == "" {
		full, err := api.CallGetCertificateBundle(client, bundle.CertificateID)
		if err != nil {
			exitWithPickup(cmd, err, requestID, application, pickupFlags, "Unable to get the certificate's private key")
		}
		bundle.PrivateKey, bundle.CertificateChain = full.PrivateKey, full.CertificateChain
	}
	// Older servers return no chain with the request, so it's read from the issued certificate.
	if bundle.CertificateChain == "" {
		body, err := api.CallGetCertificateBody(client, bundle.CertificateID)
		if err != nil {
			exitWithPickup(cmd, err, requestID, application, pickupFlags, "Unable to get the certificate chain")
		}
		bundle.CertificateChain = body.CertificateChain
	}
	return bundle
}

// exitWithPickup is exitWithError for a failure while a request is open, so the request ID isn't
// lost and the certificate can still be picked up.
func exitWithPickup(cmd *cobra.Command, err error, requestID, application, pickupFlags, message string) {
	pickup := util.NextStep{Purpose: "To pick up the certificate later", Command: certificateRequestPickup(requestID, application, pickupFlags)}
	classified := classifyCertError(err, nil)
	var cliErr *util.CLIError
	if errors.As(classified, &cliErr) {
		cliErr.Next = append(cliErr.Next, pickup)
		exitCertError(cmd, cliErr)
		return
	}
	exitCertError(cmd, classified, fmt.Sprintf("%s for certificate request %s. %s, run: %s", message, util.SanitizeDisplay(requestID), pickup.Purpose, pickup.Command))
}

// waitForCertificateRequest polls a pending request until it's settled or the timeout passes, and
// returns the request as it last read, which is still pending after a timeout, with the latest
// transient failure. An error ends the wait.
func waitForCertificateRequest(cmd *cobra.Command, client *resty.Client, request *api.GetCertificateRequestResponse, requestID string, timeout time.Duration) (*api.GetCertificateRequestResponse, error, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	announced := ""
	var lastErr error
	_, err := pollUntil(ctx, func() (bool, error) {
		latest, err := api.CallGetCertificateRequest(ctx, client, requestID)
		if err != nil {
			return false, pollFailure(ctx, err, &lastErr)
		}
		// A reply that isn't a request, such as a proxy's 200 HTML page, decodes without a status; it
		// must not end the wait as if the request were rejected.
		if !isKnownRequestStatus(latest.Status) {
			return false, pollFailure(ctx, unreadableRequestReply(latest.Status), &lastErr)
		}
		request, lastErr = latest, nil
		if !isPendingRequestStatus(request.Status) {
			return true, nil
		}
		if state := request.Status + "\x00" + pendingMessage(request); announced != state {
			announced = state
			waiting := "for the certificate"
			if request.Status == api.CertificateRequestStatusPendingApproval {
				waiting = "for approval"
			}
			notice := fmt.Sprintf("Certificate request %s is %s.", util.SanitizeDisplay(requestID), request.Status) + pendingValidationHint(request.Status)
			if detail := waitDetail(pendingMessage(request), nil); detail != "" {
				notice += " " + detail
			}
			certNotice(cmd, fmt.Sprintf("%s Waiting up to %s %s...", notice, timeout, waiting))
		}
		return false, nil
	})
	return request, lastErr, err
}

func pendingMessage(request *api.GetCertificateRequestResponse) string {
	if request.PendingMessage != nil {
		return *request.PendingMessage
	}
	return ""
}

func errorMessage(request *api.GetCertificateRequestResponse) string {
	if request.ErrorMessage != nil {
		return *request.ErrorMessage
	}
	return ""
}
