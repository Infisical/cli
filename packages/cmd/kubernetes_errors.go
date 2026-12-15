package cmd

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/Infisical/infisical-merge/packages/xray"
)

const (
	errCodeKubeconfigInvalid          = "kubeconfig_invalid"
	errCodeKubernetesAPIError         = "kubernetes_api_error"
	errCodeKubernetesCRDsNotInstalled = "kubernetes_crds_not_installed"
)

var kubernetesErrorCodes = []string{errCodeKubeconfigInvalid, errCodeKubernetesAPIError, errCodeKubernetesCRDsNotInstalled}

const xrayCommand = "infisical kubernetes xray"

func describeKubeContext(kubeContext string) string {
	if kubeContext == "" {
		return "the current kubeconfig context"
	}
	return fmt.Sprintf("kubeconfig context %q", util.SanitizeDisplay(kubeContext))
}

func errKubeconfigInvalid(cause error) *util.CLIError {
	return &util.CLIError{Code: errCodeKubeconfigInvalid, Cause: cause,
		Message: fmt.Sprintf("The kubeconfig can't be used: %s. Pass --kubeconfig or set KUBECONFIG to point at a kubeconfig, and --kube-context to pick one of its contexts.",
			strings.TrimSuffix(util.SanitizeDisplay(firstLineOf(cause.Error())), "."))}
}

func errInvalidNamespace(namespace string) *util.CLIError {
	return &util.CLIError{Code: errCodeInvalidArgument,
		Message: fmt.Sprintf("%s isn't a valid Kubernetes namespace name.", quoted(namespace, "namespace")),
		Next:    []util.NextStep{{Purpose: "To see the namespaces that use Infisical", Command: xrayCommand}}}
}

// classifyKubernetesError turns what xray couldn't read into a CLIError. A cluster only partly readable
// isn't an error: xray reports what it could read, with notes on the rest.
func classifyKubernetesError(err error, kubeContext string) error {
	if errors.Is(err, xray.ErrNothingInstalled) {
		return &util.CLIError{Code: errCodeKubernetesCRDsNotInstalled, Cause: err,
			Message: fmt.Sprintf("Neither the Infisical Kubernetes operator, External Secrets Operator nor cert-manager is installed in the cluster of %s.", describeKubeContext(kubeContext)),
			Next:    []util.NextStep{{Purpose: "To look at another cluster", Command: xrayCommand + " --kube-context <context>"}}}
	}
	var status *xray.StatusError
	if errors.As(err, &status) && status.Code == 403 {
		return &util.CLIError{Code: errCodePermissionDenied, Cause: err,
			Message: fmt.Sprintf("Kubernetes didn't allow the list (%s). Ask a cluster admin for permission to list the Infisical resources.",
				strings.TrimSuffix(util.SanitizeDisplay(status.Message), ".")),
			Next: []util.NextStep{{Purpose: "To map a namespace you can read", Command: xrayCommand + " <namespace>"}}}
	}
	return &util.CLIError{Code: errCodeKubernetesAPIError, Cause: err,
		Message: fmt.Sprintf("The Kubernetes API server of %s can't be read: %s. Check that kubectl can reach the cluster with the same context, then run xray again.",
			describeKubeContext(kubeContext), strings.TrimSuffix(util.SanitizeDisplay(firstLineOf(err.Error())), "."))}
}
