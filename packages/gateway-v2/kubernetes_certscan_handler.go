package gatewayv2

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Infisical/infisical-merge/packages/gateway-v2/certscan"
	"github.com/rs/zerolog/log"
)

const (
	maxKubernetesCertScanRequestBytes = 1024 * 1024
	maxKubernetesCertScanNamespaces   = 100
	maxKubernetesCertScanSecrets      = 5000
	kubernetesCertScanConcurrency     = 4
	kubernetesCertScanDefaultTimeout  = 5 * time.Minute
	kubernetesCertScanMaxTimeout      = 10 * time.Minute

	kubernetesAuthMethodGateway = "gateway"
	kubernetesAuthMethodToken   = "token"

	// The address the platform binds a scan with the gateway's own service account to.
	kubernetesInClusterAPIHost = "kubernetes.default.svc.cluster.local"
	kubernetesInClusterAPIPort = 443
)

// A scan holds its certificate pool until the response is sent, so it gets as few slots as a Windows store scan.
var kubernetesCertScanSlots = make(chan struct{}, kubernetesCertScanConcurrency)

var kubernetesNamespacePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

var kubernetesAPIHostnamePattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

// kubernetesAPIAddress joins host and port only once the host is an IP address or a DNS name, which may end in the
// root dot, so a host such as "user@other.example" can never be read as user info that points the request, and the
// token, at another server.
func kubernetesAPIAddress(host string, port int) (string, bool) {
	name := strings.TrimSuffix(host, ".")
	validHost := net.ParseIP(host) != nil || (len(name) <= 253 && kubernetesAPIHostnamePattern.MatchString(name))
	if !validHost || port < 1 || port > 65535 {
		return "", false
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), true
}

// The API server's host and port are deliberately not part of the request: they come from the signed gateway
// certificate, or from the gateway's own pod when authMethod is "gateway".
type kubernetesCertScanRequest struct {
	AuthMethod    string   `json:"authMethod"`
	Token         string   `json:"token"`
	CACertificate string   `json:"caCertificate"`
	Insecure      bool     `json:"insecure"`
	Namespaces    []string `json:"namespaces"`
	MaxSecrets    int      `json:"maxSecrets"`
	TimeoutMs     int      `json:"timeoutMs"`
}

type kubernetesCertScanResponse struct {
	Result certscan.KubernetesScanResponse `json:"result"`
}

func (req *kubernetesCertScanRequest) normalize() error {
	switch req.AuthMethod {
	case kubernetesAuthMethodGateway:
	case kubernetesAuthMethodToken:
		req.Token = strings.TrimSpace(req.Token)
		if req.Token == "" {
			return errors.New(`token is required when authMethod is "token"`)
		}
		// net/http refuses such a header value before dialing, which would read as an unreachable API server.
		if strings.ContainsFunc(req.Token, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return errors.New("token must not contain control characters")
		}
	default:
		return errors.New(`authMethod must be "gateway" or "token"`)
	}

	if len(req.Namespaces) > maxKubernetesCertScanNamespaces {
		return fmt.Errorf("at most %d namespaces can be scanned at once", maxKubernetesCertScanNamespaces)
	}
	seen := make(map[string]bool, len(req.Namespaces))
	for i, namespace := range req.Namespaces {
		if len(namespace) > maxKubernetesNamespaceLength {
			return fmt.Errorf("namespace names can be at most %d characters long", maxKubernetesNamespaceLength)
		}
		if !kubernetesNamespacePattern.MatchString(namespace) {
			// Names the position only: a value that failed validation can be anything, including a pasted credential.
			return fmt.Errorf("namespaces[%d] is not a valid namespace name", i)
		}
		if seen[namespace] {
			return fmt.Errorf("namespace %q is listed more than once", namespace)
		}
		seen[namespace] = true
	}

	if req.MaxSecrets < 1 || req.MaxSecrets > maxKubernetesCertScanSecrets {
		return fmt.Errorf("maxSecrets must be between 1 and %d", maxKubernetesCertScanSecrets)
	}
	return nil
}

func kubernetesCertScanBudget(timeoutMs int) time.Duration {
	if timeoutMs <= 0 {
		return kubernetesCertScanDefaultTimeout
	}
	if timeoutMs >= int(kubernetesCertScanMaxTimeout/time.Millisecond) {
		return kubernetesCertScanMaxTimeout
	}
	return time.Duration(timeoutMs) * time.Millisecond
}

func handleDiscoveryScanKubernetesCertificates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeRPCError(w, http.StatusMethodNotAllowed, "Only POST is supported")
		return
	}
	var req kubernetesCertScanRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxKubernetesCertScanRequestBytes)).Decode(&req); err != nil {
		writeRPCError(w, http.StatusBadRequest, "Invalid request body")
		return
	}
	if err := req.normalize(); err != nil {
		writeRPCError(w, http.StatusBadRequest, err.Error())
		return
	}

	var apiTarget kubernetesAPITarget
	if req.AuthMethod == kubernetesAuthMethodGateway {
		// The pod's credentials are used only for a request the platform signed for the in-cluster API, so a
		// certificate signed for another target can't read this cluster's secrets.
		target, _ := r.Context().Value(rpcTargetContextKey{}).(rpcTarget)
		if !strings.EqualFold(strings.TrimSuffix(target.host, "."), kubernetesInClusterAPIHost) || target.port != kubernetesInClusterAPIPort {
			writeRPCError(w, http.StatusBadRequest, "The request is not bound to the gateway's own Kubernetes cluster")
			return
		}
		// Read on every scan: the projected service account token rotates.
		config, err := loadKubernetesInClusterConfig()
		if err != nil {
			log.Warn().Err(err).Msg("certscan: the gateway cannot scan its own Kubernetes cluster")
			kind := failureKindServiceAccount
			if errors.Is(err, errKubernetesNotInCluster) {
				kind = failureKindNotInCluster
			}
			writeRPCErrorWithKind(w, http.StatusBadGateway, err.Error(), string(kind))
			return
		}
		tlsConfig, err := buildTestTLSConfig(config.host, config.caCertificate, nil)
		if err != nil {
			writeRPCErrorWithKind(w, http.StatusBadGateway, "the gateway's Kubernetes service account CA certificate could not be parsed", string(failureKindServiceAccount))
			return
		}
		port, _ := strconv.Atoi(config.port)
		address, ok := kubernetesAPIAddress(config.host, port)
		if !ok {
			writeRPCErrorWithKind(w, http.StatusBadGateway, "the gateway's Kubernetes service address is not a valid host and port", string(failureKindNotInCluster))
			return
		}
		apiTarget = kubernetesAPITarget{address: address, token: config.token, tlsConfig: tlsConfig}
	} else {
		target, _ := r.Context().Value(rpcTargetContextKey{}).(rpcTarget)
		address, ok := kubernetesAPIAddress(target.host, target.port)
		if !ok {
			writeRPCError(w, http.StatusBadRequest, "The request is not bound to a valid Kubernetes API server address")
			return
		}
		rejectUnauthorized := !req.Insecure
		tlsConfig, err := buildTestTLSConfig(target.host, req.CACertificate, &rejectUnauthorized)
		if err != nil {
			writeRPCError(w, http.StatusBadRequest, "caCertificate is not a PEM encoded certificate")
			return
		}
		apiTarget = kubernetesAPITarget{address: address, token: req.Token, tlsConfig: tlsConfig}
	}

	waitCtx, cancelWait := context.WithTimeout(r.Context(), certScanQueueWait)
	defer cancelWait()
	select {
	case kubernetesCertScanSlots <- struct{}{}:
		defer releaseAfterResponse(r.Context(), func() { <-kubernetesCertScanSlots })()
	case <-waitCtx.Done():
		log.Warn().Int("concurrency", kubernetesCertScanConcurrency).Msg("certscan: no free scan slot, rejecting Kubernetes certificate scan")
		writeRPCError(w, http.StatusServiceUnavailable, "The gateway is busy with other certificate scans. Try again shortly.")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), kubernetesCertScanBudget(req.TimeoutMs))
	defer cancel()

	result, err := scanKubernetesCertificates(ctx, apiTarget, req.Namespaces, kubernetesScanLimits{maxSecrets: req.MaxSecrets, poolBudget: kubernetesScanPoolBudget})
	if err != nil {
		message := redactProbeSecrets(err.Error(), apiTarget.token, req.Token)
		log.Warn().Str("address", apiTarget.address).Str("error", message).Msg("certscan: Kubernetes certificate scan failed")
		if errors.Is(err, errKubernetesScanTimedOut) {
			writeRPCError(w, http.StatusGatewayTimeout, "The certificate scan did not finish in time")
			return
		}
		writeRPCErrorWithKind(w, http.StatusBadGateway, message, string(classifyTestConnFailure(err)))
		return
	}
	writeRPCJSON(w, http.StatusOK, kubernetesCertScanResponse{Result: result})
}
