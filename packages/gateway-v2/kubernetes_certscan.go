package gatewayv2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Infisical/infisical-merge/packages/gateway-v2/certscan"
	"github.com/rs/zerolog/log"
)

const (
	kubernetesClusterIdentityPath = "/api/v1/namespaces/kube-system"
	kubernetesTLSSecretType       = "kubernetes.io/tls"
	// Fixed here so no caller can widen the listing to other secret types.
	kubernetesTLSSecretSelector = "type=" + kubernetesTLSSecretType
	kubernetesSecretPageSize    = 250

	kubernetesDialTimeout     = 10 * time.Second
	kubernetesIdentityTimeout = 30 * time.Second
	// Longer than the API server's own 60 second request timeout, so its error is what the scan sees.
	kubernetesListPageTimeout = 2 * time.Minute
	// client-go retries up to 10 times and waits as long as it is told; a scan has a time budget to keep, so a page
	// is retried fewer times, and one the API server asks to wait longer for is given up instead of retried early.
	maxKubernetesPageRetries = 3
	maxKubernetesRetryWait   = 10 * time.Second

	// 12 MiB of certificates is 16 MiB of JSON, which with the rest of the response stays under 20 MiB.
	kubernetesScanPoolBudget = 12 * 1024 * 1024

	maxKubernetesObjectBytes = 1024 * 1024
	// The API server refuses objects over 3 MiB, so a larger list item is not a secret.
	maxKubernetesListItemBytes    = 4 * 1024 * 1024
	maxKubernetesStatusMessage    = 300
	maxKubernetesUIDLength        = 128
	maxKubernetesNamespaceLength  = 63
	maxKubernetesSecretNameLength = 253
	// Everything one scan reads from the API server, keys and other ignored fields included. A secret can be padded
	// to megabytes without adding to any response budget, and this is far above what thousands of real TLS secrets
	// take.
	maxKubernetesScanInputBytes = 1024 * 1024 * 1024
	// A Kubernetes continue token is well under 1 KiB, and each one is percent-encoded into the next request.
	maxKubernetesContinueBytes       = 16 * 1024
	maxKubernetesResponseHeaderBytes = 64 * 1024
	// List requests one scan may send, retries included. The secret limit takes about 20 full pages; a page can come
	// back with few or no secrets, but not hundreds of times over.
	maxKubernetesScanRequests = 1000
)

const (
	failureKindNotInCluster    testConnFailureKind = "notInCluster"
	failureKindServiceAccount  testConnFailureKind = "serviceAccount"
	failureKindClusterIdentity testConnFailureKind = "clusterIdentity"
)

var (
	errKubernetesNotInCluster   = errors.New("the gateway is not running inside a Kubernetes cluster")
	errKubernetesScanTimedOut   = errors.New("the certificate scan did not finish in time")
	errKubernetesScanStopped    = errors.New("the scan stopped at a limit")
	errKubernetesNotASecretList = errors.New("the response is not a list of secrets")
	errKubernetesForeignSecret  = errors.New("the response holds a secret without a name, from outside the listed namespace, or of a type other than kubernetes.io/tls")
	errKubernetesItemTooLarge   = fmt.Errorf("the response holds an item over %d bytes", maxKubernetesListItemBytes)
	errKubernetesInputLimit     = errors.New("the scan read as much from the API server as one scan may")
	errKubernetesRequestLimit   = errors.New("the scan sent as many list requests as one scan may")
	errKubernetesUpgrade        = errors.New("the Kubernetes API server switched protocols, which it never does for these requests")
	errKubernetesTokenRejected  = &probeError{kind: failureKindAuth, err: errors.New("the Kubernetes API server rejected the token (HTTP 401)")}
)

type kubernetesInClusterConfig struct {
	host          string
	port          string
	token         string
	caCertificate string
}

var loadKubernetesInClusterConfig = func() (kubernetesInClusterConfig, error) {
	return readKubernetesInClusterConfig(KUBERNETES_SERVICE_ACCOUNT_TOKEN_PATH, KUBERNETES_SERVICE_ACCOUNT_CA_CERT_PATH)
}

func readKubernetesInClusterConfig(tokenPath, caCertificatePath string) (kubernetesInClusterConfig, error) {
	host, port := os.Getenv(KUBERNETES_SERVICE_HOST_ENV_NAME), os.Getenv(KUBERNETES_SERVICE_PORT_HTTPS_ENV_NAME)
	if host == "" || port == "" {
		return kubernetesInClusterConfig{}, fmt.Errorf("%w (%s and %s are not set)",
			errKubernetesNotInCluster, KUBERNETES_SERVICE_HOST_ENV_NAME, KUBERNETES_SERVICE_PORT_HTTPS_ENV_NAME)
	}
	token, err := os.ReadFile(tokenPath)
	if err != nil {
		return kubernetesInClusterConfig{}, fmt.Errorf("the gateway could not read its Kubernetes service account token: %w", err)
	}
	if strings.TrimSpace(string(token)) == "" {
		return kubernetesInClusterConfig{}, fmt.Errorf("the gateway's Kubernetes service account token at %s is empty", tokenPath)
	}
	caCertificate, err := os.ReadFile(caCertificatePath)
	if err != nil {
		return kubernetesInClusterConfig{}, fmt.Errorf("the gateway could not read its Kubernetes service account CA certificate: %w", err)
	}
	// An empty bundle would make the TLS config fall back to the host's trust store before the token is sent.
	if strings.TrimSpace(string(caCertificate)) == "" {
		return kubernetesInClusterConfig{}, fmt.Errorf("the gateway's Kubernetes service account CA certificate at %s is empty", caCertificatePath)
	}
	return kubernetesInClusterConfig{host: host, port: port, token: strings.TrimSpace(string(token)), caCertificate: string(caCertificate)}, nil
}

type kubernetesAPITarget struct {
	address   string
	token     string
	tlsConfig *tls.Config
}

type kubernetesScanLimits struct {
	maxSecrets int
	poolBudget int
	// Zero means maxKubernetesScanInputBytes.
	inputBytes int64
	// Zero means maxKubernetesScanRequests.
	maxRequests int
}

// Declares only what the scan returns, so decoding never copies tls.key, or any other data key, out of the
// read buffer.
type kubernetesTLSSecret struct {
	Type     string `json:"type"`
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Data kubernetesTLSSecretData `json:"data"`
}

type kubernetesTLSSecretData struct {
	TLSCrt string
	CACrt  string
}

var errKubernetesSecretData = errors.New("the data of a secret is not a JSON object")

// UnmarshalJSON reads only the exact tls.crt and ca.crt keys. encoding/json matches struct tags without regard to
// case, and a secret can also hold keys such as TLS.CRT or CA.CRT. It walks the object in place, so it keeps nothing
// for other keys, which a secret can hold any number of, empty, within its size limit, and copies no other value. A
// key is compared as written, so an escaped spelling of tls.crt, which the API server never writes, does not match.
func (d *kubernetesTLSSecretData) UnmarshalJSON(data []byte) error {
	rest := skipJSONSpace(data)
	if bytes.HasPrefix(rest, []byte("null")) {
		return nil
	}
	if len(rest) == 0 || rest[0] != '{' {
		return errKubernetesSecretData
	}
	rest = skipJSONSpace(rest[1:])
	for len(rest) > 0 && rest[0] != '}' {
		if rest[0] == ',' {
			rest = skipJSONSpace(rest[1:])
		}
		keyEnd := jsonValueEnd(rest)
		if keyEnd < 2 || rest[0] != '"' {
			return errKubernetesSecretData
		}
		key := rest[1 : keyEnd-1]
		rest = skipJSONSpace(rest[keyEnd:])
		if len(rest) == 0 || rest[0] != ':' {
			return errKubernetesSecretData
		}
		rest = skipJSONSpace(rest[1:])
		valueEnd := jsonValueEnd(rest)
		if valueEnd == 0 {
			return errKubernetesSecretData
		}
		var field *string
		switch string(key) {
		case "tls.crt":
			field = &d.TLSCrt
		case "ca.crt":
			field = &d.CACrt
		}
		if field != nil {
			if err := json.Unmarshal(rest[:valueEnd], field); err != nil {
				return err
			}
		}
		rest = skipJSONSpace(rest[valueEnd:])
	}
	if len(rest) == 0 {
		return errKubernetesSecretData
	}
	return nil
}

func skipJSONSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t' || b[0] == '\n' || b[0] == '\r') {
		b = b[1:]
	}
	return b
}

// jsonValueEnd returns the length of the JSON value b starts with, or len(b) when it does not end in b.
func jsonValueEnd(b []byte) int {
	if len(b) == 0 {
		return 0
	}
	switch b[0] {
	case '"':
		for i := 1; i < len(b); i++ {
			switch b[i] {
			case '\\':
				i++
			case '"':
				return i + 1
			}
		}
		return len(b)
	case '{', '[':
		depth := 0
		for i := 0; i < len(b); i++ {
			switch b[i] {
			case '"':
				i += jsonValueEnd(b[i:]) - 1
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1
				}
			}
		}
		return len(b)
	default:
		i := 0
		for i < len(b) && strings.IndexByte(",}] \t\n\r", b[i]) < 0 {
			i++
		}
		return i
	}
}

type kubernetesScanner struct {
	client    *http.Client
	baseURL   string
	token     string
	limits    kubernetesScanLimits
	builder   *certscan.KubernetesResultBuilder
	listed    int
	truncated certscan.TruncatedReason
	// Set when a scope failed after some of its pages were read. Unlike truncated, it does not stop the next scopes.
	incomplete   bool
	inputLeft    int64
	requestsLeft int
}

func scanKubernetesCertificates(ctx context.Context, target kubernetesAPITarget, namespaces []string, limits kubernetesScanLimits) (certscan.KubernetesScanResponse, error) {
	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: kubernetesDialTimeout}).DialContext,
		TLSClientConfig:     target.tlsConfig,
		TLSHandshakeTimeout: kubernetesDialTimeout,
		// Go logs bytes that arrive on an idle kept-alive connection straight to stderr, where the redactor never sees
		// them, so every request gets its own connection.
		DisableKeepAlives: true,
		// A compressed page would put tls.key next to data another secret's writer controls, so its length could
		// test guesses about the key.
		DisableCompression: true,
		// Go's default is 10 MiB, all parsed before readWindow sees the body; the API server's headers are tiny.
		MaxResponseHeaderBytes: maxKubernetesResponseHeaderBytes,
	}
	defer transport.CloseIdleConnections()
	s := &kubernetesScanner{
		client: &http.Client{
			Transport: transport,
			// The request is authorised for one address; following a redirect would let that server point the
			// gateway, and the token, at another.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		baseURL: "https://" + target.address,
		token:   target.token,
		limits:  limits,
		builder: certscan.NewKubernetesResultBuilder(limits.poolBudget),
	}
	s.inputLeft = limits.inputBytes
	if s.inputLeft <= 0 {
		s.inputLeft = maxKubernetesScanInputBytes
	}
	s.requestsLeft = limits.maxRequests
	if s.requestsLeft <= 0 {
		s.requestsLeft = maxKubernetesScanRequests
	}

	clusterID, err := s.readClusterID(ctx, target.address)
	if err != nil {
		return certscan.KubernetesScanResponse{}, err
	}

	if len(namespaces) == 0 {
		namespaces = []string{""}
	}
	scopes := make([]certscan.KubernetesScope, 0, len(namespaces))
	for i, namespace := range namespaces {
		status := certscan.KubernetesScopeSkipped
		if s.truncated == "" {
			if status, err = s.scanScope(ctx, namespace); err != nil {
				return certscan.KubernetesScanResponse{}, err
			}
			if s.truncated == certscan.TruncatedTimeLimit && i == 0 && s.listed == 0 {
				return certscan.KubernetesScanResponse{}, errKubernetesScanTimedOut
			}
		}
		scopes = append(scopes, certscan.KubernetesScope{Namespace: namespace, Status: status})
	}

	truncated := s.truncated
	if truncated == "" && s.incomplete {
		truncated = certscan.TruncatedIncomplete
	}
	return certscan.KubernetesScanResponse{
		Cluster:         certscan.KubernetesCluster{ID: clusterID},
		Pool:            s.builder.Pool(),
		Secrets:         s.builder.Secrets(),
		Scopes:          scopes,
		TruncatedReason: truncated,
	}, nil
}

func (s *kubernetesScanner) get(ctx context.Context, path string, query url.Values) (*http.Response, error) {
	endpoint := s.baseURL + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	// Go hands an upgraded connection to the caller without the request's deadline, so a read could outlive the scan.
	if err == nil && resp.StatusCode == http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		return nil, errKubernetesUpgrade
	}
	return resp, err
}

// The kube-system namespace UID is the cluster's identity: it outlives gateway redeploys and API address changes.
func (s *kubernetesScanner) readClusterID(ctx context.Context, address string) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, kubernetesIdentityTimeout)
	defer cancel()

	resp, err := s.get(reqCtx, kubernetesClusterIdentityPath, nil)
	if err != nil {
		if ctx.Err() != nil {
			return "", errKubernetesScanTimedOut
		}
		return "", connectFailure(fmt.Errorf("could not reach the Kubernetes API server at %s: %s", address, s.requestErrorText(err)))
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return "", errKubernetesTokenRejected
	case http.StatusForbidden:
		return "", &probeError{kind: failureKindClusterIdentity, err: errors.New(
			"the token is not allowed to read the kube-system namespace, which identifies the cluster (HTTP 403)")}
	case http.StatusNotFound:
		return "", &probeError{kind: failureKindClusterIdentity, err: errors.New(
			"the kube-system namespace, which identifies the cluster, was not found (HTTP 404)")}
	default:
		return "", fmt.Errorf("the Kubernetes API server returned HTTP %d for the kube-system namespace", resp.StatusCode)
	}

	var namespace struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxKubernetesObjectBytes)).Decode(&namespace); err != nil {
		if ctx.Err() != nil {
			return "", errKubernetesScanTimedOut
		}
		if isNetworkError(err) {
			return "", connectFailure(fmt.Errorf("lost the connection to the Kubernetes API server at %s: %s", address, s.requestErrorText(err)))
		}
		return "", errors.New("the Kubernetes API server returned a kube-system namespace that could not be read")
	}
	if uid := namespace.Metadata.UID; uid == "" || len(uid) > maxKubernetesUIDLength {
		return "", errors.New("the Kubernetes API server returned a kube-system namespace without a usable UID")
	}
	return namespace.Metadata.UID, nil
}

func (s *kubernetesScanner) scanScope(ctx context.Context, namespace string) (certscan.KubernetesScopeStatus, error) {
	path := "/api/v1/secrets"
	if namespace != "" {
		path = "/api/v1/namespaces/" + url.PathEscape(namespace) + "/secrets"
	}
	query := url.Values{
		"fieldSelector": {kubernetesTLSSecretSelector},
		"limit":         {strconv.Itoa(kubernetesSecretPageSize)},
	}
	// A token seen before means the listing is going in a circle; hashes keep the memory small whatever their size.
	seen := map[[sha256.Size]byte]bool{}
	for {
		next, status, err := s.listPage(ctx, namespace, path, query)
		if err != nil || status != "" {
			return status, err
		}
		if next == "" {
			return certscan.KubernetesScopeOK, nil
		}
		key := sha256.Sum256([]byte(next))
		if seen[key] {
			return s.pageFailure(ctx, namespace, "the API server returned a continue token it had returned before", true), nil
		}
		seen[key] = true
		query.Set("continue", next)
	}
}

// listPage returns an empty status when the page was read to its end; next is then its continue token.
func (s *kubernetesScanner) listPage(ctx context.Context, namespace, path string, query url.Values) (next string, status certscan.KubernetesScopeStatus, err error) {
	if ctx.Err() != nil {
		s.truncated = certscan.TruncatedTimeLimit
		return "", certscan.KubernetesScopePartial, nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, kubernetesListPageTimeout)
	defer cancel()
	readEarlierPages := query.Get("continue") != ""

	resp, err := s.getPage(reqCtx, path, query)
	// Reported as the response size limit, like the input limit: both say the scan took more than one scan may.
	if errors.Is(err, errKubernetesRequestLimit) {
		s.truncated = certscan.TruncatedResponseSize
		return "", certscan.KubernetesScopePartial, nil
	}
	if err != nil {
		return "", s.pageFailure(ctx, namespace, s.requestErrorText(err), readEarlierPages), nil
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return "", "", errKubernetesTokenRejected
	case http.StatusForbidden:
		log.Debug().Str("namespace", namespace).Msg("certscan: not allowed to list Kubernetes TLS secrets")
		return "", certscan.KubernetesScopeForbidden, nil
	default:
		return "", s.pageFailure(ctx, namespace, fmt.Sprintf("HTTP %d", resp.StatusCode), readEarlierPages), nil
	}

	next, err = s.readPage(ctx, resp.Body, namespace)
	if errors.Is(err, errKubernetesScanStopped) {
		return "", certscan.KubernetesScopePartial, nil
	}
	// This page's secrets were read, so the scope is partial rather than failed.
	if err == nil && len(next) > maxKubernetesContinueBytes {
		return "", s.pageFailure(ctx, namespace, fmt.Sprintf("the continue token is over %d bytes", maxKubernetesContinueBytes), true), nil
	}
	// Reported as the response size limit, whose advice for the user, to scan fewer namespaces at a time, is the same.
	if errors.Is(err, errKubernetesInputLimit) {
		s.truncated = certscan.TruncatedResponseSize
		return "", certscan.KubernetesScopePartial, nil
	}
	if err != nil {
		return "", s.pageFailure(ctx, namespace, s.pageErrorText(err), readEarlierPages), nil
	}
	return next, "", nil
}

// A scope that fails after some of its pages were read is partial, so the platform keeps the secrets already read.
func (s *kubernetesScanner) pageFailure(ctx context.Context, namespace, reason string, readEarlierPages bool) certscan.KubernetesScopeStatus {
	if ctx.Err() != nil {
		s.truncated = certscan.TruncatedTimeLimit
		return certscan.KubernetesScopePartial
	}
	log.Warn().Str("namespace", namespace).Str("reason", s.redact(reason)).Bool("readEarlierPages", readEarlierPages).Msg("certscan: failed to list Kubernetes TLS secrets")
	if readEarlierPages {
		s.incomplete = true
		return certscan.KubernetesScopePartial
	}
	return certscan.KubernetesScopeFailed
}

// getPage retries a page the way client-go does: only for a 429 or 5xx response that carries a Retry-After header
// in seconds. It never waits past ctx's deadline, which includes the scan's.
func (s *kubernetesScanner) getPage(ctx context.Context, path string, query url.Values) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		if s.requestsLeft <= 0 {
			return nil, errKubernetesRequestLimit
		}
		s.requestsLeft--
		resp, err := s.get(ctx, path, query)
		if err != nil || attempt == maxKubernetesPageRetries {
			return resp, err
		}
		wait, ok := kubernetesRetryAfter(resp)
		if !ok {
			return resp, nil
		}
		if deadline, hasDeadline := ctx.Deadline(); hasDeadline && time.Now().Add(wait).After(deadline) {
			return resp, nil
		}
		resp.Body.Close()
		log.Debug().Int("status", resp.StatusCode).Dur("wait", wait).Msg("certscan: the Kubernetes API server asked to retry a page")

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func kubernetesRetryAfter(resp *http.Response) (time.Duration, bool) {
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < http.StatusInternalServerError {
		return 0, false
	}
	seconds, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After")))
	if err != nil || seconds < 0 {
		return 0, false
	}
	wait := time.Duration(seconds) * time.Second
	if wait > maxKubernetesRetryWait {
		return 0, false
	}
	return wait, true
}

func (s *kubernetesScanner) redact(message string) string {
	return redactProbeSecrets(message, s.token)
}

// readPage walks one SecretList without holding it in memory: the items are decoded one at a time, wherever
// the items key sits in the object.
func (s *kubernetesScanner) readPage(ctx context.Context, body io.Reader, namespace string) (string, error) {
	window := &readWindow{reader: body, limit: maxKubernetesListItemBytes, remaining: maxKubernetesListItemBytes, scanLeft: &s.inputLeft}
	dec := json.NewDecoder(window)

	if token, err := dec.Token(); err != nil {
		return "", err
	} else if token != json.Delim('{') {
		return "", errKubernetesNotASecretList
	}
	next, sawItems, sawMetadata := "", false, false
	var kind, apiVersion string
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch key {
		case "kind":
			if err := dec.Decode(&kind); err != nil {
				return "", err
			}
		case "apiVersion":
			if err := dec.Decode(&apiVersion); err != nil {
				return "", err
			}
		case "metadata":
			sawMetadata = true
			var metadata struct {
				Continue string `json:"continue"`
			}
			if err := dec.Decode(&metadata); err != nil {
				return "", err
			}
			next = metadata.Continue
		case "items":
			sawItems = true
			if err := s.readItems(ctx, dec, window, namespace); err != nil {
				return "", err
			}
		default:
			if err := dec.Decode(&jsonDiscard{}); err != nil {
				return "", err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return "", err
	}
	// Anything but a SecretList, even one with an empty items array, is not an empty list, and reporting it as one
	// would let the scope read as complete.
	if !sawItems || !sawMetadata || kind != "SecretList" || apiVersion != "v1" {
		return "", errKubernetesNotASecretList
	}
	return next, nil
}

func (s *kubernetesScanner) readItems(ctx context.Context, dec *json.Decoder, window *readWindow, namespace string) error {
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if token == nil {
		return nil
	}
	if token != json.Delim('[') {
		return errKubernetesNotASecretList
	}
	for dec.More() {
		if ctx.Err() != nil {
			s.truncated = certscan.TruncatedTimeLimit
			return errKubernetesScanStopped
		}
		// Checked only once another secret is known to exist, so a scope that ends exactly at the limit is complete.
		if s.listed >= s.limits.maxSecrets {
			s.truncated = certscan.TruncatedMaxFiles
			return errKubernetesScanStopped
		}
		var secret kubernetesTLSSecret
		if err := dec.Decode(&secret); err != nil {
			return err
		}
		window.reset()

		name, secretNamespace := secret.Metadata.Name, secret.Metadata.Namespace
		// The type is checked as well as selected, in case a server or proxy ignores the field selector.
		if name == "" || len(name) > maxKubernetesSecretNameLength || secretNamespace == "" || len(secretNamespace) > maxKubernetesNamespaceLength ||
			(namespace != "" && secretNamespace != namespace) || secret.Type != kubernetesTLSSecretType {
			return errKubernetesForeignSecret
		}
		s.listed++
		if !s.builder.AddSecret(ctx, secretNamespace, name, secret.Data.TLSCrt, secret.Data.CACrt) {
			s.truncated = certscan.TruncatedResponseSize
			return errKubernetesScanStopped
		}
	}
	_, err = dec.Token()
	return err
}

// jsonDiscard skips a value of any type without copying it out of the decoder's buffer.
type jsonDiscard struct{}

func (*jsonDiscard) UnmarshalJSON([]byte) error { return nil }

// readWindow fails once more than limit bytes arrive between two resets. json.Decoder buffers a whole value
// before decoding it, so without this one endless list item would exhaust the gateway's memory. It also counts down
// scanLeft, which no reset restores.
type readWindow struct {
	reader    io.Reader
	limit     int
	remaining int
	scanLeft  *int64
}

func (w *readWindow) reset() { w.remaining = w.limit }

func (w *readWindow) Read(p []byte) (int, error) {
	if w.remaining <= 0 {
		return 0, errKubernetesItemTooLarge
	}
	if *w.scanLeft <= 0 {
		return 0, errKubernetesInputLimit
	}
	if len(p) > w.remaining {
		p = p[:w.remaining]
	}
	if int64(len(p)) > *w.scanLeft {
		p = p[:*w.scanLeft]
	}
	n, err := w.reader.Read(p)
	w.remaining -= n
	*w.scanLeft -= int64(n)
	return n, err
}

// Go's transport errors can quote what the server sent, such as a malformed Location header, so the text is bounded
// and a header is never repeated. The token is redacted before the text is cut, so a cut can't leave part of it.
func (s *kubernetesScanner) requestErrorText(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "the request timed out"
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	// A certificate check fails before any HTTP is read, but its error quotes names from the certificates, so it is
	// described here instead of reading as a malformed response below.
	if text, ok := certificateErrorText(err); ok {
		return text
	}
	// Go quotes the part of a response it could not parse, such as a header line or value, which can hold a header
	// the API server, or something on the way, sent. Nothing else in a request error is quoted once the URL is gone.
	var protocolErr textproto.ProtocolError
	if errors.As(err, &protocolErr) || strings.Contains(err.Error(), "malformed HTTP") || strings.ContainsRune(err.Error(), '"') {
		return "the API server's response is not valid HTTP"
	}
	text := s.redact(err.Error())
	if strings.Contains(text, "Location header") {
		return "the API server sent a redirect whose Location header could not be read"
	}
	if len(text) > maxKubernetesStatusMessage {
		text = text[:maxKubernetesStatusMessage] + "..."
	}
	return text
}

func certificateErrorText(err error) (string, bool) {
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verification *tls.CertificateVerificationError
	switch {
	case errors.As(err, &unknownAuthority):
		return "the API server's certificate is not signed by a CA the gateway trusts", true
	case errors.As(err, &hostname):
		return "the API server's certificate is not valid for the address the gateway connected to", true
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "the API server's certificate has expired or is not valid yet", true
	case errors.As(err, &invalid) || errors.As(err, &verification):
		return "the API server's certificate could not be verified", true
	}
	return "", false
}

// A JSON syntax error quotes the character it stopped at, which could come out of a secret, so only its position is kept.
func (s *kubernetesScanner) pageErrorText(err error) string {
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		return fmt.Sprintf("malformed JSON at byte %d", syntaxErr.Offset)
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return fmt.Sprintf("unexpected JSON type at byte %d", typeErr.Offset)
	}
	return s.requestErrorText(err)
}
