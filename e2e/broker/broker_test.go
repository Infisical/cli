package broker_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/broker"
	"github.com/compose-spec/compose-go/v2/types"
	"github.com/infisical/cli/e2e-tests/packages/client"
	helpers "github.com/infisical/cli/e2e-tests/util"
	"github.com/oapi-codegen/oapi-codegen/v2/pkg/securityprovider"
	"github.com/stretchr/testify/require"
)

const (
	// A public site that returns the request's headers. The broker refuses loopback and private upstream
	// addresses by design, so the echo can't be a local server.
	echoHost = "postman-echo.com"

	oidcSubject = "repo:Infisical/cli:ref:refs/heads/main"
	secretName  = "BROKER_E2E_TOKEN"
	secretValue = "broker-e2e-secret-value"
)

// oidcIssuer stands in for GitHub's OIDC provider. The Infisical backend runs in a container and reaches
// this process through host.docker.internal.
type oidcIssuer struct {
	key *rsa.PrivateKey
	url string
}

func startOIDCIssuer(t *testing.T) *oidcIssuer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	require.NoError(t, err)
	issuer := &oidcIssuer{key: key, url: fmt.Sprintf("http://host.docker.internal:%d", listener.Addr().(*net.TCPAddr).Port)}

	b64 := base64.RawURLEncoding.EncodeToString
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer.url, "jwks_uri": issuer.url + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "e2e", "use": "sig", "alg": "RS256",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	server := &http.Server{Handler: mux}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return issuer
}

func (i *oidcIssuer) token(t *testing.T, subject string) string {
	b64 := base64.RawURLEncoding.EncodeToString
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "e2e"})
	claims, _ := json.Marshal(map[string]any{
		"iss": i.url, "sub": subject, "aud": "infisical",
		"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	signed := b64(header) + "." + b64(claims)
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, i.key, crypto.SHA256, digest[:])
	require.NoError(t, err)
	return signed + "." + b64(signature)
}

type brokerSetup struct {
	apiURL     string
	identityID string
	projectID  string
	issuer     *oidcIssuer
}

// setupBroker starts Infisical and makes a machine identity that logs in with the mock issuer's tokens, in a
// project that holds one secret.
func setupBroker(t *testing.T, ctx context.Context) brokerSetup {
	issuer := startOIDCIssuer(t)
	// The backend refuses an OIDC provider on a private address unless this is set.
	infisical := helpers.NewInfisicalService().
		WithBackendEnvironment(types.NewMappingWithEquals([]string{"ALLOW_INTERNAL_IP_CONNECTIONS=true"})).
		Up(t, ctx)
	apiURL := infisical.ApiUrl(t)

	identity := infisical.CreateMachineIdentity(t, ctx, helpers.WithTokenAuth())
	require.NotNil(t, identity.TokenAuthToken)
	bearer, err := securityprovider.NewSecurityProviderBearerToken(*identity.TokenAuthToken)
	require.NoError(t, err)
	identityClient, err := client.NewClientWithResponses(apiURL, client.WithHTTPClient(&http.Client{Timeout: 30 * time.Second}), client.WithRequestEditorFn(bearer.Intercept))
	require.NoError(t, err)

	// The identity creates the project, which gives it access to the project's secrets.
	projectType := client.SecretManager
	project, err := identityClient.CreateProjectWithResponse(ctx, client.CreateProjectJSONRequestBody{
		ProjectName: "broker-test-" + helpers.RandomSlug(2),
		Type:        &projectType,
	})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, project.StatusCode(), "Failed to create project: %s", string(project.Body))
	projectID := project.JSON200.Project.Id

	secretPath := "/"
	secret, err := identityClient.CreateSecretV4WithResponse(ctx, secretName, client.CreateSecretV4JSONRequestBody{
		ProjectId: projectID, Environment: "dev", SecretValue: secretValue, SecretPath: &secretPath,
	})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, secret.StatusCode(), "Failed to create secret: %s", string(secret.Body))

	// The generated client has no OIDC auth operation.
	body, _ := json.Marshal(map[string]any{
		"oidcDiscoveryUrl": issuer.url, "boundIssuer": issuer.url, "boundSubject": oidcSubject, "boundClaims": map[string]string{},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL+"/api/v1/auth/oidc-auth/identities/"+identity.Id, bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+infisical.ProvisionResult().Token)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	require.Equal(t, http.StatusOK, resp.StatusCode, "Failed to attach OIDC auth: %s", string(respBody))

	return brokerSetup{apiURL: apiURL, identityID: identity.Id, projectID: projectID, issuer: issuer}
}

func (s brokerSetup) config(secretRef string) string {
	return fmt.Sprintf(`
version: 1
secrets:
  infisical:
    domain: %s
    projectId: %s
    environment: dev
    auth:
      method: oidc
      oidc:
        identityId: %s
  mappings:
    - source:
        token: %s
      replace:
        headers: [X-Broker-E2E, X-Broker-E2E-Second]
        format: "Bearer {{ .token }}"
      rules:
        - domain: %s
          methods: [GET]
          paths: [/headers]
`, s.apiURL, s.projectID, s.identityID, secretRef, echoHost)
}

// The resolver the daemon uses to find the upstream host. On a runner, `ci-broker start` reads it from
// resolv.conf in the same way.
func dnsUpstream() string {
	data, _ := os.ReadFile("/etc/resolv.conf")
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "nameserver" && net.ParseIP(fields[1]).To4() != nil {
			return net.JoinHostPort(fields[1], "53")
		}
	}
	return "8.8.8.8:53"
}

// startDaemon runs the real `infisical ci-broker serve` the way `ci-broker start` does: the input on stdin,
// and the answer on file descriptor 3. It returns what the daemon reported.
func startDaemon(t *testing.T, ctx context.Context, config, jwt string) broker.Ready {
	input, err := json.Marshal(broker.Payload{Config: []byte(config), JWT: jwt, DNSUpstream: dnsUpstream()})
	require.NoError(t, err)
	readyRead, readyWrite, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { readyRead.Close() })

	daemon := helpers.Command{
		Test:       t,
		Args:       []string{"ci-broker", "serve", "--silent"},
		Env:        map[string]string{},
		RunMethod:  helpers.RunMethodSubprocess,
		Stdin:      bytes.NewReader(input),
		ExtraFiles: []*os.File{readyWrite},
	}
	daemon.Start(ctx)
	readyWrite.Close()
	t.Cleanup(daemon.Stop)

	result := make(chan broker.Ready, 1)
	go func() {
		var ready broker.Ready
		if err := json.NewDecoder(readyRead).Decode(&ready); err != nil {
			ready.Error = "the daemon stopped before it reported: " + err.Error()
		}
		result <- ready
	}()
	select {
	case ready := <-result:
		return ready
	case <-time.After(90 * time.Second):
		daemon.DumpOutput()
		t.Fatal("the daemon did not report in time")
		return broker.Ready{}
	}
}

// through sends a request to the daemon's TLS port, as the firewall redirect does on a runner. With no CA,
// the client trusts only the public CAs, so it only accepts the certificate of the real host.
func through(caPEM, serverName string) *http.Client {
	var roots *x509.CertPool
	if caPEM != "" {
		roots = x509.NewCertPool()
		roots.AppendCertsFromPEM([]byte(caPEM))
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: serverName},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", broker.DefaultPorts.TLS))
		},
	}}
}

func TestBroker_SetsSecretFromInfisical(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	setup := setupBroker(t, ctx)

	ready := startDaemon(t, ctx, setup.config("/"+secretName), setup.issuer.token(t, oidcSubject))
	require.Empty(t, ready.Error, "the daemon did not start")
	require.NotEmpty(t, ready.CAPEM)

	// The job sends no credential. The broker sets the one it read from Infisical.
	resp, err := through(ready.CAPEM, echoHost).Get("https://" + echoHost + "/headers")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var echoed struct {
		Headers map[string]string `json:"headers"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&echoed))
	// One mapping names two headers, and its format builds the value.
	require.Equal(t, "Bearer "+secretValue, echoed.Headers["x-broker-e2e"])
	require.Equal(t, "Bearer "+secretValue, echoed.Headers["x-broker-e2e-second"])

	// The rule names a path and a method, so another path or method on the same host is closed.
	other, err := through(ready.CAPEM, echoHost).Get("https://" + echoHost + "/get")
	require.NoError(t, err)
	other.Body.Close()
	require.Equal(t, http.StatusForbidden, other.StatusCode)
	post, err := through(ready.CAPEM, echoHost).Post("https://"+echoHost+"/headers", "text/plain", nil)
	require.NoError(t, err)
	post.Body.Close()
	require.Equal(t, http.StatusForbidden, post.StatusCode)

	// A host that no rule names gets no connection at all.
	_, err = through(ready.CAPEM, "example.com").Get("https://example.com/")
	require.Error(t, err)
}

func TestBroker_StopsWhenASecretIsMissing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	setup := setupBroker(t, ctx)

	ready := startDaemon(t, ctx, setup.config("/NO_SUCH_SECRET"), setup.issuer.token(t, oidcSubject))
	// The error names the config field, never the reference: a secret can be put there by mistake.
	require.Contains(t, ready.Error, "secrets.mappings[0].source (line 14)")
	require.NotContains(t, ready.Error, "NO_SUCH_SECRET")
	require.Empty(t, ready.CAPEM)
}

// A config with no secrets block makes the daemon a firewall only. It gets no token and no Infisical is
// set up for this test, so a login attempt would fail the start.
func TestBroker_FirewallOnlyNeedsNoLogin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	ready := startDaemon(t, ctx, "version: 1\nallowedHosts:\n  domains: ["+echoHost+"]\n", "")
	require.Empty(t, ready.Error, "the daemon did not start")

	// The client trusts only the public CAs, so success proves the daemon did not decrypt the connection.
	resp, err := through("", echoHost).Get("https://" + echoHost + "/headers")
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	_, err = through("", "example.com").Get("https://example.com/")
	require.Error(t, err)
}

func TestBroker_StopsWhenTheTokenIsNotBound(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	setup := setupBroker(t, ctx)

	// A token from the right issuer for another repository, such as a fork.
	ready := startDaemon(t, ctx, setup.config("/"+secretName), setup.issuer.token(t, "repo:attacker/cli:ref:refs/heads/main"))
	require.Contains(t, ready.Error, "OIDC login")
	require.Empty(t, ready.CAPEM)
}
