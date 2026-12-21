package airlock_test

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
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/airlock"
	"github.com/compose-spec/compose-go/v2/types"
	"github.com/infisical/cli/e2e-tests/packages/client"
	helpers "github.com/infisical/cli/e2e-tests/util"
	"github.com/oapi-codegen/oapi-codegen/v2/pkg/securityprovider"
	"github.com/stretchr/testify/require"
)

const (
	// A public site that returns the request's headers. Airlock refuses loopback and private upstream
	// addresses by design, so the echo can't be a local server.
	echoHost = "postman-echo.com"

	oidcSubject = "repo:Infisical/cli:ref:refs/heads/main"
	secretName  = "AIRLOCK_E2E_TOKEN"
	secretValue = "airlock-e2e-secret-value"
)

// oidcIssuer stands in for an OIDC provider, such as the one of a CI system. The Infisical backend runs in a
// container and reaches this process through host.docker.internal.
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

type airlockSetup struct {
	apiURL     string
	identityID string
	projectID  string
	issuer     *oidcIssuer
}

// setupAirlock starts Infisical and makes a machine identity that logs in with the mock issuer's tokens, in a
// project that holds one secret.
func setupAirlock(t *testing.T, ctx context.Context) airlockSetup {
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
		ProjectName: "airlock-test-" + helpers.RandomSlug(2),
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

	return airlockSetup{apiURL: apiURL, identityID: identity.Id, projectID: projectID, issuer: issuer}
}

const jwtVariable = "AIRLOCK_E2E_JWT"

func (s airlockSetup) config(caDir, secretRef string) string {
	return fmt.Sprintf(`
version: 1
dns:
  proxyIp: 127.0.0.1
tls:
  caCert: %s/ca.crt
  caKey: %s/ca.key
secrets:
  infisical:
    domain: %s
    projectId: %s
    environment: dev
    auth:
      method: oidc
      oidc:
        identityId: %s
        jwt:
          env: %s
  mappings:
    - source:
        token: %s
      replace:
        headers: [X-Airlock-E2E, X-Airlock-E2E-Second]
        format: "Bearer {{ .token }}"
      rules:
        - domain: %s
          methods: [GET]
          paths: [/headers]
`, caDir, caDir, s.apiURL, s.projectID, s.identityID, jwtVariable, secretRef, echoHost)
}

type runningAirlock struct{ addrs airlock.Addresses }

// startAirlock runs Airlock's own start: the config from YAML, the token from the environment, the login
// and the secret fetch against Infisical, the CA files and the listeners. Only the ports are the test's own:
// `infisical secrets-manager airlock start` listens on 53, 80 and 443, which need root. The integration test of
// packages/airlock runs that command on those ports.
func startAirlock(t *testing.T, ctx context.Context, config, jwt string) (runningAirlock, error) {
	t.Setenv(jwtVariable, jwt)
	// An access token here would take the place of the login.
	t.Setenv("INFISICAL_TOKEN", "")
	cfg, err := airlock.ParseConfig([]byte(config))
	require.NoError(t, err)
	free := func() string {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		defer listener.Close()
		return listener.Addr().String()
	}
	// The DNS server listens on UDP and on TCP, so its port must be free for both.
	dns := free()
	for range 50 {
		packets, err := net.ListenPacket("udp4", dns)
		if err == nil {
			packets.Close()
			break
		}
		dns = free()
	}
	running := runningAirlock{addrs: airlock.Addresses{DNS: dns, HTTP: free(), HTTPS: free()}}
	_, err = airlock.Start(ctx, cfg, running.addrs, io.Discard)
	return running, err
}

// through does what a workload does: it asks Airlock's DNS server where the host is, and connects to that
// address. The test's port stands in for 443. With no CA file, the client trusts only the public CAs, so it
// only accepts the certificate of the real host.
func (b runningAirlock) through(t *testing.T, caFile string) *http.Client {
	var roots *x509.CertPool
	if caFile != "" {
		certPEM, err := os.ReadFile(caFile)
		require.NoError(t, err)
		roots = x509.NewCertPool()
		require.True(t, roots.AppendCertsFromPEM(certPEM))
	}
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, b.addrs.DNS)
	}}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(address)
			found, err := resolver.LookupHost(ctx, host)
			if err != nil {
				return nil, err
			}
			_, port, _ := net.SplitHostPort(b.addrs.HTTPS)
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(found[0], port))
		},
	}}
}

func TestAirlock_SetsSecretFromInfisical(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	setup := setupAirlock(t, ctx)
	caDir := t.TempDir()

	running, err := startAirlock(t, ctx, setup.config(caDir, "/"+secretName), setup.issuer.token(t, oidcSubject))
	require.NoError(t, err, "Airlock did not start")
	// Airlock made the CA that the workload trusts.
	client := running.through(t, caDir+"/ca.crt")

	// The workload sends no credential. Airlock sets the one it read from Infisical.
	resp, err := client.Get("https://" + echoHost + "/headers")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var echoed struct {
		Headers map[string]string `json:"headers"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&echoed))
	// One mapping names two headers, and its format builds the value.
	require.Equal(t, "Bearer "+secretValue, echoed.Headers["x-airlock-e2e"])
	require.Equal(t, "Bearer "+secretValue, echoed.Headers["x-airlock-e2e-second"])

	// The rule names a path and a method, so another path or method on the same host is closed.
	other, err := client.Get("https://" + echoHost + "/get")
	require.NoError(t, err)
	other.Body.Close()
	require.Equal(t, http.StatusForbidden, other.StatusCode)
	post, err := client.Post("https://"+echoHost+"/headers", "text/plain", nil)
	require.NoError(t, err)
	post.Body.Close()
	require.Equal(t, http.StatusForbidden, post.StatusCode)

	// A host that no rule names gets no connection at all.
	_, err = client.Get("https://example.com/")
	require.Error(t, err)
}

func TestAirlock_StopsWhenASecretIsMissing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	setup := setupAirlock(t, ctx)

	_, err := startAirlock(t, ctx, setup.config(t.TempDir(), "/NO_SUCH_SECRET"), setup.issuer.token(t, oidcSubject))
	// The error names the config field, never the reference: a secret can be put there by mistake.
	require.ErrorContains(t, err, "secrets.mappings[0].source (line 21)")
	require.NotContains(t, err.Error(), "NO_SUCH_SECRET")
}

// A config with no secrets block only applies the allowlist. It gets no token and no Infisical is set up for
// this test, so a login attempt would fail the start. Its one host is a passthrough host, so it needs no CA.
func TestAirlock_AllowlistOnlyNeedsNoLogin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	running, err := startAirlock(t, ctx, "version: 1\ndns:\n  proxyIp: 127.0.0.1\nallowedHosts:\n  passthrough: ["+echoHost+"]\n", "")
	require.NoError(t, err, "Airlock did not start")

	// The client trusts only the public CAs, so success proves Airlock did not decrypt the connection.
	resp, err := running.through(t, "").Get("https://" + echoHost + "/headers")
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	_, err = running.through(t, "").Get("https://example.com/")
	require.Error(t, err)
}

func TestAirlock_StopsWhenTheTokenIsNotBound(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	setup := setupAirlock(t, ctx)

	// A token from the right issuer for another subject, such as a fork of the repository.
	_, err := startAirlock(t, ctx, setup.config(t.TempDir(), "/"+secretName), setup.issuer.token(t, "repo:attacker/cli:ref:refs/heads/main"))
	require.ErrorContains(t, err, "OIDC login")
}
