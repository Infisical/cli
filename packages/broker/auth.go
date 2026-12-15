package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/config"
	infisicalSdk "github.com/infisical/go-sdk"
)

// GitHubOIDCToken asks the Actions runner for the job's OIDC token.
func GitHubOIDCToken(ctx context.Context, audience string) (string, error) {
	requestURL, requestToken := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if requestURL == "" || requestToken == "" {
		return "", errors.New("the job has no OIDC token endpoint: give the job `permissions: id-token: write`, and keep the environment with `sudo -E`")
	}
	u, err := url.Parse(requestURL)
	if err != nil {
		return "", fmt.Errorf("ACTIONS_ID_TOKEN_REQUEST_URL is not a URL: %w", err)
	}
	if audience != "" {
		query := u.Query()
		query.Set("audience", audience)
		u.RawQuery = query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+requestToken)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return "", fmt.Errorf("can't reach the GitHub OIDC token endpoint: %w", err)
	}
	defer resp.Body.Close()
	var body struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil || resp.StatusCode != http.StatusOK || body.Value == "" {
		return "", fmt.Errorf("the GitHub OIDC token endpoint returned status %d and no token", resp.StatusCode)
	}
	return body.Value, nil
}

func login(ctx context.Context, cfg *Config, jwt string) (string, error) {
	// The SDK renews the token in the background until its context ends; the broker only needs it once.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	client := infisicalSdk.NewInfisicalClient(ctx, infisicalSdk.Config{SiteUrl: config.INFISICAL_URL, UserAgent: api.USER_AGENT})
	credential, err := client.Auth().OidcAuthLogin(cfg.Secrets.Infisical.Auth.OIDC.IdentityID, jwt)
	if err != nil {
		return "", fmt.Errorf("the OIDC login to Infisical failed: %w", err)
	}
	return credential.AccessToken, nil
}
