package broker

import (
	"context"
	"fmt"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/config"
	infisicalSdk "github.com/infisical/go-sdk"
)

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
