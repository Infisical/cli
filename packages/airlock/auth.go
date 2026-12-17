package airlock

import (
	"context"
	"errors"
	"fmt"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/Infisical/infisical-merge/packages/util"
	infisicalSdk "github.com/infisical/go-sdk"
)

func login(ctx context.Context, cfg *Config, jwt string) (string, error) {

	customHeaders, err := util.GetInfisicalCustomHeadersMap()

	if err != nil {
		return "", errors.New("unable to parse custom headers")
	}

	// The SDK renews the token in the background until its context ends; Airlock only needs it once.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	client := infisicalSdk.NewInfisicalClient(ctx, infisicalSdk.Config{SiteUrl: config.INFISICAL_URL, UserAgent: api.USER_AGENT, CustomHeaders: customHeaders})
	credential, err := client.Auth().OidcAuthLogin(cfg.Secrets.Infisical.Auth.OIDC.IdentityID, jwt)
	if err != nil {
		return "", fmt.Errorf("the OIDC login to Infisical failed: %w", err)
	}
	return credential.AccessToken, nil
}
