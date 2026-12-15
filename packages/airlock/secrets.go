package airlock

import (
	"errors"
	"fmt"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
)

// shortcut: secrets are read one time at start, so a rotation is not seen until a restart; re-read on a
// timer when Airlock runs long enough for that to matter.
func fetchSecrets(token string, cfg *Config) (map[string]string, error) {
	values := map[string]string{}
	for _, named := range cfg.secretRefs() {
		folder, key, err := splitRef(named.ref)
		if err != nil {
			return nil, fmt.Errorf("%s %w", named.field, err)
		}
		secret, _, err := util.GetSinglePlainTextSecretByNameV3(token, cfg.Secrets.Infisical.ProjectID, cfg.Secrets.Infisical.Environment, folder, key)
		if err != nil {
			// The error names the config field and nothing else. Someone can put a secret where a reference
			// belongs, and the API error repeats the reference in its request URL.
			reason := "Infisical could not be reached"
			var apiErr *api.APIError
			if errors.As(err, &apiErr) {
				reason = fmt.Sprintf("Infisical answered with status %d", apiErr.StatusCode)
			}
			return nil, fmt.Errorf("can't read the secret that %s names: %s", named.field, reason)
		}
		values[named.ref] = secret.Value
	}
	return values, nil
}
