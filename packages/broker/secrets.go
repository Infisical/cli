package broker

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"golang.org/x/net/http/httpguts"
)

// shortcut: secrets are read one time at start, so a rotation during a job is not seen; re-read on a timer
// when jobs run long enough for that to matter.
func fetchSecrets(token string, cfg *Config) (map[string]string, error) {
	values := map[string]string{}
	for _, named := range cfg.secretRefs() {
		folder, key, err := splitRef(named.ref)
		if err != nil {
			return nil, fmt.Errorf("%s %w", named.field, err)
		}
		secret, _, err := util.GetSinglePlainTextSecretByNameV3(token, cfg.Infisical.ProjectID, cfg.Infisical.Environment, folder, key)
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

func headerValue(h *HeaderAction, secrets map[string]string) (string, error) {
	var value string
	switch {
	case h.Basic != nil:
		value = "Basic " + base64.StdEncoding.EncodeToString([]byte(secrets[h.Basic.Username]+":"+secrets[h.Basic.Password]))
	case h.Bearer != "":
		value = "Bearer " + secrets[h.Bearer]
	default:
		value = secrets[h.Value]
	}
	// A line break in the value would let it add headers of its own.
	if !httpguts.ValidHeaderFieldValue(value) {
		return "", fmt.Errorf("the secret for header %s has a character a header can't hold, such as a line break", h.Name)
	}
	return value, nil
}
