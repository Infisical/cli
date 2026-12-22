package util

import (
	"strings"
	"testing"
)

func TestInvalidCustomHeadersErrorHidesTheirContent(t *testing.T) {
	for value, entry := range map[string]string{
		"X-Auth-Key = hunter2":                 "entry 1 ",
		"X-Auth=hunter2 stray-word":            "entry 2 ",
		"X-One=1 Authorization=Bearer hunter2": "entry 3 ",
	} {
		t.Setenv("INFISICAL_CUSTOM_HEADERS", value)
		_, err := GetInfisicalCustomHeadersMap()
		if err == nil {
			t.Fatalf("%q should be refused", value)
		}
		for _, secret := range []string{"hunter2", "stray-word", "X-Auth", "Bearer"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("the error for %q repeats %q: %v", value, secret, err)
			}
		}
		if !strings.Contains(err.Error(), entry) {
			t.Errorf("the error for %q should name %s: %v", value, entry, err)
		}
	}
}
