package cmd

import (
	"fmt"
	"os"
	"runtime"
	"testing"

	"github.com/Infisical/infisical-merge/packages/models"
)

func secretsFrom(kv map[string]string) []models.SingleEnvironmentVariable {
	secrets := make([]models.SingleEnvironmentVariable, 0, len(kv))
	for k, v := range kv {
		secrets = append(secrets, models.SingleEnvironmentVariable{Key: k, Value: v})
	}
	return secrets
}

func lookupEnv(env []string, name string) string {
	for k, v := range envToMap(env) {
		if envNameKey(k) == envNameKey(name) {
			return v
		}
	}
	return ""
}

// unsetEnv removes key for the test; t.Setenv first so the original value comes back afterwards.
func unsetEnv(t *testing.T, key string) {
	t.Setenv(key, "")
	os.Unsetenv(key)
}

func TestFormatSecretsForShell(t *testing.T) {
	const (
		shared    = "INFISICAL_TEST_RUN_SHARED"
		emptyVar  = "INFISICAL_TEST_RUN_EMPTY"
		onlyCloud = "INFISICAL_TEST_RUN_ONLY_CLOUD"
	)

	tests := []struct {
		name           string
		preferLocalEnv bool
		want           map[string]string
		wantCount      int
	}{
		{
			name:           "secrets replace local variables by default",
			preferLocalEnv: false,
			want:           map[string]string{shared: "from-infisical", emptyVar: "from-infisical", onlyCloud: "from-infisical"},
			wantCount:      3,
		},
		{
			name:           "local variables win with prefer-local-env",
			preferLocalEnv: true,
			want:           map[string]string{shared: "local", emptyVar: "", onlyCloud: "from-infisical"},
			wantCount:      1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(shared, "local")
			t.Setenv(emptyVar, "")
			unsetEnv(t, onlyCloud)

			result := formatSecretsForShell(secretsFrom(map[string]string{
				shared:    "from-infisical",
				emptyVar:  "from-infisical",
				onlyCloud: "from-infisical",
			}), tt.preferLocalEnv)

			env := envToMap(result.Variables)
			for k, want := range tt.want {
				got, ok := env[k]
				if !ok {
					t.Errorf("%s missing from the environment", k)
					continue
				}
				if got != want {
					t.Errorf("%s = %q, want %q", k, got, want)
				}
			}
			if result.SecretsCount != tt.wantCount {
				t.Errorf("SecretsCount = %d, want %d", result.SecretsCount, tt.wantCount)
			}
		})
	}
}

func TestFormatSecretsForShellKeepsReservedNamesFiltered(t *testing.T) {
	localPath := os.Getenv("PATH")

	for _, preferLocalEnv := range []bool{false, true} {
		result := formatSecretsForShell(secretsFrom(map[string]string{"PATH": "/from/infisical"}), preferLocalEnv)

		if got := lookupEnv(result.Variables, "PATH"); got != localPath {
			t.Errorf("preferLocalEnv=%v: PATH = %q, want the local %q", preferLocalEnv, got, localPath)
		}
		if result.SecretsCount != 0 {
			t.Errorf("preferLocalEnv=%v: SecretsCount = %d, want 0", preferLocalEnv, result.SecretsCount)
		}
	}
}

func TestFormatSecretsForShellSkipsNamesWithEquals(t *testing.T) {
	const name = "INFISICAL_TEST_RUN_EQUALS"
	t.Setenv(name, "local")

	for _, preferLocalEnv := range []bool{false, true} {
		result := formatSecretsForShell(secretsFrom(map[string]string{name + "=x": "from-infisical"}), preferLocalEnv)

		if got := lookupEnv(result.Variables, name); got != "local" {
			t.Errorf("preferLocalEnv=%v: %s = %q, want %q", preferLocalEnv, name, got, "local")
		}
		if result.SecretsCount != 0 {
			t.Errorf("preferLocalEnv=%v: SecretsCount = %d, want 0", preferLocalEnv, result.SecretsCount)
		}
	}
}

func TestFormatSecretsForShellETagIgnoresHiddenSecrets(t *testing.T) {
	const (
		hidden   = "INFISICAL_TEST_RUN_HIDDEN"
		injected = "INFISICAL_TEST_RUN_INJECTED"
	)
	t.Setenv(hidden, "local")
	unsetEnv(t, injected)

	etag := func(hiddenValue, injectedValue string) string {
		return formatSecretsForShell(secretsFrom(map[string]string{hidden: hiddenValue, injected: injectedValue}), true).ETag
	}

	base := etag("v1", "v1")
	if etag("v2", "v1") != base {
		t.Error("changing a secret that a local variable hides changed the ETag")
	}
	if etag("v1", "v2") == base {
		t.Error("changing an injected secret left the ETag unchanged")
	}
}

func TestFormatSecretsForShellIgnoresNameCaseWhereTheOSDoes(t *testing.T) {
	const (
		localName  = "Infisical_Test_Run_Mixed_Case"
		secretName = "INFISICAL_TEST_RUN_MIXED_CASE"
	)
	unsetEnv(t, secretName)
	t.Setenv(localName, "local")

	for _, ignoreCase := range []bool{false, true} {
		t.Run(fmt.Sprintf("ignoreCase=%v", ignoreCase), func(t *testing.T) {
			if runtime.GOOS == "windows" && !ignoreCase {
				t.Skip("Windows variable names are always case-insensitive")
			}
			original := envNamesIgnoreCase
			envNamesIgnoreCase = ignoreCase
			t.Cleanup(func() { envNamesIgnoreCase = original })

			result := formatSecretsForShell(secretsFrom(map[string]string{secretName: "from-infisical"}), true)

			_, injected := envToMap(result.Variables)[secretName]
			if injected != !ignoreCase {
				t.Errorf("%s injected = %v, want %v", secretName, injected, !ignoreCase)
			}
			if got := envToMap(result.Variables)[localName]; got != "local" {
				t.Errorf("%s = %q, want %q", localName, got, "local")
			}
		})
	}
}
