package worker

import (
	"os"
	"testing"
)

// Set when a test starts this test binary again to sandbox it
const sandboxChildEnv = "INFISICAL_PAM_WORKER_SANDBOX_CHILD"

// What a sandboxed child reports back: each attempt, and the error it got or "allowed"
type sandboxChildReport struct {
	Error   string            `json:"error,omitempty"`
	Results map[string]string `json:"results"`
}

func TestMain(m *testing.M) {
	if os.Getenv(sandboxChildEnv) != "" {
		os.Exit(runSandboxChild())
	}
	os.Exit(m.Run())
}
