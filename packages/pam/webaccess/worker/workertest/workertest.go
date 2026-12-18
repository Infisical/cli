// Package workertest runs webaccesstest sessions in the sandboxed worker, the way a gateway runs them, when
// INFISICAL_CLI_EXECUTABLE names a built CLI.
package workertest

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/session"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker"
	"github.com/stretchr/testify/require"
)

const executableEnv = "INFISICAL_CLI_EXECUTABLE"

// Enabled reports whether sessions run in the worker rather than in the test process.
func Enabled() bool {
	return os.Getenv(executableEnv) != ""
}

var (
	once       sync.Once
	supervisor *worker.Supervisor
)

// Start runs a session in-process, or in the worker when Enabled, with cfg.Dial standing in for the session's
// resource proxy. One worker serves every session of the test binary, as one serves every session of a gateway.
func Start(t *testing.T, cfg webaccesstest.Config) *webaccesstest.Harness {
	t.Helper()
	if Enabled() {
		cfg.Gateway = gateway(t, cfg)
	}
	return webaccesstest.Start(t, cfg)
}

func gateway(t *testing.T, cfg webaccesstest.Config) func(ctx context.Context, tunnel net.Conn) error {
	t.Helper()
	once.Do(func() { supervisor = worker.NewSupervisor(worker.Options{Executable: os.Getenv(executableEnv)}) })
	require.True(t, supervisor.Available(), "the worker failed its sandbox check")

	credentials := cfg.Credentials
	if credentials == nil {
		credentials = &session.PAMCredentials{}
	}
	expiresAt := cfg.ExpiresAt
	if expiresAt.IsZero() {
		expiresAt = time.Now().Add(time.Hour)
	}
	return func(ctx context.Context, tunnel net.Conn) error {
		return supervisor.Serve(ctx, tunnel, worker.SessionConfig{
			SessionID:    "00000000-0000-4000-8000-000000000001",
			ResourceType: cfg.ResourceType,
			ExpiresAt:    expiresAt,
			Account: worker.Account{
				Host:     credentials.Host,
				Port:     credentials.Port,
				Username: credentials.Username,
				Database: credentials.Database,
				Schema:   credentials.Schema,
				Account:  credentials.Account,
			},
			MaxRowsReturned: cfg.MaxRowsReturned,
			ServeConn: func(ctx context.Context, conn net.Conn) error {
				if cfg.Proxy != nil {
					return cfg.Proxy(ctx, conn)
				}
				resource, err := cfg.Dial(ctx)
				if err != nil {
					return err
				}
				splice(conn, resource)
				return nil
			},
		})
	}
}

// splice copies both ways until either side closes, then closes both.
func splice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(a, b)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(b, a)
		done <- struct{}{}
	}()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}
