// Package pamwebaccess runs the gateway's web access sessions against real databases: each test starts the
// resource in a container, puts the gateway's own resource proxy in front of it, and drives the session with
// the frames and messages the platform relays from the browser.
package pamwebaccess

import (
	"context"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker/workertest"
	"github.com/docker/go-connections/nat"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
)

const (
	// Generous, since a cold CI runner pulls and starts each image
	startupTimeout = 3 * time.Minute
	stepTimeout    = 30 * time.Second
)

type resourceContainer struct {
	Host string
	Port func(port string) int
}

// startContainer starts req and stops it when the test ends.
func startContainer(t *testing.T, req testcontainers.ContainerRequest) resourceContainer {
	t.Helper()
	ctx := context.Background()
	ctr, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := ctr.Terminate(context.Background()); err != nil {
			t.Logf("Failed to stop container %s: %v", req.Image, err)
		}
	})

	host, err := ctr.Host(ctx)
	require.NoError(t, err)

	return resourceContainer{
		Host: host,
		Port: func(port string) int {
			mapped, err := ctr.MappedPort(ctx, nat.Port(port))
			require.NoError(t, err)
			return mapped.Int()
		},
	}
}

// requireSetupFailed checks that a session that failed to start has ended. The worker tells the browser why, not
// the gateway, so the handler's own error is only there to check in-process.
func requireSetupFailed(t *testing.T, h *webaccesstest.Harness) {
	t.Helper()
	err := h.WaitClosed(stepTimeout)
	if workertest.Enabled() {
		require.True(t, h.Closed())
		return
	}
	require.Error(t, err)
}
