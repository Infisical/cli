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
	"github.com/google/uuid"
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

// listTables asks for the table list the platform's AI reads, as the platform does.
func listTables(t *testing.T, h *webaccesstest.Harness, schema string, limit int) []any {
	t.Helper()
	id := uuid.NewString()
	h.Send(map[string]any{"type": "get-table-list", "id": id, "schema": schema, "limit": limit})
	msg := h.WaitFor(func(m webaccesstest.Message) bool { return m.String("id") == id }, stepTimeout)
	require.Equal(t, "table-list", msg.Type(), "%v", msg)
	return msg["data"].([]any)
}

// listColumns asks for the columns of tables, each a schema and a name, as the platform's AI does.
func listColumns(t *testing.T, h *webaccesstest.Harness, limit int, tables ...[2]string) []any {
	t.Helper()
	refs := make([]any, len(tables))
	for i, table := range tables {
		refs[i] = tableRef(table[0], table[1])
	}
	id := uuid.NewString()
	h.Send(map[string]any{"type": "get-columns-for-tables", "id": id, "tables": refs, "limit": limit})
	msg := h.WaitFor(func(m webaccesstest.Message) bool { return m.String("id") == id }, stepTimeout)
	require.Equal(t, "columns-for-tables", msg.Type(), "%v", msg)
	return msg["data"].([]any)
}

func tableRef(schema, table string) map[string]any {
	return map[string]any{"schemaName": schema, "tableName": table}
}

func columnRef(schema, table, name, columnType string) map[string]any {
	return map[string]any{"schemaName": schema, "tableName": table, "name": name, "type": columnType}
}

// schemasOf lists the schemas of a table list, in order and without repeats.
func schemasOf(tables []any) []string {
	var schemas []string
	for _, table := range tables {
		schema := table.(map[string]any)["schemaName"].(string)
		if len(schemas) == 0 || schemas[len(schemas)-1] != schema {
			schemas = append(schemas, schema)
		}
	}
	return schemas
}
