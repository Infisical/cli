package mysql

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess/webaccesstest"
	gomysql "github.com/go-mysql-org/go-mysql/mysql"
	"github.com/stretchr/testify/require"
)

// A server that asks for a local file (LOAD DATA LOCAL INFILE) must get nothing: the client never offers the
// capability, and refuses the request without reading the file.
func TestLocalInfileIsNeverServed(t *testing.T) {
	marker := "secret-marker-" + t.Name()
	path := filepath.Join(t.TempDir(), "secret.txt")
	require.NoError(t, os.WriteFile(path, []byte(marker), 0o600))
	before, err := os.Stat(path)
	require.NoError(t, err)

	h, srv := startFake(t)
	connectionID, _ := openFake(t, h)

	h.Send(map[string]any{"type": "query", "id": "00000000-0000-4000-8000-0000000000aa", "connectionId": connectionID,
		"sql": "LOAD DATA LOCAL INFILE '" + path + "' INTO TABLE t"})
	closed := h.WaitFor(func(m webaccesstest.Message) bool { return m.Type() == "connection-closed" }, step)
	require.Equal(t, connectionID, closed["connectionId"])

	require.Eventually(t, func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return len(srv.afterInfile) == 1
	}, step, 10*time.Millisecond)
	srv.mu.Lock()
	outcome := srv.afterInfile[0]
	capabilities := append([]uint32(nil), srv.capabilities...)
	srv.mu.Unlock()
	require.True(t, strings.HasPrefix(outcome, "error: "), "the client answered the file request: %s", outcome)
	require.NotContains(t, outcome, marker)

	require.NotEmpty(t, capabilities)
	for _, capability := range capabilities {
		require.Zero(t, capability&gomysql.CLIENT_LOCAL_FILES, "the client offered to send local files")
		require.Zero(t, capability&gomysql.CLIENT_MULTI_STATEMENTS, "the client enabled multi-statements")
	}

	after, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, before.ModTime(), after.ModTime())
}
