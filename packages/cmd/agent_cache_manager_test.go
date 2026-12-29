package cmd

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The storage keeps the key NewCacheManager builds, so it must still work after
// NewCacheManager returns.
func TestNewCacheManagerPersistentCacheWritesAndReadsBack(t *testing.T) {
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "token")
	require.NoError(t, os.WriteFile(tokenPath, []byte("service-account-token"), 0o600))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	manager, err := NewCacheManager(ctx, &CacheConfig{
		Persistent: &PersistentCacheConfig{
			Type:                    CACHE_TYPE_KUBERNETES,
			ServiceAccountTokenPath: tokenPath,
			Path:                    filepath.Join(dir, "cache"),
		},
	})
	require.NoError(t, err)
	require.True(t, manager.IsEnabled)
	t.Cleanup(func() { require.NoError(t, manager.cacheStorage.Close()) })

	written := DecryptedCache{Type: "access_token", AccessToken: "token-value"}
	require.NoError(t, manager.WriteToCache("access-token", written, nil))

	var read DecryptedCache
	require.NoError(t, manager.ReadFromCache("access-token", &read))
	require.Equal(t, written, read)
}
