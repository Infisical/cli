//go:build linux || darwin

package worker

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// openWithoutCloseOnExec opens path as a file the gateway inherited, or a library opened, would be: every process
// the test starts until it ends inherits it.
func openWithoutCloseOnExec(t *testing.T, path string) int {
	t.Helper()
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(fd)
	// Past the descriptors a new process's runtime opens, which would otherwise take the number once it's closed
	inherited, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD, 100)
	require.NoError(t, err)
	t.Cleanup(func() { _ = unix.Close(inherited) })
	return inherited
}
