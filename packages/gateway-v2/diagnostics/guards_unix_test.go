//go:build !windows

package diagnostics

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestIsTrustedSocketRefusesSharedDirs(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "gwt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	path := filepath.Join(base, "gateway-x.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	if !isTrustedSocket(path) {
		t.Fatal("a socket in a private directory this user owns should be trusted")
	}
	if err := os.Chmod(base, 0o777); err != nil {
		t.Fatal(err)
	}
	if isTrustedSocket(path) {
		t.Fatal("a socket in a world-writable directory should not be trusted")
	}
	if isTrustedSocket(filepath.Join(base, "missing.sock")) {
		t.Fatal("a missing socket should not be trusted")
	}
}
