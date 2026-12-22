//go:build !windows

package diagnostics

import (
	"errors"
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

func TestIsTrustedSocketRefusesLookalikes(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "gwt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	other, err := os.MkdirTemp("/tmp", "gwo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(other) })
	real := filepath.Join(other, "gateway-real.sock")
	listener, err := net.Listen("unix", real)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	link := filepath.Join(base, "gateway-link.sock")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if isTrustedSocket(link) {
		t.Fatal("a symlink to a socket should not be trusted")
	}
	plain := filepath.Join(base, "gateway-plain.sock")
	if err := os.WriteFile(plain, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if isTrustedSocket(plain) {
		t.Fatal("a plain file named .sock should not be trusted")
	}
}

func TestMakePrivateDirTightensAGroupWritableDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o2770); err != nil {
		t.Fatal(err)
	}
	if err := makePrivateDir(dir); err != nil {
		t.Fatalf("a group-writable folder this user owns should be made private: %v", err)
	}
	info, _ := os.Stat(dir)
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("mode = %v", info.Mode().Perm())
	}
}

func TestFindSocketReportsAnUnreadableDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every folder")
	}
	t.Setenv("HOME", t.TempDir())
	base, err := os.MkdirTemp("/tmp", "gwu")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(base, 0o700); _ = os.RemoveAll(base) })
	oldBase := shortSocketBase
	shortSocketBase = base
	t.Cleanup(func() { shortSocketBase = oldBase })
	locked := shortSocketDir()
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })

	for _, name := range []string{"", "gw"} {
		_, err := FindSocket(name)
		var unreadable *UnreadableError
		if !errors.As(err, &unreadable) || unreadable.Path != locked {
			t.Errorf("FindSocket(%q) err = %v, want an unreadable %s", name, err, locked)
		}
	}
}

func TestMakePrivateDirRefusesAPlantedParentInSharedTemp(t *testing.T) {
	base := t.TempDir()
	oldBase := shortSocketBase
	shortSocketBase = base
	t.Cleanup(func() { shortSocketBase = oldBase })

	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(base, "infisical-1")); err != nil {
		t.Fatal(err)
	}
	if err := makePrivateDir(filepath.Join(base, "infisical-1", "logs")); err == nil {
		t.Fatal("expected a planted parent directory to be refused")
	}

	fresh := filepath.Join(base, "infisical-2", "logs")
	if err := makePrivateDir(fresh); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Dir(fresh))
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("parent should be created private, got %v %v", info.Mode(), err)
	}
}

func TestMakePrivateDirKeepsAReadableDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "log")
	oldBase := shortSocketBase
	shortSocketBase = t.TempDir()
	t.Cleanup(func() { shortSocketBase = oldBase })
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := makePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0o755 {
		t.Fatalf("a folder log shippers can read should stay readable, mode = %v", info.Mode().Perm())
	}
}
