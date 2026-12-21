//go:build !windows

package diagnostics

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Kubernetes re-applies fsGroup permissions to a volume on every mount, so a directory we own is made private again.
func makePrivateDir(dir string) error {
	chain := sharedTempChain(dir)
	if len(chain) == 0 {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		chain = []string{dir}
	}
	for _, d := range chain {
		if err := os.Mkdir(d, 0o700); err != nil && !os.IsExist(err) {
			return err
		}
		if info, err := os.Lstat(d); err == nil && info.IsDir() && info.Mode().Perm()&0o077 != 0 {
			if owner, ok := ownerOf(info); ok && owner == os.Geteuid() {
				_ = os.Chmod(d, 0o700)
			}
		}
		if err := checkPrivateDir(d); err != nil {
			return err
		}
	}
	return nil
}

// Another user can create or rename entries in a shared temp directory, so every directory below it must be ours.
func sharedTempChain(dir string) []string {
	dir = filepath.Clean(dir)
	for _, root := range []string{filepath.Clean(os.TempDir()), filepath.Clean(shortSocketBase)} {
		rel, err := filepath.Rel(root, dir)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		chain := []string{}
		current := root
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			current = filepath.Join(current, part)
			chain = append(chain, current)
		}
		return chain
	}
	return nil
}

// Another user could pre-create the /tmp fallback directory, so it must be ours and not writable by others.
func checkPrivateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if int(stat.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by another user", dir)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be written to by other users", dir)
	}
	return nil
}

func sudoUID() (int, bool) {
	if os.Geteuid() != 0 {
		return 0, false
	}
	uid, err := strconv.Atoi(os.Getenv("SUDO_UID"))
	return uid, err == nil
}

func ownerOf(info os.FileInfo) (int, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(stat.Uid), true
}

// Another local user can plant a socket in a /tmp directory, so only sockets this user, root or the sudo caller own count.
func isTrustedSocket(path string) bool {
	trusted := map[int]bool{os.Geteuid(): true, 0: true}
	if uid, ok := sudoUID(); ok {
		trusted[uid] = true
	}
	dirInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode().Perm()&0o022 != 0 {
		return false
	}
	if owner, ok := ownerOf(dirInfo); !ok || !trusted[owner] {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return false
	}
	owner, ok := ownerOf(info)
	return ok && trusted[owner]
}

func isTrustedLogFile(path string) bool {
	trusted := map[int]bool{os.Geteuid(): true, 0: true}
	if uid, ok := sudoUID(); ok {
		trusted[uid] = true
	}
	dirInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode().Perm()&0o022 != 0 {
		return false
	}
	if owner, ok := ownerOf(dirInfo); !ok || !trusted[owner] {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	owner, ok := ownerOf(info)
	return ok && trusted[owner]
}

// Chowns the open file rather than its path, so no symlink or privileged location can be handed to the caller.
func ChownToSudoUser(file *os.File) {
	uid, ok := sudoUID()
	if !ok {
		return
	}
	gid, err := strconv.Atoi(os.Getenv("SUDO_GID"))
	if err != nil {
		return
	}
	dirInfo, err := os.Lstat(filepath.Dir(file.Name()))
	if err != nil || !dirInfo.IsDir() {
		return
	}
	// A sticky shared directory such as /tmp is safe too: the file was created exclusively, and nobody else can replace it.
	owner, ok := ownerOf(dirInfo)
	sharedSticky := dirInfo.Mode()&os.ModeSticky != 0 && dirInfo.Mode().Perm()&0o002 != 0
	if !ok || (owner != uid && !sharedSticky) {
		return
	}
	_ = file.Chown(uid, gid)
}
