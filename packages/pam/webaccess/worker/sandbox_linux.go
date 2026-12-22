//go:build linux

package worker

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The worker starts twice. The first start drops its capabilities, locks the filesystem with Landlock and execs
// the second, which installs a seccomp filter that allows only the syscalls the Go runtime and the drivers need, and
// serves. Landlock applies to one thread, and a cgo binary can't apply it to the runtime's other threads, so the
// first start restricts the thread it runs on and execs from it: the new process begins as that one thread.
const stageEnv = "INFISICAL_PAM_WORKER_STAGE"

const workerNice = 10

func enterSandbox() error {
	if _, secondStart := os.LookupEnv(stageEnv); !secondStart {
		return lockFilesystemAndRestart()
	}
	_ = os.Unsetenv(stageEnv)
	return installSyscallFilter()
}

func lockFilesystemAndRestart() error {
	runtime.LockOSThread()

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("failed to set no_new_privs: %w", err)
	}
	// Per thread on Linux, so it carries over to the process this thread becomes
	_ = unix.Setpriority(unix.PRIO_PROCESS, 0, workerNice)
	if err := dropCapabilities(); err != nil {
		return err
	}
	if err := closeInheritedFiles(); err != nil {
		return err
	}
	// The syscall filter already keeps the worker away from files, so Landlock only adds a second layer where the
	// kernel has it
	_ = lockFilesystem()

	env := append(os.Environ(), stageEnv+"=1")
	err := unix.Exec("/proc/self/exe", os.Args, env)
	return fmt.Errorf("failed to restart the worker in its sandbox: %w", err)
}

// dropCapabilities clears every capability the worker has, which a gateway running as root would pass on. With
// no_new_privs set, the exec that follows can't give any back, root's included.
func dropCapabilities() error {
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("failed to clear the worker's ambient capabilities: %w", err)
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var none [2]unix.CapUserData
	if err := unix.Capset(&header, &none[0]); err != nil {
		return fmt.Errorf("failed to drop the worker's capabilities: %w", err)
	}
	return nil
}

// closeInheritedFiles has to run before Landlock hides /proc. The exec that follows closes every descriptor the
// worker opened itself.
func closeInheritedFiles() error {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("failed to list the worker's open files: %w", err)
	}
	for _, entry := range entries {
		if fd, err := strconv.Atoi(entry.Name()); err == nil {
			closeIfInherited(fd)
		}
	}
	return nil
}

func lockFilesystem() error {
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		if errors.Is(errno, unix.ENOSYS) || errors.Is(errno, unix.EOPNOTSUPP) {
			return errors.New("this kernel doesn't have Landlock enabled")
		}
		return fmt.Errorf("Landlock is unavailable (%w)", errno)
	}

	attr := unix.LandlockRulesetAttr{Handled_access_fs: landlockFilesystemAccess(int(abi))}
	size := unsafe.Offsetof(attr.Handled_access_net)
	if abi >= 4 {
		attr.Handled_access_net = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
		size = unsafe.Offsetof(attr.Scoped)
	}
	if abi >= 6 {
		attr.Scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
		size = unsafe.Offsetof(attr.Quiet_access_fs)
	}

	ruleset, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), size, 0)
	if errno != 0 {
		return fmt.Errorf("failed to create a Landlock ruleset (%w)", errno)
	}
	defer unix.Close(int(ruleset))

	// The restart has to load this binary, and a dynamically linked build its loader and libraries too
	const run = unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE
	if err := allowPath(int(ruleset), "/proc/self/exe", run); err != nil {
		return fmt.Errorf("failed to allow the worker's own executable (%w)", err)
	}
	if interpreter := elfInterpreter("/proc/self/exe"); interpreter != "" {
		for _, path := range append([]string{interpreter, "/etc/ld.so.cache"}, libraryDirs...) {
			_ = allowPath(int(ruleset), path, run)
		}
	}

	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, ruleset, 0, 0); errno != 0 {
		return fmt.Errorf("failed to apply the Landlock ruleset (%w)", errno)
	}
	return nil
}

var libraryDirs = []string{"/lib", "/lib32", "/lib64", "/libx32", "/usr/lib", "/usr/lib32", "/usr/lib64", "/usr/libx32", "/usr/local/lib"}

func landlockFilesystemAccess(abi int) uint64 {
	access := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM)
	if abi >= 2 {
		access |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		access |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 5 {
		access |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	return access
}

func allowPath(ruleset int, path string, access uint64) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR {
		// The kernel refuses directory-only rights on a file
		access &= unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE
	}

	attr := unix.LandlockPathBeneathAttr{Allowed_access: access, Parent_fd: int32(fd)}
	_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(ruleset), unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&attr)), 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// elfInterpreter returns the dynamic loader a binary names, or "" for a static binary.
func elfInterpreter(path string) string {
	f, err := elf.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	for _, prog := range f.Progs {
		if prog.Type != elf.PT_INTERP {
			continue
		}
		data := make([]byte, prog.Filesz)
		if _, err := prog.ReadAt(data, 0); err != nil {
			return ""
		}
		for i, b := range data {
			if b == 0 {
				return string(data[:i])
			}
		}
		return string(data)
	}
	return ""
}

func installSyscallFilter() error {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("failed to set no_new_privs: %w", err)
	}
	filter, err := seccompFilter(os.Getpid())
	if err != nil {
		return err
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// TSYNC applies the filter to every thread the runtime has started, not only this one
	tid, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(filter)
	if errno != 0 {
		return fmt.Errorf("failed to install the seccomp filter: %w", errno)
	}
	if tid != 0 {
		return fmt.Errorf("failed to install the seccomp filter on thread %d", tid)
	}
	return nil
}
