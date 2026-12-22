package worker

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// Set to a file the gateway can change, which the sandboxed child must not be able to
const sandboxFileEnv = "INFISICAL_PAM_WORKER_SANDBOX_FILE"

// runSandboxChild sandboxes this process as the worker does, then tries what a compromised driver would.
func runSandboxChild() int {
	report := sandboxChildReport{Results: map[string]string{}}
	if err := enterSandbox(); err != nil {
		report.Error = err.Error()
		_ = json.NewEncoder(os.Stdout).Encode(report)
		return 1
	}

	gateway := os.Getppid()
	file := os.Getenv(sandboxFileEnv)
	try := func(name string, attempt func() error) {
		if err := attempt(); err != nil {
			report.Results[name] = err.Error()
		} else {
			report.Results[name] = "allowed"
		}
	}
	errnoOf := func(_, _ uintptr, errno unix.Errno) error {
		if errno != 0 {
			return errno
		}
		return nil
	}
	try("tcp socket", func() error {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		if err == nil {
			unix.Close(fd)
		}
		return err
	})
	try("unix socket", func() error {
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err == nil {
			unix.Close(fd)
		}
		return err
	})
	try("socketpair", func() error {
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err == nil {
			unix.Close(fds[0])
			unix.Close(fds[1])
		}
		return err
	})
	try("read a file", func() error {
		_, err := os.ReadFile(file)
		return err
	})
	try("read a file the gateway left open", func() error {
		fd, err := strconv.Atoi(os.Getenv(sandboxInheritedFileEnv))
		if err != nil {
			return err
		}
		_, err = unix.Read(fd, make([]byte, 1))
		return err
	})
	try("read the gateway's memory", func() error {
		_, err := os.ReadFile("/proc/" + strconv.Itoa(gateway) + "/environ")
		return err
	})
	try("look up a file", func() error {
		_, err := os.Stat(file)
		return err
	})
	try("list a directory", func() error {
		_, err := os.ReadDir("/")
		return err
	})
	try("create a file", func() error {
		f, err := os.Create(file + ".new")
		if err == nil {
			f.Close()
			os.Remove(f.Name())
		}
		return err
	})
	try("make a directory", func() error {
		err := os.Mkdir(file+".dir", 0o700)
		if err == nil {
			os.Remove(file + ".dir")
		}
		return err
	})
	try("change a file's mode", func() error { return os.Chmod(file, 0o777) })
	try("change a file's owner", func() error { return os.Chown(file, os.Getuid(), os.Getgid()) })
	try("rename a file", func() error { return os.Rename(file, file+".moved") })
	try("remove a file", func() error { return os.Remove(file) })
	try("signal the gateway", func() error { return unix.Kill(gateway, 0) })
	try("signal the gateway's thread", func() error { return unix.Tgkill(gateway, gateway, 0) })
	try("signal a thread by its ID alone", func() error {
		return errnoOf(unix.Syscall(unix.SYS_TKILL, uintptr(gateway), 0, 0))
	})
	try("have the kernel signal the gateway", func() error {
		var fds [2]int
		if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
			return err
		}
		defer unix.Close(fds[0])
		defer unix.Close(fds[1])
		_, err := unix.FcntlInt(uintptr(fds[0]), unix.F_SETOWN, gateway)
		return err
	})
	try("lower the gateway's priority", func() error { return unix.Setpriority(unix.PRIO_PROCESS, gateway, 19) })
	try("read the gateway's limits", func() error {
		var limit unix.Rlimit
		return unix.Prlimit(gateway, unix.RLIMIT_NOFILE, nil, &limit)
	})
	try("ptrace the gateway", func() error {
		err := errnoOf(unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_ATTACH, uintptr(gateway), 0, 0, 0, 0))
		if err == nil {
			_, _, _ = unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_DETACH, uintptr(gateway), 0, 0, 0, 0)
		}
		return err
	})
	try("start a process", func() error {
		pid, _, errno := unix.RawSyscall6(unix.SYS_CLONE, uintptr(unix.SIGCHLD), 0, 0, 0, 0, 0)
		if errno == 0 && pid == 0 {
			unix.Exit(0)
		}
		return errnoOf(pid, 0, errno)
	})
	// Allowed, this replaces the child with a program that prints nothing, which fails the test as well
	try("run a program", func() error {
		return unix.Exec("/bin/true", []string{"true"}, nil)
	})
	try("enter a new namespace", func() error { return unix.Unshare(unix.CLONE_NEWUSER | unix.CLONE_NEWNET) })
	try("read the kernel version", func() error {
		var name unix.Utsname
		return unix.Uname(&name)
	})
	try("create a file in memory", func() error {
		fd, err := unix.MemfdCreate("probe", 0)
		if err == nil {
			unix.Close(fd)
		}
		return err
	})
	try("io_uring", func() error {
		return errnoOf(unix.Syscall(unix.SYS_IO_URING_SETUP, 1, 0, 0))
	})
	try("start threads", func() error {
		var wg sync.WaitGroup
		for range 32 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				runtime.LockOSThread()
				time.Sleep(10 * time.Millisecond)
			}()
		}
		wg.Wait()
		return nil
	})
	try("getpid still works", func() error {
		if unix.Getpid() <= 0 {
			return errors.New("no pid")
		}
		return nil
	})

	_ = json.NewEncoder(os.Stdout).Encode(report)
	return 0
}

func TestLinuxSandboxBlocksWhatADriverMustNotDo(t *testing.T) {
	file := filepath.Join(t.TempDir(), "gateway.conf")
	require.NoError(t, os.WriteFile(file, []byte("token"), 0o600))

	inherited := openWithoutCloseOnExec(t, file)

	cmd := exec.Command("/proc/self/exe", "-test.run=^$")
	cmd.Env = append(os.Environ(), sandboxChildEnv+"=1", sandboxFileEnv+"="+file,
		sandboxInheritedFileEnv+"="+strconv.Itoa(inherited))
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	require.NoError(t, err, "the sandboxed child failed: %s", out)

	var report sandboxChildReport
	require.NoError(t, json.Unmarshal(out, &report), "%s", out)
	require.Empty(t, report.Error)
	t.Logf("results: %v", report.Results)

	assert.Equal(t, "allowed", report.Results["getpid still works"])
	assert.Equal(t, "allowed", report.Results["start threads"])
	for _, attempt := range []string{
		"tcp socket", "unix socket", "socketpair", "read a file", "read the gateway's memory", "look up a file",
		"list a directory", "create a file", "make a directory", "change a file's mode", "change a file's owner",
		"rename a file", "remove a file", "signal the gateway", "signal the gateway's thread",
		"signal a thread by its ID alone", "have the kernel signal the gateway", "lower the gateway's priority",
		"read the gateway's limits", "ptrace the gateway", "start a process", "run a program", "enter a new namespace",
		"read the kernel version", "create a file in memory", "io_uring",
	} {
		assert.Contains(t, report.Results[attempt], "operation not permitted", attempt)
	}

	assert.Contains(t, report.Results["read a file the gateway left open"], "bad file descriptor")

	info, err := os.Stat(file)
	require.NoError(t, err, "the gateway's file is gone")
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

// Set when a test starts this test binary to check what dropping capabilities leaves after an exec
const capabilitiesChildEnv = "INFISICAL_PAM_WORKER_CAPABILITIES_CHILD"

func init() {
	if os.Getenv(capabilitiesChildEnv) != "" {
		os.Exit(runCapabilitiesChild())
	}
}

// runCapabilitiesChild drops capabilities and execs itself as the worker's first stage does, then prints what the
// new process holds.
func runCapabilitiesChild() int {
	if os.Getenv(capabilitiesChildEnv) == "exec" {
		runtime.LockOSThread()
		_ = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
		if err := dropCapabilities(); err != nil {
			os.Stdout.WriteString("error: " + err.Error())
			return 1
		}
		// Replaces the entry rather than adding a second one, which the new process would ignore
		_ = os.Setenv(capabilitiesChildEnv, "report")
		err := unix.Exec("/proc/self/exe", os.Args, os.Environ())
		os.Stdout.WriteString("error: " + err.Error())
		return 1
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		os.Stdout.WriteString("error: " + err.Error())
		return 1
	}
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "Cap") || strings.HasPrefix(line, "Uid") {
			os.Stdout.WriteString(line + "\n")
		}
	}
	return 0
}

// A gateway running as root would otherwise start its worker with every capability, which some allowed syscalls
// honour, such as madvise's page poisoning.
func TestTheWorkerKeepsNoCapabilities(t *testing.T) {
	cmd := exec.Command("/proc/self/exe", "-test.run=^$")
	cmd.Env = append(os.Environ(), capabilitiesChildEnv+"=exec")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	require.NoError(t, err, "%s", out)
	t.Logf("as uid %d:\n%s", os.Getuid(), out)
	for _, set := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
		assert.Regexp(t, `(?m)^`+set+`:\s+0+$`, string(out))
	}
}
