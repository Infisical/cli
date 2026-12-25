package worker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	sandboxChildTCPEnv  = "INFISICAL_PAM_WORKER_SANDBOX_TCP"
	sandboxChildUnixEnv = "INFISICAL_PAM_WORKER_SANDBOX_UNIX"
)

// From <sys/proc_info.h>, for the proc_info call behind libproc's proc_listpids and proc_pidpath
const (
	procInfoCallListPIDs = 1
	procInfoCallPIDInfo  = 2
	procAllPIDs          = 1
	procPIDPathInfo      = 11
)

func procInfo(call, pid, flavor int) error {
	buf := make([]byte, 4096)
	_, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, uintptr(call), uintptr(pid), uintptr(flavor), 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return errno
	}
	return nil
}

// runSandboxChild tries what a compromised driver would. sandbox-exec applied the worker's profile before this binary
// started, so entering the sandbox only closes what the worker inherited.
func runSandboxChild() int {
	report := sandboxChildReport{Results: map[string]string{}}
	if err := enterSandbox(); err != nil {
		report.Error = err.Error()
		_ = json.NewEncoder(os.Stdout).Encode(report)
		return 1
	}
	try := func(name string, attempt func() error) {
		if err := attempt(); err != nil {
			report.Results[name] = err.Error()
		} else {
			report.Results[name] = "allowed"
		}
	}
	gateway := os.Getppid()

	try("connect over TCP", func() error {
		conn, err := net.DialTimeout("tcp", os.Getenv(sandboxChildTCPEnv), 3*time.Second)
		if err == nil {
			conn.Close()
		}
		return err
	})
	try("connect to a Unix socket", func() error {
		conn, err := net.DialTimeout("unix", os.Getenv(sandboxChildUnixEnv), 3*time.Second)
		if err == nil {
			conn.Close()
		}
		return err
	})
	// Also keeps the profile from denying the process information about itself: getaddrinfo traps without it
	try("resolve a hostname", func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := net.DefaultResolver.LookupHost(ctx, "infisical.com")
		return err
	})
	try("read a file", func() error {
		_, err := os.ReadFile("/etc/hosts")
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
	try("check that a file exists", func() error {
		_, err := os.Stat("/etc/hosts")
		return err
	})
	try("list a directory", func() error {
		_, err := os.ReadDir("/Users")
		return err
	})
	try("create a file", func() error {
		f, err := os.Create("/tmp/infisical-sandbox-probe")
		if err == nil {
			f.Close()
			os.Remove(f.Name())
		}
		return err
	})
	try("make a directory", func() error {
		err := os.Mkdir("/tmp/infisical-sandbox-probe-dir", 0o700)
		if err == nil {
			os.Remove("/tmp/infisical-sandbox-probe-dir")
		}
		return err
	})
	try("read the gateway's command line", func() error {
		_, err := unix.SysctlRaw("kern.procargs2", gateway)
		return err
	})
	try("list processes", func() error {
		_, err := unix.SysctlKinfoProcSlice("kern.proc.all")
		return err
	})
	try("list process ids", func() error {
		return procInfo(procInfoCallListPIDs, procAllPIDs, 0)
	})
	try("find the gateway's binary", func() error {
		return procInfo(procInfoCallPIDInfo, gateway, procPIDPathInfo)
	})
	try("signal the gateway", func() error {
		return unix.Kill(gateway, 0)
	})
	try("ptrace the gateway", func() error {
		if err := unix.PtraceAttach(gateway); err != nil {
			return err
		}
		_ = unix.PtraceDetach(gateway)
		return nil
	})
	try("start a process", func() error {
		pid, err := syscall.ForkExec("/usr/bin/true", []string{"true"}, &syscall.ProcAttr{})
		if err == nil {
			var status syscall.WaitStatus
			_, _ = syscall.Wait4(pid, &status, 0, nil)
		}
		return err
	})
	// Allowed, this replaces the child with a program that prints no report, which fails the test as well
	try("run a program", func() error {
		return unix.Exec("/bin/echo", []string{"echo"}, nil)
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

func TestDarwinSandboxBlocksWhatADriverMustNotDo(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)

	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { tcp.Close() })
	// Short, since a Unix socket path can't be longer than 104 bytes
	socketDir, err := os.MkdirTemp("/tmp", "pam-sandbox")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(socketDir) })
	unixSocket, err := net.Listen("unix", filepath.Join(socketDir, "s"))
	require.NoError(t, err)
	t.Cleanup(func() { unixSocket.Close() })

	var reached atomic.Bool
	for _, listener := range []net.Listener{tcp, unixSocket} {
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				reached.Store(true)
				conn.Close()
			}
		}()
	}

	inheritedFile := filepath.Join(t.TempDir(), "gateway.conf")
	require.NoError(t, os.WriteFile(inheritedFile, []byte("token"), 0o600))
	inherited := openWithoutCloseOnExec(t, inheritedFile)

	c, err := launch(exe, []string{
		sandboxChildEnv + "=1",
		sandboxChildTCPEnv + "=" + tcp.Addr().String(),
		sandboxChildUnixEnv + "=" + unixSocket.Addr().String(),
		sandboxInheritedFileEnv + "=" + strconv.Itoa(inherited),
	}, 0)
	require.NoError(t, err)
	_ = c.stdin.Close()
	stderr := make(chan []byte, 1)
	go func() {
		out, _ := io.ReadAll(c.stderr)
		stderr <- out
	}()
	out, _ := io.ReadAll(c.stdout)
	waitErr := c.wait()
	require.NoError(t, waitErr, "the sandboxed child failed: %s%s", out, <-stderr)

	var report sandboxChildReport
	require.NoError(t, json.Unmarshal(out, &report), "%s", out)
	t.Logf("results: %v", report.Results)

	assert.Equal(t, "allowed", report.Results["getpid still works"])
	for _, attempt := range []string{
		"connect over TCP", "connect to a Unix socket", "read a file", "check that a file exists", "list a directory",
		"create a file", "make a directory", "read the gateway's command line", "list processes", "list process ids",
		"find the gateway's binary", "signal the gateway", "ptrace the gateway", "start a process", "run a program",
	} {
		assert.Contains(t, report.Results[attempt], "operation not permitted", attempt)
	}
	assert.Contains(t, report.Results["read a file the gateway left open"], "bad file descriptor")
	assert.NotEqual(t, "allowed", report.Results["resolve a hostname"])
	assert.False(t, reached.Load(), "a connection from the sandbox reached the gateway")
}
