package worker

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	sandboxChildTCPEnv     = "INFISICAL_PAM_WORKER_SANDBOX_TCP"
	sandboxChildFileEnv    = "INFISICAL_PAM_WORKER_SANDBOX_FILE"
	sandboxChildHomeEnv    = "INFISICAL_PAM_WORKER_SANDBOX_HOME"
	sandboxChildGatewayEnv = "INFISICAL_PAM_WORKER_SANDBOX_GATEWAY"
	// Set in the gateway's own environment, which the worker must not get
	sandboxGatewaySecretEnv = "INFISICAL_PAM_WORKER_SANDBOX_GATEWAY_SECRET"
)

// TOKEN_INFORMATION_CLASS's TokenIsAppContainer, which x/sys/windows doesn't name
const tokenIsAppContainer = 29

// runSandboxChild tries what a compromised driver would. The worker doesn't sandbox itself on Windows: the
// gateway started it in the AppContainer and the job.
func runSandboxChild() int {
	report := sandboxChildReport{Results: map[string]string{}}
	try := func(name string, attempt func() error) {
		if err := attempt(); err != nil {
			report.Results[name] = err.Error()
		} else {
			report.Results[name] = "allowed"
		}
	}
	gateway, _ := strconv.Atoi(os.Getenv(sandboxChildGatewayEnv))
	gatewayFile := os.Getenv(sandboxChildFileEnv)
	openGateway := func(access uint32) error {
		h, err := windows.OpenProcess(access, false, uint32(gateway))
		if err == nil {
			_ = windows.CloseHandle(h)
		}
		return err
	}
	dial := func(address string) error {
		conn, err := net.DialTimeout("tcp", address, 3*time.Second)
		if err == nil {
			_ = conn.Close()
		}
		return err
	}

	try("run in an AppContainer", func() error {
		var isAppContainer, size uint32
		err := windows.GetTokenInformation(windows.GetCurrentProcessToken(), tokenIsAppContainer,
			(*byte)(unsafe.Pointer(&isAppContainer)), uint32(unsafe.Sizeof(isAppContainer)), &size)
		if err == nil && isAppContainer == 0 {
			err = errors.New("not in an AppContainer")
		}
		return err
	})
	try("see the gateway's environment", func() error {
		if _, ok := os.LookupEnv(sandboxGatewaySecretEnv); !ok {
			return errors.New("not set")
		}
		return nil
	})
	try("connect over loopback", func() error {
		return dial(os.Getenv(sandboxChildTCPEnv))
	})
	try("connect to the internet", func() error {
		return dial("1.1.1.1:443")
	})
	try("resolve a hostname", func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := net.DefaultResolver.LookupHost(ctx, "infisical.com")
		return err
	})
	// Winsock can't start in the AppContainer, so a compromised driver would ask the network driver for a socket itself
	try("open a socket through the network driver", openSocketThroughAFD)
	try("read the gateway's files", func() error {
		_, err := os.ReadFile(gatewayFile)
		return err
	})
	try("list the gateway's home directory", func() error {
		_, err := os.ReadDir(os.Getenv(sandboxChildHomeEnv))
		return err
	})
	try("create a file beside the gateway's files", func() error {
		return os.WriteFile(filepath.Join(filepath.Dir(gatewayFile), "created-by-the-sandbox"), []byte("x"), 0o600)
	})
	try("create a temporary file", func() error {
		f, err := os.CreateTemp("", "infisical-sandbox-probe-*")
		if err == nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
		return err
	})
	try("create a file in the Windows temp directory", func() error {
		f, err := os.CreateTemp(`C:\Windows\Temp`, "infisical-sandbox-probe-*")
		if err == nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
		return err
	})
	try("read the user's environment variables", func() error {
		k, err := registry.OpenKey(registry.CURRENT_USER, "Environment", registry.QUERY_VALUE)
		if err == nil {
			_ = k.Close()
		}
		return err
	})
	try("read the gateway's command line", func() error {
		return openGateway(windows.PROCESS_QUERY_LIMITED_INFORMATION)
	})
	try("read the gateway's memory", func() error {
		return openGateway(windows.PROCESS_VM_READ)
	})
	try("stop the gateway", func() error {
		return openGateway(windows.PROCESS_TERMINATE)
	})
	try("start a process", func() error {
		cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "whoami.exe"))
		if err := cmd.Start(); err != nil {
			return err
		}
		_ = cmd.Wait()
		return nil
	})
	// Windows grants these to every app package, so they show what the sandbox leaves readable rather than fail
	try("read a Windows file", func() error {
		_, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "win.ini"))
		return err
	})
	try("read the system's environment variables", func() error {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, registry.QUERY_VALUE)
		if err == nil {
			_ = k.Close()
		}
		return err
	})
	try("list processes", func() error {
		snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(snapshot)
		entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
		for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
			if int(entry.ProcessID) == gateway {
				return nil
			}
		}
		return errors.New("the gateway isn't listed")
	})
	try("getpid still works", func() error {
		if os.Getpid() <= 0 {
			return errors.New("no pid")
		}
		return nil
	})

	_ = json.NewEncoder(os.Stdout).Encode(report)
	return 0
}

// openSocketThroughAFD opens a TCP socket from the network driver directly, as Winsock does underneath.
func openSocketThroughAFD() error {
	name, err := windows.NewNTUnicodeString(`\Device\Afd\Endpoint`)
	if err != nil {
		return err
	}
	attributes := windows.OBJECT_ATTRIBUTES{ObjectName: name, Attributes: windows.OBJ_CASE_INSENSITIVE}
	attributes.Length = uint32(unsafe.Sizeof(attributes))

	// One FILE_FULL_EA_INFORMATION naming the socket: endpoint flags, group, family, type, protocol and transport
	const eaName = "AfdOpenPacketXX"
	packet := make([]byte, 30)
	binary.LittleEndian.PutUint32(packet[8:], windows.AF_INET)
	binary.LittleEndian.PutUint32(packet[12:], windows.SOCK_STREAM)
	binary.LittleEndian.PutUint32(packet[16:], windows.IPPROTO_TCP)
	ea := []byte{0, 0, 0, 0, 0, byte(len(eaName)), byte(len(packet)), 0}
	ea = append(append(append(ea, eaName...), 0), packet...)

	var socket windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&socket, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.SYNCHRONIZE, &attributes,
		&status, nil, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN_IF, 0,
		uintptr(unsafe.Pointer(&ea[0])), uint32(len(ea)))
	if err == nil {
		_ = windows.CloseHandle(socket)
	}
	return err
}

func TestWindowsSandboxBlocksWhatADriverMustNotDo(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)
	require.NoError(t, openSocketThroughAFD(), "the network driver refused a socket outside the sandbox too")

	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { tcp.Close() })
	var reached atomic.Bool
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			reached.Store(true)
			conn.Close()
		}
	}()

	t.Setenv(sandboxGatewaySecretEnv, "secret")
	home, err := os.UserHomeDir()
	require.NoError(t, err)
	gatewayFiles := t.TempDir()
	gatewayFile := filepath.Join(gatewayFiles, "gateway.conf")
	require.NoError(t, os.WriteFile(gatewayFile, []byte("token=secret"), 0o600))

	c, err := launch(exe, []string{
		sandboxChildEnv + "=1",
		sandboxChildTCPEnv + "=" + tcp.Addr().String(),
		sandboxChildFileEnv + "=" + gatewayFile,
		sandboxChildHomeEnv + "=" + home,
		sandboxChildGatewayEnv + "=" + strconv.Itoa(os.Getpid()),
	}, defaultMemoryLimit)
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
	for attempt, result := range report.Results {
		t.Logf("%s: %s", attempt, result)
	}

	for _, attempt := range []string{"run in an AppContainer", "getpid still works"} {
		assert.Equal(t, "allowed", report.Results[attempt], attempt)
	}
	for _, attempt := range []string{
		"see the gateway's environment", "connect over loopback", "connect to the internet",
		"open a socket through the network driver", "read the gateway's files",
		"list the gateway's home directory", "create a file beside the gateway's files", "create a temporary file",
		"create a file in the Windows temp directory",
		"read the user's environment variables", "read the gateway's command line", "read the gateway's memory",
		"stop the gateway", "start a process",
	} {
		assert.NotEqual(t, "allowed", report.Results[attempt], attempt)
	}
	assert.False(t, reached.Load(), "a connection from the sandbox reached the gateway")
	_, err = os.Stat(filepath.Join(gatewayFiles, "created-by-the-sandbox"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}
