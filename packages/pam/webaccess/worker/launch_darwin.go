package worker

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	sandboxExec = "/usr/bin/sandbox-exec"
	workerNice  = 10
)

func defaultExecutable() (string, error) {
	return os.Executable()
}

func launch(exe string, env []string, _ uint64) (*child, error) {
	// The profile names the binary by its real path, which is the one the kernel checks
	exe, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(sandboxExec, "-p", seatbeltProfile(exe), exe, Subcommand)
	cmd.Env = env
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	c, err := startCommand(cmd)
	if err != nil {
		return nil, err
	}
	_ = unix.Setpriority(unix.PRIO_PROCESS, c.pid, workerNice)
	pid := c.pid
	c.rss = func() (uint64, error) { return residentMemory(pid) }
	return c, nil
}

// seatbeltProfile denies everything the worker doesn't need to start: files, network and system services. The
// sandbox lets every process map its own binary and the system libraries, so they need no rule.
func seatbeltProfile(exe string) string {
	return strings.Join([]string{
		"(version 1)",
		"(deny default)",
		"(allow process-exec (literal " + sbplString(exe) + "))",
		// The runtime and system libraries read the hardware and OS version as they start. Every other sysctl stays
		// denied, since kern.proc and kern.procargs2 describe other processes, the gateway's command line included.
		`(allow sysctl-read (sysctl-name-prefix "hw.") (sysctl-name-prefix "machdep.cpu.")`,
		`  (sysctl-name "kern.osproductversion" "kern.osrelease" "kern.ostype" "kern.osversion" "kern.osvariant_status"`,
		`    "kern.version" "kern.hv_vmm_present" "kern.maxfilesperproc" "kern.secure_kernel" "sysctl.name2oid"`,
		`    "sysctl.proc_translated" "vm.footprint_suspend" "vm.malloc_ranges"))`,
		// The runtime lists the root directory as it starts
		`(allow file-read-data (literal "/"))`,
		// (deny default) doesn't cover these: without the explicit deny, a process can list every pid and read other
		// processes' command lines. System libraries inspect their own process, and trap if they can't.
		"(deny process-info*)",
		"(allow process-info* (target self))",
		"(allow signal (target self))",
	}, "\n") + "\n"
}

func sbplString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func residentMemory(pid int) (uint64, error) {
	out, err := exec.Command("/bin/ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, err
	}
	kib, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return 0, err
	}
	return kib << 10, nil
}

func machineMemoryLimit() uint64 {
	memory, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return 0
	}
	return memory
}
