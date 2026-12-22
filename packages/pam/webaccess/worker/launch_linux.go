package worker

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// The running binary even after an upgrade replaced it on disk, so the worker always speaks the gateway's protocol
func defaultExecutable() (string, error) {
	return "/proc/self/exe", nil
}

func launch(exe string, env []string, _ uint64) (*child, error) {
	cmd := exec.Command(exe, Subcommand)
	cmd.Env = env
	cmd.Dir = "/"
	// Out of the gateway's process group, so a Ctrl+C meant for the gateway reaches the worker only as its exit
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	c, err := startCommand(cmd)
	if err != nil {
		return nil, err
	}
	pid := c.pid
	c.rss = func() (uint64, error) { return privateMemory(pid) }
	return c, nil
}

// privateMemory is the memory a process holds itself: what is resident less the pages it shares. For the worker
// those are mostly the gateway binary's code, around 50 MB that the gateway has loaded already, which would leave
// an idle worker at a small container's limit.
func privateMemory(pid int) (uint64, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/statm", pid))
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return 0, fmt.Errorf("unexpected statm: %q", data)
	}
	resident, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0, err
	}
	shared, err := strconv.ParseUint(fields[2], 10, 64)
	if err != nil {
		return 0, err
	}
	return (resident - min(shared, resident)) * uint64(os.Getpagesize()), nil
}

// A value this large means no limit was set
const unlimitedMemory = 1 << 50

// machineMemoryLimit is the gateway's cgroup memory limit, or the machine's memory without one. Kubernetes kills
// the whole container when the cgroup runs out, so the worker must stay well under it.
func machineMemoryLimit() uint64 {
	if limit := cgroupMemoryLimit(); limit > 0 {
		return limit
	}
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err != nil {
		return 0
	}
	return uint64(info.Totalram) * uint64(info.Unit)
}

func cgroupMemoryLimit() uint64 {
	candidates := []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"}
	if data, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			parts := strings.SplitN(line, ":", 3)
			if len(parts) != 3 {
				continue
			}
			if parts[0] == "0" && parts[1] == "" {
				candidates = append([]string{filepath.Join("/sys/fs/cgroup", parts[2], "memory.max")}, candidates...)
			}
			for _, controller := range strings.Split(parts[1], ",") {
				if controller == "memory" {
					candidates = append([]string{filepath.Join("/sys/fs/cgroup/memory", parts[2], "memory.limit_in_bytes")}, candidates...)
				}
			}
		}
	}
	for _, path := range candidates {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		limit, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
		if err == nil && limit > 0 && limit < unlimitedMemory {
			return limit
		}
	}
	return 0
}
