//go:build linux && (amd64 || arm64)

package worker

import (
	"encoding/binary"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	allow  = uint32(unix.SECCOMP_RET_ALLOW)
	refuse = unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	absent = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)
)

// runFilter runs the filter on one syscall as the kernel would, for the instructions the filter uses.
func runFilter(t *testing.T, filter []unix.SockFilter, arch, nr uint32, args ...uint64) uint32 {
	t.Helper()
	var data [64]byte
	binary.NativeEndian.PutUint32(data[seccompDataNR:], nr)
	binary.NativeEndian.PutUint32(data[seccompDataArch:], arch)
	for i, arg := range args {
		binary.NativeEndian.PutUint64(data[seccompDataArg0+8*i:], arg)
	}
	var acc uint32
	for pc := 0; pc < len(filter); pc++ {
		ins := filter[pc]
		taken := false
		switch ins.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			acc = binary.NativeEndian.Uint32(data[ins.K:])
			continue
		case unix.BPF_RET | unix.BPF_K:
			return ins.K
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			taken = acc == ins.K
		case unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			taken = acc >= ins.K
		case unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
			taken = acc&ins.K != 0
		default:
			t.Fatalf("the filter has an instruction this test can't run: %#x", ins.Code)
		}
		if taken {
			pc += int(ins.Jt)
		} else {
			pc += int(ins.Jf)
		}
	}
	t.Fatal("the filter ran past its end")
	return 0
}

func TestSyscallFilter(t *testing.T) {
	const pid = 4242
	filter, err := seccompFilter(pid)
	require.NoError(t, err)
	run := func(nr uintptr, args ...uint64) uint32 {
		return runFilter(t, filter, auditArch, uint32(nr), args...)
	}

	t.Run("allows what the runtime needs", func(t *testing.T) {
		for _, nr := range allowedSyscalls {
			assert.Equal(t, allow, run(nr), "syscall %d", nr)
		}
	})

	t.Run("refuses files, sockets, programs and other processes", func(t *testing.T) {
		for name, nr := range map[string]uintptr{
			"openat": unix.SYS_OPENAT, "openat2": unix.SYS_OPENAT2, "newfstatat": unix.SYS_NEWFSTATAT,
			"statx": unix.SYS_STATX, "getdents64": unix.SYS_GETDENTS64, "unlinkat": unix.SYS_UNLINKAT,
			"renameat2": unix.SYS_RENAMEAT2, "fchmodat": unix.SYS_FCHMODAT, "fchownat": unix.SYS_FCHOWNAT,
			"mkdirat": unix.SYS_MKDIRAT, "socket": unix.SYS_SOCKET, "socketpair": unix.SYS_SOCKETPAIR,
			"connect": unix.SYS_CONNECT, "sendmsg": unix.SYS_SENDMSG, "execve": unix.SYS_EXECVE,
			"execveat": unix.SYS_EXECVEAT, "ptrace": unix.SYS_PTRACE, "process_vm_readv": unix.SYS_PROCESS_VM_READV,
			"process_vm_writev": unix.SYS_PROCESS_VM_WRITEV, "pidfd_open": unix.SYS_PIDFD_OPEN,
			"pidfd_getfd": unix.SYS_PIDFD_GETFD, "pidfd_send_signal": unix.SYS_PIDFD_SEND_SIGNAL,
			"tkill": unix.SYS_TKILL, "rt_sigqueueinfo": unix.SYS_RT_SIGQUEUEINFO,
			"rt_tgsigqueueinfo": unix.SYS_RT_TGSIGQUEUEINFO, "kcmp": unix.SYS_KCMP, "unshare": unix.SYS_UNSHARE,
			"setns": unix.SYS_SETNS, "mount": unix.SYS_MOUNT, "bpf": unix.SYS_BPF,
			"perf_event_open": unix.SYS_PERF_EVENT_OPEN, "userfaultfd": unix.SYS_USERFAULTFD,
			"io_uring_setup": unix.SYS_IO_URING_SETUP, "memfd_create": unix.SYS_MEMFD_CREATE,
			"keyctl": unix.SYS_KEYCTL, "add_key": unix.SYS_ADD_KEY, "setpriority": unix.SYS_SETPRIORITY,
			"prlimit64": unix.SYS_PRLIMIT64, "uname": unix.SYS_UNAME, "seccomp": unix.SYS_SECCOMP,
			"process_madvise": unix.SYS_PROCESS_MADVISE, "setuid": unix.SYS_SETUID, "capset": unix.SYS_CAPSET,
		} {
			assert.Equal(t, refuse, run(nr), name)
		}
	})

	t.Run("refuses a syscall made through another ABI", func(t *testing.T) {
		other := uint32(unix.AUDIT_ARCH_ARM)
		if runtime.GOARCH == "amd64" {
			other = unix.AUDIT_ARCH_I386
			// The x32 ABI shares the arch and marks its numbers with a high bit
			assert.Equal(t, refuse, run(unix.SYS_READ|x32SyscallBit))
		}
		// The 32-bit ABI numbers syscalls differently, so an allowed number there could be execve
		for _, nr := range allowedSyscalls {
			assert.Equal(t, refuse, runFilter(t, filter, other, uint32(nr)), "syscall %d", nr)
		}
	})

	t.Run("signals only the worker itself", func(t *testing.T) {
		assert.Equal(t, allow, run(unix.SYS_KILL, pid, uint64(unix.SIGURG)))
		assert.Equal(t, allow, run(unix.SYS_TGKILL, pid, 4243, uint64(unix.SIGURG)))
		for _, target := range []uint64{1, pid - 1, 0, uint64(1<<64 - 1)} {
			assert.Equal(t, refuse, run(unix.SYS_KILL, target, uint64(unix.SIGKILL)), "kill %d", target)
			assert.Equal(t, refuse, run(unix.SYS_TGKILL, target, 1, uint64(unix.SIGKILL)), "tgkill %d", target)
		}
	})

	t.Run("starts threads but no processes or namespaces", func(t *testing.T) {
		const goThread = unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SIGHAND | unix.CLONE_SYSVSEM | unix.CLONE_THREAD
		const libcThread = goThread | unix.CLONE_SETTLS | unix.CLONE_PARENT_SETTID | unix.CLONE_CHILD_CLEARTID
		assert.Equal(t, allow, run(unix.SYS_CLONE, goThread))
		assert.Equal(t, allow, run(unix.SYS_CLONE, libcThread))
		assert.Equal(t, allow, run(unix.SYS_CLONE, libcThread|unix.CLONE_DETACHED))
		assert.Equal(t, refuse, run(unix.SYS_CLONE, uint64(unix.SIGCHLD)), "fork")
		assert.Equal(t, refuse, run(unix.SYS_CLONE, unix.CLONE_VM|unix.CLONE_VFORK|uint64(unix.SIGCHLD)), "vfork")
		for _, ns := range []uint64{unix.CLONE_NEWNS, unix.CLONE_NEWCGROUP, unix.CLONE_NEWUTS, unix.CLONE_NEWIPC, unix.CLONE_NEWUSER, unix.CLONE_NEWPID, unix.CLONE_NEWNET} {
			assert.Equal(t, refuse, run(unix.SYS_CLONE, goThread|ns), "namespace %#x", ns)
		}
		// clone3 takes its flags in memory the filter can't read, so a C library has to fall back to clone
		assert.Equal(t, absent, run(unix.SYS_CLONE3))
	})

	t.Run("lets fcntl change only a descriptor's own flags", func(t *testing.T) {
		for _, command := range allowedFcntlCommands {
			assert.Equal(t, allow, run(unix.SYS_FCNTL, 3, uint64(command)), "fcntl %d", command)
		}
		for _, command := range []uint64{unix.F_SETOWN, unix.F_SETOWN_EX, unix.F_SETSIG, unix.F_SETLEASE, unix.F_NOTIFY, unix.F_SETPIPE_SZ, unix.F_SETLK} {
			assert.Equal(t, refuse, run(unix.SYS_FCNTL, 3, command), "fcntl %d", command)
		}
	})

	t.Run("lets prctl only name memory", func(t *testing.T) {
		assert.Equal(t, allow, run(unix.SYS_PRCTL, unix.PR_SET_VMA, unix.PR_SET_VMA_ANON_NAME))
		for _, option := range []uint64{unix.PR_SET_DUMPABLE, unix.PR_SET_PTRACER, unix.PR_SET_SECCOMP, unix.PR_CAP_AMBIENT, unix.PR_SET_MM, unix.PR_SET_NAME} {
			assert.Equal(t, refuse, run(unix.SYS_PRCTL, option), "prctl %d", option)
		}
	})
}
