//go:build linux && (amd64 || arm64)

package worker

import (
	"errors"
	"fmt"
	"runtime"

	"golang.org/x/sys/unix"
)

// The syscalls the worker may make once it serves: what the Go runtime, a C library's threads and the drivers use on
// memory, threads, signals, time and the pipes and descriptors the worker already has. Everything else is refused
// with EPERM, so nothing that names a path, a socket or another process gets through, whether or not the kernel has
// Landlock.
var allowedSyscalls = append([]uintptr{
	unix.SYS_READ,
	unix.SYS_WRITE,
	unix.SYS_READV,
	unix.SYS_WRITEV,
	unix.SYS_PREAD64,
	unix.SYS_CLOSE,
	unix.SYS_EPOLL_CREATE1,
	unix.SYS_EPOLL_CTL,
	unix.SYS_EPOLL_PWAIT,
	unix.SYS_EPOLL_PWAIT2,
	unix.SYS_EVENTFD2,
	unix.SYS_PIPE2,
	unix.SYS_MMAP,
	unix.SYS_MUNMAP,
	unix.SYS_MPROTECT,
	unix.SYS_MREMAP,
	unix.SYS_MADVISE,
	unix.SYS_MINCORE,
	unix.SYS_BRK,
	unix.SYS_FUTEX,
	unix.SYS_SCHED_YIELD,
	unix.SYS_SCHED_GETAFFINITY,
	unix.SYS_SET_ROBUST_LIST,
	unix.SYS_RSEQ,
	unix.SYS_SET_TID_ADDRESS,
	unix.SYS_GETPID,
	unix.SYS_GETTID,
	unix.SYS_EXIT,
	unix.SYS_EXIT_GROUP,
	unix.SYS_RT_SIGACTION,
	unix.SYS_RT_SIGPROCMASK,
	unix.SYS_RT_SIGRETURN,
	unix.SYS_SIGALTSTACK,
	unix.SYS_RESTART_SYSCALL,
	unix.SYS_NANOSLEEP,
	unix.SYS_CLOCK_NANOSLEEP,
	unix.SYS_CLOCK_GETTIME,
	unix.SYS_CLOCK_GETRES,
	unix.SYS_GETTIMEOFDAY,
	unix.SYS_GETRANDOM,
}, archAllowedSyscalls...)

// A new process or namespace would leave the worker's sandbox, so clone may only start threads
const cloneNamespaces = unix.CLONE_NEWNS | unix.CLONE_NEWCGROUP | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC |
	unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET

// The fcntl commands that only read or set a descriptor's own flags. F_SETOWN and F_SETSIG are left out, since
// they would have the kernel signal another process.
var allowedFcntlCommands = []uint32{unix.F_GETFD, unix.F_SETFD, unix.F_GETFL, unix.F_SETFL, unix.F_DUPFD_CLOEXEC}

const (
	seccompDataNR   = 0
	seccompDataArch = 4
	// The low 32 bits of an argument, on a little-endian machine
	seccompDataArg0 = 16
	seccompDataArg1 = 24
	x32SyscallBit   = 0x40000000
)

// seccompFilter builds the filter for the worker whose process ID is pid. A signal may only go to the worker itself,
// since the gateway runs as the same user.
func seccompFilter(pid int) ([]unix.SockFilter, error) {
	a := newBPFAssembler()
	a.stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompDataArch)
	// A syscall made through another ABI, such as int 0x80 on amd64, has other numbers
	a.jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, auditArch, "", "deny")
	a.stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompDataNR)
	if runtime.GOARCH == "amd64" {
		a.jump(unix.BPF_JMP|unix.BPF_JGE|unix.BPF_K, x32SyscallBit, "deny", "")
	}
	// A C library that finds no clone3 starts threads with clone, which is checked below
	a.jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, unix.SYS_CLONE3, "enosys", "")
	for _, nr := range allowedSyscalls {
		a.jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, uint32(nr), "allow", "")
	}
	a.jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, unix.SYS_KILL, "own process", "")
	a.jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, unix.SYS_TGKILL, "own process", "")
	a.jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, unix.SYS_CLONE, "clone", "")
	a.jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, unix.SYS_FCNTL, "fcntl", "")
	a.jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, unix.SYS_PRCTL, "prctl", "")
	a.stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM))

	a.label("own process")
	a.stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompDataArg0)
	a.jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, uint32(pid), "allow", "deny")

	a.label("clone")
	a.stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompDataArg0)
	a.jump(unix.BPF_JMP|unix.BPF_JSET|unix.BPF_K, unix.CLONE_THREAD, "", "deny")
	a.jump(unix.BPF_JMP|unix.BPF_JSET|unix.BPF_K, cloneNamespaces, "deny", "allow")

	a.label("fcntl")
	a.stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompDataArg1)
	for _, command := range allowedFcntlCommands {
		a.jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, command, "allow", "")
	}
	a.stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM))

	// The Go runtime names its memory mappings
	a.label("prctl")
	a.stmt(unix.BPF_LD|unix.BPF_W|unix.BPF_ABS, seccompDataArg0)
	a.jump(unix.BPF_JMP|unix.BPF_JEQ|unix.BPF_K, unix.PR_SET_VMA, "allow", "deny")

	a.label("allow")
	a.stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ALLOW)
	a.label("deny")
	a.stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM))
	a.label("enosys")
	a.stmt(unix.BPF_RET|unix.BPF_K, unix.SECCOMP_RET_ERRNO|uint32(unix.ENOSYS))
	return a.assemble()
}

// bpfAssembler writes a classic BPF program whose jumps name labels, resolved once the program is complete.
type bpfAssembler struct {
	prog   []unix.SockFilter
	labels map[string]int
	jumps  []bpfJump
}

type bpfJump struct {
	at              int
	ifTrue, ifFalse string
}

func newBPFAssembler() *bpfAssembler {
	return &bpfAssembler{labels: map[string]int{}}
}

func (a *bpfAssembler) stmt(code uint16, k uint32) {
	a.prog = append(a.prog, unix.SockFilter{Code: code, K: k})
}

// jump continues at ifTrue when the condition holds and at ifFalse when it doesn't; "" is the next instruction.
func (a *bpfAssembler) jump(code uint16, k uint32, ifTrue, ifFalse string) {
	a.jumps = append(a.jumps, bpfJump{at: len(a.prog), ifTrue: ifTrue, ifFalse: ifFalse})
	a.stmt(code, k)
}

func (a *bpfAssembler) label(name string) {
	a.labels[name] = len(a.prog)
}

func (a *bpfAssembler) assemble() ([]unix.SockFilter, error) {
	// The kernel refuses a longer program, and a jump reaches at most 255 instructions ahead
	if len(a.prog) > 255 {
		return nil, errors.New("the seccomp filter is too long")
	}
	offset := func(from int, label string) (uint8, error) {
		if label == "" {
			return 0, nil
		}
		to, ok := a.labels[label]
		if !ok || to <= from {
			return 0, fmt.Errorf("the seccomp filter jumps to an unknown label %q", label)
		}
		return uint8(to - from - 1), nil
	}
	for _, j := range a.jumps {
		var err error
		if a.prog[j.at].Jt, err = offset(j.at, j.ifTrue); err != nil {
			return nil, err
		}
		if a.prog[j.at].Jf, err = offset(j.at, j.ifFalse); err != nil {
			return nil, err
		}
	}
	return a.prog, nil
}
