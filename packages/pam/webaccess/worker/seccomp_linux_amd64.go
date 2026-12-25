package worker

import "golang.org/x/sys/unix"

const auditArch uint32 = unix.AUDIT_ARCH_X86_64

// The Go runtime sets each new thread's TLS with arch_prctl, and older runtimes poll with epoll_wait
var archAllowedSyscalls = []uintptr{unix.SYS_ARCH_PRCTL, unix.SYS_EPOLL_WAIT}
