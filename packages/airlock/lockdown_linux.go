package airlock

import "syscall"

// No core dump of a process that holds the secrets, and no debugger from another process of the same user.
func lockDown() {
	_, _, _ = syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0)
}
