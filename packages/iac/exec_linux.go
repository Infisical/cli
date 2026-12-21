package iac

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

const prSetDumpable = 4

// isolateFromChildren makes this process undumpable. The kernel then refuses its memory and /proc/1/environ to any
// process without CAP_SYS_PTRACE, which a run never has, even one running as the same user. It also requires this
// process to be the container's first, which endStrays depends on.
func isolateFromChildren() error {
	if os.Getpid() != 1 {
		return errors.New("infisical iac exec must be the first process of its run container")
	}
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return fmt.Errorf("could not protect the job token from the run's code: %w", errno)
	}
	return nil
}

// endStrays kills every other process in the container and waits until all are gone. As the container's first
// process, kill(-1) reaches every other process in its PID namespace and nothing outside it, and orphans are
// reparented here, so waiting until no child is left means none remains.
func endStrays() {
	for {
		_ = syscall.Kill(-1, syscall.SIGKILL)
		var status syscall.WaitStatus
		_, err := syscall.Wait4(-1, &status, 0, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return
		}
	}
}
