package worker

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// sandbox-exec applied the worker's profile before this binary started, which leaves the files it inherited. The
// profile hides /dev/fd, so this tries every descriptor the kernel could have handed out.
func enterSandbox() error {
	limit, err := unix.SysctlUint32("kern.maxfilesperproc")
	if err != nil {
		return fmt.Errorf("failed to read the worker's file limit: %w", err)
	}
	for fd := 3; fd < int(limit); fd++ {
		closeIfInherited(fd)
	}
	return nil
}
