//go:build linux || darwin

package worker

import "golang.org/x/sys/unix"

// closeIfInherited closes fd when it came through the exec that started the worker. The gateway opens its own files
// close-on-exec, but one it inherited, or a library opened, without that flag would reach the worker, which can still
// read and write a descriptor it holds. Every descriptor the worker opens itself, the runtime's included, is
// close-on-exec, so the flag tells the two apart.
func closeIfInherited(fd int) {
	if fd <= 2 {
		return
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err == nil && flags&unix.FD_CLOEXEC == 0 {
		_ = unix.Close(fd)
	}
}
