//go:build linux && !amd64 && !arm64

package worker

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/unix"
)

// The syscall allowlist is only checked against the runtime on amd64 and arm64, so elsewhere the worker refuses to
// start and the platform keeps running browser sessions itself.
func seccompFilter(int) ([]unix.SockFilter, error) {
	return nil, fmt.Errorf("the sandbox isn't available on linux/%s", runtime.GOARCH)
}
