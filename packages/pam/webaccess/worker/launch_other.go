//go:build !linux && !darwin && !windows

package worker

import (
	"fmt"
	"os"
	"runtime"
)

const fallbackProbeFile = "/etc/passwd"

func defaultExecutable() (string, error) {
	return os.Executable()
}

func launch(string, []string, uint64) (*child, error) {
	return nil, fmt.Errorf("the gateway has no sandbox for browser sessions on %s", runtime.GOOS)
}

func machineMemoryLimit() uint64 {
	return 0
}
