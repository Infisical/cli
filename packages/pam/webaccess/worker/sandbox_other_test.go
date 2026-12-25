//go:build !linux && !darwin && !windows

package worker

func runSandboxChild() int {
	return 0
}
