//go:build !linux && !darwin

package worker

// The gateway starts the worker inside the operating system's sandbox, so there is nothing left to do here.
func enterSandbox() error {
	return nil
}
