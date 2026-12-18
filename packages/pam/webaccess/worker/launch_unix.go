//go:build linux || darwin

package worker

import (
	"os"
	"os/exec"
)

// Every Unix system has it, for when the gateway can't write a temporary file to probe with
const fallbackProbeFile = "/etc/passwd"

// startCommand starts the worker with fresh pipes for its standard streams. The gateway owns its ends, so they
// stay readable after the worker exits, and the worker inherits nothing else.
func startCommand(cmd *exec.Cmd) (*child, error) {
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		closeAll(stdinR, stdinW)
		return nil, err
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		closeAll(stdinR, stdinW, stdoutR, stdoutW)
		return nil, err
	}

	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdinR, stdoutW, stderrW
	err = cmd.Start()
	closeAll(stdinR, stdoutW, stderrW)
	if err != nil {
		closeAll(stdinW, stdoutR, stderrR)
		return nil, err
	}

	return &child{
		pid:    cmd.Process.Pid,
		stdin:  stdinW,
		stdout: stdoutR,
		stderr: stderrR,
		kill:   cmd.Process.Kill,
		wait:   cmd.Wait,
	}, nil
}

func closeAll(files ...*os.File) {
	for _, f := range files {
		_ = f.Close()
	}
}
