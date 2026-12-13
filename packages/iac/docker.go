package iac

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
	"time"
)

var imagePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._\-/:@]*$`)

// At the root because docker cp needs the destination's directory to exist, and a custom image guarantees no other.
const containerBinaryPath = "/infisical-iac"

// DockerRuntime drives the local Docker (or Podman) daemon through its CLI, so the gateway needs no daemon client
// library and works with whatever socket the `docker` command is configured for.
type DockerRuntime struct {
	// GatewayName scopes List to this gateway when several share a host.
	GatewayName string
	Network     string
	BinaryPath  string
	command     string
}

// NewDockerRuntime copies binaryPath into every run, or the running binary when it is empty. Runs are Linux
// containers, so a gateway on another operating system has to be given a Linux build.
func NewDockerRuntime(gatewayName, network, binaryPath string) (*DockerRuntime, error) {
	if binaryPath == "" {
		if runtime.GOOS != "linux" {
			return nil, fmt.Errorf("infrastructure runs execute in Linux containers, and this gateway runs on %s. Set --iac-cli-binary to a Linux build of the Infisical CLI that matches the Docker daemon's architecture", runtime.GOOS)
		}
		binary, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("could not locate the infisical binary to copy into runs: %w", err)
		}
		binaryPath = binary
	} else {
		// docker cp copies a symlink as a link, which would dangle inside the container.
		resolved, err := filepath.EvalSymlinks(binaryPath)
		if err != nil {
			return nil, fmt.Errorf("could not read the --iac-cli-binary file: %w", err)
		}
		if err := requireLinuxBinary(resolved); err != nil {
			return nil, err
		}
		binaryPath = resolved
	}
	return &DockerRuntime{GatewayName: gatewayName, Network: network, BinaryPath: binaryPath, command: "docker"}, nil
}

func requireLinuxBinary(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("could not read the --iac-cli-binary file: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("could not read the --iac-cli-binary file: %w", err)
	}
	// Windows reports no execute bits, and docker cp from it marks the file executable.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("the --iac-cli-binary file %s is not executable. Run chmod +x on it", path)
	}
	magic := make([]byte, 4)
	if _, err := io.ReadFull(file, magic); err != nil || !bytes.Equal(magic, []byte("\x7fELF")) {
		return fmt.Errorf("the --iac-cli-binary file %s is not a Linux executable. Build one with GOOS=linux, or download a Linux release of the Infisical CLI", path)
	}
	return nil
}

func (d *DockerRuntime) Name() string { return RuntimeDocker }

func (d *DockerRuntime) run(ctx context.Context, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, d.command, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

func (d *DockerRuntime) Ready(ctx context.Context) error {
	if _, err := exec.LookPath(d.command); err != nil {
		return errors.New("the docker command was not found on this host")
	}
	if _, err := d.run(ctx, "version", "--format", "{{.Server.Version}}"); err != nil {
		return fmt.Errorf("the Docker daemon is not reachable: %w", err)
	}
	return nil
}

func (d *DockerRuntime) Start(ctx context.Context, spec RunSpec) (RunHandle, error) {
	if !jobIDPattern.MatchString(spec.JobID) {
		return RunHandle{}, errors.New("the job's identifier is not a UUID")
	}
	// The image comes from project settings; one starting with a dash would be read as a docker option.
	if !imagePattern.MatchString(spec.Image) {
		return RunHandle{}, errors.New("the image configured for the run is not a container image reference")
	}
	// Values go through a file rather than the command line, where any local user could read them from `ps`.
	envFile, err := os.CreateTemp("", "infisical-iac-env-*")
	if err != nil {
		return RunHandle{}, err
	}
	defer os.Remove(envFile.Name())
	if err := envFile.Chmod(0o600); err != nil {
		return RunHandle{}, err
	}
	for name, value := range spec.Env {
		if strings.ContainsAny(value, "\n\r") {
			return RunHandle{}, fmt.Errorf("environment variable %s contains a line break", name)
		}
		fmt.Fprintf(envFile, "%s=%s\n", name, value)
	}
	if err := envFile.Close(); err != nil {
		return RunHandle{}, err
	}

	args := []string{
		"create",
		"--label", jobLabel + "=" + spec.JobID,
		"--label", gatewayLabel + "=" + d.GatewayName,
		"--env-file", envFile.Name(),
		// The run gets nothing from the host: no Docker socket, no host paths.
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", "4096",
		"--workdir", "/workspace",
		"--entrypoint", containerBinaryPath,
	}
	if d.Network != "" {
		args = append(args, "--network", d.Network)
	}
	args = append(args, spec.Image)
	args = append(args, spec.Args...)

	if _, err := d.run(ctx, "image", "inspect", "--format", "{{.Id}}", spec.Image); err != nil {
		if _, pullErr := d.run(ctx, "pull", "--quiet", spec.Image); pullErr != nil {
			return RunHandle{}, fmt.Errorf("could not pull the run's image: %w", pullErr)
		}
	}
	id, err := d.run(ctx, args...)
	if err != nil {
		return RunHandle{}, err
	}
	handle := RunHandle{ID: id, JobID: spec.JobID}
	// Copied rather than bind-mounted: the daemon resolves a bind source on its own host, which is not where this
	// binary is when the gateway itself runs in a container.
	if _, err := d.run(ctx, "cp", d.BinaryPath, id+":"+containerBinaryPath); err != nil {
		_ = d.Cleanup(context.WithoutCancel(ctx), handle)
		return RunHandle{}, err
	}
	if _, err := d.run(ctx, "start", id); err != nil {
		_ = d.Cleanup(context.WithoutCancel(ctx), handle)
		return RunHandle{}, err
	}
	return handle, nil
}

func (d *DockerRuntime) Logs(ctx context.Context, handle RunHandle, fromStart bool) (io.ReadCloser, error) {
	args := []string{"logs", "--follow"}
	if !fromStart {
		args = append(args, "--tail", "0")
	}
	cmd := exec.CommandContext(ctx, d.command, append(args, handle.ID)...)
	reader, writer := io.Pipe()
	cmd.Stdout = writer
	// A run writes everything to stdout. Docker's own diagnostics arrive on stderr and are not part of the run's
	// output, so counting them would misplace where a reopened stream resumes.
	var diagnostics bytes.Buffer
	cmd.Stderr = &limitedWriter{out: &diagnostics, remaining: 4096}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		err := cmd.Wait()
		if message := strings.TrimSpace(diagnostics.String()); message != "" {
			log.Warn().Str("jobId", handle.JobID).Str("output", message).Msg("IaC: Docker reported a problem reading the run's output")
		}
		writer.CloseWithError(err)
	}()
	return reader, nil
}

func (d *DockerRuntime) Wait(ctx context.Context, handle RunHandle) (int, error) {
	out, err := d.run(ctx, "wait", handle.ID)
	if err != nil {
		return -1, err
	}
	code, err := strconv.Atoi(out)
	if err != nil {
		return -1, fmt.Errorf("unexpected exit status %q", out)
	}
	return code, nil
}

func (d *DockerRuntime) Stop(ctx context.Context, handle RunHandle, grace time.Duration) error {
	_, err := d.run(ctx, "stop", "--time", strconv.Itoa(int(grace.Seconds())), handle.ID)
	return err
}

func (d *DockerRuntime) List(ctx context.Context) ([]RunHandle, error) {
	out, err := d.run(ctx, "ps", "--all", "--no-trunc",
		"--filter", "label="+gatewayLabel+"="+d.GatewayName,
		"--format", `{{json .ID}} {{json (.Label "`+jobLabel+`")}} {{json .State}}`)
	if err != nil {
		return nil, err
	}
	// Each field is JSON-encoded so a label holding spaces or line breaks cannot pass for another container's row.
	var handles []RunHandle
	for _, line := range strings.Split(out, "\n") {
		var fields [3]string
		decoder := json.NewDecoder(strings.NewReader(line))
		complete := true
		for i := range fields {
			if decoder.Decode(&fields[i]) != nil {
				complete = false
				break
			}
		}
		if complete && !decoder.More() {
			handles = append(handles, RunHandle{ID: fields[0], JobID: fields[1], NeverStarted: fields[2] == "created"})
		}
	}
	return handles, nil
}

func (d *DockerRuntime) Env(ctx context.Context, handle RunHandle, name string) (string, error) {
	out, err := d.run(ctx, "inspect", "--format", "{{json .Config.Env}}", handle.ID)
	if err != nil {
		return "", err
	}
	var env []string
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		return "", err
	}
	for _, entry := range env {
		if value, ok := strings.CutPrefix(entry, name+"="); ok {
			return value, nil
		}
	}
	return "", ErrEnvNotSet
}

func (d *DockerRuntime) Cleanup(ctx context.Context, handle RunHandle) error {
	_, err := d.run(ctx, "rm", "--force", "--volumes", handle.ID)
	return err
}

type limitedWriter struct {
	out       io.Writer
	remaining int
}

func (l *limitedWriter) Write(data []byte) (int, error) {
	if keep := min(len(data), l.remaining); keep > 0 {
		l.remaining -= keep
		_, _ = l.out.Write(data[:keep])
	}
	return len(data), nil
}
