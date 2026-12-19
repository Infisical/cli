package iac

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"time"
)

var imagePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._\-/:@]*$`)

var (
	memoryPattern = regexp.MustCompile(`^([0-9]+)([bkmgBKMG]?)$`)
	cpusPattern   = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)
)

// Below this a plan of any size fails for lack of memory, which would look like a broken run rather than a setting.
const minRunMemoryBytes = 512 * 1024 * 1024

// At the root because docker cp needs the destination's directory to exist, and a custom image guarantees no other.
const containerBinaryPath = "/infisical-iac"

// The networks the gateway creates for runs when none is named, with fixed bridge names so the firewall rules that keep
// runs from the cloud metadata address can name them. Those rules hold for every run on a network, whichever gateway
// started it, so gateways that let runs reach the address get a network of their own instead of removing them.
//
// Earlier gateways created infisical-iac and infisical-iac-metadata, which let runs reach each other. A network's
// options cannot be changed once it exists, so these are new names rather than the old networks recreated under
// runs that may still be on them.
const (
	DefaultRunNetwork  = "infisical-iac-isolated"
	runBridgeName      = "infisical-iac2"
	MetadataRunNetwork = "infisical-iac-metadata-isolated"
	metadataBridgeName = "infisical-iac3"
)

// DockerRuntime drives the local Docker (or Podman) daemon through its CLI, so the gateway needs no daemon client
// library and works with whatever socket the `docker` command is configured for.
type DockerRuntime struct {
	// GatewayName scopes List to this gateway when several share a host.
	GatewayName string
	Network     string
	BinaryPath  string
	Limits      ResourceLimits
	// Lets runs reach the cloud metadata address, and with it the host's cloud credentials. Off unless the operator
	// sets --iac-allow-metadata-access, for runs meant to use the host's role.
	AllowMetadataAccess bool
	ownsNetwork         bool
	bridgeName          string
	networkOnce         sync.Once
	networkLock         chan struct{}
	command             string
}

// ResourceLimits caps what one run can take from the host. A run executes code from a repository, so without them it
// could exhaust the memory, CPU or disk the gateway, the daemon and every other run on the host depend on.
type ResourceLimits struct {
	// A Docker memory size, such as 4g. Swap is not added on top.
	Memory string
	// A number of CPUs, such as 2 or 1.5.
	CPUs string
}

// Docker's CFS period. A quota rather than --cpus, because --cpus is refused above the daemon's CPU count, which
// would fail every run of a default gateway on a one-CPU host, and for values it cannot express in whole nanocpus.
const cpuPeriodMicros = 100000

func cpuQuota(cpus string) (int64, error) {
	parsed, err := strconv.ParseFloat(cpus, 64)
	if !cpusPattern.MatchString(cpus) || err != nil || parsed < 0.1 || parsed > 4096 {
		return 0, errors.New("--iac-cpus must be a number of CPUs from 0.1 to 4096, such as 2 or 1.5")
	}
	return int64(math.Round(parsed * cpuPeriodMicros)), nil
}

// ParseResourceLimits checks the values of --iac-memory and --iac-cpus before any run starts, so a typo fails the
// gateway's start instead of every run.
func ParseResourceLimits(memory, cpus string) (ResourceLimits, error) {
	// The rejected value is never echoed: a credential pasted into the wrong flag would end up in the gateway's logs.
	match := memoryPattern.FindStringSubmatch(memory)
	if match == nil {
		return ResourceLimits{}, errors.New("--iac-memory must be a size such as 4g or 2048m")
	}
	amount, err := strconv.ParseInt(match[1], 10, 64)
	if err != nil {
		return ResourceLimits{}, errors.New("--iac-memory must be a size such as 4g or 2048m")
	}
	multiplier := map[string]int64{"": 1, "b": 1, "k": 1 << 10, "m": 1 << 20, "g": 1 << 30}[strings.ToLower(match[2])]
	if amount > (1<<62)/multiplier || amount*multiplier < minRunMemoryBytes {
		return ResourceLimits{}, errors.New("--iac-memory must be at least 512m")
	}
	if _, err := cpuQuota(cpus); err != nil {
		return ResourceLimits{}, err
	}
	return ResourceLimits{Memory: strings.ToLower(memory), CPUs: cpus}, nil
}

// NewDockerRuntime copies binaryPath into every run, or the running binary when it is empty. Runs are Linux
// containers, so a gateway on another operating system has to be given a Linux build. With no network named, runs join
// one the gateway creates.
func NewDockerRuntime(gatewayName, network, binaryPath string, limits ResourceLimits, allowMetadataAccess bool) (*DockerRuntime, error) {
	// Either would put repository code in a network namespace no rule of the gateway's can separate from the host's
	// cloud credentials and local services.
	if network == "host" || strings.HasPrefix(network, "container:") {
		return nil, errors.New("--iac-docker-network cannot be host or container:<name>: runs would share the network of the host or of another container. Name a bridge network, or leave it unset for the gateway to create one")
	}
	ownsNetwork := network == ""
	var bridgeName string
	if ownsNetwork {
		network, bridgeName = DefaultRunNetwork, runBridgeName
		if allowMetadataAccess {
			network, bridgeName = MetadataRunNetwork, metadataBridgeName
		}
	}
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
			return nil, binaryFileError(err)
		}
		if err := requireLinuxBinary(resolved); err != nil {
			return nil, err
		}
		binaryPath = resolved
	}
	return &DockerRuntime{
		GatewayName:         gatewayName,
		Network:             network,
		BinaryPath:          binaryPath,
		Limits:              limits,
		AllowMetadataAccess: allowMetadataAccess,
		ownsNetwork:         ownsNetwork,
		bridgeName:          bridgeName,
		command:             "docker",
	}, nil
}

// The flag's value is never repeated in these errors: it is unvalidated input, and the operator knows which file
// they named.
func binaryFileError(err error) error {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return fmt.Errorf("could not read the --iac-cli-binary file: %w", err)
}

func requireLinuxBinary(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return binaryFileError(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return binaryFileError(err)
	}
	// Windows reports no execute bits, and docker cp from it marks the file executable.
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
		return errors.New("the --iac-cli-binary file is not executable. Run chmod +x on it")
	}
	magic := make([]byte, 4)
	if _, err := io.ReadFull(file, magic); err != nil || !bytes.Equal(magic, []byte("\x7fELF")) {
		return errors.New("the --iac-cli-binary file is not a Linux executable. Build one with GOOS=linux, or download a Linux release of the Infisical CLI")
	}
	return nil
}

func (d *DockerRuntime) Name() string { return RuntimeDocker }

func (d *DockerRuntime) run(ctx context.Context, args ...string) (string, error) {
	return d.runWithInput(ctx, nil, args...)
}

func (d *DockerRuntime) runWithInput(ctx context.Context, stdin io.Reader, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, d.command, args...)
	cmd.Stdin = stdin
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
	return d.prepareNetwork(ctx)
}

func (d *DockerRuntime) Start(ctx context.Context, spec RunSpec) (RunHandle, error) {
	if !jobIDPattern.MatchString(spec.JobID) {
		return RunHandle{}, errors.New("the job's identifier is not a UUID")
	}
	// The image comes from project settings; one starting with a dash would be read as a docker option.
	if !imagePattern.MatchString(spec.Image) {
		return RunHandle{}, errors.New("the image configured for the run is not a container image reference")
	}
	if spec.Token == "" {
		return RunHandle{}, errors.New("the run has no job token")
	}
	if strings.ContainsAny(spec.Token, "\n\r") {
		return RunHandle{}, errors.New("the job token contains a line break")
	}
	cpus := d.Limits.CPUs
	if cpus == "" {
		cpus = DefaultCPUs
	}
	quota, err := cpuQuota(cpus)
	if err != nil {
		return RunHandle{}, err
	}
	// Checked before every run, not only at start: a reboot or a firewall reload drops the rules.
	if err := d.prepareNetwork(ctx); err != nil {
		return RunHandle{}, err
	}
	tokenFile, err := jobTokenArchive(spec.Token)
	if err != nil {
		return RunHandle{}, err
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
	// Where the gateway reads the token back after a restart. Labels are not visible from inside the container, and a
	// file keeps the token off the command line.
	labelFile, err := os.CreateTemp("", "infisical-iac-labels-*")
	if err != nil {
		return RunHandle{}, err
	}
	defer os.Remove(labelFile.Name())
	if err := labelFile.Chmod(0o600); err != nil {
		return RunHandle{}, err
	}
	fmt.Fprintf(labelFile, "%s=%s\n", jobTokenLabel, spec.Token)
	if err := labelFile.Close(); err != nil {
		return RunHandle{}, err
	}

	args := []string{
		"create",
		"--label", jobLabel + "=" + spec.JobID,
		"--label", gatewayLabel + "=" + d.GatewayName,
		"--label-file", labelFile.Name(),
		"--env-file", envFile.Name(),
		// The run gets nothing from the host: no Docker socket, no host paths.
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", "4096",
		// What the run may take from the host: memory with no swap on top, CPU and open files.
		"--memory", d.Limits.Memory,
		"--memory-swap", d.Limits.Memory,
		"--cpu-period", strconv.Itoa(cpuPeriodMicros),
		"--cpu-quota", strconv.FormatInt(quota, 10),
		"--ulimit", "nofile=8192:8192",
		// If the host runs out of memory anyway, the kernel ends a run before the gateway or the daemon.
		"--oom-score-adj", "1000",
		// Docker otherwise keeps everything a run prints, on the host's disk, until the container is removed. Infisical
		// keeps at most 64 MiB of a job's log, and this retains more than that, so an honest run loses nothing.
		"--log-driver", "json-file",
		"--log-opt", "max-size=32m",
		"--log-opt", "max-file=3",
		"--workdir", "/workspace",
		// iac exec must be the container's first process, and an image's health check would run beside it while the
		// job token is still on disk.
		"--init=false",
		"--no-healthcheck",
		"--entrypoint", containerBinaryPath,
		"--network", d.Network,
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
	// Streamed from memory, so the token is never written to the gateway's disk.
	if _, err := d.runWithInput(ctx, bytes.NewReader(tokenFile), "cp", "-", id+":/"); err != nil {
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
	args := []string{"logs", "--follow", "--timestamps"}
	if !fromStart {
		args = append(args, "--tail", "0")
	}
	return d.streamLogs(ctx, handle, args)
}

func (d *DockerRuntime) RetainedLogs(ctx context.Context, handle RunHandle) (io.ReadCloser, error) {
	return d.streamLogs(ctx, handle, []string{"logs", "--timestamps"})
}

func (d *DockerRuntime) streamLogs(ctx context.Context, handle RunHandle, args []string) (io.ReadCloser, error) {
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
	return "", ErrNotRecorded
}

func (d *DockerRuntime) Token(ctx context.Context, handle RunHandle) (string, error) {
	out, err := d.run(ctx, "inspect", "--format", "{{json .Config.Labels}}", handle.ID)
	if err != nil {
		return "", err
	}
	var labels map[string]string
	if err := json.Unmarshal([]byte(out), &labels); err != nil {
		return "", err
	}
	if token := labels[jobTokenLabel]; token != "" {
		return token, nil
	}
	return "", ErrNotRecorded
}

// jobTokenArchive is the token file as `docker cp -` takes it. The image decides the run's user, so the directory
// lets any user delete the file; `infisical iac exec` does so before it starts anything else.
func jobTokenArchive(token string) ([]byte, error) {
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	directory := &tar.Header{Typeflag: tar.TypeDir, Name: strings.TrimPrefix(JobTokenDir, "/") + "/", Mode: 0o777}
	if err := writer.WriteHeader(directory); err != nil {
		return nil, err
	}
	file := &tar.Header{Typeflag: tar.TypeReg, Name: strings.TrimPrefix(JobTokenPath, "/"), Mode: 0o444, Size: int64(len(token))}
	if err := writer.WriteHeader(file); err != nil {
		return nil, err
	}
	if _, err := writer.Write([]byte(token)); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return archive.Bytes(), nil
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
