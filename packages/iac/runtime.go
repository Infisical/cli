// Package iac runs infrastructure-as-code jobs for a gateway: it claims jobs from Infisical over outbound HTTP,
// starts one isolated container per job, and relays its output.
package iac

import (
	"context"
	"errors"
	"io"
	"time"
)

const (
	RuntimeDocker = "docker"

	RuntimeEnvName       = "INFISICAL_IAC_RUNTIME"
	ImageEnvName         = "INFISICAL_IAC_IMAGE"
	ConcurrencyEnvName   = "INFISICAL_IAC_CONCURRENCY"
	DockerNetworkEnvName = "INFISICAL_IAC_DOCKER_NETWORK"
	CLIBinaryEnvName     = "INFISICAL_IAC_CLI_BINARY"

	// Read by `infisical iac exec` inside the run container. The job token is the only credential a run gets.
	JobTokenEnvName = "INFISICAL_IAC_JOB_TOKEN"
	JobSpecEnvName  = "INFISICAL_IAC_JOB_SPEC"
	APIURLEnvName   = "INFISICAL_IAC_API_URL"

	// Needs a C library the CLI binary can run on, CA certificates and git (for modules).
	DefaultImage = "buildpack-deps:bookworm-scm"

	// Reported in the gateway heartbeat when a runtime is configured and reachable.
	CapabilityIacRuns = "iacRuns"

	jobLabel     = "com.infisical.iac.job-id"
	gatewayLabel = "com.infisical.iac.gateway"
)

// ErrEnvNotSet is returned by Runtime.Env for a run that was started without the variable.
var ErrEnvNotSet = errors.New("the run was started without that variable")

// RunSpec is everything a runtime needs to start one job. It carries no gateway credential.
type RunSpec struct {
	JobID string
	Image string
	// Appended to the CLI binary's path inside the container.
	Args []string
	Env  map[string]string
}

type RunHandle struct {
	ID    string
	JobID string
	// NeverStarted is set by List for a run that was created but not started: it has no exit status to report.
	NeverStarted bool
}

// Runtime starts and watches one container per job. Docker is the first; a Kubernetes one creates a Job instead.
type Runtime interface {
	Name() string
	// Ready reports why the runtime cannot take jobs, or nil.
	Ready(ctx context.Context) error
	Start(ctx context.Context, spec RunSpec) (RunHandle, error)
	// Logs follows the run's output until it exits. With fromStart false it skips what was already written.
	Logs(ctx context.Context, handle RunHandle, fromStart bool) (io.ReadCloser, error)
	Wait(ctx context.Context, handle RunHandle) (exitCode int, err error)
	// Stop signals the run and kills it once the grace period ends.
	Stop(ctx context.Context, handle RunHandle, grace time.Duration) error
	// List returns this gateway's runs that are still present, for recovery after a restart.
	List(ctx context.Context) ([]RunHandle, error)
	// Env reads back one variable the run was started with, or ErrEnvNotSet.
	Env(ctx context.Context, handle RunHandle, name string) (string, error)
	Cleanup(ctx context.Context, handle RunHandle) error
}
