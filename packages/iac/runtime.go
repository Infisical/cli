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
	MemoryEnvName        = "INFISICAL_IAC_MEMORY"
	CPUsEnvName          = "INFISICAL_IAC_CPUS"
	AllowMetadataEnvName = "INFISICAL_IAC_ALLOW_METADATA_ACCESS"

	// Read by `infisical iac exec` inside the run container.
	JobSpecEnvName = "INFISICAL_IAC_JOB_SPEC"
	APIURLEnvName  = "INFISICAL_IAC_API_URL"
	// The run's time limit as a Unix time, read back by the gateway after a restart. The run cannot change it.
	DeadlineEnvName = "INFISICAL_IAC_DEADLINE"

	// The job token is the only credential a run gets. It is handed over as a file `infisical iac exec` deletes before
	// anything else starts: an environment variable would stay readable at /proc/1/environ for the whole run.
	JobTokenDir  = "/infisical-iac-job"
	JobTokenPath = JobTokenDir + "/token"

	// Needs a C library the CLI binary can run on, CA certificates and git (for modules). Pinned by digest because the
	// run receives the job token and the project's variables, so a changed upstream tag must not change what runs. To
	// update it, take the image index digest of the tag (docker buildx imagetools inspect buildpack-deps:bookworm-scm).
	DefaultImage = "buildpack-deps:bookworm-scm@sha256:c1074fbc2283024832adb97a9dab3f7717bbbb49e606cd00ccbfcdcb4ca92c8d"

	// What one run may use of the host unless the gateway sets otherwise.
	DefaultMemory = "4g"
	DefaultCPUs   = "2"

	CapabilityIacRuns = "iacRuns"

	jobLabel      = "com.infisical.iac.job-id"
	gatewayLabel  = "com.infisical.iac.gateway"
	jobTokenLabel = "com.infisical.iac.job-token"
)

var ErrNotRecorded = errors.New("the run was started without that value")

// RunSpec is everything a runtime needs to start one job. It carries no gateway credential.
type RunSpec struct {
	JobID string
	Image string
	// Appended to the CLI binary's path inside the container.
	Args []string
	Env  map[string]string
	// Delivered at JobTokenPath, never in Env, and kept where the gateway can read it back after a restart.
	Token string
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
	// Logs follows the run's output until it exits. With fromStart false it skips what was already written. Each
	// message starts with the time it was written and a space, as docker logs --timestamps writes it, which is where
	// a restarted gateway resumes; output without one is relayed but cannot be resumed from.
	Logs(ctx context.Context, handle RunHandle, fromStart bool) (io.ReadCloser, error)
	// RetainedLogs is the output the runtime still keeps, in the form Logs gives it, ending there instead of
	// following the run.
	RetainedLogs(ctx context.Context, handle RunHandle) (io.ReadCloser, error)
	Wait(ctx context.Context, handle RunHandle) (exitCode int, err error)
	Stop(ctx context.Context, handle RunHandle, grace time.Duration) error
	// List returns this gateway's runs that are still present, for recovery after a restart.
	List(ctx context.Context) ([]RunHandle, error)
	Env(ctx context.Context, handle RunHandle, name string) (string, error)
	// Token reads back the job token the run was started with, from somewhere processes inside the run cannot see.
	Token(ctx context.Context, handle RunHandle) (string, error)
	Cleanup(ctx context.Context, handle RunHandle) error
}
