package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/Infisical/infisical-merge/packages/broker"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/posthog/posthog-go"
	"github.com/spf13/cobra"
)

const (
	errCodeCIBrokerNotSupported = "ci_broker_not_supported"
	errCodeCIBrokerStartFailed  = "ci_broker_start_failed"
)

func errCIBrokerNotSupported(why string) *util.CLIError {
	return &util.CLIError{Code: errCodeCIBrokerNotSupported,
		Message: why + " Run it with sudo -E as the first step of a GitHub Actions job on a Linux runner."}
}

func errCIBrokerConfigInvalid(cause error) *util.CLIError {
	return &util.CLIError{Code: errCodeInvalidFlagValue, Cause: cause,
		Message: fmt.Sprintf("The config from --config can't be used: %s. Fix the config, then start the broker again.", strings.TrimSuffix(cause.Error(), "."))}
}

func errCIBrokerStartFailed(cause error) *util.CLIError {
	return &util.CLIError{Code: errCodeCIBrokerStartFailed, Cause: cause,
		Message: fmt.Sprintf("The CI broker didn't start: %s. The runner's network may be partly closed, so stop the job and read %s.",
			strings.TrimSuffix(cause.Error(), "."), broker.LogPath)}
}

var ciBrokerCmd = &cobra.Command{
	Use:   "ci-broker",
	Short: "Close a CI runner's network and set Infisical secrets on its outbound requests",
	Long: `Close a CI runner's network to every host the config doesn't list, and set secrets from Infisical on the
requests the config names, so the job never holds them.`,
	Example:               `infisical ci-broker start --config ci-broker.yaml`,
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		cmd.Help()
	},
}

var ciBrokerStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start the broker on this runner, then close the runner's network",
	Long: `Start the broker on this runner, then close the runner's network.

Run it as root, as the first step of the job. From then on it rejects every outbound connection except those
the config opens. When the config has a secrets block, it first logs in to Infisical with the job's GitHub OIDC
token and reads the secrets the config names. Without that block it is a firewall only, and the job needs no
id-token permission. By default it also removes sudo and Docker access from the job user, because either one
can undo the rules.

Write the config in the workflow file and pass it on stdin (--config -). A config file is only read on push,
pull_request, workflow_dispatch, schedule, merge_group and release events. On any other event the checked-out
files can come from an untrusted source.

Limits:
  - With a secrets block, the job has the id-token permission, so every step of the job can still ask GitHub
    for an OIDC token of its own. The broker keeps the job away from Infisical, so the step can't use that
    token from the runner. But a step that can send data out, through an
    open host or through the job log of a public repository, lets someone log in to Infisical from another
    machine and read the secrets this identity can read. To prevent that, set the machine identity's trusted IPs
    to the fixed addresses of your runners, and open only hosts you control, by their exact names.
  - With hardening.disableSudo or hardening.disableDocker set to false, the job user can remove the network rules.
  - Steps that run before this command are not restricted.
  - Only ports 80 and 443 can be opened.
  - Removing sudo does not make every runner image safe from a job that wants root. GitHub-hosted images
    leave system directories such as /usr/share writable by every user, and this command does not change
    that. A job that gets root can remove the network rules and read the secrets from the broker's memory.
  - Use a runner that is thrown away after the job. This command removes sudo for good, and the broker and
    the network rules stay until the machine restarts, so a later job on the same machine would use them.
  - A path in a rule is matched as whole segments: /v1/users covers /v1/users and /v1/users/7, and not
    /v1/users-export.
  - A method in a rule is the method on the request line. On a host with a method rule, the broker refuses a
    request that names another method in an override header or in a _method query parameter. It does not
    read request bodies, so it does not see a _method field in a form.`,
	Example: `# From a file in the repository
infisical ci-broker start --config ci-broker.yaml

# From the workflow file, on stdin
infisical ci-broker start --config -`,
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
	Run:                   runCIBrokerStart,
}

// The daemon that `start` launches as its own user. It reads its input on stdin and reports on file descriptor 3.
var ciBrokerServeCmd = &cobra.Command{
	Use:    "serve",
	Short:  "Run the broker daemon",
	Hidden: true,
	Args:   cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		var payload broker.Payload
		if err := json.NewDecoder(io.LimitReader(os.Stdin, 8<<20)).Decode(&payload); err != nil {
			util.HandleError(err, "The broker daemon is started by `infisical ci-broker start`")
		}
		if err := broker.Serve(context.Background(), payload, broker.DefaultPorts, os.NewFile(3, "ready"), os.Stdout); err != nil {
			util.HandleError(err)
		}
	},
}

func runCIBrokerStart(cmd *cobra.Command, args []string) {
	// start removes sudo and rewrites the firewall, so it must never run on a machine that isn't a CI runner.
	switch {
	case runtime.GOOS != "linux":
		exitWithError(cmd, errCIBrokerNotSupported("The CI broker only runs on Linux."))
	case os.Getenv("GITHUB_ACTIONS") != "true":
		exitWithError(cmd, errCIBrokerNotSupported("The CI broker only runs in GitHub Actions, and GITHUB_ACTIONS isn't set."))
	case os.Geteuid() != 0:
		exitWithError(cmd, errCIBrokerNotSupported("The CI broker needs root to close the network."))
	}

	source, _ := cmd.Flags().GetString("config")
	if source == "" {
		exitWithError(cmd, errFlagRequired("config", "a config file, or - to read the config from stdin"))
	}
	fromFile := source != "-"
	if err := broker.CheckSource(fromFile, os.Getenv("GITHUB_EVENT_NAME")); err != nil {
		exitWithError(cmd, errCIBrokerConfigInvalid(err))
	}
	input := io.Reader(os.Stdin)
	if fromFile {
		file, err := os.Open(source)
		if err != nil {
			// Not the path: a config pasted into --config by mistake would be printed with its contents.
			var pathErr *os.PathError
			if errors.As(err, &pathErr) {
				err = pathErr.Err
			}
			exitWithError(cmd, errCIBrokerConfigInvalid(fmt.Errorf("the config file can't be opened (%w)", err)))
		}
		defer file.Close()
		input = file
	}
	raw, err := broker.ReadConfig(input)
	if err != nil {
		exitWithError(cmd, errCIBrokerConfigInvalid(err))
	}
	cfg, err := broker.ParseConfig(raw)
	if err != nil {
		exitWithError(cmd, errCIBrokerConfigInvalid(err))
	}

	openHosts, mappings := len(cfg.AllowedHosts.Domains)+len(cfg.AllowedHosts.Rules), 0
	if cfg.Secrets != nil {
		mappings = len(cfg.Secrets.Mappings)
	}
	// Before the network closes: the event could not be sent afterwards.
	Telemetry.CaptureEvent("cli-command:ci-broker start", posthog.NewProperties().
		Set("openHosts", openHosts).Set("secretRules", mappings).Set("warn", cfg.AllowedHosts.Warn).Set("version", util.CLI_VERSION))

	if err := broker.Start(context.Background(), cfg, raw); err != nil {
		exitWithError(cmd, errCIBrokerStartFailed(err))
	}

	stderr := cmd.ErrOrStderr()
	if silent, _ := cmd.Flags().GetBool("silent"); !silent {
		fmt.Fprintf(stderr, "The CI broker is running: %d open hosts, %d secret mappings. Its decisions are in %s.\n", openHosts, mappings, broker.LogPath)
	}
	// These two are not tips: each says the runner is less closed than the default. Like the domain warning
	// in root.go, they print even under --silent.
	if cfg.AllowedHosts.Warn {
		fmt.Fprintln(stderr, "Warn mode is on: connections to closed hosts on ports 80 and 443 are logged and let through.")
	}
	if !cfg.Hardening.SudoDisabled() || !cfg.Hardening.DockerDisabled() {
		fmt.Fprintln(stderr, "The job user keeps sudo or Docker access, so a step with that access can remove the network rules.")
	}
}

func init() {
	ciBrokerStartCmd.Flags().String("config", "", "Path to the broker config, or - to read it from stdin")
	ciBrokerCmd.AddCommand(ciBrokerStartCmd)
	ciBrokerCmd.AddCommand(ciBrokerServeCmd)
	RootCmd.AddCommand(ciBrokerCmd)
}
