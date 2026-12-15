package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Infisical/infisical-merge/packages/broker"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/posthog/posthog-go"
	"github.com/spf13/cobra"
)

const errCodeBrokerStartFailed = "broker_start_failed"

func errBrokerConfigInvalid(cause error) *util.CLIError {
	return &util.CLIError{Code: errCodeInvalidFlagValue, Cause: cause,
		Message: fmt.Sprintf("The config from --config can't be used: %s. Fix the config, then start the broker again.", strings.TrimSuffix(cause.Error(), "."))}
}

func errBrokerStartFailed(cause error) *util.CLIError {
	message := fmt.Sprintf("The broker didn't start: %s.", strings.TrimSuffix(cause.Error(), "."))
	if errors.Is(cause, os.ErrPermission) {
		message += " Ports 53, 80 and 443 need root, or the CAP_NET_BIND_SERVICE capability on Linux."
	}
	return &util.CLIError{Code: errCodeBrokerStartFailed, Cause: cause, Message: message}
}

var brokerCmd = &cobra.Command{
	Use:   "broker",
	Short: "Run a DNS server and a proxy that set Infisical secrets on outbound requests",
	Long: `Run a DNS server and a proxy that check outbound requests against an allowlist and set secrets from
Infisical on them, so the workload that sends the requests never holds the secrets.`,
	Example:               `infisical broker start --config broker.yaml`,
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		cmd.Help()
	},
}

var brokerStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start the broker and run it until it is stopped",
	Long: `Start the broker and run it until it is stopped.

The broker is one process with two parts. Its DNS server answers every name with the broker's own address
(dns.proxyIp). Its proxy listens on ports 80 and 443 of that address, checks each request against the
allowlist, and sets the secrets that the config maps to that request. When the config has a secrets block, the
broker first logs in to Infisical with the OIDC token in the environment variable that
secrets.infisical.auth.oidc.jwt.env names, and reads the mapped secrets. When INFISICAL_TOKEN holds an access
token, the broker uses that token and does not log in, and the config needs no auth block. Its ports open
after that, so an open port means the broker is ready. It writes one JSON line for each decision to stdout.

The broker changes nothing on the machine. For a workload to use it:
  - Point the workload's DNS resolver at the broker. When the workload is on the broker's own machine, do
    that after the start, or set dns.upstream.
  - Make the workload trust the certificate in tls.caCert. The broker decrypts the hosts that a mapping or
    an allowedHosts rule names, and it creates the two tls files when neither exists.

Limits:
  - The broker does not stop traffic that goes around it. A workload that connects to an IP address, or that
    uses another resolver, is not checked. A firewall or the network layout must close that traffic.
  - Every request that reaches the proxy gets the secrets that the config maps to it. Keep dns.proxyIp out of
    reach of every machine that must not use them.
  - Run the broker as another user than the workload, or on another machine. The config, the CA key and the
    broker's memory hold what the workload must not read.
  - A workload that can get an OIDC token for the same machine identity can log in to Infisical where the
    broker does not see it. Bind the identity to claims that only the broker's token has, or set its trusted
    IPs.
  - Every name gets the broker's address, so a workload that uses the broker as its resolver only reaches
    hosts on ports 80 and 443.
  - For its own lookups the broker uses the DNS server in dns.upstream. Without that key it reads this
    machine's DNS servers one time, at start, and it does not start when the machine's resolver already
    points at the broker.
  - The broker does not connect to private, loopback or cloud metadata addresses.
  - Secrets are read one time. Restart the broker to read them again.
  - A path in a rule is matched as whole segments: /v1/users covers /v1/users and /v1/users/7, and not
    /v1/users-export.
  - A method in a rule is the method on the request line. On a host with a method rule, the broker refuses a
    request that names another method in an override header or in a _method query parameter. It does not
    read request bodies, so it does not see a _method field in a form.`,
	Example: `# From a file
infisical broker start --config broker.yaml

# From stdin
infisical broker start --config -`,
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
	Run:                   runBrokerStart,
}

func runBrokerStart(cmd *cobra.Command, args []string) {
	source, _ := cmd.Flags().GetString("config")
	if source == "" {
		exitWithError(cmd, errFlagRequired("config", "a config file, or - to read the config from stdin"))
	}
	input := io.Reader(os.Stdin)
	if source != "-" {
		file, err := os.Open(source)
		if err != nil {
			// Not the path: a config pasted into --config by mistake would be printed with its contents.
			var pathErr *os.PathError
			if errors.As(err, &pathErr) {
				err = pathErr.Err
			}
			exitWithError(cmd, errBrokerConfigInvalid(fmt.Errorf("the config file can't be opened (%w)", err)))
		}
		defer file.Close()
		input = file
	}
	raw, err := broker.ReadConfig(input)
	if err != nil {
		exitWithError(cmd, errBrokerConfigInvalid(err))
	}
	cfg, err := broker.ParseConfig(raw)
	if err != nil {
		exitWithError(cmd, errBrokerConfigInvalid(err))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	addrs := cfg.Addresses()
	wait, err := broker.Start(ctx, cfg, addrs, os.Stdout)
	if err != nil {
		exitWithError(cmd, errBrokerStartFailed(err))
	}

	openHosts, mappings := len(cfg.AllowedHosts.Domains)+len(cfg.AllowedHosts.Rules), 0
	if cfg.Secrets != nil {
		mappings = len(cfg.Secrets.Mappings)
	}
	Telemetry.CaptureEventAsync("cli-command:broker start", posthog.NewProperties().
		Set("openHosts", openHosts).Set("secretRules", mappings).Set("warn", cfg.AllowedHosts.Warn).Set("version", util.CLI_VERSION))

	stderr := cmd.ErrOrStderr()
	if silent, _ := cmd.Flags().GetBool("silent"); !silent {
		fmt.Fprintf(stderr, "The broker is ready: DNS on %s, proxy on %s and %s, %d open hosts, %d secret mappings.\n", addrs.DNS, addrs.HTTP, addrs.HTTPS, openHosts, mappings)
	}
	// Not a tip: it says the allowlist is not applied. Like the domain warning in root.go, it prints even
	// under --silent.
	if cfg.AllowedHosts.Warn {
		fmt.Fprintln(stderr, "Warn mode is on: requests to hosts that the allowlist does not name are logged and let through.")
	}
	if err := wait(); err != nil {
		exitWithError(cmd, &util.CLIError{Code: errCodeBrokerStartFailed, Cause: err,
			Message: fmt.Sprintf("The broker stopped: %s.", strings.TrimSuffix(err.Error(), "."))})
	}
}

func init() {
	brokerStartCmd.Flags().String("config", "", "Path to the broker config, or - to read it from stdin")
	brokerCmd.AddCommand(brokerStartCmd)
	RootCmd.AddCommand(brokerCmd)
}
