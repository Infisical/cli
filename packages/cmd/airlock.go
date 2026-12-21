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

	"github.com/Infisical/infisical-merge/packages/airlock"
	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/posthog/posthog-go"
	"github.com/spf13/cobra"
)

const errCodeAirlockStartFailed = "airlock_start_failed"

func errAirlockConfigInvalid(cause error) *util.CLIError {
	return &util.CLIError{Code: errCodeInvalidFlagValue, Cause: cause,
		Message: fmt.Sprintf("The config from --config can't be used: %s. Fix the config, then start Airlock again.", strings.TrimSuffix(cause.Error(), "."))}
}

// No command repairs a failed start, so the message says what does. Each step of the start has its own repair.
func errAirlockStartFailed(cause error) *util.CLIError {
	repair := "Fix what the message names, then start Airlock again."
	var failed *airlock.StartError
	if errors.As(cause, &failed) {
		switch failed.Step {
		case airlock.StepCA:
			repair = "Point tls.caCert and tls.caKey at a valid CA that Airlock can read, or at two paths with no files, where Airlock creates a new CA. Then start Airlock again."
		case airlock.StepToken:
			repair = "Set INFISICAL_TOKEN to an access token, or set the variable that secrets.infisical.auth.oidc.jwt.env names to an OIDC token (sudo drops a variable unless --preserve-env names it). Then start Airlock again."
		case airlock.StepLogin:
			repair = "Check secrets.infisical.domain and secrets.infisical.auth.oidc.identityId, and that the identity accepts the token. If this machine uses Airlock as its resolver, also set dns.upstream. Then start Airlock again."
		case airlock.StepSecrets:
			repair = "Check that the secret exists at that path in secrets.infisical.projectId and secrets.infisical.environment, that it has a value, and that the identity can read it. Then start Airlock again."
		case airlock.StepListen:
			repair = "Check that the address is on this machine and that no other program holds it, or change dns.proxyIp or dns.listen. Then start Airlock again."
			// Only for a port: a CA file that can't be read is a permission error too.
			if errors.Is(cause, os.ErrPermission) {
				repair = "Ports 53, 80 and 443 need root, or the CAP_NET_BIND_SERVICE capability on Linux. Start Airlock again with one of them."
			}
		}
	}
	return &util.CLIError{Code: errCodeAirlockStartFailed, Cause: cause,
		Message: fmt.Sprintf("Airlock didn't start: %s. %s", strings.TrimSuffix(cause.Error(), "."), repair)}
}

func errAirlockStopped(cause error) *util.CLIError {
	return &util.CLIError{Code: errCodeAirlockStartFailed, Cause: cause,
		Message: fmt.Sprintf("Airlock stopped: %s. Start Airlock again.", strings.TrimSuffix(cause.Error(), "."))}
}

func errAirlockAnotherServer() *util.CLIError {
	return &util.CLIError{Code: errCodeInvalidFlagValue,
		Message: "--domain, INFISICAL_DOMAIN or INFISICAL_API_URL names another Infisical server than secrets.infisical.domain in the config. Airlock takes the server from the config only. Set secrets.infisical.domain to that server, or remove the flag or the variable."}
}

var airlockCmd = &cobra.Command{
	Use:   "airlock",
	Short: "Run a DNS server and a proxy that set Infisical secrets on outbound requests",
	Long: `Run a DNS server and a proxy that check outbound requests against an allowlist and set secrets from
Infisical on them, so the workload that sends the requests never holds the secrets.`,
	Example:               `infisical secrets-manager airlock start --config airlock.yaml`,
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		cmd.Help()
	},
}

var airlockStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start Airlock and run it until it is stopped",
	Long: `Start Airlock and run it until it is stopped.

Airlock is one process with two parts. Its DNS server answers every name with Airlock's own address
(dns.proxyIp). Its proxy listens on ports 80 and 443 of that address, checks each request against the
allowlist, and sets the secrets that the config maps to that request. When the config has a secrets block,
Airlock first logs in to Infisical with the OIDC token in the environment variable that
secrets.infisical.auth.oidc.jwt.env names, and reads the mapped secrets. When INFISICAL_TOKEN holds an access
token, Airlock uses that token and does not log in, and the config needs no auth block. Its ports open
after that, and port 443 opens last, so an open port 443 means Airlock is ready. It writes one JSON line for
each decision to stdout.

Airlock changes nothing on the machine. For a workload to use it:
  - Point the workload's DNS resolver at Airlock. When Airlock's own machine uses Airlock as its
    resolver, set dns.upstream.
  - Make the workload trust the certificate in tls.caCert. Airlock decrypts every allowed host, except
    the hosts in allowedHosts.passthrough, and it creates the two tls files when neither exists.

Limits:
  - A host in allowedHosts.passthrough is not decrypted, so Airlock sees only the server name of the
    connection. On a server that holds many sites, such as a CDN or object storage, a workload can send a
    request for another site of that server through such a connection. Use it only for a client that can't
    trust the CA or that needs HTTP/2: on a decrypted host, Airlock speaks HTTP/1.1 only.
  - On a decrypted host, Airlock makes its own connection to the host, so a client certificate of the
    workload does not reach the host. A host that needs one belongs in allowedHosts.passthrough.
  - Something must read stdout. Airlock writes each decision there before it acts on it, so a reader that
    stops makes every request wait, and a reader that exits stops Airlock.
  - The Infisical server comes from secrets.infisical.domain only. Airlock does not read .infisical.yaml,
    and it does not start when --domain, INFISICAL_DOMAIN or INFISICAL_API_URL names another server.
  - A rule can't limit the query of a request. So a mapping on a token endpoint gives a token for every
    scope that the credential has, not only for the scope that the workload needs.
  - Airlock does not stop traffic that goes around it. A workload that connects to an IP address, or that
    uses another resolver, is not checked. A firewall or the network layout must close that traffic.
  - Every request that reaches the proxy gets the secrets that the config maps to it. Keep dns.proxyIp out of
    reach of every machine that must not use them.
  - Run Airlock as another user than the workload, or on another machine. The config, the CA key and
    Airlock's memory hold what the workload must not read.
  - A workload that can get an OIDC token for the same machine identity can log in to Infisical where
    Airlock does not see it. Bind the identity to claims that only Airlock's token has, or set its trusted
    IPs.
  - Every name gets Airlock's address, so a workload that uses Airlock as its resolver only reaches
    hosts on ports 80 and 443.
  - For its own lookups Airlock uses the DNS server in dns.upstream, or else the resolver of its machine.
    If that resolver is Airlock, Airlock asks itself, and its requests and the Infisical login fail.
  - Airlock does not connect to private, loopback or cloud metadata addresses.
  - Airlock connects to the hosts of requests over IPv4 only. It can't reach a host that has only an IPv6
    address, and on a machine with no IPv4 route it can't reach any host.
  - Secrets are read one time. Restart Airlock to read them again.
  - A path in a rule is matched as whole segments: /v1/users covers /v1/users and /v1/users/7, and not
    /v1/users-export.
  - A method in a rule is the method on the request line. On a host with a method rule, Airlock refuses a
    request that names another method in an override header or in a _method query parameter, also when
    the name has a form that PHP reads as _method, such as .method. It does not read request bodies, so it
    does not see a _method field in a form: on a host that takes the method from that field, a rule that
    allows POST lets the other methods through too.`,
	Example: `# From a file
infisical secrets-manager airlock start --config airlock.yaml

# From stdin
infisical secrets-manager airlock start --config -`,
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
	Run:                   runAirlockStart,
}

func runAirlockStart(cmd *cobra.Command, args []string) {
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
			exitWithError(cmd, errAirlockConfigInvalid(fmt.Errorf("the config file can't be opened (%w)", err)))
		}
		defer file.Close()
		input = file
	}
	raw, err := airlock.ReadConfig(input)
	if err != nil {
		exitWithError(cmd, errAirlockConfigInvalid(err))
	}
	cfg, err := airlock.ParseConfig(raw)
	if err != nil {
		exitWithError(cmd, errAirlockConfigInvalid(err))
	}

	// The config is the one place that names the Infisical server. A flag or a variable that names another
	// one must stop the start: Airlock would not use it, and the token would go to a server that the
	// operator did not mean. The root command has put the flag or the variable in config.INFISICAL_URL.
	if _, inEnv := util.GetEnvDomain(); cfg.Secrets != nil && (inEnv || cmd.Flags().Changed("domain")) &&
		config.INFISICAL_URL != util.AppendAPIEndpoint(cfg.Secrets.Infisical.Domain) {
		exitWithError(cmd, errAirlockAnotherServer())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrs := cfg.Addresses()
	wait, err := airlock.Start(ctx, cfg, addrs, os.Stdout)
	if err != nil {
		exitWithError(cmd, errAirlockStartFailed(err))
	}
	// Only now. During the start, a signal must end the process at once: the login and the secret fetch
	// do not watch the context, so a request that gets no answer would keep the process alive.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-signals
		// A second signal ends the process at once, if the stop does not finish.
		signal.Stop(signals)
		cancel()
	}()

	openHosts, mappings := len(cfg.AllowedHosts.Domains)+len(cfg.AllowedHosts.Passthrough)+len(cfg.AllowedHosts.Rules), 0
	if cfg.Secrets != nil {
		mappings = len(cfg.Secrets.Mappings)
	}
	Telemetry.CaptureEventAsync("cli-command:airlock start", posthog.NewProperties().
		Set("openHosts", openHosts).Set("secretRules", mappings).Set("warn", cfg.AllowedHosts.Warn).Set("version", util.CLI_VERSION))

	stderr := cmd.ErrOrStderr()
	if silent, _ := cmd.Flags().GetBool("silent"); !silent {
		fmt.Fprintf(stderr, "Airlock is ready: DNS on %s, proxy on %s and %s, %d open hosts, %d secret mappings.\n", addrs.DNS, addrs.HTTP, addrs.HTTPS, openHosts, mappings)
	}
	// Not a tip: it says the allowlist is not applied. Like the domain warning in root.go, it prints even
	// under --silent.
	if cfg.AllowedHosts.Warn {
		fmt.Fprintln(stderr, "Warn mode is on: requests to hosts that the allowlist does not name are logged and let through.")
	}
	if err := wait(); err != nil {
		exitWithError(cmd, errAirlockStopped(err))
	}
}

func init() {
	airlockStartCmd.Flags().String("config", "", "Path to Airlock config, or - to read it from stdin")
	airlockCmd.AddCommand(airlockStartCmd)
}
