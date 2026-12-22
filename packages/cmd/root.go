/*
Copyright (c) 2023 Infisical Inc.
*/
package cmd

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"

	"github.com/Infisical/infisical-merge/packages/config"
	"github.com/Infisical/infisical-merge/packages/models"
	"github.com/Infisical/infisical-merge/packages/telemetry"
	"github.com/Infisical/infisical-merge/packages/util"
)

var Telemetry *telemetry.Telemetry

// Log configuration variables set via flags
var (
	logFormat      string
	logDestination string
)

var RootCmd = &cobra.Command{
	Use:               "infisical",
	Short:             "Infisical CLI is used to inject environment variables into any process",
	Long:              `Infisical is a simple, end-to-end encrypted service that enables teams to sync and manage their environment variables across their development life cycle.`,
	CompletionOptions: cobra.CompletionOptions{HiddenDefaultCmd: true},
	Version:           util.CLI_VERSION,
}

// rootCmdStderrWriter is a writer wrapper that dynamically reads from RootCmd.ErrOrStderr()
// on each write. This allows the logger to automatically use RootCmd's stderr even if it's
// changed after logger initialization (e.g., in tests).
type rootCmdStderrWriter struct{}

func (w *rootCmdStderrWriter) Write(p []byte) (n int, err error) {
	return RootCmd.ErrOrStderr().Write(p)
}

// RootCmdStderrWriter returns a writer that proxies all writes to RootCmd.ErrOrStderr().
// This writer dynamically reads from RootCmd on each write, so it will automatically
// use whatever stderr is set on RootCmd, even if changed after initialization.
func RootCmdStderrWriter() io.Writer {
	return &rootCmdStderrWriter{}
}

// rootCmdStdoutWriter is a writer wrapper that dynamically reads from RootCmd.OutOrStdout()
// on each write. This allows the logger to automatically use RootCmd's stdout even if it's
// changed after logger initialization (e.g., in tests).
type rootCmdStdoutWriter struct{}

func (w *rootCmdStdoutWriter) Write(p []byte) (n int, err error) {
	return RootCmd.OutOrStdout().Write(p)
}

// RootCmdStdoutWriter returns a writer that proxies all writes to RootCmd.OutOrStdout().
// This writer dynamically reads from RootCmd on each write, so it will automatically
// use whatever stdout is set on RootCmd, even if changed after initialization.
func RootCmdStdoutWriter() io.Writer {
	return &rootCmdStdoutWriter{}
}

// isStructuredOutputRequested checks whether the command has a --format or --output
// flag explicitly set to a machine-readable format (json, csv, yaml). When true,
// human-oriented messages like update notifications should be suppressed to avoid
// breaking parsers that consume the CLI output.
func isStructuredOutputRequested(cmd *cobra.Command) bool {
	structuredFormats := map[string]bool{"json": true, "csv": true, "yaml": true}

	for _, flagName := range []string{"format", "output", "report-format"} {
		if f := cmd.Flags().Lookup(flagName); f != nil && f.Changed {
			if structuredFormats[strings.ToLower(f.Value.String())] {
				return true
			}
		}
	}
	return false
}

// warnTokenOverridesSession tells a logged-in user that a token is used instead of their session. With
// -o json or yaml (or another structured format) it's only logged: on stderr it would come before the
// structured error, and stderr would no longer parse as one document.
func warnTokenOverridesSession(cmd *cobra.Command, token *models.TokenDetails) {
	message := fmt.Sprintf("Your logged-in session is being overwritten by the token provided from the %s.", token.Source)
	if isStructuredOutputRequested(cmd) {
		log.Debug().Msg(message)
		return
	}
	util.PrintWarningWithWriter(message, cmd.ErrOrStderr())
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the RootCmd.
func Execute() {
	defer util.WaitForUpdateCheck()
	err := RootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

// resolveDomain picks the domain by precedence: --domain flag > env > .infisical.yaml > default (flagValue).
// Must run after flag parsing (PersistentPreRun, not init) so cmd.Flags().Changed is reliable.
func resolveDomain(cmd *cobra.Command, flagValue string) (string, error) {
	if cmd.Flags().Changed("domain") {
		return flagValue, nil
	}

	if envDomain, ok := util.GetEnvDomain(); ok {
		return envDomain, nil
	}

	// Airlock takes the server from its own config, and stops when the flag or a variable names another
	// one. A .infisical.yaml can arrive with a cloned repo, so it is not read, and no line says that it is.
	if isUnder(cmd, airlockCmd) {
		return flagValue, nil
	}

	domain, valid := util.GetDomainFromFile()

	// Agent Vault commands send session tokens and mint sessions, and a .infisical.yaml can arrive with a cloned
	// repo, so they skip it. The domain comes from the flag, the variables, or the logged-in profile, which is returned
	// here so paths that never load the login (proxy tokens, client secrets) use it too. A file that names another instance stops the command instead, so a user who relied on it is not
	// sent to the profile's instance without knowing.
	// KMS commands do the same: encrypt and sign send plaintext, the ones that call Infisical send the token, and
	// kms kmip install and start send an enrollment token. Only the hidden top-level kmip, which installed systemd units run, still reads the file.
	if product, skipsRepoFile := repoFileDomainSkippedBy(cmd); skipsRepoFile {
		effectiveDomain := util.ActiveProfileDomain()
		if effectiveDomain == "" {
			effectiveDomain = flagValue
		}
		if domain != "" && valid && util.AppendAPIEndpoint(effectiveDomain) != util.AppendAPIEndpoint(domain) && !agentVaultRunNeverContactsInfisical(cmd) {
			advice := "Pass --domain <domain> or set INFISICAL_DOMAIN."
			// kms kmip prefers the domain a server saved when it enrolled, and the profile's, to the variables.
			if isUnder(cmd, kmsKmipCmd) {
				advice = "Pass --domain <domain>."
			}
			return "", fmt.Errorf(".infisical.yaml names a server that %s commands don't read. %s", product, advice)
		}
		return effectiveDomain, nil
	}

	if domain == "" {
		return flagValue, nil
	}

	if !valid {
		util.PrintWarningWithWriter("The 'general.domain' field in .infisical.yaml (or 'domain' in a legacy .infisical.json) is not a valid URL (must be an http:// or https:// URL with a host). It will be ignored.", cmd.ErrOrStderr())
		return flagValue, nil
	}

	// A .infisical.yaml is usually committed to the repo, so a malicious one could redirect requests
	// and credentials. Always surface where traffic is going (even under --silent); it goes to stderr.
	util.PrintWarningWithWriter(fmt.Sprintf("Using domain '%s' from .infisical.yaml (or a legacy .infisical.json); all requests and credentials will be sent there.", domain), cmd.ErrOrStderr())
	return domain, nil
}

// A run on a session token with --no-skills mints nothing and installs no skills, so no domain is used and a
// repo file naming another server can't misdirect anything.
func agentVaultRunNeverContactsInfisical(cmd *cobra.Command) bool {
	if cmd != agentVaultRunCmd {
		return false
	}
	if noSkills, err := cmd.Flags().GetBool("no-skills"); err != nil || !noSkills {
		return false
	}
	_, tokenSource, err := resolveAgentVaultSessionToken(cmd)
	if err != nil {
		return false
	}
	_, bundleSource, err := resolveAgentVaultAccessBundles(cmd)
	if err != nil {
		return false
	}
	useToken, _, err := decideAgentVaultSession(tokenSource, bundleSource)
	return err == nil && useToken
}

func isAgentVaultCommand(cmd *cobra.Command) bool { return isUnder(cmd, agentVaultCmd) }

// repoFileDomainSkippedBy reports whether cmd never reads the domain in .infisical.yaml, and the product
// its error names.
func repoFileDomainSkippedBy(cmd *cobra.Command) (string, bool) {
	if isAgentVaultCommand(cmd) {
		return "Agent Vault", true
	}
	if isUnder(cmd, kmsCmd) {
		return "KMS", true
	}
	return "", false
}

func isUnder(cmd, parent *cobra.Command) bool {
	for current := cmd; current != nil; current = current.Parent() {
		if current == parent {
			return true
		}
	}
	return false
}

// Commands that manage profiles/sessions themselves print their own outcome,
// so the ambient "using profile X" notice would just be noise for them.
var profileNoticeExemptCommands = map[string]bool{
	"login":   true,
	"logout":  true,
	"profile": true,
	"org":     true,
	"user":    true,
	"reset":   true,
	"vault":   true,
}

func topLevelCommandName(cmd *cobra.Command) string {
	current := cmd
	for current.Parent() != nil && current.Parent() != RootCmd {
		if current.Parent().Name() == secretsManagerCommandName && current.Parent().Parent() == RootCmd {
			break
		}
		current = current.Parent()
	}
	return current.Name()
}

func init() {
	util.GetStderrWriter = RootCmdStderrWriter
	util.GetStdoutWriter = RootCmdStdoutWriter
	cobra.OnInitialize(initLog, initLogOutput, initTelemetry)
	RootCmd.PersistentFlags().StringP("log-level", "l", "", "log level (trace, debug, info, warn, error, fatal)")
	RootCmd.PersistentFlags().StringVar(&logFormat, "log-format", "", "log output format: console (default, colored), plain (no color), json (structured). Set NO_COLOR=1 to disable colors in console mode. Can also set via LOG_FORMAT env var.")
	RootCmd.PersistentFlags().StringVar(&logDestination, "log-destination", "", "log output destination: stderr (default), stdout. Can also set via LOG_DESTINATION env var.")
	RootCmd.PersistentFlags().Bool("telemetry", true, "Infisical collects non-sensitive telemetry data to enhance features and improve user experience. Participation is voluntary. Can also opt out by setting INFISICAL_DISABLE_TELEMETRY=1 or DO_NOT_TRACK=1.")
	RootCmd.PersistentFlags().StringVar(&config.INFISICAL_URL, "domain", fmt.Sprintf("%s/api", util.INFISICAL_DEFAULT_US_URL), "Point the CLI to your Infisical instance (e.g., https://eu.infisical.com for EU Cloud, or https://your-instance.com for self-hosted). Can also set via INFISICAL_DOMAIN environment variable or the 'general.domain' field in .infisical.yaml (or 'domain' in a legacy .infisical.json). Required for non-US Cloud users.")
	RootCmd.PersistentFlags().Bool("silent", false, "Disable output of tip/info messages. Useful when running in scripts or CI/CD pipelines.")
	RootCmd.PersistentFlags().String("profile", "", "Use a specific login profile for this command (see [infisical profile list]). Can also set via the INFISICAL_PROFILE environment variable.")
	RootCmd.PersistentFlags().String("org", "", "Use a specific organization for this command, by name, slug, or id. Overrides the profile's default organization without changing it. Can also set via the INFISICAL_ORG environment variable.")
	RootCmd.PersistentPreRun = func(cmd *cobra.Command, args []string) {
		silent, err := cmd.Flags().GetBool("silent")
		if err != nil {
			util.HandleError(err)
		}

		profileFlag, err := cmd.Flags().GetString("profile")
		if err != nil {
			util.HandleError(err)
		}
		if profileFlag != "" {
			config.INFISICAL_PROFILE_OVERRIDE = profileFlag
			config.INFISICAL_PROFILE_OVERRIDE_SOURCE = util.ProfileSourceFlag
		} else if envProfile := strings.TrimSpace(os.Getenv(util.INFISICAL_PROFILE_ENV_NAME)); envProfile != "" {
			config.INFISICAL_PROFILE_OVERRIDE = envProfile
			config.INFISICAL_PROFILE_OVERRIDE_SOURCE = util.ProfileSourceEnv
		}

		orgFlag, err := cmd.Flags().GetString("org")
		if err != nil {
			util.HandleError(err)
		}
		if orgFlag != "" {
			config.INFISICAL_ORG_OVERRIDE = orgFlag
			config.INFISICAL_ORG_OVERRIDE_SOURCE = util.OrgSourceFlag
		} else if envOrg := strings.TrimSpace(os.Getenv(util.INFISICAL_ORG_ENV_NAME)); envOrg != "" {
			config.INFISICAL_ORG_OVERRIDE = envOrg
			config.INFISICAL_ORG_OVERRIDE_SOURCE = util.OrgSourceEnv
		}

		_, envDomainSet := util.GetEnvDomain()
		config.INFISICAL_DOMAIN_EXPLICITLY_SET = cmd.Flags().Changed("domain") || envDomainSet

		domain, err := resolveDomain(cmd, config.INFISICAL_URL)
		if err != nil {
			util.HandleError(err)
		}
		config.INFISICAL_URL = util.AppendAPIEndpoint(domain)

		if !util.IsRunningInDocker() && !silent && !isStructuredOutputRequested(cmd) {
			util.CheckForUpdateWithWriter(cmd.ErrOrStderr())
		}

		loggedInDetails, err := util.GetCurrentLoggedInUserDetails(false)

		if !silent && err == nil && loggedInDetails.IsUserLoggedIn && !loggedInDetails.LoginExpired {
			token, err := util.GetInfisicalToken(cmd)
			if usesPAMAuth(cmd) {
				token, err = pamTokenInUse(cmd), nil
			}

			if err == nil && token != nil && !ignoresEnvServiceToken(cmd, args, token) {
				warnTokenOverridesSession(cmd, token)
			}
		}

		// The "Using profile ..." notice is printed by the session loader the
		// first time a command actually uses a login session, so commands that
		// never do (scan, agent, gateway, ...) stay quiet even in a pinned
		// terminal. Profile-management commands print their own outcome.
		if !silent && !isStructuredOutputRequested(cmd) && !profileNoticeExemptCommands[topLevelCommandName(cmd)] {
			util.EnableProfileNotice(cmd.ErrOrStderr())
		}
	}

	// Enabled until initTelemetry applies the opt-out: argv is not parsed yet here.
	Telemetry = telemetry.NewTelemetry(true)
}

// initTelemetry applies the opt-out. It runs as a cobra initializer, so after flag parsing and for every
// command, including one that replaces the root's PersistentPreRun.
func initTelemetry() {
	enabled := telemetryEnabled(RootCmd)
	util.TelemetryOptedOut = !enabled
	Telemetry.SetEnabled(enabled)
}

// telemetryEnabled resolves the opt-out. An explicitly passed --telemetry wins; otherwise telemetry is off if
// INFISICAL_DISABLE_TELEMETRY or DO_NOT_TRACK is set.
func telemetryEnabled(root *cobra.Command) bool {
	flags := root.PersistentFlags()
	if flags.Changed("telemetry") {
		enabled, _ := flags.GetBool("telemetry")
		return enabled
	}

	return !optedOut(os.Getenv(util.INFISICAL_DISABLE_TELEMETRY_NAME)) && !optedOut(os.Getenv(util.DO_NOT_TRACK_NAME))
}

// optedOut reads an opt-out variable. DO_NOT_TRACK has no formal spec; like PostHog's own CLI, any value other
// than empty, 0 or false opts out, so a value that is neither still never sends.
func optedOut(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "0", "false":
		return false
	}
	return true
}

func initLog() {
	zerolog.SetGlobalLevel(zerolog.InfoLevel)
	ll, err := RootCmd.Flags().GetString("log-level")
	if err != nil {
		log.Fatal().Msg(err.Error())
	}

	if ll == "" {
		ll = os.Getenv("LOG_LEVEL")

		if ll == "" {
			ll = "info"
		}
	}

	switch strings.ToLower(ll) {
	case "trace":
		zerolog.SetGlobalLevel(zerolog.TraceLevel)
	case "debug":
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
	case "info":
		zerolog.SetGlobalLevel(zerolog.InfoLevel)
	case "warn":
		zerolog.SetGlobalLevel(zerolog.WarnLevel)
	case "err", "error":
		zerolog.SetGlobalLevel(zerolog.ErrorLevel)
	case "fatal":
		zerolog.SetGlobalLevel(zerolog.FatalLevel)
	default:
		zerolog.SetGlobalLevel(zerolog.InfoLevel)
	}
}

// initLogOutput configures the logger output format and destination based on
// flags and environment variables. Called via cobra.OnInitialize after flags
// are parsed.
func initLogOutput() {
	// Determine format: flag > env > default
	format := logFormat
	if format == "" {
		format = os.Getenv("LOG_FORMAT")
	}
	if format == "" {
		format = "console"
	}

	// Determine destination: flag > env > default
	dest := logDestination
	if dest == "" {
		dest = os.Getenv("LOG_DESTINATION")
	}
	if dest == "" {
		dest = "stderr"
	}

	// Select output writer based on destination
	var w io.Writer
	switch strings.ToLower(dest) {
	case "stdout":
		w = os.Stdout
	default:
		w = os.Stderr
	}

	// Configure logger based on format
	switch strings.ToLower(format) {
	case "json":
		// Raw JSON output - zerolog default without ConsoleWriter
		logOutput = w
		log.Logger = zerolog.New(w).With().Timestamp().Logger()
	case "plain":
		// Plain text without colors
		logOutput = GetLoggerConfig(w, true)
		log.Logger = log.Output(logOutput)
	default: // "console"
		// Colored console output, disable only if explicitly requested via NO_COLOR
		noColor := shouldDisableColor()
		logOutput = GetLoggerConfig(w, noColor)
		log.Logger = log.Output(logOutput)
	}
}

// The writer initLogOutput chose, kept so a command can copy its log events elsewhere as well.
var logOutput io.Writer = os.Stderr

// teeLogs also sends every log event, as raw zerolog JSON, to extra.
func teeLogs(extra io.Writer) {
	log.Logger = log.Logger.Output(zerolog.MultiLevelWriter(logOutput, extra))
}

// shouldDisableColor returns true if ANSI color codes should be disabled.
// Colors are only disabled when explicitly requested via NO_COLOR env var.
func shouldDisableColor() bool {
	// NO_COLOR env var (https://no-color.org/) - disables color when present and non-empty
	if val, ok := os.LookupEnv("NO_COLOR"); ok && val != "" {
		return true
	}
	return false
}

// A value the flag does not name is refused rather than quietly treated as console: --log-format JSON
// in a unit file would otherwise put human-readable lines into a log pipeline with nothing to say why.
func BuildAgentProxyLogWriter(format, filePath string) (io.Writer, error) {
	var stream io.Writer
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		stream = os.Stderr
	case "console", "":
		stream = GetLoggerConfig(os.Stderr, !isatty.IsTerminal(os.Stderr.Fd()))
	default:
		return nil, fmt.Errorf("--log-format must be console or json, got %q", format)
	}

	if filePath == "" {
		return stream, nil
	}

	f, err := os.OpenFile(filePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("failed to open log file %q: %w", filePath, err)
	}
	return zerolog.MultiLevelWriter(stream, f), nil
}

// GetLoggerConfig returns the logger configuration with the provided writer. noColor drops ANSI codes.
func GetLoggerConfig(w io.Writer, noColor bool) zerolog.ConsoleWriter {
	// very annoying but zerolog doesn't allow us to change one color without changing all of them
	// these are the default colors for each level, except for warn
	levelColors := map[string]string{
		"trace": "\033[35m", // magenta
		"debug": "\033[33m", // yellow
		"info":  "\033[32m", // green
		"warn":  "\033[33m", // yellow (this one is custom, the default is red \033[31m)
		"error": "\033[31m", // red
		"fatal": "\033[31m", // red
		"panic": "\033[31m", // red
	}

	// map full level names to abbreviated forms (default zerolog behavior)
	// see consoleDefaultFormatLevel, in zerolog for example
	levelAbbrev := map[string]string{
		"trace": "TRC",
		"debug": "DBG",
		"info":  "INF",
		"warn":  "WRN",
		"error": "ERR",
		"fatal": "FTL",
		"panic": "PNC",
	}

	return zerolog.ConsoleWriter{
		Out:        w,
		NoColor:    noColor,
		TimeFormat: time.RFC3339,
		// zerolog >= 1.35 bolds info/warn/error messages by default. Keep the message
		// rendered as-is so CLI output stays consistent with prior releases.
		FormatMessage: func(i interface{}) string {
			if i == nil {
				return ""
			}
			return fmt.Sprintf("%s", i)
		},
		FormatLevel: func(i interface{}) string {
			level := fmt.Sprintf("%s", i)
			abbrev := levelAbbrev[level]
			if abbrev == "" {
				abbrev = strings.ToUpper(level) // fallback to uppercase if unknown
			}
			if noColor {
				return abbrev
			}
			color := levelColors[level]
			if color == "" {
				color = "\033[0m" // no color for unknown levels
			}
			return color + abbrev + "\033[0m"
		},
	}
}
