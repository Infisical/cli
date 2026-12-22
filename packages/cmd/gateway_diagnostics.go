package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Infisical/infisical-merge/packages/config"
	gatewayv2 "github.com/Infisical/infisical-merge/packages/gateway-v2"
	"github.com/Infisical/infisical-merge/packages/gateway-v2/diagnostics"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/spf13/cobra"
)

var gatewayDoctorCmd = &cobra.Command{
	Use:   "doctor [name]",
	Short: "Check this host's connection to Infisical and the gateway's relay",
	Long: `Check this host's connection to Infisical and the gateway's relay, one hop at a time, and print what to fix.

Run it on the gateway's host, or inside its container. When a gateway is running, doctor also reports that gateway's
own view of each connection, including whether Infisical could connect back to it. It needs no token and works even
when the gateway cannot reach Infisical. It exits with status 1 when a check fails.`,
	Example: `infisical gateway doctor
  infisical gateway doctor my-gateway
  infisical gateway doctor --domain=https://infisical.example.com --relay-host=relay.example.com`,
	DisableFlagsInUseLine: true,
	Args:                  cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		output, _ := cmd.Flags().GetString("output")
		if !strings.EqualFold(output, "json") && !strings.EqualFold(output, "text") {
			exitWithError(cmd, &util.CLIError{Code: errCodeInvalidFlagValue,
				Message: "--output must be text or json.",
				Next:    []util.NextStep{{Purpose: "To print the checks as JSON", Command: cmd.CommandPath() + " -o json"}}})
		}

		report, _, _, err := runGatewayDoctor(cmd, args)
		if err != nil {
			exitWithError(cmd, err)
		}

		if strings.EqualFold(output, "json") {
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")
			_ = encoder.Encode(report)
		} else {
			fmt.Fprint(cmd.OutOrStdout(), diagnostics.RenderDoctor(report))
		}

		if report.Failed() {
			exitProcess(1)
		}
	},
}

var gatewayDiagnosticsCmd = &cobra.Command{
	Use:   "diagnostics [name]",
	Short: "Write a diagnostics bundle to attach to a support ticket",
	Long: `Write a zip with the results of infisical gateway doctor, the gateway's recent logs, the running gateway's view of
each connection and host details. Tokens, keys, passwords, credentials and the queries and commands run against targets
are removed. Nothing is uploaded.

Run it on the gateway's host, or inside its container.`,
	Example: `infisical gateway diagnostics
  infisical gateway diagnostics my-gateway --output-file=/tmp/gateway-diagnostics.zip`,
	DisableFlagsInUseLine: true,
	Args:                  cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		report, running, runningErr, err := runGatewayDoctor(cmd, args)
		if err != nil {
			exitWithError(cmd, err)
		}

		gatewayName := ""
		if len(args) == 1 {
			gatewayName = args[0]
		} else if running != nil {
			gatewayName = running.Gateway.Name
		}

		path, _ := cmd.Flags().GetString("output-file")
		pathGiven := path != ""
		if !pathGiven {
			path = diagnostics.DefaultBundleName(gatewayName)
		}

		logs, logSource, noLogsReason := collectGatewayLogs(gatewayName, running)
		logs, omittedLogLines := diagnostics.RecentLogLines(logs, time.Now().Add(-diagnostics.BundleLogWindow), diagnostics.BundleLogMaxBytes)

		file, err := diagnostics.CreateBundleFile(path)
		if err != nil && !pathGiven {
			// The working directory of a container or service is often read-only.
			path = filepath.Join(os.TempDir(), path)
			file, err = diagnostics.CreateBundleFile(path)
		}
		if err != nil {
			exitWithError(cmd, &util.CLIError{Code: errCodeInvalidFlagValue, Cause: err,
				Message: fmt.Sprintf("Unable to create %s: %s.", quotedPath(path), pathErrorReason(err)),
				Next:    []util.NextStep{bundleElsewhere(cmd)}})
		}

		summary, writeErr := diagnostics.WriteBundle(file, diagnostics.BundleInput{
			Doctor:    report,
			Running:   running,
			Logs:      logs,
			LogSource: logSource,
		})
		if writeErr == nil {
			diagnostics.ChownToSudoUser(file)
		}
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			_ = os.Remove(path)
			bundleErr := errors.Join(writeErr, closeErr)
			exitWithError(cmd, &util.CLIError{Code: errCodeInvalidFlagValue, Cause: bundleErr,
				Message: fmt.Sprintf("Unable to write %s: %s.", quotedPath(path), pathErrorReason(bundleErr)),
				Next:    []util.NextStep{bundleElsewhere(cmd)}})
		}

		absolute, _ := filepath.Abs(path)
		out := cmd.ErrOrStderr()
		fmt.Fprintf(out, "Wrote %s\n", absolute)
		fmt.Fprintf(out, "  Files: %s\n", strings.Join(summary.Files, ", "))
		if running == nil {
			fmt.Fprintf(out, "  No running gateway found (%s), so the bundle has no live status.\n", runningErr)
		}
		if logSource != "" {
			fmt.Fprintf(out, "  Logs: %d lines from %s", summary.LogLines, logSource)
			if omittedLogLines > 0 {
				fmt.Fprintf(out, " (%d older lines left out)", omittedLogLines)
			}
			if summary.DroppedLogLines > 0 {
				fmt.Fprintf(out, " (%d dropped because they were not JSON)", summary.DroppedLogLines)
			}
			fmt.Fprintln(out)
		} else {
			fmt.Fprintf(out, "  No logs: %s.\n", noLogsReason)
		}
		fmt.Fprintln(out, "Attach this file to your Infisical support ticket.")
	},
}

// The file also holds the lines from before a restart; the running gateway has any the file missed, such as on a full disk.
func collectGatewayLogs(gatewayName string, running *diagnostics.StatusResponse) ([]byte, string, string) {
	files, findErr := diagnostics.FindLogFiles(gatewayName)
	reason := ""
	if findErr == nil {
		logs, err := diagnostics.ReadLogFiles(files)
		if err == nil {
			source := strings.Join(files, " and ")
			if running != nil {
				live, _, _ := liveGatewayLogs(running, "")
				merged, added := diagnostics.MergeLiveLogLines(logs, live)
				if added > 0 {
					return merged, source + " and the running gateway", ""
				}
			}
			return logs, source, ""
		}
		reason = fmt.Sprintf("unable to read %s: %v", strings.Join(files, " and "), err)
	}

	var multiple *diagnostics.MultipleLogFilesError
	var unreadable *diagnostics.UnreadableError
	switch {
	case reason != "":
	case errors.As(findErr, &multiple):
		reason = fmt.Sprintf("%s; name the gateway to include its logs", findErr)
	case errors.As(findErr, &unreadable):
		reason = fmt.Sprintf("%s; run with sudo to include the gateway's logs", findErr)
	case errors.Is(findErr, diagnostics.ErrNoLogFile):
		reason = fmt.Sprintf("no gateway log file in %s", diagnostics.SearchedLogDirs())
	default:
		reason = findErr.Error()
	}

	if running == nil {
		return nil, "", reason
	}
	return liveGatewayLogs(running, reason)
}

func liveGatewayLogs(running *diagnostics.StatusResponse, reason string) ([]byte, string, string) {
	socketPath, _ := diagnostics.FindSocket(running.Gateway.Name)
	if socketPath == "" {
		return nil, "", reason
	}
	logs, err := diagnostics.NewSocketClient(socketPath).Logs()
	if err != nil {
		return nil, "", fmt.Sprintf("%s, and the running gateway did not send its logs: %v", reason, err)
	}
	return logs, "the running gateway (since it started)", ""
}

func runGatewayDoctor(cmd *cobra.Command, args []string) (diagnostics.DoctorReport, *diagnostics.StatusResponse, string, error) {
	gatewayName := ""
	if len(args) == 1 {
		gatewayName = args[0]
	}

	running, runningErr, unreadablePath, err := findRunningGateway(cmd, gatewayName)
	if err != nil {
		return diagnostics.DoctorReport{}, nil, "", err
	}

	envDomain, envName, _ := util.GetEnvDomainSource()
	storedDomain := func() string {
		if gatewayName == "" {
			return ""
		}
		return gatewayv2.LoadConfiguredDomain(gatewayName)
	}
	domain := chooseDoctorDomain(cmd.Flags().Changed("domain"), config.INFISICAL_URL, running, envDomain, envName, storedDomain)

	relayHost, _ := cmd.Flags().GetString("relay-host")
	if err := validateRelayHost(relayHost); err != nil {
		return diagnostics.DoctorReport{}, nil, "", &util.CLIError{Code: errCodeInvalidFlagValue, Message: err.Error() + "."}
	}
	report := diagnostics.RunDoctor(cmd.Context(), diagnostics.DoctorInput{
		APIURL:         util.AppendAPIEndpoint(domain.url),
		APIURLSource:   domain.source,
		RelayHost:      relayHost,
		RequestedName:  gatewayName,
		Running:        running,
		RunningErr:     runningErr,
		UnreadablePath: unreadablePath,
	})
	return report, running, runningErr, nil
}

type doctorDomain struct {
	url    string
	source string
}

// A running gateway knows its real domain, so only an explicit --domain overrides it.
func chooseDoctorDomain(flagSet bool, cliURL string, running *diagnostics.StatusResponse, envDomain, envName string, stored func() string) doctorDomain {
	switch {
	case flagSet:
		return doctorDomain{cliURL, "--domain"}
	case running != nil && running.Gateway.Domain != "":
		return doctorDomain{running.Gateway.Domain, "the running gateway"}
	case envDomain != "":
		return doctorDomain{envDomain, envName}
	}
	if value := stored(); value != "" {
		return doctorDomain{value, "the gateway's stored configuration"}
	}
	return doctorDomain{cliURL, "the CLI default; pass --domain to check your instance"}
}

func validateRelayHost(relayHost string) error {
	if relayHost == "" {
		return nil
	}
	if strings.Contains(relayHost, "://") || strings.ContainsAny(relayHost, "/?#@ ") {
		return errors.New("--relay-host takes a host or host:port, not a URL")
	}
	return nil
}

func findRunningGateway(cmd *cobra.Command, gatewayName string) (*diagnostics.StatusResponse, string, string, error) {
	socketPath, err := diagnostics.FindSocket(gatewayName)
	var multiple *diagnostics.MultipleGatewaysError
	var unreadable *diagnostics.UnreadableError
	switch {
	case errors.As(err, &unreadable):
		return nil, unreadable.Error() + "; run with sudo to include it", unreadable.Path, nil
	case errors.As(err, &multiple):
		return nil, "", "", &util.CLIError{Code: errCodeInvalidArgument,
			Message: fmt.Sprintf("More than one gateway runs on this host (%s), so name the one to check.", strings.Join(multiple.Names, ", ")),
			Next: []util.NextStep{{Purpose: "To check one of them",
				Command: cmd.CommandPath() + " " + util.SuggestedValue(multiple.Names[0], "name")}}}
	case err != nil:
		return nil, fmt.Sprintf("no gateway socket in %s", diagnostics.SearchedDirs()), "", nil
	}

	status, err := diagnostics.NewSocketClient(socketPath).Status()
	if err != nil {
		if errors.Is(err, os.ErrPermission) || strings.Contains(err.Error(), "permission denied") {
			return nil, fmt.Sprintf("can't read %s as this user", socketPath), socketPath, nil
		}
		return nil, fmt.Sprintf("%s did not answer: %v", socketPath, err), "", nil
	}
	return status, "", "", nil
}

func init() {
	gatewayDoctorCmd.Flags().String("relay-host", "", "relay host to check, as host or host:port; overrides the running gateway's relay")
	gatewayDoctorCmd.Flags().StringP("output", "o", "text", "output format: text or json")

	gatewayDiagnosticsCmd.Flags().String("relay-host", "", "relay host to check, as host or host:port; overrides the running gateway's relay")
	gatewayDiagnosticsCmd.Flags().String("output-file", "", "path of the zip to write (defaults to infisical-gateway-diagnostics-<name>-<time>.zip in the current directory)")

	gatewayCmd.AddCommand(gatewayDoctorCmd)
	gatewayCmd.AddCommand(gatewayDiagnosticsCmd)
}

func bundleElsewhere(cmd *cobra.Command) util.NextStep {
	return util.NextStep{Purpose: "To write the bundle somewhere else",
		Command: cmd.CommandPath() + " --output-file=" + filepath.Join(os.TempDir(), "infisical-gateway-diagnostics.zip")}
}
