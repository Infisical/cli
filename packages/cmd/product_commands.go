package cmd

import (
	"os"

	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/mattn/go-isatty"
	"github.com/posthog/posthog-go"
	"github.com/spf13/cobra"
)

func addProductCommonFlags(cmd *cobra.Command, outputDescription string) {
	cmd.Flags().String("token", "", "Authenticate with a machine identity access token instead of your login")
	addProjectsOutputFlag(cmd, outputDescription)
}

func captureProductEvent(product, command string, properties posthog.Properties) {
	Telemetry.CaptureEvent("cli-command:"+product+" "+command, properties.Set("version", util.CLI_VERSION))
}

var stdoutIsTerminal = func() bool {
	return isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
}
