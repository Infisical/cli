package cmd

import (
	"os"

	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/mattn/go-isatty"
	"github.com/posthog/posthog-go"
	"github.com/spf13/cobra"
)

// Helpers shared by the product commands (Certificate Manager, KMS, Agent Vault).

func addProductCommonFlags(cmd *cobra.Command, outputDescription string) {
	cmd.Flags().String("token", "", "Authenticate with a machine identity access token instead of your login")
	addProjectsOutputFlag(cmd, outputDescription)
}

// captureProductEvent sends the event cli-command:<product> <command> with the CLI version.
func captureProductEvent(product, command string, properties posthog.Properties) {
	Telemetry.CaptureEvent("cli-command:"+product+" "+command, properties.Set("version", util.CLI_VERSION))
}

var stdoutIsTerminal = func() bool {
	return isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
}
