package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/Infisical/infisical-merge/packages/iac"
)

var iacCmd = &cobra.Command{
	Use:                   "iac",
	Short:                 "Infrastructure-as-code run internals",
	Hidden:                true,
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
}

// Started by a gateway inside a run's container. Not meant to be typed.
var iacExecCmd = &cobra.Command{
	Use:                   "exec",
	Short:                 "Run the infrastructure job described by the environment",
	Hidden:                true,
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		if err := iac.Exec(cmd.Context(), os.Stdout); err != nil {
			fmt.Fprintln(os.Stdout, "Error: "+err.Error())
			os.Exit(iac.ExitCode(err))
		}
	},
}

func init() {
	iacCmd.AddCommand(iacExecCmd)
	RootCmd.AddCommand(iacCmd)
}
