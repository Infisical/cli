package cmd

import (
	"os"

	"github.com/Infisical/infisical-merge/packages/pam/webaccess/worker"
	"github.com/spf13/cobra"
)

// The gateway starts itself as this command to run browser sessions in a sandboxed process. Not for users.
var pamWebAccessWorkerCmd = &cobra.Command{
	Use:                   worker.Subcommand,
	Hidden:                true,
	DisableFlagsInUseLine: true,
	Args:                  cobra.NoArgs,
	// Skip root's update check, notices and keyring read: the worker has no network or files
	PersistentPreRun: func(*cobra.Command, []string) {},
	Run: func(*cobra.Command, []string) {
		os.Exit(worker.Main())
	},
}

func init() {
	RootCmd.AddCommand(pamWebAccessWorkerCmd)
}
