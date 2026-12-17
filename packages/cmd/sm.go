package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/spf13/cobra"
)

const (
	secretsManagerCommandName = "secrets-manager"
	secretsManagerAlias       = "sm"
)

// secretsManagementCommands live under `infisical secrets-manager` and, hidden, at the top level
// (`infisical run`), where they keep working for existing scripts. Each entry is a constructor
// because a cobra command can only have one parent, so every registration needs its own instance.
var secretsManagementCommands = []func() *cobra.Command{
	buildRunCmd,
	buildSecretsCmd,
	buildDynamicSecretsCmd,
}

const (
	projectIDFallsBack = "ID of the project (falls back to INFISICAL_PROJECT_ID, then .infisical.yaml or a legacy .infisical.json)"
	projectIDForReads  = "ID of the project (falls back to INFISICAL_PROJECT_ID, then, with a login session, .infisical.yaml or a legacy .infisical.json; a service token always uses its own project)"
	projectIDForSet    = "ID of the project (falls back to INFISICAL_PROJECT_ID, then, with a login session, .infisical.yaml or a legacy .infisical.json; required with a token otherwise)"
)

// hiddenUnderSecretsManager are kept working under `secrets-manager` for backwards compatibility,
// but no longer listed in its help. The top-level copies are unchanged.
var hiddenUnderSecretsManager = [][]string{
	{"secrets", "set"},
	{"secrets", "generate-example-env"},
	{"secrets", "folders"},
}

// Deletes under `secrets-manager` ask for confirmation (see CLI.md). The legacy top-level copies keep
// deleting without asking, so existing scripts that use them are unaffected.
var confirmedUnderSecretsManager = map[string]func(cmd *cobra.Command, args []string) (destructiveAction, bool){
	"secrets delete":               describeSecretsDelete,
	"secrets folders delete":       describeFolderDelete,
	"dynamic-secrets lease delete": describeLeaseDelete,
}

// deleteProject resolves the project a delete acts on, in the order the deletes themselves use
// (--project-slug, --projectId, INFISICAL_PROJECT_ID, then the workspace file), so the question can
// name it. id is empty when --project-slug chose it. ok is false when nothing resolves; the command
// then reports that itself. A workspace file that names no project is the exception: the command
// would send the delete with an empty project ID instead of failing, so it stops here.
func deleteProject(cmd *cobra.Command) (phrase, id string, ok bool) {
	if slug, _ := cmd.Flags().GetString("project-slug"); slug != "" {
		return "in project " + util.SuggestedValue(slug, "project-slug"), "", true
	}
	if id, _ := cmd.Flags().GetString("projectId"); id != "" {
		return "in project " + util.SuggestedValue(id, "project-id"), id, true
	}
	if id := strings.TrimSpace(os.Getenv(util.INFISICAL_PROJECT_ID_NAME)); id != "" {
		return fmt.Sprintf("in project %s (from %s)", util.SuggestedValue(id, "project-id"), util.INFISICAL_PROJECT_ID_NAME), id, true
	}
	file, err := util.FindWorkspaceConfigFile()
	if err != nil {
		return "", "", false
	}
	workspace, err := util.GetWorkSpaceFromFilePath(filepath.Dir(file))
	if err != nil {
		return "", "", false
	}
	if workspace.WorkspaceId == "" {
		exitWithError(cmd, errProjectNotLinked())
		return "", "", false
	}
	return fmt.Sprintf("in project %s (from %s)", util.SuggestedValue(workspace.WorkspaceId, "project-id"), file), workspace.WorkspaceId, true
}

func describeSecretsDelete(cmd *cobra.Command, args []string) (destructiveAction, bool) {
	project, projectID, ok := deleteProject(cmd)
	if len(args) == 0 || !ok {
		return destructiveAction{}, false
	}
	env, path := util.ResolveEnvironmentName(cmd), util.ResolveSecretPath(cmd)
	scope := []scopeFlag{{"env", env}, {"path", path}, {"projectId", projectID}}
	where := fmt.Sprintf("from the %s environment at %s %s", util.SuggestedValue(env, "env"), util.SuggestedValue(path, "path"), project)
	names := make([]string, len(args))
	for i, arg := range args {
		names[i] = util.SuggestedValue(arg, "name")
	}
	if len(args) == 1 {
		return destructiveAction{Target: "secret " + quoted(args[0], "name"), Expected: args[0], Label: "the secret name",
			Description: fmt.Sprintf("secret %s %s", names[0], where), Scope: scope}, true
	}
	return destructiveAction{Target: fmt.Sprintf("%d secrets", len(args)), Expected: strconv.Itoa(len(args)), Label: "the number of secrets",
		Description: fmt.Sprintf("%d secrets (%s) %s", len(args), strings.Join(names, ", "), where), Scope: scope}, true
}

func describeFolderDelete(cmd *cobra.Command, args []string) (destructiveAction, bool) {
	project, projectID, ok := deleteProject(cmd)
	name, _ := cmd.Flags().GetString("name")
	if name == "" || !ok {
		return destructiveAction{}, false
	}
	// Unlike the other deletes, folder delete reads --path only from the flag.
	path, _ := cmd.Flags().GetString("path")
	env := util.ResolveEnvironmentName(cmd)
	return destructiveAction{Target: "folder " + quoted(name, "name"), Expected: name, Label: "the folder name",
		Description: fmt.Sprintf("folder %s at %s in the %s environment %s, with every secret and folder inside it",
			util.SuggestedValue(name, "name"), util.SuggestedValue(path, "path"), util.SuggestedValue(env, "env"), project),
		Scope: []scopeFlag{{"env", env}, {"path", path}, {"projectId", projectID}}}, true
}

func describeLeaseDelete(cmd *cobra.Command, args []string) (destructiveAction, bool) {
	project, projectID, ok := deleteProject(cmd)
	if len(args) != 1 || !ok {
		return destructiveAction{}, false
	}
	env, path := util.ResolveEnvironmentName(cmd), util.ResolveSecretPath(cmd)
	return destructiveAction{Target: "lease " + quoted(args[0], "lease-id"), Expected: args[0], Label: "the lease ID",
		Description: fmt.Sprintf("dynamic secret lease %s in the %s environment at %s %s, which revokes its credentials",
			util.SuggestedValue(args[0], "lease-id"), util.SuggestedValue(env, "env"), util.SuggestedValue(path, "path"), project),
		Scope: []scopeFlag{{"env", env}, {"path", path}, {"projectId", projectID}}}, true
}

func init() {
	secretsManagerCmd := &cobra.Command{
		Use:     secretsManagerCommandName,
		Aliases: []string{secretsManagerAlias},
		Short:   "Secrets Management commands (secrets, folders, projects, environments, dynamic-secrets, run, airlock)",
		Example: `  infisical secrets-manager secrets get DB_PASSWORD
  infisical secrets-manager projects create --name my-app
  infisical secrets-manager environments create qa --projectId <project-id>
  infisical secrets-manager folders create api --path /backend
  infisical secrets-manager dynamic-secrets lease create my-db-credentials
  infisical secrets-manager run --env=dev -- npm run dev
  infisical secrets-manager secrets export --env=prod --format=json
  infisical secrets-manager airlock start --config airlock.yaml`,
		DisableFlagsInUseLine: true,
		// Without Args and Run, cobra prints help and exits 0 for `infisical secrets-manager rnu`,
		// so a typo would look like success. NoArgs turns it into an "unknown command" error instead.
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			cmd.Help()
		},
		// No PersistentPreRun here: cobra runs only the nearest one, and the root's resolves
		// the domain, profile and org for every command.
	}

	for _, buildCommand := range secretsManagementCommands {
		legacy := buildCommand()
		legacy.Hidden = true
		RootCmd.AddCommand(legacy)
		secretsManagerCmd.AddCommand(buildCommand())
	}

	legacyExport := buildExportCmd()
	legacyExport.Hidden = true
	RootCmd.AddCommand(legacyExport)

	secretsManagerCmd.AddCommand(buildProjectsCmd())
	secretsManagerCmd.AddCommand(buildEnvironmentsCmd())
	secretsManagerCmd.AddCommand(buildFoldersCmd())
	secretsManagerCmd.AddCommand(airlockCmd)

	secretsCmd, _, err := secretsManagerCmd.Find([]string{"secrets"})
	if err != nil || secretsCmd == secretsManagerCmd {
		panic("secrets-manager secrets is not registered")
	}
	namespaceSecretsCmd(secretsCmd)

	for path, describe := range confirmedUnderSecretsManager {
		cmd, rest, err := secretsManagerCmd.Find(strings.Fields(path))
		if err != nil || len(rest) != 0 {
			panic(fmt.Sprintf("secrets-manager %s is not registered", path))
		}
		requireConfirmation(cmd, describe)
	}

	for _, path := range hiddenUnderSecretsManager {
		if cmd, rest, err := secretsManagerCmd.Find(path); err == nil && len(rest) == 0 {
			cmd.Hidden = true
		}
	}

	RootCmd.AddCommand(secretsManagerCmd)
}
