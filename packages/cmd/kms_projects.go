package cmd

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/Infisical/infisical-merge/packages/visualize"
	"github.com/posthog/posthog-go"
	"github.com/spf13/cobra"
)

func buildKmsProjectsCmd() *cobra.Command {
	projectsCmd := &cobra.Command{
		Use:   "projects",
		Short: "List, show and create KMS projects",
		Example: `infisical kms projects get
infisical kms projects create payments`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			cmd.Help()
		},
	}

	getCmd := &cobra.Command{
		Use:   "get [slug-or-id]",
		Short: "List your KMS projects, or show one",
		Long: `List the KMS projects you can access, or show one by its slug or ID.

Pass a project's ID to the keys commands with --project-id, or set INFISICAL_KMS_PROJECT_ID.`,
		Example: `infisical kms projects get
infisical kms projects get payments -o json`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.MaximumNArgs(1),
		Run:                   runKmsProjectsGet,
		Annotations:           serviceTokenUnsupported,
	}
	addKmsCommonFlags(getCmd, "The output to format the projects in")
	projectsCmd.AddCommand(getCmd)

	createCmd := &cobra.Command{
		Use:                   "create <name>",
		Short:                 "Create a KMS project",
		Example:               `infisical kms projects create payments`,
		DisableFlagsInUseLine: true,
		Args:                  cobra.ExactArgs(1),
		Run:                   runKmsProjectsCreate,
		Annotations:           serviceTokenUnsupported,
	}
	createCmd.Flags().String("description", "", "Description of the project")
	addKmsCommonFlags(createCmd, "The output to format the created project in")
	projectsCmd.AddCommand(createCmd)

	return projectsCmd
}

// A slug goes into the request URL, which a connection error repeats, so anything else (a pasted
// token) is refused before it's sent.
var kmsProjectSlug = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

func runKmsProjectsGet(cmd *cobra.Command, args []string) {
	outputFormat := projectsOutputFormat(cmd)
	client := secretsManagerHTTPClient(cmd, "use KMS projects")

	if len(args) == 0 {
		projects, err := api.CallListProjects(client, kmsProjectType)
		if err != nil {
			exitKmsError(cmd, classifyKmsError(err, nil), "Unable to list the projects")
		}
		switch {
		case outputFormat != "":
			if projects == nil {
				projects = []api.ProjectDetails{}
			}
			printFormattedOutput(outputFormat, projects)
		case len(projects) == 0:
			printProjectsTip(cmd, fmt.Sprintf("No KMS projects found in this organization. Create one with [%s projects create <name>%s].", kmsPrefix, instanceFlags(cmd)))
		default:
			visualize.PrintAllProjectsDetails(projects)
		}
		captureKmsEvent("projects get", posthog.NewProperties().Set("projectCount", len(projects)))
		return
	}

	slugOrID := strings.TrimSpace(args[0])
	var project api.ProjectDetails
	var err error
	if id, ok := pkiID(slugOrID); ok {
		project, err = api.CallGetProject(client, id)
	} else if !kmsProjectSlug.MatchString(slugOrID) {
		exitKmsError(cmd, errKmsProjectNotFound(slugOrID, nil))
	} else {
		var settings api.ProjectSettings
		settings, err = api.CallGetProjectBySlug(client, slugOrID)
		project = settings.ProjectDetails
	}
	if err != nil {
		exitKmsError(cmd, classifyKmsError(err, func(cause error) *util.CLIError {
			return errKmsProjectNotFound(slugOrID, cause)
		}), "Unable to get the project")
	}
	if project.Type != kmsProjectType {
		exitKmsError(cmd, errKmsProjectTypeNotSupported(project.Name, project.Type))
	}

	if outputFormat != "" {
		printFormattedOutput(outputFormat, project)
	} else {
		visualize.PrintAllProjectsDetails([]api.ProjectDetails{project})
	}
	captureKmsEvent("projects get", posthog.NewProperties())
}

func runKmsProjectsCreate(cmd *cobra.Command, args []string) {
	outputFormat := projectsOutputFormat(cmd)
	name := strings.TrimSpace(args[0])
	if name == "" {
		exitKmsError(cmd, &util.CLIError{Code: errCodeInvalidArgument, Message: "The project name can't be empty: pass the name of the new project. Nothing was sent."})
	}
	description, _ := cmd.Flags().GetString("description")

	project, err := api.CallCreateProject(secretsManagerHTTPClient(cmd, "create KMS projects"), api.CreateProjectRequest{
		ProjectName:        name,
		ProjectDescription: strings.TrimSpace(description),
		Type:               kmsProjectType,
	})
	if err != nil {
		exitKmsError(cmd, classifyKmsError(err, nil), "Unable to create the project")
	}

	if outputFormat != "" {
		printFormattedOutput(outputFormat, project)
	} else {
		printSuccessNotice(cmd, fmt.Sprintf("Created KMS project %s", util.SanitizeDisplay(project.Name)))
		visualize.PrintAllProjectsDetails([]api.ProjectDetails{project})
		if id, ok := pkiID(project.ID); ok {
			printProjectsTip(cmd, fmt.Sprintf("\nCreate a key in it with [%s keys create <name> --algorithm aes-256-gcm --project-id %s%s].", kmsPrefix, id, instanceFlags(cmd)))
		}
	}
	captureKmsEvent("projects create", posthog.NewProperties())
}
