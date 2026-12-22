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
		Long: `List the KMS projects you can access, or show one by its slug or ID, which the list shows. A project
created without a slug gets its name with a random suffix.

Pass a project's ID with --project-id, or set INFISICAL_KMS_PROJECT_ID, to list its keys or to pass a key by
its name. keys delete by name takes only --project-id.`,
		Example: `infisical kms projects get
infisical kms projects get 6f1c2a3e-8d4b-4f7a-9c2e-1b3d5f7a9c2e -o json`,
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
	// Checked before the client is built, which can already ask Infisical about the organization.
	if len(args) > 0 {
		if slugOrID := strings.TrimSpace(args[0]); !kmsProjectSlug.MatchString(slugOrID) {
			if _, ok := pkiID(slugOrID); !ok {
				exitKmsError(cmd, errKmsProjectSlugNotFound(slugOrID, nil))
			}
		}
	}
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
			printKmsFormatted(cmd, outputFormat, projects)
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
	} else {
		var settings api.ProjectSettings
		settings, err = api.CallGetProjectBySlug(client, slugOrID)
		project = settings.ProjectDetails
	}
	if err != nil {
		exitKmsError(cmd, classifyKmsError(err, func(cause error) *util.CLIError {
			return errKmsProjectSlugNotFound(slugOrID, cause)
		}), "Unable to get the project")
	}
	if project.Type != kmsProjectType {
		exitKmsError(cmd, errKmsProjectTypeNotSupported(project.Name, project.Type))
	}

	if outputFormat != "" {
		printKmsFormatted(cmd, outputFormat, project)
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
		exitKmsError(cmd, classifyKmsErrorFor(err, nil, kmsOrgAdminTarget), "Unable to create the project")
	}
	// A proxy can answer 200 with its own page, which reads as a project with no fields.
	id, ok := pkiID(project.ID)
	if !ok {
		exitKmsError(cmd, fmt.Errorf("Infisical's answer has no project ID, so a proxy may be in the way. Run %s%s to check whether the project was created", kmsProjectsGetCommand, instanceFlags(cmd)))
	}

	if outputFormat != "" {
		printKmsFormatted(cmd, outputFormat, project)
	} else {
		printSuccessNotice(cmd, fmt.Sprintf("Created KMS project %s", util.SanitizeDisplay(project.Name)))
		visualize.PrintAllProjectsDetails([]api.ProjectDetails{project})
		printProjectsTip(cmd, fmt.Sprintf("\nCreate a key in it with [%s keys create <name> --algorithm aes-256-gcm --project-id %s%s].", kmsPrefix, id, instanceFlags(cmd)))
	}
	captureKmsEvent("projects create", posthog.NewProperties())
}
