package cmd

import (
	"strings"

	"github.com/Infisical/infisical-merge/packages/api"
	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/Infisical/infisical-merge/packages/visualize"
	"github.com/posthog/posthog-go"
	"github.com/spf13/cobra"
)

type applicationItem struct {
	ApplicationID   string  `json:"applicationId"`
	ApplicationName string  `json:"applicationName"`
	Description     *string `json:"description"`
}

var applicationHeaders = []string{"APPLICATION NAME", "APPLICATION ID", "DESCRIPTION"}

func newApplicationItem(application api.PkiApplication) applicationItem {
	return applicationItem{application.ID, application.Name, application.Description}
}

func (a applicationItem) row() []string {
	return []string{util.SanitizeDisplay(a.ApplicationName), util.SanitizeDisplay(a.ApplicationID), display(a.Description)}
}

func runCertApplicationsGet(cmd *cobra.Command, args []string) {
	outputFormat := crudOutputFormat(cmd, "applications")
	client := certHTTPClient(cmd)

	if len(args) == 0 {
		applications, err := collectPages(func(offset int) ([]api.PkiApplication, int, error) {
			page, err := api.CallListPkiApplications(client, offset, certListPageSize)
			return page.Applications, page.Total, err
		})
		if err != nil {
			exitCertError(cmd, classifyCertManagerError(err), "Unable to list applications")
		}
		items := make([]applicationItem, 0, len(applications))
		rows := make([][]string, 0, len(applications))
		for _, application := range applications {
			item := newApplicationItem(application)
			items = append(items, item)
			rows = append(rows, item.row())
		}
		switch {
		case outputFormat != "":
			printFormattedOutput(outputFormat, items)
		case len(items) == 0:
			printProjectsTip(cmd, "You can't access any Certificate Manager application. Ask an application's admin to add you.")
		default:
			visualize.GenericTable(applicationHeaders, rows)
		}
		captureCertEvent("applications get", posthog.NewProperties().Set("applicationCount", len(items)))
		return
	}

	application := resolveCertApplication(cmd, client, strings.TrimSpace(args[0]))
	profiles := listCertApplicationProfiles(cmd, client, application)
	type profileItem struct {
		ProfileID   string  `json:"profileId"`
		ProfileName string  `json:"profileName"`
		Description *string `json:"description"`
	}
	result := struct {
		applicationItem
		Profiles []profileItem `json:"profiles"`
	}{newApplicationItem(application), []profileItem{}}
	var rows [][]string
	for _, profile := range profiles {
		if !hasAPIEnrollment(profile) {
			continue
		}
		result.Profiles = append(result.Profiles, profileItem{profile.ProfileID, profile.ProfileSlug, profile.ProfileDescription})
		rows = append(rows, []string{util.SanitizeDisplay(profile.ProfileSlug), util.SanitizeDisplay(profile.ProfileID), display(profile.ProfileDescription)})
	}
	if outputFormat != "" {
		printFormattedOutput(outputFormat, result)
	} else {
		visualize.GenericTable(applicationHeaders, [][]string{result.row()})
		if len(rows) == 0 {
			printProjectsTip(cmd, "This application has no profile with API enrollment, so the CLI can't issue in it yet. Configure API enrollment under the application's Settings tab in Infisical.")
		} else {
			visualize.GenericTable([]string{"PROFILE NAME", "PROFILE ID", "DESCRIPTION"}, rows)
		}
	}
	captureCertEvent("applications get", posthog.NewProperties().Set("profileCount", len(result.Profiles)))
}
