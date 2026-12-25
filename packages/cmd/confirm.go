package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/Infisical/infisical-merge/packages/util"
	"github.com/manifoldco/promptui"
	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// Swapped out in tests, which have no terminal to type into.
var (
	stdinIsTerminal = func() bool {
		return isatty.IsTerminal(os.Stdin.Fd()) || isatty.IsCygwinTerminal(os.Stdin.Fd())
	}
	// The prompt goes to stderr, like every other message, so `-o json | jq` gets only the result
	// and the person at the terminal still sees the question.
	promptForConfirmation = func(label string) (string, error) {
		prompt := promptui.Prompt{Label: label, Stdout: os.Stderr}
		return prompt.Run()
	}
)

// Flags left out of a suggested rerun entirely: the user supplies them again (or through the
// environment), and repeating even a placeholder would invite pasting a credential.
var credentialFlags = map[string]bool{"token": true, "client-secret": true, "client-id": true, "password": true, "passphrase": true}

var emptyMeansUnsetFlags = map[string]bool{"profile": true, "org": true}

// Flags whose values a suggested rerun repeats, because they only ever hold identifiers. Any other
// flag's value becomes a placeholder, so a secret in a flag nobody anticipated can't reach the
// suggestion even when it looks like a slug.
var rerunIdentifierFlags = map[string]bool{
	"projectId": true, "project-id": true, "project-slug": true, "env": true, "path": true, "type": true, "tag": true, "tags": true,
	"name": true, "slug": true, "output": true, "version": true, "application": true, "reason": true,
	"org": true, "profile": true,
}

// scopeFlag is a flag that says where a delete acts, with the value the command resolved for it.
type scopeFlag struct{ Name, Value string }

// destructiveAction is what a command is about to delete.
type destructiveAction struct {
	Target   string // named in messages: `environment "qa"`, `3 secrets`
	Expected string // what the user types to confirm: "qa", "3"
	Label    string // how the prompt names Expected: "the environment slug", "the number of secrets"
	// ShowExpected makes a declined confirmation repeat Expected in full instead of a placeholder for
	// anything but a safe identifier. Set it only for a value Infisical returned, never one typed on the
	// command line, which could be a pasted credential.
	ShowExpected bool
	Description  string // "environment qa and all of its secrets"
	// Scope is where the delete acts (--env, --path, --projectId), as resolved from flags, INFISICAL_*
	// variables or the workspace file. The suggested rerun passes every one that wasn't typed, so
	// running it without those variables or that file can't delete somewhere else.
	Scope []scopeFlag
	// Verb is how messages name the action; the zero value is delete.
	Verb actionVerb
}

// actionVerb is a destructive action's verb as messages use it: "This revokes ...", "Revoking ...
// needs confirmation", "Nothing was revoked".
type actionVerb struct{ Present, Gerund, Past string }

var (
	verbDelete = actionVerb{Present: "deletes", Gerund: "Deleting", Past: "deleted"}
	verbRevoke = actionVerb{Present: "revokes", Gerund: "Revoking", Past: "revoked"}
)

func (a destructiveAction) verb() actionVerb {
	if a.Verb == (actionVerb{}) {
		return verbDelete
	}
	return a.Verb
}

// addConfirmFlags gives a destructive command -y/--yes. Pair it with confirmDestructive.
func addConfirmFlags(cmd *cobra.Command) {
	addConfirmFlagsFor(cmd, "Delete")
}

// addConfirmFlagsFor is addConfirmFlags for an action other than deleting, such as "Revoke".
func addConfirmFlagsFor(cmd *cobra.Command, action string) {
	cmd.Flags().BoolP("yes", "y", false, action+" without asking for confirmation (for scripts and agents)")
}

// confirmDestructive asks the user to type the name of what's being deleted. --yes skips the
// question. Without a terminal and without --yes, it returns a confirmation_required error that
// suggests the same command with --yes, so a script or agent never deletes by accident.
func confirmDestructive(cmd *cobra.Command, args []string, action destructiveAction) error {
	if yes, _ := cmd.Flags().GetBool("yes"); yes {
		return nil
	}
	if !stdinIsTerminal() {
		return errConfirmationRequired(action, rerunWithYes(cmd, args, action.Scope))
	}

	// The description repeats names from the backend, such as a project's, so it's redacted like errors.
	util.PrintlnStderr(util.RedactCredentials(fmt.Sprintf("This %s %s.", action.verb().Present, util.SanitizeDisplay(action.Description))))
	typed, err := promptForConfirmation(fmt.Sprintf("Type %s to confirm", action.Label))
	if err != nil || strings.TrimSpace(typed) != action.Expected {
		return errConfirmationDeclined(action)
	}
	return nil
}

// rerunWithYes rebuilds the command the user ran, with --yes added. It uses the full command path, so
// a command run as `sm` is suggested as `secrets-manager`. Positional arguments and identifier flags
// keep their values when they are safe identifiers; every other value becomes a placeholder, and
// credential flags are left out. Each scope flag that wasn't typed is added with its resolved value.
func rerunWithYes(cmd *cobra.Command, args []string, scope []scopeFlag) string {
	parts := []string{cmd.CommandPath()}
	for _, arg := range args {
		if name, _, isAssignment := strings.Cut(arg, "="); isAssignment {
			parts = append(parts, util.SuggestedValue(name, "name")+"=<value>")
			continue
		}
		parts = append(parts, util.SuggestedValue(arg, "value"))
	}

	passedEmpty := func(name string) bool {
		flag := cmd.Flags().Lookup(name)
		return emptyMeansUnsetFlags[name] && flag != nil && flag.Changed && strings.TrimSpace(flag.Value.String()) == ""
	}

	cmd.Flags().Visit(func(f *pflag.Flag) {
		if f.Name == "yes" || credentialFlags[f.Name] || passedEmpty(f.Name) {
			return
		}
		switch {
		case f.Value.Type() == "bool":
			if f.Value.String() == "true" {
				parts = append(parts, "--"+f.Name)
			} else {
				parts = append(parts, "--"+f.Name+"=false")
			}
		case f.Name == "domain":
			parts = append(parts, "--domain "+util.SuggestedDomain(f.Value.String()))
		// A duration can't hold a secret, and a placeholder would make the rerun fail to parse.
		case f.Value.Type() == "duration":
			parts = append(parts, "--"+f.Name+" "+f.Value.String())
		default:
			values := []string{f.Value.String()}
			if slice, ok := f.Value.(pflag.SliceValue); ok {
				values = slice.GetSlice()
			}
			for _, value := range values {
				if !rerunIdentifierFlags[f.Name] {
					value = "<" + f.Name + ">"
				}
				parts = append(parts, "--"+f.Name+" "+rerunValue(f.Name, value))
			}
		}
	})

	for _, f := range scope {
		if f.Value != "" && (!cmd.Flags().Changed(f.Name) || passedEmpty(f.Name)) {
			parts = append(parts, "--"+f.Name+" "+rerunValue(f.Name, f.Value))
		}
	}
	if domain := unpinnedDomain(cmd); domain != "" {
		parts = append(parts, "--domain "+util.SuggestedDomain(domain))
	}
	return strings.Join(append(parts, "--yes"), " ")
}

// unpinnedDomain is the instance the command reached through INFISICAL_DOMAIN (or the legacy
// INFISICAL_API_URL) or .infisical.yaml rather than --domain. The rerun names it: without it, running
// the suggestion in another shell or directory falls back to Infisical Cloud and would send a token from
// the environment there. A login profile's domain needs no pin, since the rerun uses the same profile.
func unpinnedDomain(cmd *cobra.Command) string {
	if cmd.Flags().Changed("domain") {
		return ""
	}
	if domain, ok := util.GetEnvDomain(); ok {
		return domain
	}
	if domain, valid := util.GetDomainFromFile(); valid {
		return domain
	}
	return ""
}

// instanceFlags are the --domain, --profile and --org a command suggested to the user needs to reach
// the same Infisical instance and organization as cmd. Credentials are never included.
func instanceFlags(cmd *cobra.Command) string {
	var flags string
	if cmd.Flags().Changed("domain") {
		domain, _ := cmd.Flags().GetString("domain")
		flags += " --domain " + util.SuggestedDomain(domain)
	} else if domain := unpinnedDomain(cmd); domain != "" {
		flags += " --domain " + util.SuggestedDomain(domain)
	}
	if profile, _ := cmd.Flags().GetString("profile"); profile != "" {
		flags += " --profile " + suggestedProfile(profile)
	} else if profile := strings.TrimSpace(os.Getenv(util.INFISICAL_PROFILE_ENV_NAME)); profile != "" {
		flags += " --profile " + suggestedProfile(profile)
	}
	if org, _ := cmd.Flags().GetString("org"); org != "" {
		flags += " --org " + util.SuggestedValue(org, "org")
	} else if org := strings.TrimSpace(os.Getenv(util.INFISICAL_ORG_ENV_NAME)); org != "" {
		flags += " --org " + util.SuggestedValue(org, "org")
	}
	return flags
}

func rerunValue(flag, value string) string {
	if flag == "profile" {
		return suggestedProfile(value)
	}
	return util.SuggestedValue(value, flag)
}

// suggestedProfile keeps any valid profile name, such as one a login derives from an email: its
// characters (@ . _ + -) are safe in a shell, and SuggestedValue would make it a placeholder.
func suggestedProfile(name string) string {
	if util.ValidateProfileName(name) == nil && util.RedactCredentials(name) == name {
		return name
	}
	return util.SuggestedValue(name, "profile")
}

// requireConfirmation gives cmd -y/--yes and makes it confirm before its Run deletes anything.
// describe says what the arguments would delete; when it returns false (missing input), Run reports
// the problem itself, as before.
func requireConfirmation(cmd *cobra.Command, describe func(cmd *cobra.Command, args []string) (destructiveAction, bool)) {
	addConfirmFlags(cmd)
	run := cmd.Run
	cmd.Run = func(cmd *cobra.Command, args []string) {
		if dryRun, _ := cmd.Flags().GetBool("dry-run"); dryRun {
			run(cmd, args)
			return
		}
		if action, ok := describe(cmd, args); ok {
			if err := confirmDestructive(cmd, args, action); err != nil {
				exitWithError(cmd, err)
				return
			}
			// The handler resolves its target again, and .infisical.yaml or the git branch can change
			// while the question waits, so it only runs if the target is still the one confirmed.
			if changed := scopeChange(action, describe, cmd, args); changed != nil {
				exitWithError(cmd, changed)
				return
			}
		}
		run(cmd, args)
	}
}

func scopeChange(confirmed destructiveAction, describe func(cmd *cobra.Command, args []string) (destructiveAction, bool), cmd *cobra.Command, args []string) error {
	now, ok := describe(cmd, args)
	if !ok {
		return errConfirmedTargetChanged(confirmed, scopeFlag{}, scopeFlag{})
	}
	for i, before := range confirmed.Scope {
		after := scopeFlag{Name: before.Name}
		if i < len(now.Scope) {
			after = now.Scope[i]
		}
		if after != before {
			return errConfirmedTargetChanged(confirmed, before, after)
		}
	}
	return nil
}
