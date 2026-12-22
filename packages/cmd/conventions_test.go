package cmd

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// These are the rules from CLI.md that can be checked mechanically. They apply to every visible
// command under the trees in conventionRoots; hidden commands are kept only for backwards compatibility.

var (
	crudActions      = map[string]bool{"get": true, "create": true, "update": true, "delete": true}
	lifecycleActions = map[string]bool{"start": true, "stop": true, "install": true, "uninstall": true}
	workflowCommands = map[string]bool{"run": true, "export": true, "proxy": true, "mcp-gateway": true, "connect": true, "access": true, "verify-device": true, "doctor": true, "diagnostics": true}
	resourceActions  = map[string]bool{"revoke": true, "push": true, "pull": true, "issue": true, "renew": true, "rotate": true,
		"encrypt": true, "decrypt": true, "sign": true, "verify": true, "generate-mac": true, "verify-mac": true}
)

type conventionRule struct {
	id    string
	check func(cmd *cobra.Command) string
}

var conventionRules = []conventionRule{
	{"action", func(cmd *cobra.Command) string {
		if !cmd.Runnable() || cmd.HasAvailableSubCommands() {
			return ""
		}
		name := cmd.Name()
		if crudActions[name] || lifecycleActions[name] || workflowCommands[name] || resourceActions[name] {
			return ""
		}
		return fmt.Sprintf("%q is not an action from CLI.md (get, create, update, delete, a resource action such as revoke or encrypt, or a lifecycle or workflow command)", name)
	}},
	{"plural-resource", func(cmd *cobra.Command) string {
		if !cmd.HasAvailableSubCommands() || cmd.Parent() == RootCmd || strings.HasSuffix(cmd.Name(), "s") || isService(cmd) {
			return ""
		}
		return fmt.Sprintf("resource %q should be a plural noun", cmd.Name())
	}},
	{"args", func(cmd *cobra.Command) string {
		if cmd.Runnable() && cmd.Args == nil {
			return "runnable command has no Args check, so stray arguments are silently ignored"
		}
		return ""
	}},
	{"short", func(cmd *cobra.Command) string {
		if cmd.Short == "" {
			return "missing Short"
		}
		if strings.HasPrefix(cmd.Short, "Used ") {
			return fmt.Sprintf("Short %q should start with an imperative verb", cmd.Short)
		}
		return ""
	}},
	{"examples", func(cmd *cobra.Command) string {
		if !cmd.Runnable() {
			return ""
		}
		if strings.TrimSpace(cmd.Example) == "" {
			return "missing Example"
		}
		for _, line := range strings.Split(cmd.Example, "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "infisical ") {
				return fmt.Sprintf("example %q should start with `infisical `", line)
			}
		}
		return ""
	}},
	{"long-product-name", func(cmd *cobra.Command) string {
		if strings.Contains(cmd.Example, "infisical "+secretsManagerAlias+" ") {
			return "examples should use `infisical secrets-manager`, not the `sm` shorthand"
		}
		return ""
	}},
	{"output", func(cmd *cobra.Command) string {
		if !crudActions[cmd.Name()] || !cmd.Runnable() {
			return ""
		}
		if f := cmd.Flags().Lookup("output"); f == nil || f.Shorthand != "o" {
			return "missing -o/--output"
		}
		return ""
	}},
	{"confirm", func(cmd *cobra.Command) string {
		if cmd.Name() != "delete" || !cmd.Runnable() {
			return ""
		}
		if f := cmd.Flags().Lookup("yes"); f == nil || f.Shorthand != "y" {
			return "destructive command has no -y/--yes"
		}
		return ""
	}},
}

// A service is one long-running thing and not a set of items, so its name is singular
// (`secrets-manager airlock start`). Every command under it is a lifecycle action.
func isService(cmd *cobra.Command) bool {
	for _, sub := range cmd.Commands() {
		if sub.IsAvailableCommand() && !lifecycleActions[sub.Name()] {
			return false
		}
	}
	return true
}

// conventionExceptions lists commands that predate CLI.md, with the rules each one breaks. It is
// the remaining cleanup: remove an entry once the command is fixed. New commands must not be added.
var conventionExceptions = map[string][]string{
	"infisical secrets-manager dynamic-secrets lease":      {"plural-resource"},
	"infisical secrets-manager dynamic-secrets lease list": {"action"},
}

func visibleCommands(cmd *cobra.Command) []*cobra.Command {
	if cmd.Hidden {
		return nil
	}
	commands := []*cobra.Command{cmd}
	for _, child := range cmd.Commands() {
		commands = append(commands, visibleCommands(child)...)
	}
	return commands
}

var conventionRoots = [][]string{
	{secretsManagerCommandName},
	{"cert-manager", "applications"},
	{"cert-manager", "certificates"},
	{"kms", "keys"},
	{"kms", "projects"},
	{"kms", "kmip"},
}

func TestCommandConventions(t *testing.T) {
	var commands []*cobra.Command
	for _, root := range conventionRoots {
		commands = append(commands, visibleCommands(findCommand(t, root))...)
	}
	violations := map[string][]string{}
	for _, cmd := range commands {
		for _, rule := range conventionRules {
			if problem := rule.check(cmd); problem != "" {
				path := cmd.CommandPath()
				violations[path] = append(violations[path], rule.id)
				if !contains(conventionExceptions[path], rule.id) {
					t.Errorf("%s [%s]: %s (see CLI.md)", path, rule.id, problem)
				}
			}
		}
	}

	paths := make([]string, 0, len(conventionExceptions))
	for path := range conventionExceptions {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		for _, id := range conventionExceptions[path] {
			if !contains(violations[path], id) {
				t.Errorf("%s no longer breaks [%s]; remove it from conventionExceptions", path, id)
			}
		}
	}
}

func contains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
