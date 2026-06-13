package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zoltanf/lpx-cli/internal/enterprise"
	"github.com/zoltanf/lpx-cli/internal/output"
)

var enterpriseGroupsCmd = &cobra.Command{
	Use:   "groups",
	Short: "Manage LastPass Enterprise groups",
}

var (
	enterpriseGroupsAddTo      string
	enterpriseGroupsRemoveFrom string
)

// enterpriseGroupRow is one `groups ls` table row.
type enterpriseGroupRow struct {
	Name    string `json:"name"`
	Members int    `json:"members"`
}

var enterpriseGroupsLsCmd = &cobra.Command{
	Use:   "ls",
	Short: "List all enterprise groups",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runEnterpriseGroupsLs(cmd)
	},
}

var enterpriseGroupsShowCmd = &cobra.Command{
	Use:   "show <name>",
	Short: "Show a group and its members",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runEnterpriseGroupsShow(cmd, args[0])
	},
}

var enterpriseGroupsAddUserCmd = &cobra.Command{
	Use:   "add-user <email>",
	Short: "Add a user to a group",
	Long:  "Adds the user to the group named by --to via the group-sync API command. Membership changes are reversible, so no confirmation is asked; --dry-run previews without calling the API.",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runEnterpriseGroupsChangeUser(cmd, args[0], enterpriseGroupsAddTo, true)
	},
}

var enterpriseGroupsRemoveUserCmd = &cobra.Command{
	Use:   "remove-user <email>",
	Short: "Remove a user from a group",
	Long:  "Removes the user from the group named by --from via the group-sync API command. Membership changes are reversible, so no confirmation is asked; --dry-run previews without calling the API.",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runEnterpriseGroupsChangeUser(cmd, args[0], enterpriseGroupsRemoveFrom, false)
	},
}

func init() {
	enterpriseGroupsAddUserCmd.Flags().StringVar(&enterpriseGroupsAddTo, "to", "", "target group name (required)")
	_ = enterpriseGroupsAddUserCmd.MarkFlagRequired("to")
	enterpriseGroupsRemoveUserCmd.Flags().StringVar(&enterpriseGroupsRemoveFrom, "from", "", "group name to remove from (required)")
	_ = enterpriseGroupsRemoveUserCmd.MarkFlagRequired("from")

	enterpriseGroupsCmd.AddCommand(enterpriseGroupsLsCmd)
	enterpriseGroupsCmd.AddCommand(enterpriseGroupsShowCmd)
	enterpriseGroupsCmd.AddCommand(enterpriseGroupsAddUserCmd)
	enterpriseGroupsCmd.AddCommand(enterpriseGroupsRemoveUserCmd)
	enterpriseCmd.AddCommand(enterpriseGroupsCmd)
}

// runEnterpriseGroupsLs implements `lpx enterprise groups ls`.
func runEnterpriseGroupsLs(cmd *cobra.Command) error {
	format, err := output.ParseFormat(GlobalFlags.OutputFormat)
	if err != nil {
		return err
	}
	client, err := enterpriseClient()
	if err != nil {
		return err
	}
	groups, err := client.GetGroups(cmd.Context())
	if err != nil {
		return enterprise.TranslateError(err)
	}

	rows := make([]enterpriseGroupRow, 0, len(groups))
	for _, g := range groups {
		rows = append(rows, enterpriseGroupRow{Name: g.Name, Members: len(g.Users)})
	}
	return output.Render(cmd.OutOrStdout(), rows, format, GlobalFlags.Query)
}

// runEnterpriseGroupsShow implements `lpx enterprise groups show`.
func runEnterpriseGroupsShow(cmd *cobra.Command, name string) error {
	format, err := output.ParseFormat(GlobalFlags.OutputFormat)
	if err != nil {
		return err
	}
	client, err := enterpriseClient()
	if err != nil {
		return err
	}
	groups, err := client.GetGroups(cmd.Context())
	if err != nil {
		return enterprise.TranslateError(err)
	}

	names := make([]string, 0, len(groups))
	for _, g := range groups {
		if g.Name == name {
			return output.Render(cmd.OutOrStdout(), g, format, GlobalFlags.Query)
		}
		names = append(names, g.Name)
	}
	if len(names) == 0 {
		return fmt.Errorf("group %q not found (the org has no groups)", name)
	}
	return fmt.Errorf("group %q not found (available: %s)", name, strings.Join(names, ", "))
}

// runEnterpriseGroupsChangeUser implements both `groups add-user` and
// `groups remove-user` via SyncGroups. No confirmation: membership changes
// are reversible (--dry-run still previews without any API call).
func runEnterpriseGroupsChangeUser(cmd *cobra.Command, email, group string, add bool) error {
	action, past, prep := "remove-user", "Removed", "from"
	if add {
		action, past, prep = "add-user", "Added", "to"
	}

	if GlobalFlags.DryRun {
		format, err := output.ParseFormat(GlobalFlags.OutputFormat)
		if err != nil {
			return err
		}
		preview := enterpriseMutationPreview{Action: action, Username: email, Group: group}
		return output.Render(cmd.OutOrStdout(), preview, format, GlobalFlags.Query)
	}

	client, err := enterpriseClient()
	if err != nil {
		return err
	}
	var addList, removeList []string
	if add {
		addList = []string{group}
	} else {
		removeList = []string{group}
	}
	if err := client.SyncGroups(cmd.Context(), email, addList, removeList); err != nil {
		return enterprise.TranslateError(err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%s %s %s %q.\n", past, email, prep, group)
	return nil
}
