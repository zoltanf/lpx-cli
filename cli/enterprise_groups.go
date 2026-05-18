package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

var enterpriseGroupsCmd = &cobra.Command{
	Use:   "groups",
	Short: "Manage LastPass Enterprise groups",
}

var (
	enterpriseGroupsAddTo      string
	enterpriseGroupsRemoveFrom string
)

var enterpriseGroupsLsCmd = &cobra.Command{
	Use:   "ls",
	Short: "List all enterprise groups",
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M6")
	},
}

var enterpriseGroupsShowCmd = &cobra.Command{
	Use:   "show <name>",
	Short: "Show a group and its members",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M6")
	},
}

var enterpriseGroupsAddUserCmd = &cobra.Command{
	Use:   "add-user <email>",
	Short: "Add a user to a group",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M6")
	},
}

var enterpriseGroupsRemoveUserCmd = &cobra.Command{
	Use:   "remove-user <email>",
	Short: "Remove a user from a group",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M6")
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
