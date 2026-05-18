package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

var enterpriseUsersCmd = &cobra.Command{
	Use:   "users",
	Short: "Manage LastPass Enterprise users",
}

var (
	enterpriseUsersLsFilter string
	enterpriseUsersDelMode  string
)

var enterpriseUsersLsCmd = &cobra.Command{
	Use:   "ls",
	Short: "List enterprise users",
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M6")
	},
}

var enterpriseUsersShowCmd = &cobra.Command{
	Use:   "show <email>",
	Short: "Show details for one enterprise user",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M6")
	},
}

var enterpriseUsersDisableCmd = &cobra.Command{
	Use:   "disable <email>",
	Short: "Disable an enterprise user (disabled=true)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M6")
	},
}

var enterpriseUsersEnableCmd = &cobra.Command{
	Use:   "enable <email>",
	Short: "Re-enable an enterprise user",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M6")
	},
}

var enterpriseUsersDeleteCmd = &cobra.Command{
	Use:   "delete <email>",
	Short: "Deactivate, remove, or fully delete an enterprise user",
	Long:  "Wraps the 'deluser' API command. --action=deactivate (default), remove, or delete. Implemented in milestone M6.",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M6")
	},
}

func init() {
	enterpriseUsersLsCmd.Flags().StringVar(&enterpriseUsersLsFilter, "filter", "", "filter users by substring (e.g. '@example.com')")
	enterpriseUsersDeleteCmd.Flags().StringVar(&enterpriseUsersDelMode, "action", "deactivate", "deactivate|remove|delete")

	enterpriseUsersCmd.AddCommand(enterpriseUsersLsCmd)
	enterpriseUsersCmd.AddCommand(enterpriseUsersShowCmd)
	enterpriseUsersCmd.AddCommand(enterpriseUsersDisableCmd)
	enterpriseUsersCmd.AddCommand(enterpriseUsersEnableCmd)
	enterpriseUsersCmd.AddCommand(enterpriseUsersDeleteCmd)
	enterpriseCmd.AddCommand(enterpriseUsersCmd)
}
