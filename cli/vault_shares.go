package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

var vaultSharesCmd = &cobra.Command{
	Use:   "shares",
	Short: "Inspect shared folders accessible to the signed-in user",
}

var vaultSharesLsCmd = &cobra.Command{
	Use:   "ls",
	Short: "List accessible shared folders",
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M4")
	},
}

var vaultSharesMembersCmd = &cobra.Command{
	Use:   "members <folder>",
	Short: "List members of a shared folder and their access (read-only vs read-write)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M4")
	},
}

func init() {
	vaultSharesCmd.AddCommand(vaultSharesLsCmd)
	vaultSharesCmd.AddCommand(vaultSharesMembersCmd)
	vaultCmd.AddCommand(vaultSharesCmd)
}
