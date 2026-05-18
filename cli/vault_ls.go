package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

var vaultLsCmd = &cobra.Command{
	Use:   "ls [path-glob]",
	Short: "List accounts in the vault",
	Long:  "Lists accounts matching the optional path-glob (e.g. 'Shared-IT/*'). Columns: id, group, name, username, last-modified. Implemented in milestone M1.",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M1")
	},
}

func init() {
	vaultCmd.AddCommand(vaultLsCmd)
}
