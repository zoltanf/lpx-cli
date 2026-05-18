package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

var vaultLogoutCmd = &cobra.Command{
	Use:   "logout",
	Short: "Clear the persisted vault session",
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M1")
	},
}

func init() {
	vaultCmd.AddCommand(vaultLogoutCmd)
}
