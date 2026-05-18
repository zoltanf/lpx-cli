package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

var vaultStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show the logged-in user and session age",
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M1")
	},
}

func init() {
	vaultCmd.AddCommand(vaultStatusCmd)
}
