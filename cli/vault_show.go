package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

var vaultShowCmd = &cobra.Command{
	Use:   "show <id|name>",
	Short: "Pretty-print a single vault item",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M1")
	},
}

func init() {
	vaultCmd.AddCommand(vaultShowCmd)
}
