package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

var vaultRmCmd = &cobra.Command{
	Use:     "rm <id>",
	Aliases: []string{"delete"},
	Short:   "Delete a vault item",
	Long:    "Prompts for confirmation unless -y is given. Honors --dry-run. Implemented in milestone M3.",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M3")
	},
}

func init() {
	vaultCmd.AddCommand(vaultRmCmd)
}
