package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

var (
	vaultAddType   string
	vaultAddFields []string
	vaultAddNotes  string
)

var vaultAddCmd = &cobra.Command{
	Use:   "add <path>",
	Short: "Create a vault item (Secure Note or password entry)",
	Long: `Creates a vault item at the given path (e.g. 'Shared-IT/VPN Configs/server1').

For typed Secure Notes, pass --type with one of: server, bank, credit-card,
database, email, ssh-key, wifi, software-license, etc. (see project plan §6.3
for the full list of 19 templates). Use --field 'Name=Value' repeatedly to set
templated fields; --notes for the free-text body.

Implemented in milestone M2.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M2")
	},
}

func init() {
	vaultAddCmd.Flags().StringVar(&vaultAddType, "type", "", "Secure Note type (e.g. server, bank, ssh-key, generic)")
	vaultAddCmd.Flags().StringArrayVar(&vaultAddFields, "field", nil, "templated field as Name=Value (repeatable)")
	vaultAddCmd.Flags().StringVar(&vaultAddNotes, "notes", "", "free-text Notes body")
	vaultCmd.AddCommand(vaultAddCmd)
}
