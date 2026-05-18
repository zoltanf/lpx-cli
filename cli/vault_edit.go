package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

var (
	vaultEditFields []string
	vaultEditRename string
	vaultEditNotes  string
)

var vaultEditCmd = &cobra.Command{
	Use:   "edit <id>",
	Short: "Edit a vault item in-place",
	Long:  "Updates fields, renames, or replaces the Notes body. Implemented in milestone M3.",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M3")
	},
}

func init() {
	vaultEditCmd.Flags().StringArrayVar(&vaultEditFields, "field", nil, "field update as Name=Value (repeatable)")
	vaultEditCmd.Flags().StringVar(&vaultEditRename, "rename", "", "new full path (e.g. 'Shared-IT/Renamed')")
	vaultEditCmd.Flags().StringVar(&vaultEditNotes, "notes", "", "replace the Notes body")
	vaultCmd.AddCommand(vaultEditCmd)
}
