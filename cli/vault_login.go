package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

var vaultLoginCmd = &cobra.Command{
	Use:   "login [username]",
	Short: "Log into a LastPass vault (interactive prompts for password + TOTP)",
	Long:  "Prompts for password and TOTP, derives the encryption key, and persists the session to the lpx config directory. Implemented in milestone M1.",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M1")
	},
}

func init() {
	vaultCmd.AddCommand(vaultLoginCmd)
}
