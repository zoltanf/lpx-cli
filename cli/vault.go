package cli

import "github.com/spf13/cobra"

var vaultCmd = &cobra.Command{
	Use:   "vault",
	Short: "Personal-vault and shared-folder operations",
	Long:  "Commands that act on the signed-in user's own vault and any shared folders they can access. Auth is master-password + TOTP. See project plan §4 for the full surface.",
}

func init() {
	rootCmd.AddCommand(vaultCmd)
}
