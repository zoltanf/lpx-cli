package cli

import (
	"github.com/spf13/cobra"
	"github.com/zoltanf/lpx-cli/internal/lastpass"

	"github.com/zoltanf/lpx-cli/internal/auth"
	"github.com/zoltanf/lpx-cli/internal/output"
)

var vaultCmd = &cobra.Command{
	Use:   "vault",
	Short: "Personal-vault and shared-folder operations",
	Long:  "Commands that act on the signed-in user's own vault and any shared folders they can access. Auth is master-password + TOTP. See project plan §4 for the full surface.",
}

func init() {
	rootCmd.AddCommand(vaultCmd)
}

// vaultAccounts is the shared prologue of every vault data command (ls, show,
// and the upcoming add/edit/rm/shares): parse the -o format, open the vault
// client from the stored session, and fetch the accounts, translating
// transport errors into actionable messages.
func vaultAccounts(cmd *cobra.Command) (output.Format, []*lastpass.Account, error) {
	format, err := output.ParseFormat(GlobalFlags.OutputFormat)
	if err != nil {
		return output.FormatAuto, nil, err
	}
	ctx := cmd.Context()
	client, _, err := auth.VaultClient(ctx)
	if err != nil {
		return output.FormatAuto, nil, err
	}
	accounts, err := client.Accounts(ctx)
	if err != nil {
		return output.FormatAuto, nil, auth.TranslateVaultError(err)
	}
	return format, accounts, nil
}
