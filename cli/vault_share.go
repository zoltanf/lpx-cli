package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/zoltanf/lpx-cli/internal/auth"
	"github.com/zoltanf/lpx-cli/internal/output"
	"github.com/zoltanf/lpx-cli/internal/vault"
)

var vaultShareFlags struct {
	With         string
	AllowReshare bool
	Message      string
}

var vaultShareCmd = &cobra.Command{
	Use:   "share <id|name|path> --with <email>",
	Short: "Share a vault item with another LastPass user",
	Long: `Shares one vault item, resolved like 'vault show' (exact ID, then exact
path, then case-insensitive name), with a single recipient by email.

The item's fields are re-encrypted with a fresh per-share key, which is itself
encrypted with the recipient's public key — LastPass never sees the plaintext.
The recipient must have a LastPass account with a sharing key (i.e. has signed
in at least once); otherwise the share is refused with a clear error.

--allow-reshare lets the recipient share the item onward. --message attaches a
note. --dry-run previews the recipient and item without sending.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultShare(cmd, args[0])
	},
}

func init() {
	f := vaultShareCmd.Flags()
	f.StringVar(&vaultShareFlags.With, "with", "", "recipient email address (required)")
	f.BoolVar(&vaultShareFlags.AllowReshare, "allow-reshare", false, "allow the recipient to re-share the item")
	f.StringVar(&vaultShareFlags.Message, "message", "", "optional message to the recipient")
	vaultCmd.AddCommand(vaultShareCmd)
}

// sharePreview is the --dry-run rendering of a share.
type sharePreview struct {
	Action       string `json:"action"`
	ID           string `json:"id"`
	Path         string `json:"path"`
	With         string `json:"with"`
	AllowReshare bool   `json:"allow_reshare"`
}

func runVaultShare(cmd *cobra.Command, idOrName string) error {
	if vaultShareFlags.With == "" {
		return errors.New("--with <email> is required")
	}
	format, accounts, err := vaultAccounts(cmd)
	if err != nil {
		return err
	}
	account, err := vault.FindAccount(accounts, idOrName)
	if err != nil {
		return err
	}
	path := vault.FromAccount(account).FullPath

	if GlobalFlags.DryRun {
		preview := sharePreview{
			Action: "share", ID: account.ID, Path: path,
			With: vaultShareFlags.With, AllowReshare: vaultShareFlags.AllowReshare,
		}
		return output.Render(cmd.OutOrStdout(), preview, format, GlobalFlags.Query)
	}

	ctx := cmd.Context()
	client, _, err := auth.VaultClient(ctx)
	if err != nil {
		return err
	}
	if err := client.ShareItem(ctx, account, vaultShareFlags.With, vaultShareFlags.AllowReshare, vaultShareFlags.Message); err != nil {
		return auth.TranslateVaultError(err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Shared %q with %s.\n", path, vaultShareFlags.With)
	return nil
}
