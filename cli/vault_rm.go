package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zoltanf/lpx-cli/internal/auth"
	"github.com/zoltanf/lpx-cli/internal/output"
	"github.com/zoltanf/lpx-cli/internal/vault"
)

var vaultRmCmd = &cobra.Command{
	Use:     "rm <id|name|path>",
	Aliases: []string{"delete"},
	Short:   "Delete a vault item",
	Long: `Deletes one vault item, resolved like 'vault show' (exact ID, then exact
path, then case-insensitive name).

A confirmation prompt (on stderr) is shown unless -y is given; anything but
y/yes aborts with a non-zero exit, so closed or empty stdin never deletes —
non-interactive callers must pass -y. --dry-run previews the deletion without
prompting or writing.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultRm(cmd, args[0])
	},
}

func init() {
	vaultCmd.AddCommand(vaultRmCmd)
}

// rmPreview is the --dry-run rendering of the deletion.
type rmPreview struct {
	Action string `json:"action"`
	ID     string `json:"id"`
	Path   string `json:"path"`
}

// runVaultRm implements `lpx vault rm`: resolve the target, then preview
// (--dry-run, no prompt), or confirm and delete via show_website.php.
func runVaultRm(cmd *cobra.Command, idOrName string) error {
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
		preview := rmPreview{Action: "delete", ID: account.ID, Path: path}
		return output.Render(cmd.OutOrStdout(), preview, format, GlobalFlags.Query)
	}

	if !GlobalFlags.AssumeYes {
		fmt.Fprintf(cmd.ErrOrStderr(), "Delete %q (id %s)? [y/N]: ", path, account.ID)
		if !readConfirmation(cmd.InOrStdin()) {
			// Pinned: a declined (or unreadable) confirmation exits non-zero.
			return errors.New("aborted")
		}
	}

	ctx := cmd.Context()
	client, _, err := auth.VaultClient(ctx)
	if err != nil {
		return err
	}
	if err := client.Delete(ctx, account); err != nil {
		return auth.TranslateVaultError(err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Deleted %q (id %s).\n", path, account.ID)
	return nil
}

// readConfirmation reads one line from in and reports whether it is an
// affirmative y/yes (case-insensitive). A read error — e.g. closed stdin in a
// pipeline without -y — counts as "no", so rm never blocks on or assumes
// consent it could not read.
func readConfirmation(in io.Reader) bool {
	line, _ := bufio.NewReader(in).ReadString('\n')
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes"
}
