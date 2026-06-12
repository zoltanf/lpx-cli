package cli

import (
	"github.com/spf13/cobra"

	"github.com/zoltanf/lpx-cli/internal/auth"
	"github.com/zoltanf/lpx-cli/internal/output"
	"github.com/zoltanf/lpx-cli/internal/vault"
)

// lsRow is the trimmed listing shape rendered by `lpx vault ls`. Field order
// fixes the table/CSV column order; no omitempty so every row carries every
// key and `-o json | jq '.[].name'` style pipelines stay shape-stable.
type lsRow struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Path         string `json:"path"`
	Username     string `json:"username"`
	NoteType     string `json:"note_type"`
	LastModified string `json:"last_modified"`
}

var vaultLsCmd = &cobra.Command{
	Use:   "ls [path-glob]",
	Short: "List accounts in the vault",
	Long: "Lists accounts matching the optional path-glob against the item path " +
		"(Share/Group/Name). `*` does not cross `/`, `**` does (e.g. 'Shared-IT/*', " +
		"'Shared-*/**'). A pattern without glob characters is a case-insensitive " +
		"substring match. Read-only: nothing is modified.",
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		glob := ""
		if len(args) == 1 {
			glob = args[0]
		}
		return runVaultLs(cmd, glob)
	},
}

func init() {
	vaultCmd.AddCommand(vaultLsCmd)
}

// runVaultLs implements `lpx vault ls`: fetch, convert, filter, sort, render.
func runVaultLs(cmd *cobra.Command, glob string) error {
	format, err := output.ParseFormat(GlobalFlags.OutputFormat)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	client, _, err := auth.VaultClient(ctx)
	if err != nil {
		return err
	}
	accounts, err := client.Accounts(ctx)
	if err != nil {
		return auth.TranslateVaultError(err)
	}
	items, err := vault.Filter(vault.FromAccounts(accounts), glob)
	if err != nil {
		return err
	}
	vault.Sort(items)
	rows := make([]lsRow, 0, len(items))
	for _, it := range items {
		rows = append(rows, lsRow{
			ID:           it.ID,
			Name:         it.Name,
			Path:         it.FullPath,
			Username:     it.Username,
			NoteType:     it.NoteType,
			LastModified: it.LastModified,
		})
	}
	return output.Render(cmd.OutOrStdout(), rows, format, GlobalFlags.Query)
}
