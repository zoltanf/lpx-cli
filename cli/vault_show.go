package cli

import (
	"github.com/spf13/cobra"

	"github.com/zoltanf/lpx-cli/internal/output"
	"github.com/zoltanf/lpx-cli/internal/vault"
)

var vaultShowCmd = &cobra.Command{
	Use:   "show <id|name|path>",
	Short: "Pretty-print a single vault item",
	Long: "Shows the full detail of one item, password included. The argument is " +
		"resolved as exact ID first, then exact path (Share/Group/Name), then " +
		"case-insensitive name; an ambiguous name lists the candidate IDs. " +
		"Read-only: nothing is modified.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultShow(cmd, args[0])
	},
}

func init() {
	vaultCmd.AddCommand(vaultShowCmd)
}

// runVaultShow implements `lpx vault show`: fetch, resolve, render detail.
func runVaultShow(cmd *cobra.Command, idOrName string) error {
	format, accounts, err := vaultAccounts(cmd)
	if err != nil {
		return err
	}
	a, err := vault.FindAccount(accounts, idOrName)
	if err != nil {
		return err
	}
	return output.Render(cmd.OutOrStdout(), vault.DetailFromAccount(a), format, GlobalFlags.Query)
}
