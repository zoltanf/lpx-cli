package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zoltanf/lpx-cli/internal/auth"
	"github.com/zoltanf/lpx-cli/internal/output"
	"github.com/zoltanf/lpx-cli/internal/vault"
)

var vaultSharesCmd = &cobra.Command{
	Use:   "shares",
	Short: "Inspect shared folders accessible to the signed-in user",
}

// pendingShareName renders the name cell for a share whose sharing key has
// not been accepted yet (its real name is undecryptable until then).
func pendingShareName(id string) string {
	return fmt.Sprintf("(pending share %s)", id)
}

var vaultSharesLsCmd = &cobra.Command{
	Use:   "ls",
	Short: "List accessible shared folders",
	Long: "Lists every shared folder in the vault with its numeric id, read-only flag, " +
		"and item count. Pending shares (invitations not yet accepted by any LastPass " +
		"client) are listed by id only — open the folder once in the web vault to " +
		"accept them. Read-only: nothing is modified.",
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runVaultSharesLs(cmd)
	},
}

var vaultSharesMembersCmd = &cobra.Command{
	Use:   "members <folder>",
	Short: "List members of a shared folder and their access (read-only vs read-write)",
	Long: "Lists the users and groups of a shared folder with their permissions. " +
		"<folder> is the share name (incl. the Shared- prefix, case-insensitive) or " +
		"its numeric id as printed by `lpx vault shares ls`. Read-only: nothing is modified.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultSharesMembers(cmd, args[0])
	},
}

func init() {
	vaultSharesCmd.AddCommand(vaultSharesLsCmd)
	vaultSharesCmd.AddCommand(vaultSharesMembersCmd)
	vaultCmd.AddCommand(vaultSharesCmd)
}

// vaultShareInfos is the shared prologue of both shares subcommands: parse
// the -o format, open the vault client, fetch the raw blob once, and parse
// its SHAR chunks. The blob walk (not client.Accounts()) is deliberate:
// Accounts() neither exposes share ids/read-only flags nor tolerates pending
// shares.
func vaultShareInfos(cmd *cobra.Command) (output.Format, []vault.ShareInfo, *auth.StoredSession, error) {
	format, err := output.ParseFormat(GlobalFlags.OutputFormat)
	if err != nil {
		return output.FormatAuto, nil, nil, err
	}
	ctx := cmd.Context()
	client, stored, err := auth.VaultClient(ctx)
	if err != nil {
		return output.FormatAuto, nil, nil, err
	}
	blob, err := client.FetchEncryptedAccounts(ctx)
	if err != nil {
		return output.FormatAuto, nil, nil, auth.TranslateVaultError(err)
	}
	infos, err := vault.ParseShareList(blob, stored.EncryptionKey)
	if err != nil {
		return output.FormatAuto, nil, nil, err
	}
	return format, infos, stored, nil
}

// runVaultSharesLs implements `lpx vault shares ls`.
func runVaultSharesLs(cmd *cobra.Command) error {
	format, infos, _, err := vaultShareInfos(cmd)
	if err != nil {
		return err
	}
	shares := vault.BuildShares(infos)
	for i := range shares {
		if shares[i].Pending {
			shares[i].Name = pendingShareName(shares[i].ID)
		}
	}
	return output.Render(cmd.OutOrStdout(), shares, format, GlobalFlags.Query)
}

// runVaultSharesMembers implements `lpx vault shares members <folder>`.
func runVaultSharesMembers(cmd *cobra.Command, folder string) error {
	format, infos, stored, err := vaultShareInfos(cmd)
	if err != nil {
		return err
	}
	info, err := resolveShare(infos, folder)
	if err != nil {
		return err
	}

	// lastpass-go neither implements share.php getinfo nor exposes its http
	// transport, so the call goes out on a separate client seeded with the
	// same session cookies.
	httpClient, err := stored.HTTPClient()
	if err != nil {
		return err
	}
	members, err := vault.FetchMembers(cmd.Context(), httpClient, stored.BaseURL, info.ID)
	if err != nil {
		return fmt.Errorf("list members of %q: %w", folder, err)
	}
	return output.Render(cmd.OutOrStdout(), members, format, GlobalFlags.Query)
}

// resolveShare matches folder against the share names (case-insensitive
// exact) and ids. Pending shares are only matchable by id, and matching one
// is an error pointing at the web vault.
func resolveShare(infos []vault.ShareInfo, folder string) (vault.ShareInfo, error) {
	for _, info := range infos {
		if info.ID == folder || (!info.Pending && strings.EqualFold(info.Name, folder)) {
			if info.Pending {
				return vault.ShareInfo{}, fmt.Errorf(
					"share %s is pending — open the folder once in the web vault to accept it, then retry", info.ID)
			}
			return info, nil
		}
	}
	names := make([]string, 0, len(infos))
	for _, info := range infos {
		if info.Pending {
			names = append(names, pendingShareName(info.ID))
			continue
		}
		names = append(names, info.Name)
	}
	if len(names) == 0 {
		return vault.ShareInfo{}, fmt.Errorf("no shared folder %q: the vault contains no shared folders", folder)
	}
	return vault.ShareInfo{}, fmt.Errorf("no shared folder %q (available: %s)", folder, strings.Join(names, ", "))
}
