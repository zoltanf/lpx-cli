package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zoltanf/lpx-cli/internal/auth"
	"github.com/zoltanf/lpx-cli/internal/lastpass"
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

var vaultSharesOffersCmd = &cobra.Command{
	Use:   "offers",
	Short: "List pending incoming share offers (items shared with you, not yet accepted)",
	Long: "Lists items other users have shared with you individually that you have not " +
		"accepted yet, with the sharer and the decrypted item name. Accept one with " +
		"`lpx vault shares accept`. Read-only: nothing is modified.",
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runVaultSharesOffers(cmd)
	},
}

var vaultSharesAcceptFlags struct{ Into string }

var vaultSharesAcceptCmd = &cobra.Command{
	Use:   "accept <id|name>",
	Short: "Accept a pending incoming share offer",
	Long: "Accepts an offer listed by `lpx vault shares offers`, resolved by exact item " +
		"id or case-insensitive name. The item is re-encrypted with your own vault key " +
		"and added to your vault. --into places it in a folder (default: the shared " +
		"group). --dry-run previews without accepting.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultSharesAccept(cmd, args[0])
	},
}

var vaultSharesRejectCmd = &cobra.Command{
	Use:   "reject <id|name>",
	Short: "Reject (decline) a pending incoming share offer",
	Long: "Declines an offer listed by `lpx vault shares offers`. Prompts for confirmation " +
		"unless -y. --dry-run previews without rejecting.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultSharesReject(cmd, args[0])
	},
}

func init() {
	vaultSharesCmd.AddCommand(vaultSharesLsCmd)
	vaultSharesCmd.AddCommand(vaultSharesMembersCmd)
	vaultSharesCmd.AddCommand(vaultSharesOffersCmd)
	vaultSharesAcceptCmd.Flags().StringVar(&vaultSharesAcceptFlags.Into, "into", "", "destination folder for the accepted item")
	vaultSharesCmd.AddCommand(vaultSharesAcceptCmd)
	vaultSharesCmd.AddCommand(vaultSharesRejectCmd)
	vaultCmd.AddCommand(vaultSharesCmd)
}

// offerView is one row of `lpx vault shares offers`.
type offerView struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	From  string `json:"from"`
	Group string `json:"group"`
}

// pendingShares opens the vault client and returns the pending incoming
// offers, translating transport/auth errors.
func pendingShares(cmd *cobra.Command) (*lastpass.Client, []lastpass.PendingShare, error) {
	ctx := cmd.Context()
	client, _, err := auth.VaultClient(ctx)
	if err != nil {
		return nil, nil, err
	}
	offers, err := client.ListPendingShares(ctx)
	if err != nil {
		return nil, nil, auth.TranslateVaultError(err)
	}
	return client, offers, nil
}

// findOffer resolves idOrName against the pending offers: exact aid first,
// then case-insensitive exact name (erroring on ambiguity).
func findOffer(offers []lastpass.PendingShare, idOrName string) (*lastpass.PendingShare, error) {
	for i := range offers {
		if offers[i].AID == idOrName {
			return &offers[i], nil
		}
	}
	var matches []*lastpass.PendingShare
	for i := range offers {
		if strings.EqualFold(offers[i].Name, idOrName) {
			matches = append(matches, &offers[i])
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return nil, fmt.Errorf("no pending share offer matches %q (see `lpx vault shares offers`)", idOrName)
	default:
		ids := make([]string, len(matches))
		for i, m := range matches {
			ids[i] = m.AID
		}
		return nil, fmt.Errorf("%q is ambiguous among offers %s — use the id", idOrName, strings.Join(ids, ", "))
	}
}

func runVaultSharesOffers(cmd *cobra.Command) error {
	format, err := output.ParseFormat(GlobalFlags.OutputFormat)
	if err != nil {
		return err
	}
	_, offers, err := pendingShares(cmd)
	if err != nil {
		return err
	}
	views := make([]offerView, 0, len(offers))
	for _, o := range offers {
		views = append(views, offerView{ID: o.AID, Name: o.Name, From: o.SharerEmail, Group: o.Group})
	}
	return output.Render(cmd.OutOrStdout(), views, format, GlobalFlags.Query)
}

func runVaultSharesAccept(cmd *cobra.Command, idOrName string) error {
	format, err := output.ParseFormat(GlobalFlags.OutputFormat)
	if err != nil {
		return err
	}
	client, offers, err := pendingShares(cmd)
	if err != nil {
		return err
	}
	offer, err := findOffer(offers, idOrName)
	if err != nil {
		return err
	}
	if GlobalFlags.DryRun {
		preview := map[string]string{"action": "accept", "id": offer.AID, "name": offer.Name, "from": offer.SharerEmail}
		return output.Render(cmd.OutOrStdout(), preview, format, GlobalFlags.Query)
	}
	if err := client.AcceptShare(cmd.Context(), offer.AID, vaultSharesAcceptFlags.Into); err != nil {
		return auth.TranslateVaultError(err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Accepted %q (id %s) from %s.\n", offer.Name, offer.AID, offer.SharerEmail)
	// The item's body and group persist, but LastPass does not store the item
	// name via the CLI accept path (see docs/individual-sharing.md), so the
	// vault entry lands with an empty name. Flag it so the user isn't surprised.
	fmt.Fprintf(cmd.ErrOrStderr(), "note: the accepted item's name may appear blank in your vault; its contents are intact.\n")
	return nil
}

func runVaultSharesReject(cmd *cobra.Command, idOrName string) error {
	format, err := output.ParseFormat(GlobalFlags.OutputFormat)
	if err != nil {
		return err
	}
	client, offers, err := pendingShares(cmd)
	if err != nil {
		return err
	}
	offer, err := findOffer(offers, idOrName)
	if err != nil {
		return err
	}
	if GlobalFlags.DryRun {
		preview := map[string]string{"action": "reject", "id": offer.AID, "name": offer.Name, "from": offer.SharerEmail}
		return output.Render(cmd.OutOrStdout(), preview, format, GlobalFlags.Query)
	}
	if !GlobalFlags.AssumeYes {
		fmt.Fprintf(cmd.ErrOrStderr(), "Reject share offer %q (id %s) from %s? [y/N]: ", offer.Name, offer.AID, offer.SharerEmail)
		if !readConfirmation(cmd.InOrStdin()) {
			return errors.New("aborted")
		}
	}
	if err := client.RejectShare(cmd.Context(), offer.AID); err != nil {
		return auth.TranslateVaultError(err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Rejected %q (id %s).\n", offer.Name, offer.AID)
	return nil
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
