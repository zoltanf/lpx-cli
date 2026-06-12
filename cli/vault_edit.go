package cli

import (
	"bufio"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/zoltanf/lpx-cli/internal/auth"
	"github.com/zoltanf/lpx-cli/internal/output"
	"github.com/zoltanf/lpx-cli/internal/vault"
	"github.com/zoltanf/lpx-cli/internal/vault/notes"
)

// vaultEditOptions holds the flag values of `lpx vault edit`. Whether a
// scalar flag was given at all is read via cmd.Flags().Changed — an explicit
// empty value (e.g. --notes= with nothing after it) clears the target,
// absence keeps it.
type vaultEditOptions struct {
	Fields         []string
	Notes          string
	Username       string
	Password       string
	URL            string
	Rename         string
	PasswordPrompt bool
}

// vaultEditFlags is the flag-bound singleton; tests reset it (and the flags'
// Changed markers) between executions, see executeCmd.
var vaultEditFlags vaultEditOptions

var vaultEditCmd = &cobra.Command{
	Use:   "edit <id|name|path>",
	Short: "Edit a vault item in-place",
	Long: `Edits one vault item, resolved like 'vault show' (exact ID, then exact
path, then case-insensitive name).

For Secure Notes, repeatable --field 'Name=Value' sets or overwrites a field;
--field 'Name=' (empty value) deletes it. All other fields, custom fields,
and the Notes body are preserved unchanged. --notes replaces the free-text
body. Untyped (free-text) notes have no fields — only --notes applies.
Editing a typed note re-serializes it canonically: custom fields are written
in sorted order and unparseable junk lines are dropped, while templated
fields, custom fields, the Notes body, and the Language line are preserved.

For password items, use --username/--password/--url (--password-prompt reads
the password interactively); --notes replaces the notes.

--rename <new-path> moves/renames the item within the same share. Moving
between the personal vault and a shared folder (or between shared folders)
is not supported — delete and re-add instead.

--dry-run previews the update (secret values masked) without writing.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultEdit(cmd, args[0])
	},
}

func init() {
	f := vaultEditCmd.Flags()
	f.StringArrayVar(&vaultEditFlags.Fields, "field", nil, "field update as Name=Value (repeatable; empty value deletes the field)")
	f.StringVar(&vaultEditFlags.Notes, "notes", "", "replace the free-text Notes body")
	f.StringVar(&vaultEditFlags.Username, "username", "", "new username (password items)")
	f.StringVar(&vaultEditFlags.Password, "password", "", "new password (password items)")
	f.StringVar(&vaultEditFlags.URL, "url", "", "new site URL (password items)")
	f.StringVar(&vaultEditFlags.Rename, "rename", "", "new full path within the same share (e.g. 'Shared-IT/Renamed')")
	f.BoolVar(&vaultEditFlags.PasswordPrompt, "password-prompt", false, "prompt for the new password interactively (password items)")
	vaultCmd.AddCommand(vaultEditCmd)
}

// editPreview is the --dry-run rendering of the update. Changes maps each
// edited field to its new value with the masking policy of `vault add`
// applied: secret-named note fields and the password are "(hidden)".
type editPreview struct {
	Action  string            `json:"action"`
	ID      string            `json:"id"`
	Path    string            `json:"path"` // post-rename path
	Changes map[string]string `json:"changes"`
}

// runVaultEdit implements `lpx vault edit`: resolve the target, apply the
// flag edits onto the fetched account, then preview (--dry-run) or write the
// full re-encrypted account via show_website.php.
func runVaultEdit(cmd *cobra.Command, idOrName string) error {
	flags := vaultEditFlags
	changed := cmd.Flags().Changed

	anyEdit := len(flags.Fields) > 0 || changed("notes") || changed("username") ||
		changed("password") || changed("url") || flags.PasswordPrompt || changed("rename")
	if !anyEdit {
		return errors.New("nothing to edit — pass --field/--notes, --username/--password/--url, or --rename")
	}
	if changed("password") && flags.PasswordPrompt {
		return errors.New("--password and --password-prompt are mutually exclusive")
	}
	fieldUpdates, err := parseFieldFlags(flags.Fields)
	if err != nil {
		return err
	}

	format, accounts, err := vaultAccounts(cmd)
	if err != nil {
		return err
	}
	account, err := vault.FindAccount(accounts, idOrName)
	if err != nil {
		return err
	}

	isNote := vault.IsSecureNote(account)
	itemFlagsGiven := changed("username") || changed("password") || changed("url") || flags.PasswordPrompt
	if isNote && itemFlagsGiven {
		return errors.New("this item is a Secure Note — use --field/--notes instead of --username/--password/--url")
	}
	if !isNote && len(fieldUpdates) > 0 {
		return errors.New("this item is not a Secure Note; use --username/--password/--url")
	}

	changes := map[string]string{}
	// typeShort is set when a typed note was re-serialized; it triggers the
	// custom-field typo notes after all edits succeeded.
	var typeShort string

	if isNote && (len(fieldUpdates) > 0 || changed("notes")) {
		noteType, fields, body := notes.Parse(account.Notes)
		// The original language must survive the re-serialization — Parse
		// drops the Language line and Serialize would reset it to en-US.
		lang := notes.ParseLanguage(account.Notes)
		if changed("notes") {
			body = flags.Notes
			changes["notes"] = flags.Notes
		}
		if len(fieldUpdates) > 0 {
			if noteType == "" {
				return errors.New("untyped note has no fields; use --notes")
			}
			fields = mergeFields(fields, fieldUpdates)
			for name, value := range maskSecretFields(fieldUpdates) {
				if fieldUpdates[name] == "" {
					// A deletion previews as an explicit sentinel, not as a
					// confusing empty string (or "(hidden)" for secret names).
					value = deletedValue
				}
				changes[name] = value
			}
		}
		if noteType == "" {
			account.Notes = body
		} else {
			tmpl, ok := notes.TemplateByName(noteType)
			if !ok {
				return fmt.Errorf("note type %q is not a known template — edit this note in the LastPass web vault", noteType)
			}
			account.Notes, err = notes.SerializeWithLanguage(noteType, fields, body, lang)
			if err != nil {
				return err
			}
			typeShort = tmpl.ShortName
		}
	}

	if !isNote {
		if changed("username") {
			account.Username = flags.Username
			changes["username"] = flags.Username
		}
		password, passwordSet := flags.Password, changed("password")
		if flags.PasswordPrompt {
			password, err = readPassword(cmd, bufio.NewReader(cmd.InOrStdin()), "Password: ")
			if err != nil {
				return fmt.Errorf("read password: %w", err)
			}
			passwordSet = true
		}
		if passwordSet {
			account.Password = password
			changes["password"] = ""
			if password != "" {
				changes["password"] = hiddenValue
			}
		}
		if changed("url") {
			account.URL = flags.URL
			changes["url"] = flags.URL
		}
		if changed("notes") {
			account.Notes = flags.Notes
			changes["notes"] = flags.Notes
		}
	}

	if changed("rename") {
		oldPath := vault.FromAccount(account).FullPath
		share, group, name, err := vault.SplitPath(flags.Rename)
		if err != nil {
			return err
		}
		if share != account.Share {
			return fmt.Errorf("cannot move %q from %s to %s — moving between shares "+
				"is not supported; use `lpx vault rm` and `lpx vault add` instead",
				account.Name, displayShare(account.Share), displayShare(share))
		}
		account.Group, account.Name = group, name
		changes["rename"] = oldPath + " -> " + vault.FromAccount(account).FullPath
	}

	// Typo notes only after every edit was applied successfully — an error
	// above must not be preceded by notes about fields that were never going
	// to be written. Deletions (empty values) are not worth a note.
	if typeShort != "" {
		printCustomFieldNotes(cmd, typeShort, setFields(fieldUpdates))
	}

	newPath := vault.FromAccount(account).FullPath
	if GlobalFlags.DryRun {
		preview := editPreview{Action: "update", ID: account.ID, Path: newPath, Changes: changes}
		return output.Render(cmd.OutOrStdout(), preview, format, GlobalFlags.Query)
	}

	ctx := cmd.Context()
	client, _, err := auth.VaultClient(ctx)
	if err != nil {
		return err
	}
	if err := client.Update(ctx, account); err != nil {
		return auth.TranslateVaultError(err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Updated %q (id %s).\n", newPath, account.ID)
	return nil
}

// mergeFields returns a copy of existing with updates applied: a non-empty
// value sets or overwrites the field, an empty value deletes it (an empty
// value would be omitted by notes.Serialize anyway — the delete keeps the
// merged map honest). Neither input map is mutated.
func mergeFields(existing, updates map[string]string) map[string]string {
	merged := make(map[string]string, len(existing)+len(updates))
	for name, value := range existing {
		merged[name] = value
	}
	for name, value := range updates {
		if value == "" {
			delete(merged, name)
			continue
		}
		merged[name] = value
	}
	return merged
}

// setFields returns only the updates that set a value; deletions (empty
// values) are dropped so they never trigger a custom-field typo note.
func setFields(updates map[string]string) map[string]string {
	set := make(map[string]string, len(updates))
	for name, value := range updates {
		if value != "" {
			set[name] = value
		}
	}
	return set
}

// displayShare renders a share name for error messages; the personal vault
// (empty share) gets a readable label.
func displayShare(share string) string {
	if share == "" {
		return "the personal vault"
	}
	return fmt.Sprintf("shared folder %q", share)
}
