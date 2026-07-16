package cli

import (
	"bufio"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/zoltanf/lpx-cli/internal/lastpass"

	"github.com/zoltanf/lpx-cli/internal/auth"
	"github.com/zoltanf/lpx-cli/internal/output"
	"github.com/zoltanf/lpx-cli/internal/vault"
	"github.com/zoltanf/lpx-cli/internal/vault/notes"
)

// vaultAddOptions holds the flag values of `lpx vault add`.
type vaultAddOptions struct {
	Type           string
	Fields         []string
	Notes          string
	Username       string
	Password       string
	URL            string
	PasswordPrompt bool
}

// vaultAddFlags is the flag-bound singleton. Tests reset the whole struct
// between executions (see executeCmd); the field addresses Cobra binds to
// stay valid across the reset.
var vaultAddFlags vaultAddOptions

var vaultAddCmd = &cobra.Command{
	Use:   "add <path>",
	Short: "Create a vault item (Secure Note or password entry)",
	Long: `Creates a vault item at the given path (e.g. 'Shared-IT/VPN Configs/server1').
The last path segment is the item name; a first segment with the "Shared-"
prefix selects a shared folder, everything in between is the folder path.

Three modes:
  Secure Note     --type with one of the 19 template short names (server,
                  ssh-key, database, wifi, ...; --type=generic for a typed
                  free-text note). Set templated fields with repeatable
                  --field 'Name=Value'; --notes for the free-text body.
  password item   --username/--password/--url (no --type). Use
                  --password-prompt to read the password interactively
                  instead of putting it on the command line.
  free-text note  only --notes (no --type, no item flags).

--dry-run previews the item without writing anything.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultAdd(cmd, args[0])
	},
}

func init() {
	f := vaultAddCmd.Flags()
	f.StringVar(&vaultAddFlags.Type, "type", "", "Secure Note type (e.g. server, bank, ssh-key, generic)")
	f.StringArrayVar(&vaultAddFlags.Fields, "field", nil, "templated field as Name=Value (repeatable)")
	f.StringVar(&vaultAddFlags.Notes, "notes", "", "free-text Notes body")
	f.StringVar(&vaultAddFlags.Username, "username", "", "username (password-item mode)")
	f.StringVar(&vaultAddFlags.Password, "password", "", "password (password-item mode)")
	f.StringVar(&vaultAddFlags.URL, "url", "", "site URL (password-item mode)")
	f.BoolVar(&vaultAddFlags.PasswordPrompt, "password-prompt", false, "prompt for the password interactively (password-item mode)")
	vaultCmd.AddCommand(vaultAddCmd)
}

// addPreview is the --dry-run rendering of the item that would be created.
// Secret values are never shown: the password of a password item and the
// values of secret-named note fields (see secretFieldNames) are replaced with
// "(hidden)". Masking happens only in this preview — the account that would
// actually be written keeps the real values.
type addPreview struct {
	Action   string            `json:"action"`
	Path     string            `json:"path"`
	Share    string            `json:"share,omitempty"`
	Group    string            `json:"group,omitempty"`
	Name     string            `json:"name"`
	Type     string            `json:"type,omitempty"`
	Username string            `json:"username,omitempty"`
	Password string            `json:"password,omitempty"`
	URL      string            `json:"url,omitempty"`
	Fields   map[string]string `json:"fields,omitempty"`
	Notes    string            `json:"notes,omitempty"`
}

// hiddenValue replaces secret values in --dry-run output.
const hiddenValue = "(hidden)"

// deletedValue marks a field deletion (--field 'Name=') in the --dry-run
// preview of `vault edit`.
const deletedValue = "(deleted)"

// secretFieldNames lists the template field names (case-sensitive, exactly as
// they appear in the templates) whose values are masked with hiddenValue in
// the --dry-run preview.
var secretFieldNames = map[string]bool{
	"Password":      true,
	"Passphrase":    true,
	"Pin":           true,
	"Security Code": true,
	"Private Key":   true,
	"License Key":   true,
}

// maskSecretFields returns a copy of fields with the values of secret-named
// fields replaced by hiddenValue, for the --dry-run preview. The input map is
// never mutated — the real build keeps the original values.
func maskSecretFields(fields map[string]string) map[string]string {
	if fields == nil {
		return nil
	}
	masked := make(map[string]string, len(fields))
	for name, value := range fields {
		if secretFieldNames[name] && value != "" {
			value = hiddenValue
		}
		masked[name] = value
	}
	return masked
}

// runVaultAdd implements `lpx vault add`: validate flags, build the account
// offline, then either preview it (--dry-run, no network) or create it via
// show_website.php.
func runVaultAdd(cmd *cobra.Command, path string) error {
	format, err := output.ParseFormat(GlobalFlags.OutputFormat)
	if err != nil {
		return err
	}
	flags := vaultAddFlags

	itemFlagsGiven := flags.Username != "" || flags.Password != "" || flags.URL != "" || flags.PasswordPrompt
	if flags.Type != "" && itemFlagsGiven {
		return errors.New("cannot mix --type with --username/--password/--url/--password-prompt")
	}
	if flags.Password != "" && flags.PasswordPrompt {
		return errors.New("--password and --password-prompt are mutually exclusive")
	}
	fields, err := parseFieldFlags(flags.Fields)
	if err != nil {
		return err
	}
	if flags.Type == "" && len(fields) > 0 {
		return errors.New("--field requires --type")
	}

	var account *lastpass.Account
	preview := addPreview{Action: "create", Path: path, Type: flags.Type, Notes: flags.Notes}
	switch {
	case flags.Type != "":
		account, err = vault.BuildSecureNoteAccount(vault.AddSecureNoteParams{
			Path: path, TypeShort: flags.Type, Fields: fields, Notes: flags.Notes,
		})
		preview.Fields = maskSecretFields(fields)
	case itemFlagsGiven:
		password := flags.Password
		if flags.PasswordPrompt {
			password, err = readPassword(cmd, bufio.NewReader(cmd.InOrStdin()), "Password: ")
			if err != nil {
				return fmt.Errorf("read password: %w", err)
			}
		}
		account, err = vault.BuildPasswordAccount(vault.AddPasswordParams{
			Path: path, Username: flags.Username, Password: password, URL: flags.URL, Notes: flags.Notes,
		})
		preview.Username = flags.Username
		preview.URL = flags.URL
		if password != "" {
			preview.Password = hiddenValue
		}
	case flags.Notes != "":
		account, err = vault.BuildSecureNoteAccount(vault.AddSecureNoteParams{Path: path, Notes: flags.Notes})
	default:
		return errors.New("nothing to create — pass --type/--field for a Secure Note, " +
			"--username/--password/--url for a password item, or --notes for a free-text note")
	}
	if err != nil {
		return err
	}
	// Typo warnings only after the build succeeded: a build error must not be
	// preceded by notes about fields that were never going to be written. Both
	// the --dry-run path and the real write emit them.
	if flags.Type != "" {
		printCustomFieldNotes(cmd, flags.Type, fields)
	}

	if GlobalFlags.DryRun {
		preview.Share = account.Share
		preview.Group = account.Group
		preview.Name = account.Name
		return output.Render(cmd.OutOrStdout(), preview, format, GlobalFlags.Query)
	}

	ctx := cmd.Context()
	client, _, err := auth.VaultClient(ctx)
	if err != nil {
		return err
	}
	if err := client.Add(ctx, account); err != nil {
		return auth.TranslateVaultError(err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Created %q (id %s).\n", path, account.ID)
	return nil
}

// parseFieldFlags parses repeated --field values of the form Name=Value
// (split on the first '='). A value without '=' or a duplicate field name is
// an error.
func parseFieldFlags(raw []string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	fields := make(map[string]string, len(raw))
	for _, fv := range raw {
		name, value, ok := strings.Cut(fv, "=")
		if !ok || name == "" {
			return nil, fmt.Errorf("invalid --field %q: expected Name=Value", fv)
		}
		if _, dup := fields[name]; dup {
			return nil, fmt.Errorf("duplicate --field %q", name)
		}
		fields[name] = value
	}
	return fields, nil
}

// printCustomFieldNotes warns on stderr (in field-name order) about fields
// that are not part of the selected template: they are valid wire format and
// will be stored as custom fields, but they are also how a typo'd field name
// would slip through silently. Unknown short names are skipped here —
// BuildSecureNoteAccount turns them into a proper error.
func printCustomFieldNotes(cmd *cobra.Command, typeShort string, fields map[string]string) {
	tmpl, ok := notes.TemplateByShortName(typeShort)
	if !ok {
		return
	}
	templated := make(map[string]bool, len(tmpl.Fields))
	for _, name := range tmpl.Fields {
		templated[name] = true
	}
	var custom []string
	for name := range fields {
		if !templated[name] {
			custom = append(custom, name)
		}
	}
	sort.Strings(custom)
	for _, name := range custom {
		fmt.Fprintf(cmd.ErrOrStderr(),
			"note: field %q is not a %q template field; it will be stored as a custom field\n",
			name, tmpl.Name)
	}
}
