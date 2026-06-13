package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/zoltanf/lpx-cli/internal/enterprise"
	"github.com/zoltanf/lpx-cli/internal/output"
)

var enterpriseUsersCmd = &cobra.Command{
	Use:   "users",
	Short: "Manage LastPass Enterprise users",
}

var (
	enterpriseUsersLsFilter string
	enterpriseUsersDelMode  string
)

// enterpriseUserRow is one `users ls` table row.
type enterpriseUserRow struct {
	Username  string `json:"username"`
	FullName  string `json:"fullname"`
	Disabled  bool   `json:"disabled"`
	LastLogin string `json:"last_login"`
}

// enterpriseMutationPreview is the --dry-run rendering of every enterprise
// mutation; unset fields are omitted.
type enterpriseMutationPreview struct {
	Action       string `json:"action"`
	Username     string `json:"username"`
	DeleteAction string `json:"delete_action,omitempty"`
	Group        string `json:"group,omitempty"`
}

var enterpriseUsersLsCmd = &cobra.Command{
	Use:   "ls",
	Short: "List enterprise users",
	Long: `Lists all users in the org via getuserdata.

--filter matches case-insensitively as a substring of the username — the
filtering happens client-side after fetching all users, because the API's own
username parameter is an exact-match lookup only.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runEnterpriseUsersLs(cmd)
	},
}

var enterpriseUsersShowCmd = &cobra.Command{
	Use:   "show <email>",
	Short: "Show details for one enterprise user",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runEnterpriseUsersShow(cmd, args[0])
	},
}

var enterpriseUsersDisableCmd = &cobra.Command{
	Use:   "disable <email>",
	Short: "Disable an enterprise user (disabled=true)",
	Long:  "Disables the user via the 'disableduser' API command. Prompts for confirmation unless -y; --dry-run previews without calling the API.",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runEnterpriseUsersSetDisabled(cmd, args[0], true)
	},
}

var enterpriseUsersEnableCmd = &cobra.Command{
	Use:   "enable <email>",
	Short: "Re-enable an enterprise user",
	Long:  "Re-enables a disabled user via the 'disableduser' API command. Enabling is not destructive, so no confirmation is asked; --dry-run previews without calling the API.",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runEnterpriseUsersSetDisabled(cmd, args[0], false)
	},
}

var enterpriseUsersDeleteCmd = &cobra.Command{
	Use:   "delete <email>",
	Short: "Deactivate, remove, or fully delete an enterprise user",
	Long: `Wraps the 'deluser' API command. --action is required:

  deactivate  block login but keep the account in the company
  remove      detach from the company, keep as personal account
  delete      destroy the account entirely

Prompts for confirmation unless -y; --dry-run previews without calling the API.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runEnterpriseUsersDelete(cmd, args[0])
	},
}

func init() {
	enterpriseUsersLsCmd.Flags().StringVar(&enterpriseUsersLsFilter, "filter", "", "filter users by case-insensitive username substring (e.g. '@example.com')")
	enterpriseUsersDeleteCmd.Flags().StringVar(&enterpriseUsersDelMode, "action", "", "deactivate|remove|delete (required)")
	_ = enterpriseUsersDeleteCmd.MarkFlagRequired("action")

	enterpriseUsersCmd.AddCommand(enterpriseUsersLsCmd)
	enterpriseUsersCmd.AddCommand(enterpriseUsersShowCmd)
	enterpriseUsersCmd.AddCommand(enterpriseUsersDisableCmd)
	enterpriseUsersCmd.AddCommand(enterpriseUsersEnableCmd)
	enterpriseUsersCmd.AddCommand(enterpriseUsersDeleteCmd)
	enterpriseCmd.AddCommand(enterpriseUsersCmd)
}

// runEnterpriseUsersLs implements `lpx enterprise users ls`.
func runEnterpriseUsersLs(cmd *cobra.Command) error {
	format, err := output.ParseFormat(GlobalFlags.OutputFormat)
	if err != nil {
		return err
	}
	client, err := enterpriseClient()
	if err != nil {
		return err
	}
	users, err := client.GetUsers(cmd.Context(), "")
	if err != nil {
		return enterprise.TranslateError(err)
	}

	filter := strings.ToLower(enterpriseUsersLsFilter)
	rows := make([]enterpriseUserRow, 0, len(users))
	for _, u := range users {
		if filter != "" && !strings.Contains(strings.ToLower(u.Username), filter) {
			continue
		}
		rows = append(rows, enterpriseUserRow{
			Username:  u.Username,
			FullName:  u.FullName,
			Disabled:  u.Disabled,
			LastLogin: u.LastLogin,
		})
	}
	return output.Render(cmd.OutOrStdout(), rows, format, GlobalFlags.Query)
}

// runEnterpriseUsersShow implements `lpx enterprise users show` via the
// API's exact-username lookup.
func runEnterpriseUsersShow(cmd *cobra.Command, email string) error {
	format, err := output.ParseFormat(GlobalFlags.OutputFormat)
	if err != nil {
		return err
	}
	client, err := enterpriseClient()
	if err != nil {
		return err
	}
	users, err := client.GetUsers(cmd.Context(), email)
	if err != nil {
		return enterprise.TranslateError(err)
	}
	// The server treats the filter as an exact lookup, but don't trust that
	// blindly — render only a username match, never an arbitrary first row.
	for _, u := range users {
		if strings.EqualFold(u.Username, email) {
			return output.Render(cmd.OutOrStdout(), u, format, GlobalFlags.Query)
		}
	}
	return fmt.Errorf("user %q not found (try `lpx enterprise users ls` to list users)", email)
}

// runEnterpriseUsersSetDisabled implements `users disable` (with
// confirmation — disabling locks someone out) and `users enable` (none —
// it is not destructive).
func runEnterpriseUsersSetDisabled(cmd *cobra.Command, email string, disabled bool) error {
	action, past := "enable", "Enabled"
	if disabled {
		action, past = "disable", "Disabled"
	}

	if GlobalFlags.DryRun {
		format, err := output.ParseFormat(GlobalFlags.OutputFormat)
		if err != nil {
			return err
		}
		preview := enterpriseMutationPreview{Action: action, Username: email}
		return output.Render(cmd.OutOrStdout(), preview, format, GlobalFlags.Query)
	}

	if disabled && !GlobalFlags.AssumeYes {
		fmt.Fprintf(cmd.ErrOrStderr(), "Disable %q? [y/N]: ", email)
		if !readConfirmation(cmd.InOrStdin()) {
			return errors.New("aborted")
		}
	}

	client, err := enterpriseClient()
	if err != nil {
		return err
	}
	if err := client.SetUserDisabled(cmd.Context(), email, disabled); err != nil {
		return enterprise.TranslateError(err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%s %s.\n", past, email)
	return nil
}

// deleteActions maps the --action flag values to deluser deleteaction codes.
var deleteActions = map[string]int{
	"deactivate": enterprise.DeleteActionDeactivate,
	"remove":     enterprise.DeleteActionRemove,
	"delete":     enterprise.DeleteActionDelete,
}

// runEnterpriseUsersDelete implements `lpx enterprise users delete`.
func runEnterpriseUsersDelete(cmd *cobra.Command, email string) error {
	mode := strings.ToLower(strings.TrimSpace(enterpriseUsersDelMode))
	action, ok := deleteActions[mode]
	if !ok {
		return fmt.Errorf("invalid --action %q (valid: deactivate, remove, delete)", enterpriseUsersDelMode)
	}

	if GlobalFlags.DryRun {
		format, err := output.ParseFormat(GlobalFlags.OutputFormat)
		if err != nil {
			return err
		}
		preview := enterpriseMutationPreview{Action: "delete", Username: email, DeleteAction: mode}
		return output.Render(cmd.OutOrStdout(), preview, format, GlobalFlags.Query)
	}

	if !GlobalFlags.AssumeYes {
		fmt.Fprintf(cmd.ErrOrStderr(), "Delete %q (action: %s)? [y/N]: ", email, mode)
		if !readConfirmation(cmd.InOrStdin()) {
			return errors.New("aborted")
		}
	}

	client, err := enterpriseClient()
	if err != nil {
		return err
	}
	if err := client.DeleteUser(cmd.Context(), email, action); err != nil {
		return enterprise.TranslateError(err)
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Deleted %s (action: %s).\n", email, mode)
	return nil
}
