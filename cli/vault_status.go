package cli

import (
	"time"

	"github.com/spf13/cobra"

	"github.com/zoltanf/lpx-cli/internal/auth"
	"github.com/zoltanf/lpx-cli/internal/output"
)

// vaultStatus is the value rendered by `lpx vault status`.
type vaultStatus struct {
	Username      string `json:"username"`
	LoggedInSince string `json:"logged_in_since"`
	SessionAge    string `json:"session_age"`
	BaseURL       string `json:"base_url"`
}

var vaultStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show the logged-in user and session age",
	Long:  "Reports the persisted session's username, creation time, age, and server base URL. Local only: no request is sent to LastPass.",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultStatus(cmd)
	},
}

func init() {
	vaultCmd.AddCommand(vaultStatusCmd)
}

// runVaultStatus implements `lpx vault status` from the local session file.
func runVaultStatus(cmd *cobra.Command) error {
	s, err := auth.LoadSession()
	if err != nil {
		return err
	}
	format, err := output.ParseFormat(GlobalFlags.OutputFormat)
	if err != nil {
		return err
	}
	v := vaultStatus{
		Username:      s.Username,
		LoggedInSince: s.CreatedAt.Format(time.RFC3339),
		SessionAge:    time.Since(s.CreatedAt).Truncate(time.Second).String(),
		BaseURL:       s.BaseURL,
	}
	return output.Render(cmd.OutOrStdout(), v, format, GlobalFlags.Query)
}
