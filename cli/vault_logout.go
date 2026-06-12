package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/zoltanf/lpx-cli/internal/auth"
)

var vaultLogoutCmd = &cobra.Command{
	Use:   "logout",
	Short: "Invalidate the session server-side and clear it locally",
	Long:  "Calls the LastPass logout endpoint to invalidate the session, then removes session.json from the lpx config directory. Running it while logged out is not an error.",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultLogout(cmd)
	},
}

func init() {
	vaultCmd.AddCommand(vaultLogoutCmd)
}

// runVaultLogout implements `lpx vault logout`. A failed server-side logout
// only warns: the local session is cleared either way so the user is never
// stuck logged in. Success of the local clear is only claimed after
// ClearSession actually succeeded.
func runVaultLogout(cmd *cobra.Command) error {
	s, err := auth.LoadSession()
	if errors.Is(err, auth.ErrNotLoggedIn) {
		fmt.Fprintln(cmd.OutOrStdout(), "Not logged in.")
		return nil
	}
	if err != nil {
		return err
	}

	if client, cerr := s.Client(cmd.Context()); cerr != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not rebuild client: %v\n", cerr)
	} else if lerr := client.Logout(cmd.Context()); lerr != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: could not reach server for logout: %v\n", lerr)
	}

	if err := auth.ClearSession(); err != nil {
		return err
	}
	fmt.Fprintln(cmd.OutOrStdout(), "Logged out.")
	return nil
}
