package cli

import "github.com/spf13/cobra"

var enterpriseCmd = &cobra.Command{
	Use:   "enterprise",
	Short: "LastPass Enterprise admin operations (users, groups)",
	Long:  "Commands that act on the organization-wide LastPass Enterprise API. Auth is company-id + provisioning-hash, NOT the user's master password. Credentials load from ~/.lpx-cli/enterprise.env or the LPX_ENTERPRISE_CID / LPX_ENTERPRISE_PROVHASH env vars.",
}

func init() {
	rootCmd.AddCommand(enterpriseCmd)
}
