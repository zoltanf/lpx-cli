package cli

import (
	"time"

	"github.com/spf13/cobra"

	"github.com/zoltanf/lpx-cli/internal/auth"
	"github.com/zoltanf/lpx-cli/internal/enterprise"
)

// enterpriseOptions holds the persistent flags shared by every enterprise
// subcommand.
type enterpriseOptions struct {
	// Throttle is the minimum delay between consecutive API requests
	// (plan §9 decision 3).
	Throttle time.Duration
}

// enterpriseFlags is populated by Cobra at parse time.
var enterpriseFlags = enterpriseOptions{Throttle: enterprise.DefaultThrottle}

var enterpriseCmd = &cobra.Command{
	Use:   "enterprise",
	Short: "LastPass Enterprise admin operations (users, groups)",
	Long:  "Commands that act on the organization-wide LastPass Enterprise API. Auth is company-id + provisioning-hash, NOT the user's master password. Credentials load from ~/.lpx-cli/enterprise.env or the LPX_ENTERPRISE_CID / LPX_ENTERPRISE_PROVHASH env vars.",
}

func init() {
	enterpriseCmd.PersistentFlags().DurationVar(&enterpriseFlags.Throttle, "throttle",
		enterprise.DefaultThrottle, "minimum delay between consecutive enterprise API requests")
	rootCmd.AddCommand(enterpriseCmd)
}

// enterpriseClient loads the cid+provhash credentials and builds the API
// client honoring LPX_BASE_URL and --throttle; shared by every enterprise
// leaf command.
func enterpriseClient() (*enterprise.Client, error) {
	creds, err := auth.LoadEnterpriseCreds()
	if err != nil {
		return nil, err
	}
	baseURL := auth.BaseURL()
	if err := auth.ValidateBaseURL(baseURL); err != nil {
		return nil, err
	}
	return enterprise.New(creds.CID, creds.ProvHash,
		enterprise.WithBaseURL(baseURL),
		enterprise.WithThrottle(enterpriseFlags.Throttle)), nil
}
