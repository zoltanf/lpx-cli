package cli

import (
	"github.com/spf13/cobra"

	"github.com/zoltanf/lpx-cli/internal/enterprise"
	"github.com/zoltanf/lpx-cli/internal/output"
)

// enterprisePingResult is the value rendered by `lpx enterprise ping`.
type enterprisePingResult struct {
	Status string `json:"status"`
	Users  int    `json:"users"`
}

var enterprisePingCmd = &cobra.Command{
	Use:   "ping",
	Short: "Validate enterprise credentials by counting all users",
	Long:  "Calls getuserdata with no filter and reports the number of LastPass users in the org. A successful response proves the cid+provhash credentials work.",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runEnterprisePing(cmd)
	},
}

func init() {
	enterpriseCmd.AddCommand(enterprisePingCmd)
}

// runEnterprisePing implements `lpx enterprise ping`.
func runEnterprisePing(cmd *cobra.Command) error {
	format, err := output.ParseFormat(GlobalFlags.OutputFormat)
	if err != nil {
		return err
	}
	client, err := enterpriseClient()
	if err != nil {
		return err
	}

	n, err := client.Ping(cmd.Context())
	if err != nil {
		return enterprise.TranslateError(err)
	}

	return output.Render(cmd.OutOrStdout(), enterprisePingResult{Status: "ok", Users: n},
		format, GlobalFlags.Query)
}
