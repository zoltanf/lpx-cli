package cli

import (
	"errors"

	"github.com/spf13/cobra"
)

var enterprisePingCmd = &cobra.Command{
	Use:   "ping",
	Short: "Validate enterprise credentials by counting all users",
	Long:  "Calls getuserdata with no filter and reports the number of LP users in the org. Implemented in milestone M5.",
	RunE: func(cmd *cobra.Command, args []string) error {
		return errors.New("not implemented yet — see project plan milestone M5")
	},
}

func init() {
	enterpriseCmd.AddCommand(enterprisePingCmd)
}
