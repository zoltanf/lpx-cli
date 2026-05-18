package cli

import (
	"encoding/json"
	"fmt"
	"runtime"

	"github.com/spf13/cobra"
)

// Version metadata. Overridden at release time via:
//
//	-ldflags "-X github.com/zoltanf/lpx-cli/cli.Version=v0.2.0
//	          -X github.com/zoltanf/lpx-cli/cli.Commit=abc1234
//	          -X github.com/zoltanf/lpx-cli/cli.BuildDate=2026-05-18T00:00:00Z"
var (
	Version   = "0.1.0-dev"
	Commit    = "none"
	BuildDate = "unknown"
)

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	RunE: func(cmd *cobra.Command, args []string) error {
		if GlobalFlags.OutputFormat == "json" {
			payload := map[string]string{
				"version":    Version,
				"commit":     Commit,
				"build_date": BuildDate,
				"go_version": runtime.Version(),
				"os":         runtime.GOOS,
				"arch":       runtime.GOARCH,
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetIndent("", "  ")
			return enc.Encode(payload)
		}
		fmt.Fprintf(cmd.OutOrStdout(),
			"lpx %s (%s, built %s, %s, %s/%s)\n",
			Version, Commit, BuildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH,
		)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(versionCmd)
}
