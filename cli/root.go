package cli

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"
)

// Globals holds values for persistent flags applied at the root command and
// available to every subcommand. The shape is fixed in M0; subcommands inspect
// these fields rather than re-reading their flags.
type Globals struct {
	OutputFormat string
	Query        string
	DryRun       bool
	AssumeYes    bool
	Verbose      bool
}

// GlobalFlags is the package-level singleton populated by Cobra at parse time.
var GlobalFlags Globals

var rootCmd = &cobra.Command{
	Use:           "lpx",
	Short:         "LastPass CLI replacement",
	Long:          "lpx is a Go CLI that replaces the abandoned lastpass-cli (lpass). It handles vault operations (login, list, show, add, edit, delete) and LastPass Enterprise admin operations (users, groups).",
	SilenceUsage:  true,
	SilenceErrors: true,
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		level := slog.LevelInfo
		if GlobalFlags.Verbose {
			level = slog.LevelDebug
		}
		slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
	},
}

func init() {
	pf := rootCmd.PersistentFlags()
	pf.StringVarP(&GlobalFlags.OutputFormat, "output", "o", "", "output format: table|json|yaml|csv (default: table on TTY, json when piped)")
	pf.StringVarP(&GlobalFlags.Query, "query", "q", "", "JMESPath expression applied to output before rendering")
	pf.BoolVar(&GlobalFlags.DryRun, "dry-run", false, "preview the mutation without performing it")
	pf.BoolVarP(&GlobalFlags.AssumeYes, "yes", "y", false, "skip confirmation prompts")
	pf.BoolVarP(&GlobalFlags.Verbose, "verbose", "v", false, "enable verbose debug logging on stderr")
}

// Execute runs the root command. Errors are printed to stderr; the caller is
// responsible for translating a non-nil return into the process exit code.
func Execute() error {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		return err
	}
	return nil
}
