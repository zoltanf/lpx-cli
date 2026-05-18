// Package output renders values to stdout in the format chosen by the user
// (table on TTY, JSON when piped, plus YAML/CSV variants).
//
// M0 implementation is intentionally minimal: it dispatches on the format
// string and falls back to plain Println. M1+ swaps in a real table writer
// (e.g. tablewriter or lipgloss) and applies JMESPath filtering before render.
package output

// Format is the rendering format selected via the -o flag.
type Format string

const (
	FormatAuto  Format = ""
	FormatTable Format = "table"
	FormatJSON  Format = "json"
	FormatYAML  Format = "yaml"
	FormatCSV   Format = "csv"
)
