// Package output renders command results to a writer in the format selected
// via the -o flag (table, json, yaml, csv), optionally filtered by a JMESPath
// query (-q) first.
//
// Every format operates on a JSON round-tripped view of the input value, so
// field names always come from `json` struct tags and stay consistent across
// formats. FormatAuto resolves to table when the writer is a terminal and to
// JSON otherwise, so `lpx vault ls -o json | jq '.[].name'` style pipelines
// work without flags.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Format is the rendering format selected via the -o flag.
type Format string

// Supported output formats. FormatAuto (the zero value) resolves to
// FormatTable when the writer is a terminal and FormatJSON otherwise.
const (
	FormatAuto  Format = ""
	FormatTable Format = "table"
	FormatJSON  Format = "json"
	FormatYAML  Format = "yaml"
	FormatCSV   Format = "csv"
)

// validFormats is the list shown in error messages for unknown formats.
const validFormats = "table, json, yaml, csv"

// ParseFormat converts a user-supplied -o flag value into a Format. The empty
// string parses to FormatAuto; matching is case-insensitive.
func ParseFormat(s string) (Format, error) {
	f := Format(strings.ToLower(strings.TrimSpace(s)))
	switch f {
	case FormatAuto, FormatTable, FormatJSON, FormatYAML, FormatCSV:
		return f, nil
	}
	return FormatAuto, fmt.Errorf("unknown output format %q (valid formats: %s)", s, validFormats)
}

// Render applies the optional JMESPath query to v, then renders it to w in
// the requested format. format FormatAuto means: table if w is a terminal,
// else JSON.
func Render(w io.Writer, v any, format Format, query string) error {
	if format == FormatAuto {
		if IsTerminal(w) {
			format = FormatTable
		} else {
			format = FormatJSON
		}
	}

	// Round-trip through JSON so every format sees json-tag field names,
	// and keep the encoded bytes: they preserve struct field order, which
	// table/CSV use for stable column ordering.
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode value: %w", err)
	}
	var val any
	if err := json.Unmarshal(data, &val); err != nil {
		return fmt.Errorf("decode value: %w", err)
	}

	if query != "" {
		val, err = ApplyQuery(val, query)
		if err != nil {
			return err
		}
		// Re-encode the query result so table/CSV column order is
		// derived from it (Go maps sort keys when marshaled, which
		// keeps the order deterministic).
		data, err = json.Marshal(val)
		if err != nil {
			return fmt.Errorf("encode query result: %w", err)
		}
	}

	switch format {
	case FormatJSON:
		return renderJSON(w, data)
	case FormatYAML:
		return renderYAML(w, data)
	case FormatTable:
		return renderTable(w, val, data)
	case FormatCSV:
		return renderCSV(w, val, data)
	default:
		return fmt.Errorf("unknown output format %q (valid formats: %s)", string(format), validFormats)
	}
}
