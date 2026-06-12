package output

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// renderTable writes v as a human-readable table using text/tabwriter. data
// is the JSON encoding of v and supplies the column order (see flatten.go);
// pref, when non-empty, is the preferred column order extracted from the
// pre-query data (see reorderKeys).
//
// Layout rules: a slice of objects becomes a header row (uppercase, union of
// keys in encounter order) plus one row per element; a single object becomes
// KEY/value lines without a header; scalars and slices of scalars print one
// value per line; an empty slice or nil prints nothing.
func renderTable(w io.Writer, v any, data []byte, pref []string) error {
	switch t := v.(type) {
	case nil:
		return nil
	case map[string]any:
		keys, err := objectKeys(data)
		if err != nil {
			return err
		}
		keys = reorderKeys(keys, pref)
		tw := newTabWriter(w)
		for _, k := range keys {
			fmt.Fprintf(tw, "%s\t%s\n", strings.ToUpper(k), tableCell(t[k]))
		}
		return tw.Flush()
	case []any:
		if len(t) == 0 {
			return nil
		}
		rows, ok := asObjectSlice(t)
		if !ok {
			// Slice of scalars (e.g. a `[].name` projection): one
			// value per line.
			for _, item := range t {
				fmt.Fprintln(w, tableCell(item))
			}
			return nil
		}
		keys, err := unionKeys(data)
		if err != nil {
			return err
		}
		keys = reorderKeys(keys, pref)
		tw := newTabWriter(w)
		fmt.Fprintln(tw, strings.Join(upperAll(keys), "\t"))
		for _, row := range rows {
			fmt.Fprintln(tw, strings.Join(cellsFor(keys, row, tableCell), "\t"))
		}
		return tw.Flush()
	default:
		fmt.Fprintln(w, tableCell(v))
		return nil
	}
}

// tableCell formats v as a table cell: formatCell output, sanitized.
func tableCell(v any) string {
	return sanitizeCell(formatCell(v))
}

// cellSanitizer replaces the control characters that corrupt tabwriter
// alignment. "\r\n" comes first so a CRLF collapses to one space, not two.
var cellSanitizer = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\t", " ")

// sanitizeCell replaces tabs, newlines, and carriage returns in s with single
// spaces so cell content cannot break tabwriter column alignment. Table-only:
// CSV quotes these characters instead of altering them.
func sanitizeCell(s string) string {
	return cellSanitizer.Replace(s)
}

// newTabWriter returns the tabwriter used for all table output: two-space
// padding, left-aligned columns.
func newTabWriter(w io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
}
