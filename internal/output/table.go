package output

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// renderTable writes v as a human-readable table using text/tabwriter. data
// is the JSON encoding of v and supplies the column order (see flatten.go).
//
// Layout rules: a slice of objects becomes a header row (uppercase, union of
// keys in encounter order) plus one row per element; a single object becomes
// KEY/value lines without a header; scalars and slices of scalars print one
// value per line; an empty slice or nil prints nothing.
func renderTable(w io.Writer, v any, data []byte) error {
	switch t := v.(type) {
	case nil:
		return nil
	case map[string]any:
		keys, err := objectKeys(data)
		if err != nil {
			return err
		}
		tw := newTabWriter(w)
		for _, k := range keys {
			fmt.Fprintf(tw, "%s\t%s\n", strings.ToUpper(k), formatCell(t[k]))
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
				fmt.Fprintln(w, formatCell(item))
			}
			return nil
		}
		keys, err := unionKeys(data)
		if err != nil {
			return err
		}
		tw := newTabWriter(w)
		fmt.Fprintln(tw, strings.ToUpper(strings.Join(keys, "\t")))
		for _, row := range rows {
			cells := make([]string, len(keys))
			for i, k := range keys {
				cells[i] = formatCell(row[k])
			}
			fmt.Fprintln(tw, strings.Join(cells, "\t"))
		}
		return tw.Flush()
	default:
		fmt.Fprintln(w, formatCell(v))
		return nil
	}
}

// newTabWriter returns the tabwriter used for all table output: two-space
// padding, left-aligned columns.
func newTabWriter(w io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
}
