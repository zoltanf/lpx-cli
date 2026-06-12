package output

import (
	"encoding/csv"
	"io"
	"strings"
)

// renderCSV writes v as CSV using the same flattening rules as the table
// renderer: a slice of objects becomes a header record plus one record per
// element, a single object becomes header plus one record, scalars and
// slices of scalars become single-field records. data is the JSON encoding
// of v and supplies the column order.
func renderCSV(w io.Writer, v any, data []byte) error {
	cw := csv.NewWriter(w)
	switch t := v.(type) {
	case nil:
		return nil
	case map[string]any:
		keys, err := objectKeys(data)
		if err != nil {
			return err
		}
		if err := cw.Write(upperAll(keys)); err != nil {
			return err
		}
		if err := cw.Write(cellsFor(keys, t)); err != nil {
			return err
		}
	case []any:
		if len(t) == 0 {
			return nil
		}
		rows, ok := asObjectSlice(t)
		if !ok {
			for _, item := range t {
				if err := cw.Write([]string{formatCell(item)}); err != nil {
					return err
				}
			}
			break
		}
		keys, err := unionKeys(data)
		if err != nil {
			return err
		}
		if err := cw.Write(upperAll(keys)); err != nil {
			return err
		}
		for _, row := range rows {
			if err := cw.Write(cellsFor(keys, row)); err != nil {
				return err
			}
		}
	default:
		if err := cw.Write([]string{formatCell(v)}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// cellsFor formats the values of row for the given keys, in key order.
func cellsFor(keys []string, row map[string]any) []string {
	cells := make([]string, len(keys))
	for i, k := range keys {
		cells[i] = formatCell(row[k])
	}
	return cells
}

// upperAll returns a copy of ss with every element uppercased.
func upperAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = strings.ToUpper(s)
	}
	return out
}
