package output

import (
	"encoding/csv"
	"io"
)

// renderCSV writes v as CSV using the same flattening rules as the table
// renderer: a slice of objects becomes a header record plus one record per
// element, a single object becomes header plus one record, scalars and
// slices of scalars become single-field records. An empty slice or empty
// object emits nothing. data is the JSON encoding of v and supplies the
// column order; pref, when non-empty, is the preferred column order
// extracted from the pre-query data (see reorderKeys).
func renderCSV(w io.Writer, v any, data []byte, pref []string) error {
	cw := csv.NewWriter(w)
	switch t := v.(type) {
	case nil:
		return nil
	case map[string]any:
		keys, err := objectKeys(data)
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			return nil
		}
		keys = reorderKeys(keys, pref)
		if err := cw.Write(upperAll(keys)); err != nil {
			return err
		}
		if err := cw.Write(cellsFor(keys, t, formatCell)); err != nil {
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
		keys = reorderKeys(keys, pref)
		if err := cw.Write(upperAll(keys)); err != nil {
			return err
		}
		for _, row := range rows {
			if err := cw.Write(cellsFor(keys, row, formatCell)); err != nil {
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
