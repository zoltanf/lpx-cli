package output

import (
	"fmt"
	"io"
)

// RenderTable is an M0 placeholder. It prints rows in a primitive aligned
// form. M2+ replaces this with a real table writer.
func RenderTable(w io.Writer, headers []string, rows [][]string) error {
	if len(headers) > 0 {
		for i, h := range headers {
			if i > 0 {
				fmt.Fprint(w, "\t")
			}
			fmt.Fprint(w, h)
		}
		fmt.Fprintln(w)
	}
	for _, row := range rows {
		for i, c := range row {
			if i > 0 {
				fmt.Fprint(w, "\t")
			}
			fmt.Fprint(w, c)
		}
		fmt.Fprintln(w)
	}
	return nil
}
