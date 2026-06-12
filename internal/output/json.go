package output

import (
	"bytes"
	"encoding/json"
	"io"
)

// renderJSON re-indents the JSON-encoded value in data with 2-space indent
// and writes it to w with a trailing newline. Rendering from the encoded
// bytes (rather than a decoded map) preserves struct field order.
func renderJSON(w io.Writer, data []byte) error {
	var buf bytes.Buffer
	if err := json.Indent(&buf, data, "", "  "); err != nil {
		return err
	}
	buf.WriteByte('\n')
	_, err := w.Write(buf.Bytes())
	return err
}
