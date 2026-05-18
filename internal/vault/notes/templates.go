// Package notes implements the LastPass Secure Note wire format: the 19
// template definitions, serializing structured fields into the encrypted
// "extra" body, and parsing that body back into fields.
//
// M0 stubs the package out; M2 fills it in per project plan §6.
package notes

// Template defines one Secure Note type (e.g. "Server", "SSH Key").
type Template struct {
	Name      string   // displayed name; rendered as NoteType:<this>
	ShortName string   // CLI flag value: --type=<this>
	Fields    []string // ordered field names; order matters for serialize round-trip
}

// Templates is populated in M2 with the 19 entries from upstream notes.c.
// Kept as a non-nil empty slice in M0 so callers can iterate safely.
var Templates = []Template{}
