package notes

// Parse takes a decrypted "extra" body and returns the note type, templated
// fields, and free-text Notes body. If the body does not begin with
// "NoteType:", it is treated as a free-text note: noteType="", fields=nil,
// notesBody=<entire body>.
//
// Round-trip property: Parse(Serialize(t, f, n)) == (t, f, n) for any inputs
// that don't contain newlines in templated values (project plan §6.4).
//
// M0: stub.
func Parse(_ string) (noteType string, fields map[string]string, notesBody string) {
	return "", nil, ""
}
