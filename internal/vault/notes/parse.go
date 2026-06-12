package notes

import "strings"

// Parse takes a decrypted "extra" body and returns the note type, structured
// fields, and free-text Notes body.
//
// If the body does not begin with "NoteType:", it is a free-text note:
// Parse returns ("", nil, body). For typed notes the fields map is always
// non-nil (possibly empty), keyed by field name with the NoteType and
// Language lines excluded; unknown custom fields and unknown NoteType values
// are passed through as-is. Values split on the first ':' only, so they may
// themselves contain colons.
//
// The first line starting with "Notes:" ends the field section: everything
// after that prefix — including later lines that look like fields, and any
// trailing newline — is the Notes body, byte-for-byte. Field-section lines
// without a colon are tolerated and skipped, matching upstream behavior.
//
// For "NoteType:SSH Key", literal `\n` escapes in the Private Key value are
// converted back to real newlines (the inverse of Serialize).
//
// Round-trip property: Parse(Serialize(t, f, n)) == (t, f, n) for fields
// without empty values and without newlines in single-line values
// (project plan §6.4).
//
// Parse is lossy for non-canonical bodies: field order and skipped junk
// lines are not represented in the result, so Serialize(Parse(extra)) yields
// the canonical form, not necessarily the original bytes. The Language line
// is recoverable separately via ParseLanguage.
func Parse(extra string) (noteType string, fields map[string]string, notesBody string) {
	rest, ok := strings.CutPrefix(extra, "NoteType:")
	if !ok {
		return "", nil, extra
	}
	noteType, rest, ok = strings.Cut(rest, "\n")
	fields = map[string]string{}
	for ok {
		if body, found := strings.CutPrefix(rest, "Notes:"); found {
			notesBody = body
			break
		}
		var line string
		line, rest, ok = strings.Cut(rest, "\n")
		name, value, hasColon := strings.Cut(line, ":")
		if !hasColon || name == "Language" || name == "NoteType" {
			continue
		}
		fields[name] = value
	}
	if noteType == sshKeyNoteType {
		if v, found := fields[privateKeyField]; found {
			fields[privateKeyField] = strings.ReplaceAll(v, `\n`, "\n")
		}
	}
	return noteType, fields, notesBody
}

// ParseLanguage returns the value of the Language line in a typed note's
// decrypted "extra" body, or "en-US" when the body is untyped or carries no
// Language line. Like Parse, it only inspects the field section: a
// "Language:" line inside the Notes body does not count.
func ParseLanguage(extra string) string {
	rest, ok := strings.CutPrefix(extra, "NoteType:")
	if !ok {
		return defaultLanguage
	}
	_, rest, ok = strings.Cut(rest, "\n")
	for ok {
		if strings.HasPrefix(rest, "Notes:") {
			break
		}
		var line string
		line, rest, ok = strings.Cut(rest, "\n")
		if language, found := strings.CutPrefix(line, "Language:"); found {
			return language
		}
	}
	return defaultLanguage
}
