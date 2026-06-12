package notes

import (
	"fmt"
	"sort"
	"strings"
)

// privateKeyField is the one templated field (SSH Key only) whose value may
// span multiple lines on the wire, encoded with literal `\n` escapes so it
// stays on a single physical line (upstream notes.c, note_field_is_multiline).
const privateKeyField = "Private Key"

// sshKeyNoteType is the display name of the template that carries the
// multi-line Private Key field.
const sshKeyNoteType = "SSH Key"

// defaultLanguage is the Language line value LastPass clients write by
// default; ParseLanguage falls back to it and SerializeWithLanguage
// substitutes it for an empty language.
const defaultLanguage = "en-US"

// Serialize renders a Secure Note's structured fields into the "extra" body
// string that LastPass expects, ready for AES-CBC encryption:
//
//	NoteType:<Type Name>
//	Language:en-US
//	<FieldName>:<single-line value>
//	Notes:<free-text body, may contain newlines>
//
// noteType is the template display name (e.g. "SSH Key"). fields is keyed by
// field name; keys matching the template are written first in template order,
// remaining (custom) keys follow in sorted order so output is deterministic.
// Fields with empty values are omitted entirely, as is the Notes line when
// notesBody is empty. Line endings are Unix \n and no trailing newline is
// appended after the Notes body — it is preserved byte-for-byte.
//
// For SSH Key notes, real newlines in the Private Key value are escaped to
// the two-character sequence `\n` so the field stays on one line; Parse
// reverses this.
//
// Serialize returns an error if noteType is not a known template name, if a
// field name contains ':' or a newline or collides with the reserved
// NoteType/Language/Notes lines, or if any other single-line field value
// contains a newline.
//
// Serialize is canonicalizing: re-serializing a parsed note may reorder
// custom fields (sorted) and drops anything Parse skipped (e.g. junk lines
// without a colon). Templated fields, custom fields, and the Notes body are
// preserved; the Language line is fixed to en-US — use SerializeWithLanguage
// to carry a parsed note's original language through an edit.
func Serialize(noteType string, fields map[string]string, notesBody string) (string, error) {
	return SerializeWithLanguage(noteType, fields, notesBody, defaultLanguage)
}

// SerializeWithLanguage is Serialize with an explicit Language line value;
// an empty language falls back to en-US. Same validation and canonical
// ordering rules as Serialize. It is the inverse of Parse+ParseLanguage for
// well-formed bodies.
func SerializeWithLanguage(noteType string, fields map[string]string, notesBody, language string) (string, error) {
	if language == "" {
		language = defaultLanguage
	}
	tmpl, ok := TemplateByName(noteType)
	if !ok {
		return "", fmt.Errorf("unknown note type %q", noteType)
	}

	for name, value := range fields {
		switch name {
		case "NoteType", "Language", "Notes":
			return "", fmt.Errorf("field name %q is reserved", name)
		}
		if strings.ContainsAny(name, ":\n") {
			return "", fmt.Errorf("field name %q must not contain ':' or newline", name)
		}
		multiline := noteType == sshKeyNoteType && name == privateKeyField
		if !multiline && strings.Contains(value, "\n") {
			return "", fmt.Errorf("field %q: value must not contain a newline", name)
		}
	}

	lines := []string{"NoteType:" + noteType, "Language:" + language}

	appendField := func(name string) {
		value := fields[name]
		if value == "" {
			return
		}
		if noteType == sshKeyNoteType && name == privateKeyField {
			value = strings.ReplaceAll(value, "\n", `\n`)
		}
		lines = append(lines, name+":"+value)
	}

	templated := make(map[string]bool, len(tmpl.Fields))
	for _, name := range tmpl.Fields {
		templated[name] = true
		if _, ok := fields[name]; ok {
			appendField(name)
		}
	}

	custom := make([]string, 0, len(fields))
	for name := range fields {
		if !templated[name] {
			custom = append(custom, name)
		}
	}
	sort.Strings(custom)
	for _, name := range custom {
		appendField(name)
	}

	if notesBody != "" {
		lines = append(lines, "Notes:"+notesBody)
	}
	return strings.Join(lines, "\n"), nil
}
