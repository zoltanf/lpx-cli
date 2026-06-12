package notes_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/zoltanf/lpx-cli/internal/vault/notes"
)

// --- Templates ---

func TestTemplatesCount(t *testing.T) {
	if got := len(notes.Templates); got != 19 {
		t.Fatalf("len(Templates) = %d, want 19", got)
	}
}

func TestTemplatesFirstAndLast(t *testing.T) {
	first := notes.Templates[0]
	if first.Name != "American Express" || first.ShortName != "amex" || first.Fields != nil {
		t.Errorf("Templates[0] = %+v, want {American Express amex []}", first)
	}
	last := notes.Templates[len(notes.Templates)-1]
	if last.Name != "Generic" || last.ShortName != "generic" || last.Fields != nil {
		t.Errorf("Templates[last] = %+v, want {Generic generic []}", last)
	}
}

func TestTemplateByShortName(t *testing.T) {
	tmpl, ok := notes.TemplateByShortName("ssh-key")
	if !ok {
		t.Fatal(`TemplateByShortName("ssh-key") not found`)
	}
	if tmpl.Name != "SSH Key" {
		t.Errorf("Name = %q, want %q", tmpl.Name, "SSH Key")
	}
	wantFields := []string{"Bit Strength", "Format", "Passphrase", "Private Key", "Public Key", "Hostname", "Date"}
	if !reflect.DeepEqual(tmpl.Fields, wantFields) {
		t.Errorf("Fields = %v, want %v", tmpl.Fields, wantFields)
	}
	if _, ok := notes.TemplateByShortName("no-such-type"); ok {
		t.Error(`TemplateByShortName("no-such-type") = found, want not found`)
	}
}

func TestTemplateByName(t *testing.T) {
	tmpl, ok := notes.TemplateByName("Driver's License")
	if !ok {
		t.Fatal(`TemplateByName("Driver's License") not found`)
	}
	if tmpl.ShortName != "drivers-license" {
		t.Errorf("ShortName = %q, want %q", tmpl.ShortName, "drivers-license")
	}
	if _, ok := notes.TemplateByName("ssh-key"); ok {
		t.Error("TemplateByName must match display names, not short names")
	}
}

func TestShortNames(t *testing.T) {
	got := notes.ShortNames()
	if len(got) != len(notes.Templates) {
		t.Fatalf("len(ShortNames()) = %d, want %d", len(got), len(notes.Templates))
	}
	for i, tmpl := range notes.Templates {
		if got[i] != tmpl.ShortName {
			t.Errorf("ShortNames()[%d] = %q, want %q (Templates order)", i, got[i], tmpl.ShortName)
		}
	}
}

// --- Serialize ---

func TestSerializeServer(t *testing.T) {
	got, err := notes.Serialize("Server", map[string]string{
		"Hostname": "db01.example.com",
		"Username": "admin",
		"Password": "s3cret",
	}, "primary database host")
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	want := "NoteType:Server\n" +
		"Language:en-US\n" +
		"Hostname:db01.example.com\n" +
		"Username:admin\n" +
		"Password:s3cret\n" +
		"Notes:primary database host"
	if got != want {
		t.Errorf("Serialize =\n%q\nwant\n%q", got, want)
	}
}

func TestSerializeUnknownNoteType(t *testing.T) {
	if _, err := notes.Serialize("Bogus Type", nil, ""); err == nil {
		t.Error("Serialize with unknown note type: want error, got nil")
	}
}

func TestSerializeOmitsEmptyFields(t *testing.T) {
	got, err := notes.Serialize("Server", map[string]string{
		"Hostname": "h",
		"Username": "",
		"Password": "",
	}, "")
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	want := "NoteType:Server\nLanguage:en-US\nHostname:h"
	if got != want {
		t.Errorf("Serialize =\n%q\nwant\n%q (empty fields and empty Notes omitted, no trailing newline)", got, want)
	}
}

func TestSerializeNotesBodyMultiline(t *testing.T) {
	body := "line one\nline two\n\nHostname:looks-like-a-field\ntrailing\n"
	got, err := notes.Serialize("Generic", nil, body)
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	want := "NoteType:Generic\nLanguage:en-US\nNotes:" + body
	if got != want {
		t.Errorf("Serialize =\n%q\nwant\n%q (Notes kept verbatim, no extra trailing newline)", got, want)
	}
}

func TestSerializeRejectsNewlineInValue(t *testing.T) {
	if _, err := notes.Serialize("Server", map[string]string{"Hostname": "a\nb"}, ""); err == nil {
		t.Error("newline in single-line field value: want error, got nil")
	}
	// Custom (non-template) fields are single-line too.
	if _, err := notes.Serialize("Server", map[string]string{"My Field": "a\nb"}, ""); err == nil {
		t.Error("newline in custom field value: want error, got nil")
	}
}

func TestSerializeRejectsBadFieldNames(t *testing.T) {
	for _, name := range []string{"Bad:Name", "Bad\nName", "NoteType", "Language", "Notes"} {
		if _, err := notes.Serialize("Generic", map[string]string{name: "v"}, ""); err == nil {
			t.Errorf("field name %q: want error, got nil", name)
		}
	}
}

func TestSerializeValueMayContainColon(t *testing.T) {
	got, err := notes.Serialize("Server", map[string]string{"Hostname": "host:8080"}, "")
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	if !strings.Contains(got, "Hostname:host:8080") {
		t.Errorf("Serialize = %q, want it to contain %q", got, "Hostname:host:8080")
	}
}

func TestSerializeSSHKeyPrivateKeyEscaped(t *testing.T) {
	got, err := notes.Serialize("SSH Key", map[string]string{
		"Private Key": "-----BEGIN KEY-----\nabc\n-----END KEY-----",
		"Public Key":  "ssh-ed25519 AAAA",
	}, "")
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	want := "NoteType:SSH Key\n" +
		"Language:en-US\n" +
		`Private Key:-----BEGIN KEY-----\nabc\n-----END KEY-----` + "\n" +
		"Public Key:ssh-ed25519 AAAA"
	if got != want {
		t.Errorf("Serialize =\n%q\nwant\n%q (Private Key newlines escaped to literal \\n)", got, want)
	}
	if strings.Count(got, "\n") != 3 {
		t.Errorf("Private Key must stay on one line; got %d real newlines, want 3", strings.Count(got, "\n"))
	}
}

func TestSerializeCustomFieldsAfterTemplatedSorted(t *testing.T) {
	fields := map[string]string{
		"Username": "u",
		"Hostname": "h",
		"Zeta":     "z",
		"Alpha":    "a",
	}
	got, err := notes.Serialize("Server", fields, "")
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	want := "NoteType:Server\n" +
		"Language:en-US\n" +
		"Hostname:h\n" +
		"Username:u\n" +
		"Alpha:a\n" +
		"Zeta:z"
	if got != want {
		t.Errorf("Serialize =\n%q\nwant\n%q (templated in template order, custom sorted after)", got, want)
	}
}

func TestSerializeDeterministic(t *testing.T) {
	fields := map[string]string{"Zeta": "z", "Mid": "m", "Alpha": "a", "Hostname": "h"}
	first, err := notes.Serialize("Server", fields, "n")
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	for i := 0; i < 20; i++ {
		got, err := notes.Serialize("Server", fields, "n")
		if err != nil {
			t.Fatalf("Serialize: %v", err)
		}
		if got != first {
			t.Fatalf("Serialize not deterministic:\nfirst %q\nrun %d %q", first, i, got)
		}
	}
}

func TestSerializeNoCRLF(t *testing.T) {
	got, err := notes.Serialize("Server", map[string]string{"Hostname": "h"}, "a\nb")
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	if strings.Contains(got, "\r") {
		t.Errorf("Serialize output contains \\r: %q", got)
	}
}

// --- Parse ---

func TestParseFreeText(t *testing.T) {
	body := "just some text\nwith lines\nkey:value looking line"
	noteType, fields, notesBody := notes.Parse(body)
	if noteType != "" || fields != nil || notesBody != body {
		t.Errorf("Parse(free text) = (%q, %v, %q), want (\"\", nil, %q)", noteType, fields, notesBody, body)
	}
}

func TestParseGenericMinimal(t *testing.T) {
	noteType, fields, notesBody := notes.Parse("NoteType:Generic\nLanguage:en-US\nNotes:hello")
	if noteType != "Generic" {
		t.Errorf("noteType = %q, want %q", noteType, "Generic")
	}
	if fields == nil {
		t.Error("fields = nil, want non-nil empty map for typed notes")
	}
	if len(fields) != 0 {
		t.Errorf("fields = %v, want empty", fields)
	}
	if notesBody != "hello" {
		t.Errorf("notesBody = %q, want %q", notesBody, "hello")
	}
}

func TestParseDropsLanguageAndNoteType(t *testing.T) {
	_, fields, _ := notes.Parse("NoteType:Server\nLanguage:fr-FR\nNoteType:Sneaky\nHostname:h")
	if _, ok := fields["Language"]; ok {
		t.Error("Language must not appear in fields")
	}
	if _, ok := fields["NoteType"]; ok {
		t.Error("NoteType must not appear in fields")
	}
	if fields["Hostname"] != "h" {
		t.Errorf("Hostname = %q, want %q", fields["Hostname"], "h")
	}
}

func TestParseValueWithColons(t *testing.T) {
	_, fields, _ := notes.Parse("NoteType:Server\nHostname:host:8080:extra\nNotes:n")
	if fields["Hostname"] != "host:8080:extra" {
		t.Errorf("Hostname = %q, want %q (split on first colon only)", fields["Hostname"], "host:8080:extra")
	}
}

func TestParseNotesSwallowsRest(t *testing.T) {
	body := "NoteType:Server\nHostname:h\nNotes:first\nUsername:not-a-field\nmore text"
	_, fields, notesBody := notes.Parse(body)
	if _, ok := fields["Username"]; ok {
		t.Error("lines after Notes: must belong to the Notes body, not fields")
	}
	want := "first\nUsername:not-a-field\nmore text"
	if notesBody != want {
		t.Errorf("notesBody = %q, want %q", notesBody, want)
	}
}

func TestParseNotesKeepsTrailingNewline(t *testing.T) {
	_, _, notesBody := notes.Parse("NoteType:Generic\nNotes:hi\n")
	if notesBody != "hi\n" {
		t.Errorf("notesBody = %q, want %q (bytes after Notes: kept exactly)", notesBody, "hi\n")
	}
}

func TestParseSkipsNoColonLines(t *testing.T) {
	noteType, fields, notesBody := notes.Parse("NoteType:Server\ngarbage line without colon\nHostname:h\n\nNotes:n")
	if noteType != "Server" {
		t.Errorf("noteType = %q, want %q", noteType, "Server")
	}
	if len(fields) != 1 || fields["Hostname"] != "h" {
		t.Errorf("fields = %v, want map[Hostname:h]", fields)
	}
	if notesBody != "n" {
		t.Errorf("notesBody = %q, want %q", notesBody, "n")
	}
}

func TestParseUnknownNoteType(t *testing.T) {
	noteType, fields, notesBody := notes.Parse("NoteType:Custom Thing\nFoo:bar\nNotes:n")
	if noteType != "Custom Thing" {
		t.Errorf("noteType = %q, want %q", noteType, "Custom Thing")
	}
	if fields["Foo"] != "bar" {
		t.Errorf("fields = %v, want Foo=bar extracted despite unknown type", fields)
	}
	if notesBody != "n" {
		t.Errorf("notesBody = %q, want %q", notesBody, "n")
	}
}

func TestParseNoNotesLine(t *testing.T) {
	noteType, fields, notesBody := notes.Parse("NoteType:Server\nHostname:h")
	if noteType != "Server" || fields["Hostname"] != "h" || notesBody != "" {
		t.Errorf("Parse = (%q, %v, %q), want (Server, map[Hostname:h], \"\")", noteType, fields, notesBody)
	}
}

func TestParseNoteTypeOnly(t *testing.T) {
	noteType, fields, notesBody := notes.Parse("NoteType:Generic")
	if noteType != "Generic" || len(fields) != 0 || notesBody != "" {
		t.Errorf("Parse = (%q, %v, %q), want (Generic, empty, \"\")", noteType, fields, notesBody)
	}
}

func TestParseSSHKeyPrivateKeyUnescaped(t *testing.T) {
	body := "NoteType:SSH Key\nLanguage:en-US\n" +
		`Private Key:-----BEGIN KEY-----\nabc\n-----END KEY-----` + "\n" +
		"Public Key:ssh-ed25519 AAAA\nNotes:n"
	noteType, fields, _ := notes.Parse(body)
	if noteType != "SSH Key" {
		t.Fatalf("noteType = %q, want %q", noteType, "SSH Key")
	}
	wantKey := "-----BEGIN KEY-----\nabc\n-----END KEY-----"
	if fields["Private Key"] != wantKey {
		t.Errorf("Private Key = %q, want %q (literal \\n unescaped)", fields["Private Key"], wantKey)
	}
	if fields["Public Key"] != "ssh-ed25519 AAAA" {
		t.Errorf("Public Key = %q, want unchanged", fields["Public Key"])
	}
}

func TestParseNonSSHKeyDoesNotUnescape(t *testing.T) {
	_, fields, _ := notes.Parse(`NoteType:Server` + "\n" + `Hostname:a\nb`)
	if fields["Hostname"] != `a\nb` {
		t.Errorf("Hostname = %q, want literal %q (only SSH Key Private Key unescapes)", fields["Hostname"], `a\nb`)
	}
}

// --- Round trip ---

func TestRoundTripAllTemplates(t *testing.T) {
	for _, tmpl := range notes.Templates {
		t.Run(tmpl.ShortName, func(t *testing.T) {
			fields := make(map[string]string, len(tmpl.Fields)+2)
			for i, name := range tmpl.Fields {
				val := fmt.Sprintf("value %d: with colon", i)
				if tmpl.Name == "SSH Key" && name == "Private Key" {
					val = "-----BEGIN KEY-----\nline1\nline2\n-----END KEY-----"
				}
				fields[name] = val
			}
			fields["Custom Field"] = "custom: value"
			fields["Another One"] = "x"
			notesBody := "multi\nline\nnotes body with Hostname:trap"

			extra, err := notes.Serialize(tmpl.Name, fields, notesBody)
			if err != nil {
				t.Fatalf("Serialize(%q): %v", tmpl.Name, err)
			}
			gotType, gotFields, gotNotes := notes.Parse(extra)
			if gotType != tmpl.Name {
				t.Errorf("noteType = %q, want %q", gotType, tmpl.Name)
			}
			if !reflect.DeepEqual(gotFields, fields) {
				t.Errorf("fields round-trip mismatch:\ngot  %v\nwant %v", gotFields, fields)
			}
			if gotNotes != notesBody {
				t.Errorf("notesBody = %q, want %q", gotNotes, notesBody)
			}
		})
	}
}

func TestRoundTripEmptyFieldsOmitted(t *testing.T) {
	in := map[string]string{"Hostname": "h", "Username": ""}
	extra, err := notes.Serialize("Server", in, "")
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	_, gotFields, gotNotes := notes.Parse(extra)
	want := map[string]string{"Hostname": "h"}
	if !reflect.DeepEqual(gotFields, want) {
		t.Errorf("fields = %v, want %v (empty values dropped by Serialize)", gotFields, want)
	}
	if gotNotes != "" {
		t.Errorf("notesBody = %q, want empty", gotNotes)
	}
}

// --- ParseLanguage / SerializeWithLanguage ---

func TestParseLanguage(t *testing.T) {
	tests := []struct {
		name, extra, want string
	}{
		{"language present", "NoteType:Server\nLanguage:de-DE\nHostname:h\nNotes:b", "de-DE"},
		{"language absent", "NoteType:Server\nHostname:h\nNotes:b", "en-US"},
		{"untyped body", "free text\nLanguage:fr-FR", "en-US"},
		{"language line inside Notes body is not a field", "NoteType:Generic\nNotes:x\nLanguage:fr-FR", "en-US"},
		{"empty body", "", "en-US"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := notes.ParseLanguage(tc.extra); got != tc.want {
				t.Errorf("ParseLanguage(%q) = %q, want %q", tc.extra, got, tc.want)
			}
		})
	}
}

func TestSerializeWithLanguageRoundTrip(t *testing.T) {
	fields := map[string]string{"Hostname": "db.example.de", "Username": "admin"}
	got, err := notes.SerializeWithLanguage("Server", fields, "nur VPN", "de-DE")
	if err != nil {
		t.Fatalf("SerializeWithLanguage: %v", err)
	}
	want := "NoteType:Server\nLanguage:de-DE\n" +
		"Hostname:db.example.de\nUsername:admin\n" +
		"Notes:nur VPN"
	if got != want {
		t.Errorf("SerializeWithLanguage =\n%q\nwant\n%q", got, want)
	}
	if lang := notes.ParseLanguage(got); lang != "de-DE" {
		t.Errorf("ParseLanguage(SerializeWithLanguage(...)) = %q, want %q", lang, "de-DE")
	}
	gotType, gotFields, gotNotes := notes.Parse(got)
	if gotType != "Server" || !reflect.DeepEqual(gotFields, fields) || gotNotes != "nur VPN" {
		t.Errorf("Parse round-trip = (%q, %v, %q), want (Server, %v, nur VPN)",
			gotType, gotFields, gotNotes, fields)
	}
}

func TestSerializeWithLanguageEmptyDefaultsToEnUS(t *testing.T) {
	got, err := notes.SerializeWithLanguage("Server", map[string]string{"Hostname": "h"}, "", "")
	if err != nil {
		t.Fatalf("SerializeWithLanguage: %v", err)
	}
	want := "NoteType:Server\nLanguage:en-US\nHostname:h"
	if got != want {
		t.Errorf("SerializeWithLanguage with empty language =\n%q\nwant\n%q", got, want)
	}
}

func TestSerializeWithLanguageValidates(t *testing.T) {
	if _, err := notes.SerializeWithLanguage("Bogus Type", nil, "", "de-DE"); err == nil {
		t.Error("SerializeWithLanguage with unknown note type: want error, got nil")
	}
	if _, err := notes.SerializeWithLanguage("Server", map[string]string{"Hostname": "a\nb"}, "", "de-DE"); err == nil {
		t.Error("SerializeWithLanguage with newline in value: want error, got nil")
	}
}
