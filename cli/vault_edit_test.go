package cli

// End-to-end tests for `lpx vault edit` against the mock LastPass server.
//
// The decrypt-and-verify round-trip test is the plan M3 acceptance: edit one
// templated field and prove on the wire that ONLY that field changed — custom
// fields, the Notes body, and every other field stay byte-identical.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"maps"
	"strings"
	"testing"
)

// editNoteExtra is the canonical serialized extra body of the typed-note
// fixture (id 3001): Server template fields in template order, the custom
// field "Rack" after them, and a Notes body.
const editNoteExtra = "NoteType:Server\nLanguage:en-US\n" +
	"Hostname:db.example.com\nUsername:admin\nPassword:s3cret\nRack:42\n" +
	"Notes:via VPN only"

// bogusNoteExtra is the extra body of fixture 3004: a typed note whose
// NoteType matches no known template (e.g. created by a newer client).
const bogusNoteExtra = "NoteType:Bogus\nLanguage:en-US\nMystery:zzz\nNotes:keep me"

// germanNoteExtra is the extra body of fixture 3005: a Server note whose
// Language line is not the en-US default. It is in canonical field order so
// single-field edits can be asserted byte-identically.
const germanNoteExtra = "NoteType:Server\nLanguage:de-DE\n" +
	"Hostname:db.example.de\nUsername:admin\n" +
	"Notes:nur VPN"

// editTestBlob assembles the fixture vault for the edit/rm tests: a typed
// Secure Note with a custom field and Notes body, an untyped free-text note,
// a personal password item, a password item inside "Shared-IT", a note with
// an unknown NoteType, and a note with a non-default Language.
func editTestBlob(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	b.Write(acctChunk(t, testEncryptionKey, testAccount{
		id: "3001", name: "server-note", group: "Ops", url: "http://sn",
		notes:     editNoteExtra,
		lastTouch: "0", lastModifiedGMT: "1718000000",
	}))
	b.Write(acctChunk(t, testEncryptionKey, testAccount{
		id: "3002", name: "free-note", url: "http://sn",
		notes:     "just text\nline two",
		lastTouch: "0", lastModifiedGMT: "1718000001",
	}))
	b.Write(acctChunk(t, testEncryptionKey, testAccount{
		id: "3003", name: "GitHub", group: "Dev", url: "https://github.com/login",
		username: "octocat", password: "hunter2", notes: "work account",
		lastTouch: "0", lastModifiedGMT: "1718000002",
	}))
	// 3004/3005 must precede the SHAR chunk: accounts after it belong to the
	// shared folder and are decrypted with the share key.
	b.Write(acctChunk(t, testEncryptionKey, testAccount{
		id: "3004", name: "bogus-note", group: "Ops", url: "http://sn",
		notes:     bogusNoteExtra,
		lastTouch: "0", lastModifiedGMT: "1718000004",
	}))
	b.Write(acctChunk(t, testEncryptionKey, testAccount{
		id: "3005", name: "german-note", group: "Ops", url: "http://sn",
		notes:     germanNoteExtra,
		lastTouch: "0", lastModifiedGMT: "1718000005",
	}))
	b.Write(sharChunk(t, testEncryptionKey, testShareKey, "5001", "Shared-IT", false))
	b.Write(acctChunk(t, testShareKey, testAccount{
		id: "2001", name: "wifi", url: "https://wifi.example.com",
		username: "it", password: "wpa2pass",
		lastTouch: "0", lastModifiedGMT: "1718000003",
	}))
	b.Write(blobChunk("ENDM", []byte("OK")))
	return b.Bytes()
}

// TestVaultEditTypedNoteFieldRoundTrip is the plan M3 acceptance: change one
// templated field and verify on the wire that everything else — the custom
// field, the Notes body, name, group, URL — is byte-identical.
func TestVaultEditTypedNoteFieldRoundTrip(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3001", "accountupdated")

	stdout, stderr, err := executeCmd(t, "", "vault", "edit", "3001", "--field=Hostname=newhost")
	if err != nil {
		t.Fatalf("vault edit: %v", err)
	}
	if want := "Updated \"Ops/server-note\" (id 3001).\n"; stdout != want {
		t.Errorf("stdout: got %q, want %q", stdout, want)
	}
	if stderr != "" {
		t.Errorf("stderr: got %q, want empty (Hostname is a template field)", stderr)
	}

	form := rec.form(t)
	for field, want := range map[string]string{
		"aid":    "3001",
		"method": "cli",
		"token":  "TOKEN123",
	} {
		if got := form.Get(field); got != want {
			t.Errorf("form %s: got %q, want %q", field, got, want)
		}
	}
	// Pinned: editing a Secure Note keeps the synthetic URL on the wire as
	// hex-encoded plaintext — the clients classify notes by this sentinel,
	// so it must never be uploaded encrypted.
	if got := form.Get("url"); got != hex.EncodeToString([]byte("http://sn")) {
		t.Errorf("url: got %q, want hex-encoded sentinel http://sn", got)
	}
	if form.Has("sharedfolderid") {
		t.Errorf("sharedfolderid must not be set for a personal item, got %q", form.Get("sharedfolderid"))
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("name")); got != "server-note" {
		t.Errorf("name: got %q, want unchanged %q", got, "server-note")
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("grouping")); got != "Ops" {
		t.Errorf("grouping: got %q, want unchanged %q", got, "Ops")
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("username")); got != "" {
		t.Errorf("username: got %q, want empty for a Secure Note", got)
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("password")); got != "" {
		t.Errorf("password: got %q, want empty for a Secure Note", got)
	}
	wantExtra := strings.Replace(editNoteExtra, "Hostname:db.example.com", "Hostname:newhost", 1)
	if got := decryptFormField(t, testEncryptionKey, form.Get("extra")); got != wantExtra {
		t.Errorf("extra body:\n got %q\nwant %q", got, wantExtra)
	}
}

// TestVaultEditSetAndDeleteCustomField: --field with a new name adds a custom
// field (with the typo note on stderr); --field 'Name=' deletes the field —
// it must be absent from the wire. Deletions emit no typo note.
func TestVaultEditSetAndDeleteCustomField(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3001", "accountupdated")

	_, stderr, err := executeCmd(t, "", "vault", "edit", "3001",
		"--field=Location=DC1", "--field=Rack=")
	if err != nil {
		t.Fatalf("vault edit: %v", err)
	}
	want := "note: field \"Location\" is not a \"Server\" template field; it will be stored as a custom field\n"
	if stderr != want {
		t.Errorf("stderr: got %q, want only the Location note (no note for the Rack deletion)", stderr)
	}

	wantExtra := "NoteType:Server\nLanguage:en-US\n" +
		"Hostname:db.example.com\nUsername:admin\nPassword:s3cret\nLocation:DC1\n" +
		"Notes:via VPN only"
	if got := decryptFormField(t, testEncryptionKey, rec.form(t).Get("extra")); got != wantExtra {
		t.Errorf("extra body:\n got %q\nwant %q (Location added, Rack gone)", got, wantExtra)
	}
}

// TestVaultEditTypedNoteBodyReplace: --notes replaces only the Notes body of
// a typed note; all fields, including the custom one, survive untouched.
func TestVaultEditTypedNoteBodyReplace(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3001", "accountupdated")

	_, _, err := executeCmd(t, "", "vault", "edit", "3001", "--notes=now via bastion")
	if err != nil {
		t.Fatalf("vault edit --notes: %v", err)
	}
	wantExtra := strings.Replace(editNoteExtra, "Notes:via VPN only", "Notes:now via bastion", 1)
	if got := decryptFormField(t, testEncryptionKey, rec.form(t).Get("extra")); got != wantExtra {
		t.Errorf("extra body:\n got %q\nwant %q", got, wantExtra)
	}
}

func TestVaultEditUntypedNoteFieldError(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3002", "accountupdated")

	_, _, err := executeCmd(t, "", "vault", "edit", "3002", "--field=X=1")
	if err == nil || !strings.Contains(err.Error(), "untyped note has no fields; use --notes") {
		t.Errorf("--field on untyped note: got %v, want untyped-note error", err)
	}
	if rec.calls() != 0 {
		t.Errorf("show_website.php calls after the error: got %d, want 0", rec.calls())
	}
}

func TestVaultEditUntypedNoteBody(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3002", "accountupdated")

	_, _, err := executeCmd(t, "", "vault", "edit", "3002", "--notes=new body")
	if err != nil {
		t.Fatalf("vault edit untyped --notes: %v", err)
	}
	form := rec.form(t)
	// Pinned: an untyped note keeps a raw body — no NoteType header appears.
	if got := decryptFormField(t, testEncryptionKey, form.Get("extra")); got != "new body" {
		t.Errorf("extra body: got %q, want raw %q", got, "new body")
	}
	if got := form.Get("url"); got != hex.EncodeToString([]byte("http://sn")) {
		t.Errorf("url: got %q, want hex-encoded sentinel http://sn", got)
	}
}

// TestVaultEditUnknownNoteTypeFieldError pins: --field on a note whose
// NoteType matches no template errors out (pointing at the web vault) before
// any write is attempted — lpx must not guess at a serialization it cannot
// round-trip.
func TestVaultEditUnknownNoteTypeFieldError(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3004", "accountupdated")

	_, _, err := executeCmd(t, "", "vault", "edit", "3004", "--field=X=y")
	if err == nil || !strings.Contains(err.Error(), "not a known template") ||
		!strings.Contains(err.Error(), "web vault") {
		t.Errorf("--field on unknown NoteType: got %v, want not-a-known-template error pointing at the web vault", err)
	}
	if rec.calls() != 0 {
		t.Errorf("show_website.php calls after the error: got %d, want 0", rec.calls())
	}
}

// TestVaultEditUnknownNoteTypeRenamePreservesExtra pins: a rename-only edit
// never touches the extra body, so even an unknown NoteType survives
// byte-identically on the wire.
func TestVaultEditUnknownNoteTypeRenamePreservesExtra(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3004", "accountupdated")

	stdout, _, err := executeCmd(t, "", "vault", "edit", "3004", "--rename=Misc/bogus-note")
	if err != nil {
		t.Fatalf("vault edit --rename on unknown NoteType: %v", err)
	}
	if want := "Updated \"Misc/bogus-note\" (id 3004).\n"; stdout != want {
		t.Errorf("stdout: got %q, want %q", stdout, want)
	}
	if got := decryptFormField(t, testEncryptionKey, rec.form(t).Get("extra")); got != bogusNoteExtra {
		t.Errorf("extra body:\n got %q\nwant byte-identical original %q", got, bogusNoteExtra)
	}
}

// TestVaultEditPreservesLanguage: editing one field of a note whose Language
// is not en-US keeps the original Language line on the wire — everything but
// the edited field is byte-identical.
func TestVaultEditPreservesLanguage(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3005", "accountupdated")

	_, _, err := executeCmd(t, "", "vault", "edit", "3005", "--field=Hostname=neuhost")
	if err != nil {
		t.Fatalf("vault edit: %v", err)
	}
	wantExtra := strings.Replace(germanNoteExtra, "Hostname:db.example.de", "Hostname:neuhost", 1)
	got := decryptFormField(t, testEncryptionKey, rec.form(t).Get("extra"))
	if !strings.Contains(got, "Language:de-DE") {
		t.Errorf("extra body lost the original language: %q", got)
	}
	if got != wantExtra {
		t.Errorf("extra body:\n got %q\nwant %q (only Hostname changed, Language preserved)", got, wantExtra)
	}
}

func TestVaultEditPasswordItemUsername(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3003", "accountupdated")

	stdout, _, err := executeCmd(t, "", "vault", "edit", "3003", "--username=newuser")
	if err != nil {
		t.Fatalf("vault edit --username: %v", err)
	}
	if want := "Updated \"Dev/GitHub\" (id 3003).\n"; stdout != want {
		t.Errorf("stdout: got %q, want %q", stdout, want)
	}
	form := rec.form(t)
	if got := decryptFormField(t, testEncryptionKey, form.Get("username")); got != "newuser" {
		t.Errorf("username: got %q, want %q", got, "newuser")
	}
	for field, want := range map[string]string{
		"password": "hunter2",
		"name":     "GitHub",
		"grouping": "Dev",
		"extra":    "work account",
	} {
		if got := decryptFormField(t, testEncryptionKey, form.Get(field)); got != want {
			t.Errorf("%s: got %q, want unchanged %q", field, got, want)
		}
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("url")); got != "https://github.com/login" {
		t.Errorf("url: got %q (decrypted), want unchanged original", got)
	}
}

func TestVaultEditPasswordItemFieldError(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3003", "accountupdated")

	_, _, err := executeCmd(t, "", "vault", "edit", "3003", "--field=Hostname=h")
	if err == nil || !strings.Contains(err.Error(), "not a Secure Note; use --username/--password/--url") {
		t.Errorf("--field on password item: got %v, want not-a-note error", err)
	}
	if rec.calls() != 0 {
		t.Errorf("show_website.php calls after the error: got %d, want 0", rec.calls())
	}
}

func TestVaultEditItemFlagsOnNoteError(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3001", "accountupdated")

	_, _, err := executeCmd(t, "", "vault", "edit", "3001", "--username=x")
	if err == nil || !strings.Contains(err.Error(), "Secure Note") {
		t.Errorf("--username on a note: got %v, want secure-note error", err)
	}
	if rec.calls() != 0 {
		t.Errorf("show_website.php calls after the error: got %d, want 0", rec.calls())
	}
}

func TestVaultEditPasswordPrompt(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3003", "accountupdated")

	_, stderr, err := executeCmd(t, "newpw\n", "vault", "edit", "3003", "--password-prompt")
	if err != nil {
		t.Fatalf("vault edit --password-prompt: %v", err)
	}
	if !strings.Contains(stderr, "Password: ") {
		t.Errorf("stderr: got %q, want the password prompt on stderr", stderr)
	}
	if got := decryptFormField(t, testEncryptionKey, rec.form(t).Get("password")); got != "newpw" {
		t.Errorf("password: got %q, want the prompted value", got)
	}
}

// TestVaultEditRenameWithinShare: rename combines with other edits in a
// single Update call; the share stays the same and everything is encrypted
// with the share key.
func TestVaultEditRenameWithinShare(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "2001", "accountupdated")

	stdout, _, err := executeCmd(t, "", "vault", "edit", "2001",
		"--rename=Shared-IT/Net/wifi2", "--username=admin")
	if err != nil {
		t.Fatalf("vault edit --rename: %v", err)
	}
	if want := "Updated \"Shared-IT/Net/wifi2\" (id 2001).\n"; stdout != want {
		t.Errorf("stdout: got %q, want %q", stdout, want)
	}
	form := rec.form(t)
	if got := form.Get("sharedfolderid"); got != "5001" {
		t.Errorf("sharedfolderid: got %q, want unchanged 5001", got)
	}
	for field, want := range map[string]string{
		"name":     "wifi2",
		"grouping": "Net",
		"username": "admin",
		"password": "wpa2pass",
	} {
		if got := decryptFormField(t, testShareKey, form.Get(field)); got != want {
			t.Errorf("%s (share key): got %q, want %q", field, got, want)
		}
	}
}

func TestVaultEditRenameAcrossSharesError(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "0", "accountupdated")

	// Shared item → personal vault.
	_, _, err := executeCmd(t, "", "vault", "edit", "2001", "--rename=wifi-personal")
	if err == nil || !strings.Contains(err.Error(), "lpx vault rm") {
		t.Errorf("rename out of a share: got %v, want rm+add hint", err)
	}
	// Personal item → shared folder.
	_, _, err = executeCmd(t, "", "vault", "edit", "3001", "--rename=Shared-IT/server-note")
	if err == nil || !strings.Contains(err.Error(), "lpx vault add") {
		t.Errorf("rename into a share: got %v, want rm+add hint", err)
	}
	if rec.calls() != 0 {
		t.Errorf("show_website.php calls after cross-share renames: got %d, want 0", rec.calls())
	}
}

// TestVaultEditRenameEmptyValue: --rename= (explicit empty path) is a path
// validation error, not "nothing to edit" — the flag was given, so it counts
// as an edit attempt.
func TestVaultEditRenameEmptyValue(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3001", "accountupdated")

	_, _, err := executeCmd(t, "", "vault", "edit", "3001", "--rename=")
	if err == nil || !strings.Contains(err.Error(), "invalid path") {
		t.Errorf("--rename=: got %v, want invalid-path error", err)
	}
	if err != nil && strings.Contains(err.Error(), "nothing to edit") {
		t.Errorf("--rename= must count as an edit attempt, got %v", err)
	}
	if rec.calls() != 0 {
		t.Errorf("show_website.php calls after the error: got %d, want 0", rec.calls())
	}
}

func TestVaultEditNoFlags(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3001", "accountupdated")

	_, _, err := executeCmd(t, "", "vault", "edit", "3001")
	if err == nil || !strings.Contains(err.Error(), "nothing to edit") {
		t.Errorf("no flags: got %v, want nothing-to-edit error", err)
	}
	if rec.calls() != 0 {
		t.Errorf("show_website.php calls without flags: got %d, want 0", rec.calls())
	}
}

func TestVaultEditDryRunMasksSecretNoteFields(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3001", "accountupdated")

	stdout, _, err := executeCmd(t, "", "vault", "edit", "3001", "--dry-run", "-o", "json",
		"--field=Password=newpw", "--field=Hostname=h2")
	if err != nil {
		t.Fatalf("vault edit --dry-run: %v", err)
	}
	if rec.calls() != 0 {
		t.Fatalf("show_website.php calls during --dry-run: got %d, want 0", rec.calls())
	}
	var got struct {
		Action  string            `json:"action"`
		ID      string            `json:"id"`
		Path    string            `json:"path"`
		Changes map[string]string `json:"changes"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("parse dry-run JSON %q: %v", stdout, err)
	}
	if got.Action != "update" || got.ID != "3001" || got.Path != "Ops/server-note" {
		t.Errorf("dry-run preview: got %+v", got)
	}
	if got.Changes["Password"] != "(hidden)" {
		t.Errorf("dry-run Password change: got %q, want %q", got.Changes["Password"], "(hidden)")
	}
	if got.Changes["Hostname"] != "h2" {
		t.Errorf("dry-run Hostname change: got %q, want verbatim %q", got.Changes["Hostname"], "h2")
	}
	if strings.Contains(stdout, "newpw") {
		t.Errorf("dry-run output leaks the password: %q", stdout)
	}
}

// TestVaultEditDryRunPasswordFlagAndRename: the --password flag value is
// masked in the preview and the preview path is the post-rename path.
func TestVaultEditDryRunPasswordFlagAndRename(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3003", "accountupdated")

	stdout, _, err := executeCmd(t, "", "vault", "edit", "3003", "--dry-run", "-o", "json",
		"--password=hunter3", "--rename=Dev/GitHub2")
	if err != nil {
		t.Fatalf("vault edit --dry-run: %v", err)
	}
	if rec.calls() != 0 {
		t.Fatalf("show_website.php calls during --dry-run: got %d, want 0", rec.calls())
	}
	var got struct {
		Path    string            `json:"path"`
		Changes map[string]string `json:"changes"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("parse dry-run JSON %q: %v", stdout, err)
	}
	if got.Path != "Dev/GitHub2" {
		t.Errorf("dry-run path: got %q, want the renamed path %q", got.Path, "Dev/GitHub2")
	}
	if got.Changes["password"] != "(hidden)" {
		t.Errorf("dry-run password change: got %q, want %q", got.Changes["password"], "(hidden)")
	}
	if want := "Dev/GitHub -> Dev/GitHub2"; got.Changes["rename"] != want {
		t.Errorf("dry-run rename change: got %q, want %q", got.Changes["rename"], want)
	}
	if strings.Contains(stdout, "hunter3") {
		t.Errorf("dry-run output leaks the password: %q", stdout)
	}
}

// TestVaultEditDryRunDeletionSentinel: a field deletion (--field 'Name=')
// shows up in the dry-run preview as "(deleted)", not as a confusing empty
// string — even for secret-named fields.
func TestVaultEditDryRunDeletionSentinel(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3001", "accountupdated")

	stdout, _, err := executeCmd(t, "", "vault", "edit", "3001", "--dry-run", "-o", "json",
		"--field=Rack=", "--field=Password=")
	if err != nil {
		t.Fatalf("vault edit --dry-run: %v", err)
	}
	if rec.calls() != 0 {
		t.Fatalf("show_website.php calls during --dry-run: got %d, want 0", rec.calls())
	}
	var got struct {
		Changes map[string]string `json:"changes"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("parse dry-run JSON %q: %v", stdout, err)
	}
	for _, field := range []string{"Rack", "Password"} {
		if got.Changes[field] != "(deleted)" {
			t.Errorf("dry-run %s deletion: got %q, want %q", field, got.Changes[field], "(deleted)")
		}
	}
}

func TestMergeFields(t *testing.T) {
	tests := []struct {
		name              string
		existing, updates map[string]string
		want              map[string]string
	}{
		{
			name:     "set new and overwrite existing",
			existing: map[string]string{"Hostname": "old", "Rack": "42"},
			updates:  map[string]string{"Hostname": "new", "Location": "DC1"},
			want:     map[string]string{"Hostname": "new", "Rack": "42", "Location": "DC1"},
		},
		{
			name:     "empty value deletes",
			existing: map[string]string{"Hostname": "h", "Rack": "42"},
			updates:  map[string]string{"Rack": ""},
			want:     map[string]string{"Hostname": "h"},
		},
		{
			name:     "delete of absent field is a no-op",
			existing: map[string]string{"Hostname": "h"},
			updates:  map[string]string{"Nope": ""},
			want:     map[string]string{"Hostname": "h"},
		},
		{
			name:     "nil existing",
			existing: nil,
			updates:  map[string]string{"A": "1"},
			want:     map[string]string{"A": "1"},
		},
		{
			name:     "no updates keeps everything",
			existing: map[string]string{"A": "1"},
			updates:  nil,
			want:     map[string]string{"A": "1"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			existingBefore := maps.Clone(tc.existing)
			got := mergeFields(tc.existing, tc.updates)
			if !maps.Equal(got, tc.want) {
				t.Errorf("mergeFields(%v, %v) = %v, want %v", tc.existing, tc.updates, got, tc.want)
			}
			if !maps.Equal(tc.existing, existingBefore) {
				t.Errorf("mergeFields mutated its input: %v → %v", existingBefore, tc.existing)
			}
		})
	}
}
