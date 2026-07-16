package cli

// End-to-end tests for `lpx vault add` against the mock LastPass server.
//
// The decrypt-and-verify tests here are the proof of the M2 hypothesis: the
// show_website.php handler decrypts every encrypted form field with the
// correct key (personal or shared-folder) and asserts the exact extra body
// LastPass would store, byte for byte.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// decryptFormField inverts lastpass-go's encryptAESCBC form-field format
// `!<base64(iv)>|<base64(ciphertext)>`. The empty string decrypts to "" —
// encryptAESCBC encodes empty plaintext as an empty field.
func decryptFormField(t *testing.T, key []byte, field string) string {
	t.Helper()
	if field == "" {
		return ""
	}
	if field[0] != '!' {
		t.Fatalf("encrypted form field %q does not start with '!'", field)
	}
	ivB64, ctB64, ok := strings.Cut(field[1:], "|")
	if !ok {
		t.Fatalf("encrypted form field %q has no '|' separator", field)
	}
	iv, err := base64.StdEncoding.DecodeString(ivB64)
	if err != nil {
		t.Fatalf("decode IV: %v", err)
	}
	ct, err := base64.StdEncoding.DecodeString(ctB64)
	if err != nil {
		t.Fatalf("decode ciphertext: %v", err)
	}
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		t.Fatalf("ciphertext length %d is not a positive multiple of the AES block size", len(ct))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(pt, ct)
	padding := int(pt[len(pt)-1])
	if padding < 1 || padding > aes.BlockSize || padding > len(pt) {
		t.Fatalf("invalid PKCS#7 padding %d in decrypted field", padding)
	}
	for _, b := range pt[len(pt)-padding:] {
		if int(b) != padding {
			t.Fatalf("inconsistent PKCS#7 padding bytes in decrypted field")
		}
	}
	return string(pt[:len(pt)-padding])
}

// showWebsiteRecorder captures every show_website.php form post.
type showWebsiteRecorder struct {
	mu    sync.Mutex
	forms []url.Values
}

// calls returns how many show_website.php requests were received.
func (rec *showWebsiteRecorder) calls() int {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return len(rec.forms)
}

// form returns the single recorded form, failing if there was not exactly one.
func (rec *showWebsiteRecorder) form(t *testing.T) url.Values {
	t.Helper()
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.forms) != 1 {
		t.Fatalf("show_website.php calls: got %d, want 1", len(rec.forms))
	}
	return rec.forms[0]
}

// registerShowWebsite registers a show_website.php handler on mux that
// records the posted form and answers the given result msg with the given aid
// (the response shape lastpass-go's upsert decodes, per its client_test.go).
// An empty msg defaults to "accountadded" (the create response); edit/delete
// tests pass "accountupdated"/"accountdeleted".
func registerShowWebsite(t *testing.T, mux *http.ServeMux, aid, msg string) *showWebsiteRecorder {
	t.Helper()
	if msg == "" {
		msg = "accountadded"
	}
	rec := &showWebsiteRecorder{}
	mux.HandleFunc("/show_website.php", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse show_website.php form: %v", err)
		}
		rec.mu.Lock()
		rec.forms = append(rec.forms, r.PostForm)
		rec.mu.Unlock()
		fmt.Fprintf(w, `<xmlresponse><result aid="%s" msg="%s"></result></xmlresponse>`, aid, msg)
	})
	return rec
}

// assertCommonAddForm checks the form fields that every create shares:
// extjs=1, method=cli, pwprotect=off, aid=0, the session token, and the URL.
// The Secure Note sentinel URL must be hex-encoded plaintext (the clients
// classify notes by it); every real URL must be AES-encrypted with key (post
// URL-encryption-migration wire format).
func assertCommonAddForm(t *testing.T, form url.Values, plainURL string, key []byte) {
	t.Helper()
	for field, want := range map[string]string{
		"extjs":     "1",
		"method":    "cli",
		"pwprotect": "off",
		"aid":       "0",
		"token":     "TOKEN123",
	} {
		if got := form.Get(field); got != want {
			t.Errorf("form %s: got %q, want %q", field, got, want)
		}
	}
	if plainURL == "http://sn" {
		if got := form.Get("url"); got != hex.EncodeToString([]byte(plainURL)) {
			t.Errorf("form url: got %q, want hex-encoded sentinel %q", got, plainURL)
		}
	} else if got := decryptFormField(t, key, form.Get("url")); got != plainURL {
		t.Errorf("form url: got %q (decrypted), want %q", got, plainURL)
	}
}

func TestVaultAddTypedNotePersonal(t *testing.T) {
	_, mux := newVaultServer(t, testBlob(t))
	rec := registerShowWebsite(t, mux, "9999", "")

	stdout, stderr, err := executeCmd(t, "", "vault", "add",
		"--type=server",
		"--field=Hostname=host01", "--field=Username=admin", "--field=Password=hunter2",
		"--notes=via VPN only",
		"Ops/Server Note")
	if err != nil {
		t.Fatalf("vault add: %v", err)
	}
	if want := "Created \"Ops/Server Note\" (id 9999).\n"; stdout != want {
		t.Errorf("stdout: got %q, want %q", stdout, want)
	}
	if stderr != "" {
		t.Errorf("stderr: got %q, want empty (all fields are template fields)", stderr)
	}

	form := rec.form(t)
	assertCommonAddForm(t, form, "http://sn", testEncryptionKey)
	if form.Has("sharedfolderid") {
		t.Errorf("sharedfolderid must not be set for a personal-vault item, got %q", form.Get("sharedfolderid"))
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("name")); got != "Server Note" {
		t.Errorf("name: got %q", got)
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("grouping")); got != "Ops" {
		t.Errorf("grouping: got %q", got)
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("username")); got != "" {
		t.Errorf("username: got %q, want empty for a Secure Note", got)
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("password")); got != "" {
		t.Errorf("password: got %q, want empty for a Secure Note", got)
	}
	wantExtra := "NoteType:Server\nLanguage:en-US\nHostname:host01\nUsername:admin\nPassword:hunter2\nNotes:via VPN only"
	if got := decryptFormField(t, testEncryptionKey, form.Get("extra")); got != wantExtra {
		t.Errorf("extra body:\n got %q\nwant %q", got, wantExtra)
	}
}

// TestVaultAddTypedNoteShared is the plan M2 acceptance command: a typed
// Server note into a shared folder, encrypted with the share key and routed
// via sharedfolderid.
func TestVaultAddTypedNoteShared(t *testing.T) {
	_, mux := newVaultServer(t, testBlob(t))
	rec := registerShowWebsite(t, mux, "8888", "")

	stdout, _, err := executeCmd(t, "", "vault", "add",
		"--type=server",
		"--field=Hostname=host01", "--field=Username=admin", "--field=Password=hunter2",
		"Shared-IT/Test/Server Note")
	if err != nil {
		t.Fatalf("vault add (shared): %v", err)
	}
	if want := "Created \"Shared-IT/Test/Server Note\" (id 8888).\n"; stdout != want {
		t.Errorf("stdout: got %q, want %q", stdout, want)
	}

	form := rec.form(t)
	assertCommonAddForm(t, form, "http://sn", testShareKey)
	if got := form.Get("sharedfolderid"); got != "5001" {
		t.Errorf("sharedfolderid: got %q, want 5001 (the Shared-IT id from the blob)", got)
	}
	// Everything must be encrypted with the share key, not the personal key.
	if got := decryptFormField(t, testShareKey, form.Get("name")); got != "Server Note" {
		t.Errorf("name (share key): got %q", got)
	}
	if got := decryptFormField(t, testShareKey, form.Get("grouping")); got != "Test" {
		t.Errorf("grouping (share key): got %q", got)
	}
	wantExtra := "NoteType:Server\nLanguage:en-US\nHostname:host01\nUsername:admin\nPassword:hunter2"
	if got := decryptFormField(t, testShareKey, form.Get("extra")); got != wantExtra {
		t.Errorf("extra body (share key):\n got %q\nwant %q", got, wantExtra)
	}
}

// TestVaultAddGenericNoteShared is the second plan M2 acceptance command.
func TestVaultAddGenericNoteShared(t *testing.T) {
	_, mux := newVaultServer(t, testBlob(t))
	rec := registerShowWebsite(t, mux, "8889", "")

	_, _, err := executeCmd(t, "", "vault", "add",
		"--type=generic", "--notes=free text", "Shared-IT/Test/Free Note")
	if err != nil {
		t.Fatalf("vault add generic: %v", err)
	}

	form := rec.form(t)
	assertCommonAddForm(t, form, "http://sn", testShareKey)
	if got := form.Get("sharedfolderid"); got != "5001" {
		t.Errorf("sharedfolderid: got %q, want 5001", got)
	}
	if got := decryptFormField(t, testShareKey, form.Get("name")); got != "Free Note" {
		t.Errorf("name: got %q", got)
	}
	// Pinned: --type=generic produces a typed note WITH NoteType:Generic.
	wantExtra := "NoteType:Generic\nLanguage:en-US\nNotes:free text"
	if got := decryptFormField(t, testShareKey, form.Get("extra")); got != wantExtra {
		t.Errorf("extra body: got %q, want %q", got, wantExtra)
	}
}

func TestVaultAddFreeTextNote(t *testing.T) {
	_, mux := newVaultServer(t, testBlob(t))
	rec := registerShowWebsite(t, mux, "7777", "")

	_, _, err := executeCmd(t, "", "vault", "add", "--notes=plain body\nline two", "My Note")
	if err != nil {
		t.Fatalf("vault add free-text: %v", err)
	}

	form := rec.form(t)
	assertCommonAddForm(t, form, "http://sn", testEncryptionKey)
	// Pinned: no --type at all means a raw free-text body, no NoteType header.
	if got := decryptFormField(t, testEncryptionKey, form.Get("extra")); got != "plain body\nline two" {
		t.Errorf("extra body: got %q, want raw body without NoteType header", got)
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("name")); got != "My Note" {
		t.Errorf("name: got %q", got)
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("grouping")); got != "" {
		t.Errorf("grouping: got %q, want empty for a root item", got)
	}
}

func TestVaultAddPasswordItem(t *testing.T) {
	_, mux := newVaultServer(t, testBlob(t))
	rec := registerShowWebsite(t, mux, "6666", "")

	stdout, _, err := executeCmd(t, "", "vault", "add",
		"--username=octocat", "--password=hunter2", "--url=https://github.com/login",
		"--notes=work account", "Logins/GitHub")
	if err != nil {
		t.Fatalf("vault add password item: %v", err)
	}
	if want := "Created \"Logins/GitHub\" (id 6666).\n"; stdout != want {
		t.Errorf("stdout: got %q, want %q", stdout, want)
	}

	form := rec.form(t)
	assertCommonAddForm(t, form, "https://github.com/login", testEncryptionKey)
	if got := decryptFormField(t, testEncryptionKey, form.Get("name")); got != "GitHub" {
		t.Errorf("name: got %q", got)
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("grouping")); got != "Logins" {
		t.Errorf("grouping: got %q", got)
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("username")); got != "octocat" {
		t.Errorf("username: got %q", got)
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("password")); got != "hunter2" {
		t.Errorf("password: got %q", got)
	}
	if got := decryptFormField(t, testEncryptionKey, form.Get("extra")); got != "work account" {
		t.Errorf("extra (notes): got %q", got)
	}
}

func TestVaultAddPasswordPrompt(t *testing.T) {
	_, mux := newVaultServer(t, testBlob(t))
	rec := registerShowWebsite(t, mux, "6667", "")

	// stdin is not a terminal in tests, so readPassword falls back to a
	// plain line read.
	_, stderr, err := executeCmd(t, "s3cret\n", "vault", "add",
		"--username=u", "--password-prompt", "Logins/Prompted")
	if err != nil {
		t.Fatalf("vault add --password-prompt: %v", err)
	}
	if !strings.Contains(stderr, "Password: ") {
		t.Errorf("stderr: got %q, want the password prompt on stderr", stderr)
	}
	form := rec.form(t)
	if got := decryptFormField(t, testEncryptionKey, form.Get("password")); got != "s3cret" {
		t.Errorf("password: got %q, want the prompted value", got)
	}
}

func TestVaultAddDryRunMakesNoWriteCalls(t *testing.T) {
	_, mux := newVaultServer(t, testBlob(t))
	rec := registerShowWebsite(t, mux, "5555", "")

	stdout, _, err := executeCmd(t, "", "vault", "add", "--dry-run", "-o", "json",
		"--username=octocat", "--password=hunter2", "--url=https://github.com/login",
		"Logins/GitHub")
	if err != nil {
		t.Fatalf("vault add --dry-run: %v", err)
	}
	if rec.calls() != 0 {
		t.Fatalf("show_website.php calls during --dry-run: got %d, want 0", rec.calls())
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("parse dry-run JSON %q: %v", stdout, err)
	}
	want := map[string]any{
		"action":   "create",
		"path":     "Logins/GitHub",
		"group":    "Logins",
		"name":     "GitHub",
		"username": "octocat",
		"password": "(hidden)",
		"url":      "https://github.com/login",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("dry-run %s: got %v, want %v", k, got[k], v)
		}
	}
	if strings.Contains(stdout, "hunter2") {
		t.Errorf("dry-run output leaks the password: %q", stdout)
	}
}

func TestVaultAddDryRunSecureNote(t *testing.T) {
	_, mux := newVaultServer(t, testBlob(t))
	rec := registerShowWebsite(t, mux, "5556", "")

	stdout, _, err := executeCmd(t, "", "vault", "add", "--dry-run", "-o", "json",
		"--type=server", "--field=Hostname=host01", "--notes=n",
		"Shared-IT/Test/Server Note")
	if err != nil {
		t.Fatalf("vault add --dry-run (note): %v", err)
	}
	if rec.calls() != 0 {
		t.Fatalf("show_website.php calls during --dry-run: got %d, want 0", rec.calls())
	}
	var got struct {
		Action string            `json:"action"`
		Share  string            `json:"share"`
		Group  string            `json:"group"`
		Name   string            `json:"name"`
		Type   string            `json:"type"`
		Fields map[string]string `json:"fields"`
		Notes  string            `json:"notes"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("parse dry-run JSON %q: %v", stdout, err)
	}
	if got.Action != "create" || got.Share != "Shared-IT" || got.Group != "Test" ||
		got.Name != "Server Note" || got.Type != "server" ||
		got.Fields["Hostname"] != "host01" || got.Notes != "n" {
		t.Errorf("dry-run secure note preview: got %+v", got)
	}
}

// TestVaultAddDryRunMasksSecretNoteFields pins the masking policy: values of
// secret-named note fields are replaced with "(hidden)" in the preview,
// non-secret fields stay verbatim, and the secret never reaches stdout.
func TestVaultAddDryRunMasksSecretNoteFields(t *testing.T) {
	_, mux := newVaultServer(t, testBlob(t))
	rec := registerShowWebsite(t, mux, "5557", "")

	stdout, _, err := executeCmd(t, "", "vault", "add", "--dry-run", "-o", "json",
		"--type=server", "--field=Password=hunter2", "--field=Hostname=h",
		"Masked Note")
	if err != nil {
		t.Fatalf("vault add --dry-run (masked): %v", err)
	}
	if rec.calls() != 0 {
		t.Fatalf("show_website.php calls during --dry-run: got %d, want 0", rec.calls())
	}
	var got struct {
		Fields map[string]string `json:"fields"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("parse dry-run JSON %q: %v", stdout, err)
	}
	if got.Fields["Password"] != "(hidden)" {
		t.Errorf("dry-run Password field: got %q, want %q", got.Fields["Password"], "(hidden)")
	}
	if got.Fields["Hostname"] != "h" {
		t.Errorf("dry-run Hostname field: got %q, want verbatim %q", got.Fields["Hostname"], "h")
	}
	if strings.Contains(stdout, "hunter2") {
		t.Errorf("dry-run output leaks the password: %q", stdout)
	}
}

// TestVaultAddDryRunEmitsCustomFieldNote: the typo warning must keep firing on
// the --dry-run path, not just on a real write.
func TestVaultAddDryRunEmitsCustomFieldNote(t *testing.T) {
	newVaultServer(t, testBlob(t))

	_, stderr, err := executeCmd(t, "", "vault", "add", "--dry-run",
		"--type=server", "--field=Hostnme=host01", "Typo Dry Run")
	if err != nil {
		t.Fatalf("vault add --dry-run with typo'd field: %v", err)
	}
	want := "note: field \"Hostnme\" is not a \"Server\" template field; it will be stored as a custom field\n"
	if stderr != want {
		t.Errorf("stderr: got %q, want %q", stderr, want)
	}
}

// TestVaultAddFailedBuildEmitsNoCustomFieldNote: when the build fails (here a
// reserved field name), no custom-field note may be printed — warnings are
// emitted only after a successful build.
func TestVaultAddFailedBuildEmitsNoCustomFieldNote(t *testing.T) {
	newVaultServer(t, testBlob(t))

	_, stderr, err := executeCmd(t, "", "vault", "add",
		"--type=server", "--field=NoteType=x", "Reserved Note")
	if err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("reserved field name: got %v, want reserved-field error", err)
	}
	if strings.Contains(stderr, "will be stored as a custom field") {
		t.Errorf("stderr: got %q, want no custom-field note after a failed build", stderr)
	}
}

func TestVaultAddFieldTypoNote(t *testing.T) {
	_, mux := newVaultServer(t, testBlob(t))
	rec := registerShowWebsite(t, mux, "4444", "")

	_, stderr, err := executeCmd(t, "", "vault", "add",
		"--type=server", "--field=Hostnme=host01", "--field=Username=admin", "Typo Note")
	if err != nil {
		t.Fatalf("vault add with typo'd field: %v", err)
	}
	want := "note: field \"Hostnme\" is not a \"Server\" template field; it will be stored as a custom field\n"
	if stderr != want {
		t.Errorf("stderr: got %q, want %q", stderr, want)
	}
	// The typo'd field is still stored, as a custom field after the
	// templated ones.
	wantExtra := "NoteType:Server\nLanguage:en-US\nUsername:admin\nHostnme:host01"
	if got := decryptFormField(t, testEncryptionKey, rec.form(t).Get("extra")); got != wantExtra {
		t.Errorf("extra body: got %q, want %q", got, wantExtra)
	}
}

func TestVaultAddDuplicateField(t *testing.T) {
	newVaultServer(t, testBlob(t))

	_, _, err := executeCmd(t, "", "vault", "add",
		"--type=server", "--field=Hostname=a", "--field=Hostname=b", "Dup")
	if err == nil || !strings.Contains(err.Error(), `duplicate --field "Hostname"`) {
		t.Errorf("duplicate field: got %v, want duplicate --field error", err)
	}
}

func TestVaultAddFieldWithoutEquals(t *testing.T) {
	newVaultServer(t, testBlob(t))

	_, _, err := executeCmd(t, "", "vault", "add", "--type=server", "--field=Hostname", "Bad")
	if err == nil || !strings.Contains(err.Error(), "expected Name=Value") {
		t.Errorf("field without '=': got %v, want Name=Value error", err)
	}

	_, _, err = executeCmd(t, "", "vault", "add", "--type=server", "--field==v", "Bad")
	if err == nil || !strings.Contains(err.Error(), "expected Name=Value") {
		t.Errorf("field with empty name: got %v, want Name=Value error", err)
	}
}

func TestVaultAddBadTypeListsShortNames(t *testing.T) {
	newVaultServer(t, testBlob(t))

	_, _, err := executeCmd(t, "", "vault", "add", "--type=nope", "X")
	if err == nil {
		t.Fatal("bad --type: expected error")
	}
	for _, want := range []string{`"nope"`, "server", "ssh-key", "generic", "wifi"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("bad-type error %q must contain %q", err, want)
		}
	}
}

func TestVaultAddMixedModeFlags(t *testing.T) {
	newVaultServer(t, testBlob(t))

	_, _, err := executeCmd(t, "", "vault", "add", "--type=server", "--username=u", "X")
	if err == nil || !strings.Contains(err.Error(), "cannot mix --type with --username/--password/--url/--password-prompt") {
		t.Errorf("mixed flags: got %v, want mixed-mode error", err)
	}
}

func TestVaultAddPasswordAndPromptExclusive(t *testing.T) {
	newVaultServer(t, testBlob(t))

	_, _, err := executeCmd(t, "", "vault", "add", "--password=p", "--password-prompt", "X")
	if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Errorf("--password + --password-prompt: got %v, want mutual-exclusion error", err)
	}
}

func TestVaultAddFieldRequiresType(t *testing.T) {
	newVaultServer(t, testBlob(t))

	_, _, err := executeCmd(t, "", "vault", "add", "--field=Hostname=h", "X")
	if err == nil || !strings.Contains(err.Error(), "--field requires --type") {
		t.Errorf("--field without --type: got %v, want requires-type error", err)
	}
}

func TestVaultAddNothingToCreate(t *testing.T) {
	newVaultServer(t, testBlob(t))

	_, _, err := executeCmd(t, "", "vault", "add", "X")
	if err == nil || !strings.Contains(err.Error(), "nothing to create") {
		t.Errorf("no flags: got %v, want nothing-to-create usage hint", err)
	}
}

func TestVaultAddReadOnlyShareRefused(t *testing.T) {
	var b bytes.Buffer
	b.Write(sharChunk(t, testEncryptionKey, testShareKey, "5002", "Shared-RO", true))
	b.Write(blobChunk("ENDM", []byte("OK")))
	_, mux := newVaultServer(t, b.Bytes())
	rec := registerShowWebsite(t, mux, "3333", "")

	_, _, err := executeCmd(t, "", "vault", "add", "--type=generic", "--notes=x", "Shared-RO/Note")
	if err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("read-only share: got %v, want the library's read-only refusal", err)
	}
	if rec.calls() != 0 {
		t.Errorf("show_website.php calls for a read-only share: got %d, want 0", rec.calls())
	}
}

// TestVaultAddUnknownSharedFolder: a path naming a shared folder that does not
// exist in the blob surfaces the library's not-found error and writes nothing.
func TestVaultAddUnknownSharedFolder(t *testing.T) {
	_, mux := newVaultServer(t, testBlob(t))
	rec := registerShowWebsite(t, mux, "2222", "")

	_, _, err := executeCmd(t, "", "vault", "add", "--type=generic", "--notes=x", "Shared-Nope/X")
	if err == nil || !strings.Contains(err.Error(), "shared folder Shared-Nope not found") {
		t.Fatalf("unknown shared folder: got %v, want the library's not-found error", err)
	}
	if rec.calls() != 0 {
		t.Errorf("show_website.php calls for an unknown shared folder: got %d, want 0", rec.calls())
	}
}

// TestVaultAddSSHKeyMultilinePrivateKey: a multiline PEM in the SSH Key
// template's Private Key field is accepted; notes.Serialize escapes the real
// newlines to literal `\n` so the field is a single physical line on the wire.
func TestVaultAddSSHKeyMultilinePrivateKey(t *testing.T) {
	_, mux := newVaultServer(t, testBlob(t))
	rec := registerShowWebsite(t, mux, "1111", "")

	pem := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END OPENSSH PRIVATE KEY-----"
	_, _, err := executeCmd(t, "", "vault", "add",
		"--type=ssh-key", "--field=Private Key="+pem, "Keys/Deploy Key")
	if err != nil {
		t.Fatalf("vault add ssh-key with multiline private key: %v", err)
	}

	form := rec.form(t)
	assertCommonAddForm(t, form, "http://sn", testEncryptionKey)
	wantExtra := "NoteType:SSH Key\nLanguage:en-US\n" +
		`Private Key:-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END OPENSSH PRIVATE KEY-----`
	if got := decryptFormField(t, testEncryptionKey, form.Get("extra")); got != wantExtra {
		t.Errorf("extra body:\n got %q\nwant %q", got, wantExtra)
	}
}
