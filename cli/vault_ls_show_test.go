package cli

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zoltanf/lpx-cli/internal/auth"
	"github.com/zoltanf/lpx-cli/internal/vault"
)

// ---------------------------------------------------------------------------
// Encrypted getaccts.php blob builder.
//
// The blob is a sequence of chunks: [4-byte ASCII id][4-byte BE length][payload].
// Items inside ACCT/SHAR payloads are [4-byte BE length][bytes]. Encrypted
// items are AES-256-CBC in the raw on-the-wire form `!<16-byte IV><ciphertext>`
// (lastpass-go encoding.go aes256CBCPlain); plaintext items (id, hex url,
// timestamps) are unencrypted. The server returns the blob base64-encoded
// (the library requests b64=1). Ground truth: lastpass-go account.go
// parseAccount/parseShare and test/unit/data/blob-*.txt.
// ---------------------------------------------------------------------------

// testEncryptionKey matches the EncryptionKey persisted in the test session.
var testEncryptionKey = []byte("0123456789abcdef0123456789abcdef")

// testShareKey is the AES key of the "Shared-IT" folder in the fixtures.
var testShareKey = []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ012345")

// blobItem prefixes data with its 4-byte big-endian length.
func blobItem(data []byte) []byte {
	out := make([]byte, 4, 4+len(data))
	binary.BigEndian.PutUint32(out, uint32(len(data))) //nolint:gosec // test data, never >4GiB
	return append(out, data...)
}

// blobChunk encodes one chunk: 4-byte ASCII id + length-prefixed payload.
func blobChunk(id string, payload []byte) []byte {
	return append([]byte(id), blobItem(payload)...)
}

// encryptedItem AES-256-CBC encrypts plaintext as `!<IV><ciphertext>` and
// length-prefixes it. The empty string encodes as an empty item, mirroring
// how LastPass stores empty fields.
func encryptedItem(t *testing.T, key []byte, plaintext string) []byte {
	t.Helper()
	if plaintext == "" {
		return blobItem(nil)
	}
	padding := aes.BlockSize - len(plaintext)%aes.BlockSize
	padded := append([]byte(plaintext), bytes.Repeat([]byte{byte(padding)}, padding)...)
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		t.Fatalf("read IV: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
	data := append([]byte{'!'}, iv...)
	return blobItem(append(data, ct...))
}

// testAccount is the plaintext form of one ACCT chunk in a test blob.
type testAccount struct {
	id, name, group, url, notes, username, password string
	lastTouch, lastModifiedGMT                      string
}

// acctChunk encodes a testAccount as an ACCT chunk encrypted with key.
// Item order replicates lastpass-go account.go parseAccount: id, name(enc),
// group(enc), url(hex), notes(enc), skip*2, username(enc), password(enc),
// skip*3, lastTouch, skip*18, lastModifiedGMT.
func acctChunk(t *testing.T, key []byte, a testAccount) []byte {
	t.Helper()
	var p bytes.Buffer
	p.Write(blobItem([]byte(a.id)))
	p.Write(encryptedItem(t, key, a.name))
	p.Write(encryptedItem(t, key, a.group))
	p.Write(blobItem([]byte(hex.EncodeToString([]byte(a.url)))))
	p.Write(encryptedItem(t, key, a.notes))
	for i := 0; i < 2; i++ {
		p.Write(blobItem(nil))
	}
	p.Write(encryptedItem(t, key, a.username))
	p.Write(encryptedItem(t, key, a.password))
	for i := 0; i < 3; i++ {
		p.Write(blobItem(nil))
	}
	p.Write(blobItem([]byte(a.lastTouch)))
	for i := 0; i < 18; i++ {
		p.Write(blobItem(nil))
	}
	p.Write(blobItem([]byte(a.lastModifiedGMT)))
	return blobChunk("ACCT", p.Bytes())
}

// sharChunk encodes a SHAR chunk for a shared folder whose sharing key is
// AES-encrypted with the user's encryption key (the common case). Item order
// replicates parseShare: id, rsa-encrypted-key-hex (empty here), name
// (encrypted with the sharing key), readOnly, skip, aes-encrypted sharing key
// (hex of the key, encrypted with the user's encryption key).
func sharChunk(t *testing.T, encryptionKey, shareKey []byte, id, name string) []byte {
	t.Helper()
	var p bytes.Buffer
	p.Write(blobItem([]byte(id)))
	p.Write(blobItem(nil)) // RSA-encrypted sharing key: unused
	p.Write(encryptedItem(t, shareKey, name))
	p.Write(blobItem([]byte("0"))) // not read-only
	p.Write(blobItem(nil))         // skipped item
	p.Write(encryptedItem(t, encryptionKey, hex.EncodeToString(shareKey)))
	return blobChunk("SHAR", p.Bytes())
}

// testBlob assembles the standard three-account fixture: a personal login, a
// typed Secure Note, and one login inside the shared folder "Shared-IT".
func testBlob(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	b.Write(acctChunk(t, testEncryptionKey, testAccount{
		id: "1001", name: "GitHub", group: "Dev", url: "https://github.com/login",
		username: "octocat", password: "hunter2",
		lastTouch: "0", lastModifiedGMT: "1718000000",
	}))
	b.Write(acctChunk(t, testEncryptionKey, testAccount{
		id: "1002", name: "prod-db", url: "http://sn",
		notes:     "NoteType:Server\nHostname:db.example.com\nUsername:admin\nPassword:s3cret\nNotes:via VPN only",
		lastTouch: "0", lastModifiedGMT: "1718000001",
	}))
	b.Write(sharChunk(t, testEncryptionKey, testShareKey, "5001", "Shared-IT"))
	b.Write(acctChunk(t, testShareKey, testAccount{
		id: "2001", name: "wifi", url: "https://wifi.example.com",
		username: "it", password: "wpa2pass",
		lastTouch: "0", lastModifiedGMT: "1718000002",
	}))
	b.Write(blobChunk("ENDM", []byte("OK")))
	return b.Bytes()
}

// endmOnlyBlob is a valid blob containing no accounts at all.
func endmOnlyBlob() []byte {
	return blobChunk("ENDM", []byte("OK"))
}

// newVaultServer starts a mock LastPass server that accepts the persisted
// session (login_check ok) and serves the given blob from getaccts.php, then
// persists a matching session under a temp LPX_CONFIG_DIR.
func newVaultServer(t *testing.T, blob []byte) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login_check.php", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<response><ok accts_version="42"/></response>`)
	})
	mux.HandleFunc("/getaccts.php", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, base64.StdEncoding.EncodeToString(blob))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	t.Setenv("LPX_BASE_URL", server.URL)
	if err := auth.SaveSession(&auth.StoredSession{
		Username:      "user@example.com",
		Token:         "TOKEN123",
		EncryptionKey: testEncryptionKey,
		Cookies:       []auth.Cookie{{Name: "PHPSESSID", Value: "sess-vault"}},
		BaseURL:       server.URL,
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	return server
}

// lsRowOut mirrors lsRow for decoding `vault ls -o json` output.
type lsRowOut struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Path         string `json:"path"`
	Username     string `json:"username"`
	NoteType     string `json:"note_type"`
	LastModified string `json:"last_modified"`
}

func TestVaultLsJSON(t *testing.T) {
	newVaultServer(t, testBlob(t))

	stdout, _, err := executeCmd(t, "", "vault", "ls", "-o", "json")
	if err != nil {
		t.Fatalf("vault ls: %v", err)
	}
	var rows []lsRowOut
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
		t.Fatalf("parse ls JSON %q: %v", stdout, err)
	}
	want := []lsRowOut{
		{ID: "1001", Name: "GitHub", Path: "Dev/GitHub", Username: "octocat", LastModified: "2024-06-10T06:13:20Z"},
		{ID: "1002", Name: "prod-db", Path: "prod-db", NoteType: "Server", LastModified: "2024-06-10T06:13:21Z"},
		{ID: "2001", Name: "wifi", Path: "Shared-IT/wifi", Username: "it", LastModified: "2024-06-10T06:13:22Z"},
	}
	if len(rows) != len(want) {
		t.Fatalf("rows: got %d (%+v), want %d", len(rows), rows, len(want))
	}
	for i := range want {
		if rows[i] != want[i] {
			t.Errorf("row %d:\n got %+v\nwant %+v", i, rows[i], want[i])
		}
	}
	// Pin the JSON key order (= table column order): id, name, path,
	// username, note_type, last_modified.
	first := stdout[:strings.Index(stdout, "}")]
	prev := -1
	for _, key := range []string{`"id"`, `"name"`, `"path"`, `"username"`, `"note_type"`, `"last_modified"`} {
		idx := strings.Index(first, key)
		if idx <= prev {
			t.Errorf("JSON key order: %s out of place in %q", key, first)
		}
		prev = idx
	}
}

func TestVaultLsTable(t *testing.T) {
	newVaultServer(t, testBlob(t))

	stdout, _, err := executeCmd(t, "", "vault", "ls", "-o", "table")
	if err != nil {
		t.Fatalf("vault ls -o table: %v", err)
	}
	lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("table lines: got %d (%q), want header + 3 rows", len(lines), stdout)
	}
	header := strings.Join(strings.Fields(lines[0]), " ")
	if header != "ID NAME PATH USERNAME NOTE_TYPE LAST_MODIFIED" {
		t.Errorf("header: got %q", header)
	}
	// Sorted by path, case-insensitive: Dev/GitHub, prod-db, Shared-IT/wifi.
	for i, wantID := range []string{"1001", "1002", "2001"} {
		if !strings.HasPrefix(lines[i+1], wantID) {
			t.Errorf("row %d: got %q, want it to start with %s", i, lines[i+1], wantID)
		}
	}
}

func TestVaultLsGlobAcceptance(t *testing.T) {
	newVaultServer(t, testBlob(t))

	// M1 acceptance: lpx vault ls 'Shared-*/*' -o json | jq '.[].name'
	stdout, _, err := executeCmd(t, "", "vault", "ls", "Shared-*/*", "-o", "json")
	if err != nil {
		t.Fatalf("vault ls 'Shared-*/*': %v", err)
	}
	var rows []lsRowOut
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
		t.Fatalf("parse ls JSON %q: %v", stdout, err)
	}
	if len(rows) != 1 || rows[0].Name != "wifi" || rows[0].Path != "Shared-IT/wifi" {
		t.Errorf("glob filter: got %+v, want only Shared-IT/wifi", rows)
	}

	// Same filter through -q, the in-process jq equivalent.
	stdout, _, err = executeCmd(t, "", "vault", "ls", "Shared-*/*", "-o", "json", "-q", "[].name")
	if err != nil {
		t.Fatalf("vault ls -q: %v", err)
	}
	if strings.TrimSpace(stdout) != `[
  "wifi"
]` && strings.TrimSpace(stdout) != `["wifi"]` {
		t.Errorf("-q [].name: got %q", stdout)
	}
}

func TestVaultLsInvalidGlob(t *testing.T) {
	newVaultServer(t, testBlob(t))

	_, _, err := executeCmd(t, "", "vault", "ls", "[")
	if err == nil || !strings.Contains(err.Error(), "invalid path glob") {
		t.Errorf("vault ls '[': got %v, want invalid path glob error", err)
	}
}

func TestVaultLsEmptyVault(t *testing.T) {
	newVaultServer(t, endmOnlyBlob())

	stdout, _, err := executeCmd(t, "", "vault", "ls", "-o", "json")
	if err != nil {
		t.Fatalf("vault ls (empty): %v", err)
	}
	if strings.TrimSpace(stdout) != "[]" {
		t.Errorf("empty vault JSON: got %q, want []", stdout)
	}

	stdout, _, err = executeCmd(t, "", "vault", "ls", "-o", "table")
	if err != nil {
		t.Fatalf("vault ls -o table (empty): %v", err)
	}
	if stdout != "" {
		t.Errorf("empty vault table: got %q, want nothing", stdout)
	}
}

func TestVaultShowByNameRendersPassword(t *testing.T) {
	newVaultServer(t, testBlob(t))

	stdout, _, err := executeCmd(t, "", "vault", "show", "github", "-o", "json")
	if err != nil {
		t.Fatalf("vault show github: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("parse show JSON %q: %v", stdout, err)
	}
	want := map[string]any{
		"id":            "1001",
		"name":          "GitHub",
		"path":          "Dev/GitHub",
		"group":         "Dev",
		"username":      "octocat",
		"password":      "hunter2",
		"url":           "https://github.com/login",
		"last_modified": "2024-06-10T06:13:20Z",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("show %s: got %v, want %v", k, got[k], v)
		}
	}
	for _, absent := range []string{"share", "note_type", "fields", "notes"} {
		if _, ok := got[absent]; ok {
			t.Errorf("show: key %q must be omitted for a plain login, got %v", absent, got[absent])
		}
	}
}

func TestVaultShowSecureNote(t *testing.T) {
	newVaultServer(t, testBlob(t))

	stdout, _, err := executeCmd(t, "", "vault", "show", "1002", "-o", "json")
	if err != nil {
		t.Fatalf("vault show 1002: %v", err)
	}
	var got struct {
		ID       string            `json:"id"`
		NoteType string            `json:"note_type"`
		Fields   map[string]string `json:"fields"`
		Notes    string            `json:"notes"`
		Password string            `json:"password"`
		URL      string            `json:"url"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("parse show JSON %q: %v", stdout, err)
	}
	if got.NoteType != "Server" {
		t.Errorf("note_type: got %q, want Server", got.NoteType)
	}
	if got.Fields["Hostname"] != "db.example.com" || got.Fields["Username"] != "admin" || got.Fields["Password"] != "s3cret" {
		t.Errorf("fields: got %v", got.Fields)
	}
	if got.Notes != "via VPN only" {
		t.Errorf("notes body: got %q", got.Notes)
	}
	if got.Password != "" {
		t.Errorf("password: got %q, want omitted/empty for a secure note", got.Password)
	}
	if got.URL != "" {
		t.Errorf("url: got %q, want synthetic http://sn suppressed", got.URL)
	}
}

func TestVaultShowSharedByPath(t *testing.T) {
	newVaultServer(t, testBlob(t))

	stdout, _, err := executeCmd(t, "", "vault", "show", "Shared-IT/wifi", "-o", "json")
	if err != nil {
		t.Fatalf("vault show Shared-IT/wifi: %v", err)
	}
	var got struct {
		ID       string `json:"id"`
		Share    string `json:"share"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("parse show JSON %q: %v", stdout, err)
	}
	if got.ID != "2001" || got.Share != "Shared-IT" || got.Password != "wpa2pass" {
		t.Errorf("show shared: got %+v", got)
	}
}

func TestVaultShowNotFound(t *testing.T) {
	newVaultServer(t, testBlob(t))

	_, _, err := executeCmd(t, "", "vault", "show", "no-such-item")
	var nf *vault.NotFoundError
	if !errors.As(err, &nf) {
		t.Errorf("vault show no-such-item: got %v, want *vault.NotFoundError", err)
	}
}

func TestVaultShowAmbiguousName(t *testing.T) {
	var b bytes.Buffer
	// lastModifiedGMT must be non-empty: it is the final item of the ACCT
	// payload and lastpass-go's readItem hits bytes.Reader's io.EOF on a
	// zero-length read at the end of the payload. Real servers always set it.
	b.Write(acctChunk(t, testEncryptionKey, testAccount{
		id: "1", name: "dup", group: "A", url: "https://a.example.com",
		lastTouch: "0", lastModifiedGMT: "1718000010",
	}))
	b.Write(acctChunk(t, testEncryptionKey, testAccount{
		id: "2", name: "DUP", group: "B", url: "https://b.example.com",
		lastTouch: "0", lastModifiedGMT: "1718000011",
	}))
	b.Write(blobChunk("ENDM", []byte("OK")))
	newVaultServer(t, b.Bytes())

	_, _, err := executeCmd(t, "", "vault", "show", "dup")
	if err == nil {
		t.Fatal("vault show dup: expected ambiguity error")
	}
	for _, want := range []string{"ambiguous", "use the ID", "A/dup", "B/DUP"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("ambiguity error %q must contain %q", err, want)
		}
	}
}

func TestVaultLsExpiredSession(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login_check.php", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<response></response>`) // no ok element: session is dead
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	t.Setenv("LPX_BASE_URL", server.URL)
	if err := auth.SaveSession(&auth.StoredSession{
		Username:      "user@example.com",
		Token:         "TOKEN123",
		EncryptionKey: testEncryptionKey,
		BaseURL:       server.URL,
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}

	_, _, err := executeCmd(t, "", "vault", "ls")
	if err == nil {
		t.Fatal("vault ls with dead session: expected error")
	}
	if !strings.Contains(err.Error(), "vault session expired or invalid — run `lpx vault login`") {
		t.Errorf("expired session error: got %q, want TranslateVaultError message", err)
	}
}

func TestVaultLsNotLoggedIn(t *testing.T) {
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())

	_, _, err := executeCmd(t, "", "vault", "ls")
	if !errors.Is(err, auth.ErrNotLoggedIn) {
		t.Errorf("vault ls without session: got %v, want ErrNotLoggedIn", err)
	}
}
