package cli

// Mock LastPass server and encrypted getaccts.php blob builders shared by the
// vault command tests (ls/show today, add/edit/rm/shares later).
//
// The blob is a sequence of chunks: [4-byte ASCII id][4-byte BE length][payload].
// Items inside ACCT/SHAR payloads are [4-byte BE length][bytes]. Encrypted
// items are AES-256-CBC in the raw on-the-wire form `!<16-byte IV><ciphertext>`
// (lastpass-go encoding.go aes256CBCPlain); plaintext items (id, hex url,
// timestamps) are unencrypted. The server returns the blob base64-encoded
// (the library requests b64=1). Ground truth: lastpass-go account.go
// parseAccount/parseShare and test/unit/data/blob-*.txt.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zoltanf/lpx-cli/internal/auth"
)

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
//
// lastModifiedGMT must be non-empty: it is the final item of the ACCT
// payload and lastpass-go's readItem hits bytes.Reader's io.EOF on a
// zero-length read at the end of the payload. Real servers always set it.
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
// (encrypted with the sharing key), readOnly ("1"/"0"), skip, aes-encrypted
// sharing key (hex of the key, encrypted with the user's encryption key).
func sharChunk(t *testing.T, encryptionKey, shareKey []byte, id, name string, readOnly bool) []byte {
	t.Helper()
	readOnlyItem := "0"
	if readOnly {
		readOnlyItem = "1"
	}
	var p bytes.Buffer
	p.Write(blobItem([]byte(id)))
	p.Write(blobItem(nil)) // RSA-encrypted sharing key: unused
	p.Write(encryptedItem(t, shareKey, name))
	p.Write(blobItem([]byte(readOnlyItem)))
	p.Write(blobItem(nil)) // skipped item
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
	b.Write(sharChunk(t, testEncryptionKey, testShareKey, "5001", "Shared-IT", false))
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
// persists a matching session under a temp LPX_CONFIG_DIR. It returns the
// server and its mux so tests can register extra endpoints (e.g. the
// show_website.php write endpoint for add/edit/rm).
func newVaultServer(t *testing.T, blob []byte) (*httptest.Server, *http.ServeMux) {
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
	return server, mux
}
