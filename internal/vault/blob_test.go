package vault

// Test-local blob builders. They deliberately duplicate ~50 lines of the
// builders in cli/lpserver_test.go: exporting them (e.g. as a blobtest
// package) would turn test fixtures into API surface for a single consumer,
// and _test.go files cannot be imported across packages. Keep the two in
// sync with the layout comment there.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

var (
	testEncryptionKey = []byte("0123456789abcdef0123456789abcdef")
	testShareKey      = []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ012345")
	testShareKey2     = []byte("54321zyxwvutsrqponmlkjihgfedcba0")
)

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
// length-prefixes it.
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

// minimalAcctChunk encodes an ACCT chunk with just the four leading items
// ParseShareList reads (id, name, group, hex url) plus one trailing item.
func minimalAcctChunk(t *testing.T, key []byte, id, name, url string) []byte {
	t.Helper()
	var p bytes.Buffer
	p.Write(blobItem([]byte(id)))
	p.Write(encryptedItem(t, key, name))
	p.Write(blobItem(nil)) // group
	p.Write(blobItem([]byte(hex.EncodeToString([]byte(url)))))
	p.Write(blobItem(nil)) // notes (truncated tail is fine for these tests)
	return blobChunk("ACCT", p.Bytes())
}

// sharChunk mirrors cli/lpserver_test.go: id, RSA key (empty), name
// (encrypted with shareKey), readonly, skip, AES-wrapped share key. A nil
// shareKey produces a pending share (empty AES key item).
func sharChunk(t *testing.T, encryptionKey, shareKey []byte, id, name string, readOnly bool) []byte {
	t.Helper()
	readOnlyItem := "0"
	if readOnly {
		readOnlyItem = "1"
	}
	var p bytes.Buffer
	p.Write(blobItem([]byte(id)))
	p.Write(blobItem(nil))
	if shareKey == nil {
		p.Write(blobItem([]byte("!opaque-rsa-ciphertext"))) // undecryptable without RSA
	} else {
		p.Write(encryptedItem(t, shareKey, name))
	}
	p.Write(blobItem([]byte(readOnlyItem)))
	p.Write(blobItem(nil))
	if shareKey == nil {
		p.Write(blobItem(nil))
	} else {
		p.Write(encryptedItem(t, encryptionKey, hex.EncodeToString(shareKey)))
	}
	return blobChunk("SHAR", p.Bytes())
}

func endm() []byte { return blobChunk("ENDM", []byte("OK")) }

func TestParseShareListSharesAndCounts(t *testing.T) {
	var b bytes.Buffer
	// Personal accounts before any SHAR must not be counted anywhere.
	b.Write(minimalAcctChunk(t, testEncryptionKey, "1001", "personal", "https://example.com"))
	b.Write(sharChunk(t, testEncryptionKey, testShareKey, "5001", "Shared-IT", false))
	b.Write(minimalAcctChunk(t, testShareKey, "2001", "wifi", "https://wifi.example.com"))
	b.Write(minimalAcctChunk(t, testShareKey, "2002", "Sub", "http://group")) // folder placeholder: not counted
	b.Write(minimalAcctChunk(t, testShareKey, "2003", "vpn", "https://vpn.example.com"))
	b.Write(sharChunk(t, testEncryptionKey, testShareKey2, "5002", "Shared-Audit", true))
	b.Write(endm())

	infos, err := ParseShareList(b.Bytes(), testEncryptionKey)
	if err != nil {
		t.Fatalf("ParseShareList: %v", err)
	}
	want := []ShareInfo{
		{ID: "5001", Name: "Shared-IT", ReadOnly: false, Items: 2},
		{ID: "5002", Name: "Shared-Audit", ReadOnly: true, Items: 0},
	}
	if len(infos) != len(want) {
		t.Fatalf("shares: got %d (%+v), want %d", len(infos), infos, len(want))
	}
	for i := range want {
		if infos[i] != want[i] {
			t.Errorf("share %d:\n got %+v\nwant %+v", i, infos[i], want[i])
		}
	}
}

func TestParseShareListPending(t *testing.T) {
	var b bytes.Buffer
	b.Write(sharChunk(t, testEncryptionKey, nil, "5009", "", true))
	b.Write(minimalAcctChunk(t, testShareKey, "2001", "x", "https://x.example.com")) // count works without the key
	b.Write(endm())

	infos, err := ParseShareList(b.Bytes(), testEncryptionKey)
	if err != nil {
		t.Fatalf("ParseShareList: %v", err)
	}
	want := ShareInfo{ID: "5009", Name: "", ReadOnly: true, Pending: true, Items: 1}
	if len(infos) != 1 || infos[0] != want {
		t.Fatalf("got %+v, want [%+v]", infos, want)
	}
}

func TestParseShareListNoShares(t *testing.T) {
	var b bytes.Buffer
	b.Write(minimalAcctChunk(t, testEncryptionKey, "1001", "personal", "https://example.com"))
	b.Write(endm())

	infos, err := ParseShareList(b.Bytes(), testEncryptionKey)
	if err != nil {
		t.Fatalf("ParseShareList: %v", err)
	}
	if len(infos) != 0 {
		t.Fatalf("got %+v, want empty", infos)
	}
}

func TestParseShareListTruncated(t *testing.T) {
	full := sharChunk(t, testEncryptionKey, testShareKey, "5001", "Shared-IT", false)
	cases := map[string][]byte{
		"mid-chunk":      full[:len(full)-3],
		"missing ENDM":   full,
		"empty blob":     {},
		"partial header": []byte("SHA"),
		"bogus length":   {'S', 'H', 'A', 'R', 0xff, 0xff, 0xff, 0xff, 1, 2, 3},
	}
	for name, blob := range cases {
		if _, err := ParseShareList(blob, testEncryptionKey); !errors.Is(err, errTruncated) {
			t.Errorf("%s: got err %v, want errTruncated", name, err)
		}
	}
}

func TestParseShareListWrongKey(t *testing.T) {
	var b bytes.Buffer
	b.Write(sharChunk(t, testEncryptionKey, testShareKey, "5001", "Shared-IT", false))
	b.Write(endm())
	_, err := ParseShareList(b.Bytes(), []byte("ffffffffffffffffffffffffffffffff"))
	if err == nil {
		t.Fatal("ParseShareList with wrong key: want error")
	}
	if !strings.Contains(err.Error(), "share 5001") {
		t.Errorf("error should name the share: %v", err)
	}
}

// TestDecryptItemMalformedRawCBC checks that decryptItem returns an error (and
// does not panic) for degenerate raw-CBC inputs that would trip the original
// `len(data)%aes.BlockSize == 1` guard:
//
//   - exactly "!" (1 byte): len == 1, 1%16 == 1 → formerly panicked on data[1:17]
//   - "!" + 15 bytes: len == 16, 16%16 == 0 → falls through to unsupported-format error,
//     but document the expectation explicitly
//   - "!" + 16 bytes: len == 17, 17%16 == 1 → formerly matched the case arm and called
//     decryptAES256CBC with an empty ciphertext
func TestDecryptItemMalformedRawCBC(t *testing.T) {
	key := testEncryptionKey // 32-byte key

	cases := []struct {
		name string
		data []byte
	}{
		{"single bang", []byte("!")},
		{"bang plus 15 bytes (no ciphertext)", append([]byte("!"), make([]byte, 15)...)},
		{"bang plus 16 bytes IV only no ciphertext", append([]byte("!"), make([]byte, 16)...)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Must not panic; must return a non-nil error.
			got, err := decryptItem(tc.data, key)
			if err == nil {
				t.Errorf("decryptItem(%q): want error, got %q", tc.data, got)
			}
		})
	}
}

// TestDecryptItemMalformedRawCBCViaParseShareList verifies that a corrupt blob
// whose AES-wrapped sharing-key item is the single byte "!" propagates an
// error through ParseShareList rather than panicking.
func TestDecryptItemMalformedRawCBCViaParseShareList(t *testing.T) {
	// Build a SHAR chunk by hand: set the AES-encrypted sharing-key item to
	// the single byte "!" so that decryptItem receives it.
	var p bytes.Buffer
	p.Write(blobItem([]byte("5099")))      // share id
	p.Write(blobItem(nil))                 // RSA key (unused)
	p.Write(blobItem([]byte("!somename"))) // name (encrypted — won't be reached)
	p.Write(blobItem([]byte("0")))         // readonly
	p.Write(blobItem(nil))                 // skipped item
	p.Write(blobItem([]byte("!")))         // AES-wrapped sharing key = single "!" byte

	var b bytes.Buffer
	b.Write(blobChunk("SHAR", p.Bytes()))
	b.Write(endm())

	_, err := ParseShareList(b.Bytes(), testEncryptionKey)
	if err == nil {
		t.Fatal("ParseShareList with single-byte '!' sharing key: want error, got nil")
	}
}

func TestBuildSharesSorts(t *testing.T) {
	shares := BuildShares([]ShareInfo{
		{ID: "3", Name: "Shared-it", Items: 1},
		{ID: "2", Name: "Shared-Audit", ReadOnly: true},
		{ID: "9", Pending: true},
		{ID: "1", Name: "Shared-IT", Items: 2},
	})
	want := []Share{
		{ID: "9", Pending: true}, // empty name sorts first
		{ID: "2", Name: "Shared-Audit", ReadOnly: true},
		{ID: "1", Name: "Shared-IT", Items: 2}, // case-insensitive tie broken by ID
		{ID: "3", Name: "Shared-it", Items: 1},
	}
	if len(shares) != len(want) {
		t.Fatalf("got %d shares (%+v), want %d", len(shares), shares, len(want))
	}
	for i := range want {
		if shares[i] != want[i] {
			t.Errorf("share %d:\n got %+v\nwant %+v", i, shares[i], want[i])
		}
	}
}
