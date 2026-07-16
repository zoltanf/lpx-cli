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
	"encoding/base64"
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
		if !shareInfoEqual(infos[i], want[i]) {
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
	if len(infos) != 1 || !shareInfoEqual(infos[0], want) {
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

// encryptedItemBase64 AES-256-CBC encrypts plaintext as the base64 form
// `!<b64(iv)>|<b64(ciphertext)>` and length-prefixes it.
func encryptedItemBase64(t *testing.T, key []byte, plaintext string) []byte {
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
	data := []byte("!")
	data = append(data, []byte(base64.StdEncoding.EncodeToString(iv))...)
	data = append(data, '|')
	data = append(data, []byte(base64.StdEncoding.EncodeToString(ct))...)
	return blobItem(data)
}

// TestDecryptItemBase64Branch exercises the `!<b64(iv)>|<b64(ct)>` form of
// decryptItem: happy path decrypts correctly; error cases cover bad ciphertext
// base64, IV decoding to the wrong length, and ciphertext length not a
// multiple of the block size.
func TestDecryptItemBase64Branch(t *testing.T) {
	key := testEncryptionKey
	plaintext := "hello-base64-world"

	// Build a valid base64 item to confirm the happy path.
	t.Run("happy path", func(t *testing.T) {
		// Use encryptedItemBase64 but strip the length prefix to get raw item bytes.
		raw := encryptedItemBase64(t, key, plaintext)
		itemBytes := raw[4:] // drop 4-byte length prefix
		got, err := decryptItem(itemBytes, key)
		if err != nil {
			t.Fatalf("decryptItem: %v", err)
		}
		if got != plaintext {
			t.Errorf("got %q, want %q", got, plaintext)
		}
	})

	t.Run("bad ciphertext base64", func(t *testing.T) {
		// Valid 16-byte IV in base64 (24 chars), but garbage after the '|'.
		iv := make([]byte, 16)
		b64iv := base64.StdEncoding.EncodeToString(iv)
		data := []byte("!" + b64iv + "|!!!garbage!!!")
		_, err := decryptItem(data, key)
		if err == nil {
			t.Fatal("want error on bad ciphertext base64")
		}
	})

	t.Run("IV decodes to wrong length", func(t *testing.T) {
		// 18 bytes base64-encodes to exactly 24 chars (no padding), so it
		// satisfies the `len(data) > 25 && data[25] == '|'` guard but decodes
		// to 18 bytes — not the required 16 — triggering the IV length error.
		longIV := make([]byte, 18)
		b64iv := base64.StdEncoding.EncodeToString(longIV) // exactly 24 chars
		ct := make([]byte, 16)
		b64ct := base64.StdEncoding.EncodeToString(ct)
		data := []byte("!" + b64iv + "|" + b64ct)
		_, err := decryptItem(data, key)
		if err == nil {
			t.Fatal("want error when IV decodes to != 16 bytes")
		}
		if !strings.Contains(err.Error(), "IV") {
			t.Errorf("error should mention IV: %v", err)
		}
	})

	t.Run("ciphertext length not multiple of block size", func(t *testing.T) {
		iv := make([]byte, 16)
		b64iv := base64.StdEncoding.EncodeToString(iv)
		// 17 bytes of ciphertext — not a multiple of 16.
		ct := make([]byte, 17)
		b64ct := base64.StdEncoding.EncodeToString(ct)
		data := []byte("!" + b64iv + "|" + b64ct)
		_, err := decryptItem(data, key)
		if err == nil {
			t.Fatal("want error when ciphertext length is not a multiple of block size")
		}
	})
}

// TestDecryptItemBase64ViaParseShareList exercises the base64 ciphertext form
// end-to-end: a SHAR chunk whose AES-wrapped sharing key item uses the base64
// format rather than the raw `!<IV><ct>` form.
func TestDecryptItemBase64ViaParseShareList(t *testing.T) {
	// Build SHAR chunk by hand so the AES-encrypted sharing key uses b64 form.
	shareKey := testShareKey

	// Encrypt the share name with the share key (raw form is fine here).
	nameItem := encryptedItem(t, shareKey, "Shared-B64Test")

	// Encrypt hex(shareKey) with the encryption key in base64 form.
	hexKey := hex.EncodeToString(shareKey)
	aesKeyItem := encryptedItemBase64(t, testEncryptionKey, hexKey)

	var p bytes.Buffer
	p.Write(blobItem([]byte("5042"))) // share id
	p.Write(blobItem(nil))            // RSA key (unused)
	p.Write(nameItem)                 // encrypted name
	p.Write(blobItem([]byte("0")))    // readonly = false
	p.Write(blobItem(nil))            // skipped item
	p.Write(aesKeyItem)               // AES-wrapped sharing key (base64 form)

	var b bytes.Buffer
	b.Write(blobChunk("SHAR", p.Bytes()))
	b.Write(endm())

	infos, err := ParseShareList(b.Bytes(), testEncryptionKey)
	if err != nil {
		t.Fatalf("ParseShareList: %v", err)
	}
	if len(infos) != 1 {
		t.Fatalf("got %d shares, want 1", len(infos))
	}
	want := ShareInfo{ID: "5042", Name: "Shared-B64Test", ReadOnly: false}
	if !shareInfoEqual(infos[0], want) {
		t.Errorf("got %+v, want %+v", infos[0], want)
	}
}

// TestParseSharChunkShortSharingKey verifies that a sharing key that
// hex-decodes to a length other than 32 bytes is rejected with a descriptive
// error.
func TestParseSharChunkShortSharingKey(t *testing.T) {
	// Use a 16-byte key so it hex-encodes to 32 hex chars — but decodes back
	// to only 16 bytes, not 32.
	shortKey := []byte("0123456789abcdef") // 16 bytes

	// Build a SHAR chunk where the AES-encrypted sharing key item contains
	// hex(shortKey) encrypted with the encryption key.
	hexShortKey := hex.EncodeToString(shortKey) // 32 hex chars → 16 decoded bytes

	// Encrypt the hex string and the name with the encryptionKey (we won't
	// reach name decryption since the key-length check fires first).
	aesKeyItem := encryptedItem(t, testEncryptionKey, hexShortKey)
	// Name encrypted with shortKey — won't be reached, but must be valid bytes.
	nameItem := encryptedItem(t, shortKey, "Shared-Short")

	var p bytes.Buffer
	p.Write(blobItem([]byte("5099")))
	p.Write(blobItem(nil))         // RSA key
	p.Write(nameItem)              // name encrypted with shortKey
	p.Write(blobItem([]byte("0"))) // readonly
	p.Write(blobItem(nil))         // skipped
	p.Write(aesKeyItem)            // AES-wrapped sharing key (decodes to 16 bytes)

	var b bytes.Buffer
	b.Write(blobChunk("SHAR", p.Bytes()))
	b.Write(endm())

	_, err := ParseShareList(b.Bytes(), testEncryptionKey)
	if err == nil {
		t.Fatal("want error for short sharing key, got nil")
	}
	if !strings.Contains(err.Error(), "16 bytes, want 32") {
		t.Errorf("error should mention key size: %v", err)
	}
}

// TestDecryptAES256CBCBadPaddingBytes verifies that full PKCS#7 validation
// catches the case where the last byte is in-range but the other padding bytes
// do not match — this catches wrong-key decryption that happens to produce a
// plausible pad byte.
func TestDecryptAES256CBCBadPaddingBytes(t *testing.T) {
	// Craft a 16-byte block where last byte is 0x02 (valid range) but the
	// second-to-last byte is NOT 0x02 (invalid PKCS#7).
	iv := make([]byte, aes.BlockSize)
	// Build a fake plaintext block: the "decrypted" output should be
	// [..., 0x03, 0x02] — last byte says pad=2 but byte[-2] is 0x03 ≠ 0x02.
	fakeOut := make([]byte, aes.BlockSize)
	fakeOut[aes.BlockSize-1] = 0x02 // padding value
	fakeOut[aes.BlockSize-2] = 0x03 // wrong: should also be 0x02

	// We need to encrypt this "plaintext" so decryptAES256CBC will decrypt it
	// back to fakeOut. Encrypt fakeOut with a known key+IV.
	key := testEncryptionKey
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	ct := make([]byte, aes.BlockSize)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, fakeOut)

	_, err = decryptAES256CBC(iv, ct, key)
	if err == nil {
		t.Fatal("want error for bad PKCS#7 padding bytes, got nil")
	}
	if !strings.Contains(err.Error(), "PKCS#7") {
		t.Errorf("error should mention PKCS#7: %v", err)
	}
}

// TestReadOnlyParsing verifies that readonly is parsed as "0"/"1" wire format
// (not strconv.ParseBool) and that unexpected values are treated as false
// without aborting the parse.
func TestReadOnlyParsing(t *testing.T) {
	cases := []struct {
		readOnlyWire string
		wantReadOnly bool
	}{
		{"1", true},
		{"0", false},
		{"true", false},  // would have been accepted by ParseBool; now treated as false
		{"false", false}, // same
		{"", false},
		{"2", false}, // non-"1" digit: false
	}
	for _, tc := range cases {
		t.Run("wire="+tc.readOnlyWire, func(t *testing.T) {
			// Build a minimal SHAR chunk with the given readonly wire value.
			var p bytes.Buffer
			p.Write(blobItem([]byte("9001")))
			p.Write(blobItem(nil)) // RSA key
			p.Write(encryptedItem(t, testShareKey, "Shared-X"))
			p.Write(blobItem([]byte(tc.readOnlyWire)))
			p.Write(blobItem(nil)) // skipped
			p.Write(encryptedItem(t, testEncryptionKey, hex.EncodeToString(testShareKey)))

			var b bytes.Buffer
			b.Write(blobChunk("SHAR", p.Bytes()))
			b.Write(endm())

			infos, err := ParseShareList(b.Bytes(), testEncryptionKey)
			if err != nil {
				t.Fatalf("ParseShareList with readonly=%q: %v", tc.readOnlyWire, err)
			}
			if len(infos) != 1 {
				t.Fatalf("got %d shares, want 1", len(infos))
			}
			if infos[0].ReadOnly != tc.wantReadOnly {
				t.Errorf("ReadOnly=%v, want %v (wire=%q)", infos[0].ReadOnly, tc.wantReadOnly, tc.readOnlyWire)
			}
		})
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

// shareInfoEqual compares the exported fields of two ShareInfo values (the
// unexported sharing key is deliberately excluded — it makes ShareInfo
// non-comparable with ==).
func shareInfoEqual(a, b ShareInfo) bool {
	return a.ID == b.ID && a.Name == b.Name && a.ReadOnly == b.ReadOnly &&
		a.Pending == b.Pending && a.Items == b.Items
}

// minimalAcctChunkEncURL is minimalAcctChunk with the URL AES-encrypted, the
// on-wire form of items written after the LastPass URL-encryption migration.
func minimalAcctChunkEncURL(t *testing.T, key []byte, id, name, url string) []byte {
	t.Helper()
	var p bytes.Buffer
	p.Write(blobItem([]byte(id)))
	p.Write(encryptedItem(t, key, name))
	p.Write(blobItem(nil)) // group
	p.Write(encryptedItem(t, key, url))
	p.Write(blobItem(nil)) // notes
	return blobChunk("ACCT", p.Bytes())
}

// TestParseShareListEncryptedURLs pins item counting for post-migration
// items: an encrypted "http://group" placeholder is recognized (and skipped)
// when the sharing key is available, and counted conservatively as a regular
// item inside a pending share where no key exists to inspect it.
func TestParseShareListEncryptedURLs(t *testing.T) {
	var b bytes.Buffer
	b.Write(sharChunk(t, testEncryptionKey, testShareKey, "5001", "Shared-IT", false))
	b.Write(minimalAcctChunkEncURL(t, testShareKey, "2001", "wifi", "https://wifi.example.com"))
	b.Write(minimalAcctChunkEncURL(t, testShareKey, "2002", "Sub", "http://group")) // placeholder: not counted
	b.Write(sharChunk(t, testEncryptionKey, nil, "5009", "", true))
	b.Write(minimalAcctChunkEncURL(t, testShareKey, "3001", "Sub", "http://group")) // no key: counted
	b.Write(endm())

	infos, err := ParseShareList(b.Bytes(), testEncryptionKey)
	if err != nil {
		t.Fatalf("ParseShareList: %v", err)
	}
	want := []ShareInfo{
		{ID: "5001", Name: "Shared-IT", Items: 1},
		{ID: "5009", ReadOnly: true, Pending: true, Items: 1},
	}
	if len(infos) != len(want) {
		t.Fatalf("shares: got %d (%+v), want %d", len(infos), infos, len(want))
	}
	for i := range want {
		if !shareInfoEqual(infos[i], want[i]) {
			t.Errorf("share %d:\n got %+v\nwant %+v", i, infos[i], want[i])
		}
	}
}
