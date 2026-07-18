package lastpass

// Tests for the lpx patch to decryptPrivateKey: LastPass serves the account
// RSA private key either as v1 (hex ciphertext, IV = first 16 bytes of the
// encryption key) or v2 ("!base64(iv)|base64(ciphertext)", the standard item
// encryption). Upstream ansd/lastpass-go v0.4.0 only handles v1 and fails on
// v2 with `encoding/hex: invalid byte: U+0021 '!'`.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"strings"
	"testing"
)

// annotatedKeyHex builds the plaintext that LastPass stores encrypted: the
// PKCS#8 DER of the key, hex-encoded, wrapped in the LastPassPrivateKey<...>
// markers.
func annotatedKeyHex(t *testing.T, key *rsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal PKCS#8: %v", err)
	}
	return "LastPassPrivateKey<" + hex.EncodeToString(der) + ">LastPassPrivateKey"
}

func testEncryptionKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatalf("random key: %v", err)
	}
	return k
}

func testRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return key
}

func TestDecryptPrivateKeyV2(t *testing.T) {
	encKey := testEncryptionKey(t)
	want := testRSAKey(t)

	// encryptAESCBC produces exactly the v2 wire format: !b64(iv)|b64(ct).
	encrypted, err := encryptAESCBC(annotatedKeyHex(t, want), encKey)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if !strings.HasPrefix(encrypted, "!") {
		t.Fatalf("test setup: expected v2 format, got %q...", encrypted[:8])
	}

	got, err := decryptPrivateKey(encrypted, encKey)
	if err != nil {
		t.Fatalf("decryptPrivateKey(v2): %v", err)
	}
	if got == nil || !got.Equal(want) {
		t.Fatal("decrypted v2 private key does not match original")
	}
}

func TestDecryptPrivateKeyV1(t *testing.T) {
	encKey := testEncryptionKey(t)
	want := testRSAKey(t)

	// v1 format: AES-256-CBC with IV = encKey[:16], ciphertext hex-encoded.
	plain := pkcs7Pad([]byte(annotatedKeyHex(t, want)), aes.BlockSize)
	block, err := aes.NewCipher(encKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	ct := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, encKey[:aes.BlockSize]).CryptBlocks(ct, plain)

	got, err := decryptPrivateKey(hex.EncodeToString(ct), encKey)
	if err != nil {
		t.Fatalf("decryptPrivateKey(v1): %v", err)
	}
	if got == nil || !got.Equal(want) {
		t.Fatal("decrypted v1 private key does not match original")
	}
}

func TestDecryptPrivateKeyEmpty(t *testing.T) {
	got, err := decryptPrivateKey("", testEncryptionKey(t))
	if err != nil {
		t.Fatalf("decryptPrivateKey(\"\"): %v", err)
	}
	if got != nil {
		t.Fatal("expected nil key for empty input")
	}
}

// TestDecryptAccountURLFormats pins the dual URL format in blobs after the
// LastPass URL-encryption migration: migrated items carry an AES-encrypted
// URL ('!'-prefixed), pre-migration items carry hex-encoded plaintext, and a
// single blob can contain both.
func TestDecryptAccountURLFormats(t *testing.T) {
	key := testEncryptionKey(t)
	enc := func(s string) []byte {
		v, err := encryptAESCBC(s, key)
		if err != nil {
			t.Fatalf("encrypt %q: %v", s, err)
		}
		return []byte(v)
	}

	acct := &encryptedAccount{
		id:       "42",
		name:     enc("site"),
		username: enc("user"),
		password: enc("pw"),
		url:      enc("https://example.com/login"),
		group:    enc("grp"),
		notes:    enc("notes"),
	}
	got, err := decryptAccount(acct, key)
	if err != nil {
		t.Fatalf("decryptAccount (encrypted URL): %v", err)
	}
	if got.URL != "https://example.com/login" {
		t.Errorf("encrypted URL: got %q, want %q", got.URL, "https://example.com/login")
	}

	acct.url = []byte(hex.EncodeToString([]byte("http://sn")))
	got, err = decryptAccount(acct, key)
	if err != nil {
		t.Fatalf("decryptAccount (hex URL): %v", err)
	}
	if got.URL != "http://sn" {
		t.Errorf("hex URL: got %q, want %q", got.URL, "http://sn")
	}
}

// TestSharingKeyRSARoundTrip verifies the individual-share key wrapping:
// encryptSharingKeyForRecipient (RSA-OAEP-SHA1 over the hex-encoded key) is
// inverted by decryptSharingKey with the matching private key.
func TestSharingKeyRSARoundTrip(t *testing.T) {
	priv := testRSAKey(t)
	sharingKey := make([]byte, 32)
	for i := range sharingKey {
		sharingKey[i] = byte(i * 7)
	}
	wrapped, err := encryptSharingKeyForRecipient(sharingKey, &priv.PublicKey)
	if err != nil {
		t.Fatalf("encrypt sharing key: %v", err)
	}
	got, err := decryptSharingKey(wrapped, priv)
	if err != nil {
		t.Fatalf("decrypt sharing key: %v", err)
	}
	if string(got) != string(sharingKey) {
		t.Fatalf("sharing key round-trip mismatch:\n got %x\nwant %x", got, sharingKey)
	}
}

// TestParsePubKeyHexRoundTrip verifies that a hex-encoded PKIX public key (the
// getclientdata emailokpubkeyhex form) parses back to the original key.
func TestParsePubKeyHexRoundTrip(t *testing.T) {
	priv := testRSAKey(t)
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal PKIX: %v", err)
	}
	pub, err := parsePubKeyHex(hex.EncodeToString(der))
	if err != nil {
		t.Fatalf("parsePubKeyHex: %v", err)
	}
	if !pub.Equal(&priv.PublicKey) {
		t.Fatal("parsed public key does not match original")
	}
}

// TestPKCS7UnpadInvalid verifies that pkcs7Unpad rejects padding that would
// otherwise index out of range — a corrupt ciphertext or a decrypt under the
// wrong key yields an arbitrary final byte, which historically panicked with a
// negative slice bound (see the live individual-share accept that surfaced it).
func TestPKCS7UnpadInvalid(t *testing.T) {
	cases := map[string][]byte{
		"empty":             {},
		"padding-too-large": {0x01, 0x02, 0xff}, // last byte 255 > len 3
		"zero-padding":      {0x01, 0x02, 0x00}, // 0 is never valid PKCS#7
	}
	for name, in := range cases {
		if _, err := pkcs7Unpad(in); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
	// A valid block still round-trips.
	padded := pkcs7Pad([]byte("hi"), 16)
	out, err := pkcs7Unpad(padded)
	if err != nil {
		t.Fatalf("valid unpad: %v", err)
	}
	if string(out) != "hi" {
		t.Errorf("round-trip: got %q, want %q", out, "hi")
	}
}
