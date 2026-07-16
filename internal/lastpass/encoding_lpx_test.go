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
