package lastpass

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"testing"
)

// writeItem appends a length-prefixed blob item (4-byte BE length + bytes).
func writeItem(buf *bytes.Buffer, b []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	buf.Write(l[:])
	buf.Write(b)
}

// buildPNDGRecord constructs one 20-item PNDG record: the sharing key is
// RSA-wrapped for pub, and the item fields are AES-encrypted with it. Mirrors
// the layout observed live (see docs/individual-sharing.md).
func buildPNDGRecord(t *testing.T, pub *rsa.PublicKey, aid, sharerHex, name, group, extra, url string) []byte {
	t.Helper()
	sharingKey := make([]byte, 32)
	if _, err := rand.Read(sharingKey); err != nil {
		t.Fatalf("rand: %v", err)
	}
	wrapped, err := encryptSharingKeyForRecipient(sharingKey, pub)
	if err != nil {
		t.Fatalf("wrap key: %v", err)
	}
	enc := func(s string) string {
		v, err := encryptAESCBC(s, sharingKey)
		if err != nil {
			t.Fatalf("enc %q: %v", s, err)
		}
		return v
	}
	var buf bytes.Buffer
	items := make([]string, pndgFieldsPerRecord)
	items[pndgAID] = aid
	items[1] = aid
	items[pndgSharerHex] = sharerHex
	items[3] = "0"
	items[pndgWrappedKey] = wrapped
	items[pndgName] = enc(name)
	items[pndgGrouping] = enc(group)
	items[pndgUsername] = ""
	items[pndgPassword] = ""
	items[pndgExtra] = enc(extra)
	items[12], items[13], items[15], items[17] = "0", "0", "0", "1"
	items[pndgURL] = url // plaintext sentinel http://sn
	for _, it := range items {
		writeItem(&buf, []byte(it))
	}
	return buf.Bytes()
}

// TestParsePNDGRoundTrip builds a PNDG record encrypted for a test keypair and
// verifies parsePNDG unwraps the sharing key and decrypts the fields — the
// accept-read path end to end, in process.
func TestParsePNDGRoundTrip(t *testing.T) {
	priv := testRSAKey(t)
	payload := buildPNDGRecord(t, &priv.PublicKey,
		"12345", "7a6f6c74616e", "My Shared Note", "Temporary", "the body", "http://sn")

	shares, err := parsePNDG(payload, priv)
	if err != nil {
		t.Fatalf("parsePNDG: %v", err)
	}
	if len(shares) != 1 {
		t.Fatalf("got %d shares, want 1", len(shares))
	}
	s := shares[0]
	if s.AID != "12345" {
		t.Errorf("aid: got %q", s.AID)
	}
	if s.SharerEmail != "zoltan" { // hex "7a6f6c74616e" decodes to "zoltan"
		t.Errorf("sharer: got %q, want %q", s.SharerEmail, "zoltan")
	}
	if s.Name != "My Shared Note" {
		t.Errorf("name: got %q", s.Name)
	}
	if s.Group != "Temporary" {
		t.Errorf("group: got %q", s.Group)
	}
	if s.Notes != "the body" {
		t.Errorf("notes: got %q", s.Notes)
	}
	if s.URL != "http://sn" {
		t.Errorf("url: got %q", s.URL)
	}
}

// TestParsePNDGWrongKey confirms a record wrapped for a different key fails
// with a descriptive error rather than silently producing garbage.
func TestParsePNDGWrongKey(t *testing.T) {
	pub := testRSAKey(t)
	payload := buildPNDGRecord(t, &pub.PublicKey, "12345", "7a", "n", "g", "e", "http://sn")
	other := testRSAKey(t)
	if _, err := parsePNDG(payload, other); err == nil {
		t.Fatal("expected error decrypting with the wrong private key")
	}
}
