package lastpass

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"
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

// captureClient is a fake HTTPClient that records posted form bodies keyed by
// request path and returns a canned response per path. Used to assert the
// accept wire contract without a live server.
type captureClient struct {
	got       map[string]url.Values
	responses map[string]string
}

func (c *captureClient) Do(req *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(req.Body)
	form, _ := url.ParseQuery(string(body))
	if c.got == nil {
		c.got = map[string]url.Values{}
	}
	c.got[req.URL.Path] = form
	resp, ok := c.responses[req.URL.Path]
	if !ok {
		resp = `<xmlresponse><result msg="ok"/></xmlresponse>`
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Length": {"1"}},
		Body:       io.NopCloser(strings.NewReader(resp)),
	}, nil
}

// TestAcceptShareUpsertContract verifies that accepting a share is an ordinary
// account upsert (show_website.php) carrying the individual-share pointer, and
// that the item NAME is transmitted encrypted — the fix for the historical
// showacceptshare.php name-drop. See docs/individual-sharing.md.
func TestAcceptShareUpsertContract(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	acct := &Account{
		ID:             "0",
		Name:           "My Shared Note",
		Notes:          "the body",
		Group:          "Temporary",
		URL:            "http://sn",
		shareSourceAID: "778899",
	}
	fake := &captureClient{responses: map[string]string{
		EndpointLoginCheck:  `<response><ok accts_version="1"/></response>`,
		EndpointShowWebsite: `<xmlresponse><result msg="accountadded" aid="424242"/></xmlresponse>`,
	}}
	c := &Client{
		httpClient: fake,
		baseURL:    "https://lastpass.test",
		session:    &Session{Token: "tok", EncryptionKey: key},
	}

	result, err := c.upsert(context.Background(), acct)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if result.Msg != "accountadded" || result.AccountID != "424242" {
		t.Fatalf("unexpected result: %+v", result)
	}

	if _, hit := fake.got["/showacceptshare.php"]; hit {
		t.Error("accept must not use the legacy showacceptshare.php endpoint")
	}
	form, ok := fake.got[EndpointShowWebsite]
	if !ok {
		t.Fatalf("accept did not post to %s; saw %v", EndpointShowWebsite, keysOf(fake.got))
	}
	if form.Get("sharedfromaid") != "778899" {
		t.Errorf("sharedfromaid: got %q, want 778899", form.Get("sharedfromaid"))
	}
	if form.Get("individualshare") != "1" {
		t.Errorf("individualshare: got %q, want 1", form.Get("individualshare"))
	}
	// The name must be present and encrypted (non-empty, not plaintext) — this
	// is the field the old endpoint dropped.
	name := form.Get("name")
	if name == "" {
		t.Fatal("name field is empty — the bug this fix addresses")
	}
	if name == acct.Name {
		t.Error("name field was sent as plaintext, expected AES ciphertext")
	}
	dec, err := decryptItem([]byte(name), key)
	if err != nil {
		t.Fatalf("decrypt name: %v", err)
	}
	if dec != "My Shared Note" {
		t.Errorf("decrypted name: got %q, want %q", dec, "My Shared Note")
	}
	// The Secure Note sentinel URL must stay hex-encoded plaintext so clients
	// classify the accepted item as a note.
	if form.Get("url") != hex.EncodeToString([]byte("http://sn")) {
		t.Errorf("url: got %q, want hex(http://sn)", form.Get("url"))
	}
}

func keysOf(m map[string]url.Values) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
