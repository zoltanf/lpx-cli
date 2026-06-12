package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// testShareKey2 is the AES key of the read-only "Shared-Audit" fixture folder.
var testShareKey2 = []byte("54321zyxwvutsrqponmlkjihgfedcba0")

// sharesBlob builds a vault with one personal account, the writable
// "Shared-IT" folder (two accounts plus a folder placeholder that must not be
// counted), the read-only empty "Shared-Audit" folder, and a pending share.
func sharesBlob(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	b.Write(acctChunk(t, testEncryptionKey, testAccount{
		id: "1001", name: "GitHub", url: "https://github.com/login",
		lastTouch: "0", lastModifiedGMT: "1718000000",
	}))
	b.Write(sharChunk(t, testEncryptionKey, testShareKey, "5001", "Shared-IT", false))
	b.Write(acctChunk(t, testShareKey, testAccount{
		id: "2001", name: "wifi", url: "https://wifi.example.com",
		lastTouch: "0", lastModifiedGMT: "1718000002",
	}))
	b.Write(acctChunk(t, testShareKey, testAccount{
		id: "2002", name: "Sub", url: "http://group", // synthetic folder placeholder
		lastTouch: "0", lastModifiedGMT: "1718000002",
	}))
	b.Write(acctChunk(t, testShareKey, testAccount{
		id: "2003", name: "vpn", url: "https://vpn.example.com",
		lastTouch: "0", lastModifiedGMT: "1718000003",
	}))
	b.Write(sharChunk(t, testEncryptionKey, testShareKey2, "5002", "Shared-Audit", true))
	b.Write(pendingSharChunk("5009"))
	b.Write(blobChunk("ENDM", []byte("OK")))
	return b.Bytes()
}

// pendingSharChunk encodes a SHAR chunk whose AES-wrapped sharing key item is
// empty: the invitation has not been accepted by any LastPass client yet, so
// only the RSA-encrypted key is present and the name is undecryptable.
func pendingSharChunk(id string) []byte {
	var p bytes.Buffer
	p.Write(blobItem([]byte(id)))
	p.Write(blobItem([]byte("6f70617175652d727361"))) // hex of opaque RSA ciphertext
	p.Write(blobItem([]byte("!undecryptable-without-the-share-key")))
	p.Write(blobItem([]byte("0")))
	p.Write(blobItem(nil))
	p.Write(blobItem(nil)) // empty AES-wrapped sharing key → pending
	return blobChunk("SHAR", p.Bytes())
}

// shareRowOut mirrors vault.Share for decoding `shares ls -o json`.
type shareRowOut struct {
	Name     string `json:"name"`
	ID       string `json:"id"`
	ReadOnly bool   `json:"read_only"`
	Items    int    `json:"items"`
	Pending  bool   `json:"pending"`
}

func TestVaultSharesLsJSON(t *testing.T) {
	newVaultServer(t, sharesBlob(t))

	stdout, _, err := executeCmd(t, "", "vault", "shares", "ls", "-o", "json")
	if err != nil {
		t.Fatalf("vault shares ls: %v", err)
	}
	var rows []shareRowOut
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
		t.Fatalf("parse JSON %q: %v", stdout, err)
	}
	want := []shareRowOut{
		{Name: "(pending share 5009)", ID: "5009", Pending: true},
		{Name: "Shared-Audit", ID: "5002", ReadOnly: true, Items: 0},
		{Name: "Shared-IT", ID: "5001", ReadOnly: false, Items: 2},
	}
	if len(rows) != len(want) {
		t.Fatalf("rows: got %d (%+v), want %d", len(rows), rows, len(want))
	}
	for i := range want {
		if rows[i] != want[i] {
			t.Errorf("row %d:\n got %+v\nwant %+v", i, rows[i], want[i])
		}
	}
}

func TestVaultSharesLsTable(t *testing.T) {
	newVaultServer(t, sharesBlob(t))

	stdout, _, err := executeCmd(t, "", "vault", "shares", "ls", "-o", "table")
	if err != nil {
		t.Fatalf("vault shares ls -o table: %v", err)
	}
	lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("table lines: got %d (%q), want header + 3 rows", len(lines), stdout)
	}
	header := strings.Join(strings.Fields(lines[0]), " ")
	if header != "NAME ID READ_ONLY ITEMS PENDING" {
		t.Errorf("header: got %q", header)
	}
	row := strings.Join(strings.Fields(lines[3]), " ")
	if row != "Shared-IT 5001 false 2 false" {
		t.Errorf("Shared-IT row: got %q", row)
	}
	if !strings.Contains(lines[1], "(pending share 5009)") {
		t.Errorf("pending row: got %q", lines[1])
	}
}

func TestVaultSharesMembers(t *testing.T) {
	_, mux := newVaultServer(t, sharesBlob(t))
	var gotForm url.Values
	var gotCookie string
	mux.HandleFunc("/share.php", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		gotForm = r.PostForm
		if c, err := r.Cookie("PHPSESSID"); err == nil {
			gotCookie = c.Value
		}
		fmt.Fprint(w, `<xmlresponse><users>
			<item><realname>Ada Admin</realname><uid>101</uid><group>0</group>
			<username>ada@example.com</username>
			<permissions><readonly>0</readonly><canadminister>1</canadminister><give>1</give></permissions>
			<accepted>1</accepted></item>
			<item><uid>102</uid><group>0</group><username>ro@example.com</username>
			<permissions><readonly>1</readonly><canadminister>0</canadminister><give>0</give></permissions>
			<accepted>1</accepted></item>
			</users></xmlresponse>`)
	})

	// Share name matching is case-insensitive exact.
	stdout, _, err := executeCmd(t, "", "vault", "shares", "members", "shared-it", "-o", "json")
	if err != nil {
		t.Fatalf("vault shares members: %v", err)
	}

	// Pin the upstream wire format (endpoints-share.c lastpass_share_getinfo):
	// sharejs=1&getinfo=1&id=<share id>&xmlr=1, session via PHPSESSID cookie.
	for key, want := range map[string]string{"sharejs": "1", "getinfo": "1", "id": "5001", "xmlr": "1"} {
		if got := gotForm.Get(key); got != want {
			t.Errorf("form field %s: got %q, want %q", key, got, want)
		}
	}
	if gotCookie != "sess-vault" {
		t.Errorf("PHPSESSID cookie: got %q, want session cookie", gotCookie)
	}

	var rows []map[string]any
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
		t.Fatalf("parse JSON %q: %v", stdout, err)
	}
	if len(rows) != 2 {
		t.Fatalf("members: got %d (%v), want 2", len(rows), rows)
	}
	if rows[0]["username"] != "ada@example.com" || rows[0]["admin"] != true || rows[0]["read_only"] != false {
		t.Errorf("member 0: got %v", rows[0])
	}
	if rows[1]["username"] != "ro@example.com" || rows[1]["read_only"] != true || rows[1]["hide_passwords"] != true {
		t.Errorf("member 1: got %v", rows[1])
	}
}

func TestVaultSharesMembersByID(t *testing.T) {
	_, mux := newVaultServer(t, sharesBlob(t))
	var gotID string
	mux.HandleFunc("/share.php", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
		}
		gotID = r.PostForm.Get("id")
		fmt.Fprint(w, `<xmlresponse><users></users></xmlresponse>`)
	})

	if _, _, err := executeCmd(t, "", "vault", "shares", "members", "5002", "-o", "json"); err != nil {
		t.Fatalf("vault shares members 5002: %v", err)
	}
	if gotID != "5002" {
		t.Errorf("share id: got %q, want 5002", gotID)
	}
}

func TestVaultSharesMembersNotFound(t *testing.T) {
	newVaultServer(t, sharesBlob(t))

	_, _, err := executeCmd(t, "", "vault", "shares", "members", "Shared-Nope")
	if err == nil {
		t.Fatal("want error for unknown share")
	}
	for _, want := range []string{`"Shared-Nope"`, "Shared-IT", "Shared-Audit", "(pending share 5009)"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %s: %v", want, err)
		}
	}
}

func TestVaultSharesMembersPending(t *testing.T) {
	newVaultServer(t, sharesBlob(t))

	_, _, err := executeCmd(t, "", "vault", "shares", "members", "5009")
	if err == nil {
		t.Fatal("want error for pending share")
	}
	if !strings.Contains(err.Error(), "pending") || !strings.Contains(err.Error(), "web vault") {
		t.Errorf("pending error should hint at the web vault: %v", err)
	}
}

func TestVaultSharesNotLoggedIn(t *testing.T) {
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())

	for _, args := range [][]string{
		{"vault", "shares", "ls"},
		{"vault", "shares", "members", "Shared-IT"},
	} {
		_, _, err := executeCmd(t, "", args...)
		if err == nil || !strings.Contains(err.Error(), "not logged in") {
			t.Errorf("%v: got err %v, want not-logged-in", args, err)
		}
	}
}
