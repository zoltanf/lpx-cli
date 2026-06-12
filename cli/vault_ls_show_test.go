package cli

import (
	"bytes"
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

// The blob builders and the mock LastPass server live in lpserver_test.go.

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
	if want := "[\n  \"wifi\"\n]\n"; stdout != want {
		t.Errorf("-q [].name: got %q, want %q", stdout, want)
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
