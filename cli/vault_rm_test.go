package cli

// End-to-end tests for `lpx vault rm` against the mock LastPass server.
// Pinned conventions: the confirmation prompt goes to stderr and defaults ON;
// anything but y/yes (case-insensitive) — including closed stdin — aborts
// with the error "aborted" (non-zero exit); -y skips the prompt; --dry-run
// neither prompts nor writes.

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestVaultRmConfirmYes(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3001", "accountdeleted")

	stdout, stderr, err := executeCmd(t, "y\n", "vault", "rm", "3001")
	if err != nil {
		t.Fatalf("vault rm: %v", err)
	}
	if want := "Delete \"Ops/server-note\" (id 3001)? [y/N]: "; stderr != want {
		t.Errorf("stderr: got %q, want the confirmation prompt %q", stderr, want)
	}
	if want := "Deleted \"Ops/server-note\" (id 3001).\n"; stdout != want {
		t.Errorf("stdout: got %q, want %q", stdout, want)
	}
	form := rec.form(t)
	for field, want := range map[string]string{
		"delete": "1",
		"aid":    "3001",
		"token":  "TOKEN123",
	} {
		if got := form.Get(field); got != want {
			t.Errorf("form %s: got %q, want %q", field, got, want)
		}
	}
	if form.Has("sharedfolderid") {
		t.Errorf("sharedfolderid must not be set for a personal item, got %q", form.Get("sharedfolderid"))
	}
}

func TestVaultRmConfirmNoAborts(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3001", "accountdeleted")

	_, _, err := executeCmd(t, "n\n", "vault", "rm", "3001")
	if err == nil || err.Error() != "aborted" {
		t.Errorf("answer n: got %v, want the error \"aborted\"", err)
	}
	if rec.calls() != 0 {
		t.Errorf("show_website.php calls after abort: got %d, want 0", rec.calls())
	}
}

// TestVaultRmEmptyStdinAborts pins the non-interactive rule: with no -y and
// nothing to read on stdin, rm aborts instead of hanging or deleting.
func TestVaultRmEmptyStdinAborts(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3001", "accountdeleted")

	_, _, err := executeCmd(t, "", "vault", "rm", "3001")
	if err == nil || err.Error() != "aborted" {
		t.Errorf("empty stdin: got %v, want the error \"aborted\"", err)
	}
	if rec.calls() != 0 {
		t.Errorf("show_website.php calls after abort: got %d, want 0", rec.calls())
	}
}

func TestVaultRmAssumeYesSkipsPrompt(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3003", "accountdeleted")

	stdout, stderr, err := executeCmd(t, "", "vault", "rm", "-y", "3003")
	if err != nil {
		t.Fatalf("vault rm -y: %v", err)
	}
	if stderr != "" {
		t.Errorf("stderr: got %q, want no prompt with -y", stderr)
	}
	if want := "Deleted \"Dev/GitHub\" (id 3003).\n"; stdout != want {
		t.Errorf("stdout: got %q, want %q", stdout, want)
	}
	if rec.calls() != 1 {
		t.Errorf("show_website.php calls: got %d, want 1", rec.calls())
	}
}

func TestVaultRmDryRun(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "3001", "accountdeleted")

	stdout, stderr, err := executeCmd(t, "", "vault", "rm", "--dry-run", "-o", "json", "3001")
	if err != nil {
		t.Fatalf("vault rm --dry-run: %v", err)
	}
	if rec.calls() != 0 {
		t.Fatalf("show_website.php calls during --dry-run: got %d, want 0", rec.calls())
	}
	if stderr != "" {
		t.Errorf("stderr: got %q, want no prompt during --dry-run", stderr)
	}
	var got struct {
		Action string `json:"action"`
		ID     string `json:"id"`
		Path   string `json:"path"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("parse dry-run JSON %q: %v", stdout, err)
	}
	if got.Action != "delete" || got.ID != "3001" || got.Path != "Ops/server-note" {
		t.Errorf("dry-run preview: got %+v", got)
	}
}

// TestVaultRmSharedItem: deleting an item inside a shared folder sends
// sharedfolderid on the delete form. The answer "YES" pins case-insensitive
// confirmation matching.
func TestVaultRmSharedItem(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "2001", "accountdeleted")

	stdout, _, err := executeCmd(t, "YES\n", "vault", "rm", "2001")
	if err != nil {
		t.Fatalf("vault rm (shared): %v", err)
	}
	if want := "Deleted \"Shared-IT/wifi\" (id 2001).\n"; stdout != want {
		t.Errorf("stdout: got %q, want %q", stdout, want)
	}
	form := rec.form(t)
	if got := form.Get("sharedfolderid"); got != "5001" {
		t.Errorf("sharedfolderid: got %q, want 5001", got)
	}
	if got := form.Get("delete"); got != "1" {
		t.Errorf("delete: got %q, want 1", got)
	}
}

// TestVaultRmReadOnlyShare: the library's read-only refusal surfaces and no
// write request is made.
func TestVaultRmReadOnlyShare(t *testing.T) {
	var b bytes.Buffer
	b.Write(sharChunk(t, testEncryptionKey, testShareKey, "5002", "Shared-RO", true))
	b.Write(acctChunk(t, testShareKey, testAccount{
		id: "4001", name: "locked", url: "https://locked.example.com",
		lastTouch: "0", lastModifiedGMT: "1718000000",
	}))
	b.Write(blobChunk("ENDM", []byte("OK")))
	_, mux := newVaultServer(t, b.Bytes())
	rec := registerShowWebsite(t, mux, "4001", "accountdeleted")

	_, _, err := executeCmd(t, "", "vault", "rm", "-y", "4001")
	if err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("rm in read-only share: got %v, want the library's read-only refusal", err)
	}
	if rec.calls() != 0 {
		t.Errorf("show_website.php calls for a read-only share: got %d, want 0", rec.calls())
	}
}

func TestVaultRmNotFound(t *testing.T) {
	_, mux := newVaultServer(t, editTestBlob(t))
	rec := registerShowWebsite(t, mux, "0", "accountdeleted")

	_, _, err := executeCmd(t, "", "vault", "rm", "-y", "no-such-item")
	if err == nil || !strings.Contains(err.Error(), "no vault item matches") {
		t.Errorf("unknown item: got %v, want not-found error", err)
	}
	if rec.calls() != 0 {
		t.Errorf("show_website.php calls for unknown item: got %d, want 0", rec.calls())
	}
}
