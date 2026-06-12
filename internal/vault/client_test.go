package vault

import (
	"strings"
	"testing"
)

func TestSplitPath(t *testing.T) {
	tests := []struct {
		path               string
		share, group, name string
		wantErr            string
	}{
		{path: "Shared-IT/Sub/Name", share: "Shared-IT", group: "Sub", name: "Name"},
		{path: "Shared-IT/A/B/Name", share: "Shared-IT", group: "A/B", name: "Name"},
		{path: "Shared-IT/Name", share: "Shared-IT", group: "", name: "Name"},
		{path: "A/B/C", share: "", group: "A/B", name: "C"},
		{path: "Name", share: "", group: "", name: "Name"},
		{path: "Shared-IT", wantErr: "names only a shared folder"},
		{path: "A//B", wantErr: "path contains an empty segment"},
		{path: "/Name", wantErr: "path contains an empty segment"},
		{path: "A/B/", wantErr: "item name must not be empty"},
		{path: "Shared-IT/", wantErr: "item name must not be empty"},
		{path: "", wantErr: "item name must not be empty"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			share, group, name, err := SplitPath(tt.path)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("SplitPath(%q): got err %v, want it to contain %q", tt.path, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("SplitPath(%q): %v", tt.path, err)
			}
			if share != tt.share || group != tt.group || name != tt.name {
				t.Errorf("SplitPath(%q) = (%q, %q, %q), want (%q, %q, %q)",
					tt.path, share, group, name, tt.share, tt.group, tt.name)
			}
		})
	}
}

func TestBuildSecureNoteAccountTypedServer(t *testing.T) {
	a, err := BuildSecureNoteAccount(AddSecureNoteParams{
		Path:      "Shared-IT/Test/Server Note",
		TypeShort: "server",
		Fields: map[string]string{
			"Hostname": "host01",
			"Username": "admin",
			"Password": "hunter2",
		},
		Notes: "via VPN only",
	})
	if err != nil {
		t.Fatalf("BuildSecureNoteAccount: %v", err)
	}
	if a.Name != "Server Note" || a.Share != "Shared-IT" || a.Group != "Test" {
		t.Errorf("path split: got name=%q share=%q group=%q", a.Name, a.Share, a.Group)
	}
	if a.URL != "http://sn" {
		t.Errorf("URL: got %q, want http://sn", a.URL)
	}
	if a.Username != "" || a.Password != "" {
		t.Errorf("username/password must be empty for a Secure Note, got %q/%q", a.Username, a.Password)
	}
	want := "NoteType:Server\nLanguage:en-US\nHostname:host01\nUsername:admin\nPassword:hunter2\nNotes:via VPN only"
	if a.Notes != want {
		t.Errorf("extra body:\n got %q\nwant %q", a.Notes, want)
	}
}

func TestBuildSecureNoteAccountGeneric(t *testing.T) {
	a, err := BuildSecureNoteAccount(AddSecureNoteParams{
		Path:      "Free Note",
		TypeShort: "generic",
		Notes:     "free text",
	})
	if err != nil {
		t.Fatalf("BuildSecureNoteAccount: %v", err)
	}
	// Pinned: --type=generic produces a typed Generic note WITH header.
	if want := "NoteType:Generic\nLanguage:en-US\nNotes:free text"; a.Notes != want {
		t.Errorf("generic extra body: got %q, want %q", a.Notes, want)
	}
}

func TestBuildSecureNoteAccountUntyped(t *testing.T) {
	body := "raw body\nsecond line"
	a, err := BuildSecureNoteAccount(AddSecureNoteParams{Path: "My Note", Notes: body})
	if err != nil {
		t.Fatalf("BuildSecureNoteAccount: %v", err)
	}
	// Pinned: empty TypeShort produces a raw free-text body, no header.
	if a.Notes != body {
		t.Errorf("untyped body: got %q, want verbatim %q", a.Notes, body)
	}
	if a.URL != "http://sn" {
		t.Errorf("URL: got %q, want http://sn", a.URL)
	}
}

func TestBuildSecureNoteAccountUntypedWithFields(t *testing.T) {
	_, err := BuildSecureNoteAccount(AddSecureNoteParams{
		Path:   "My Note",
		Fields: map[string]string{"Hostname": "x"},
	})
	if err == nil || !strings.Contains(err.Error(), "require a note type") {
		t.Errorf("untyped+fields: got %v, want fields-require-type error", err)
	}
}

func TestBuildSecureNoteAccountUnknownType(t *testing.T) {
	_, err := BuildSecureNoteAccount(AddSecureNoteParams{Path: "x", TypeShort: "serverr"})
	if err == nil {
		t.Fatal("unknown type: expected error")
	}
	for _, want := range []string{`"serverr"`, "server", "ssh-key", "generic"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("unknown-type error %q must contain %q (list of valid short names)", err, want)
		}
	}
}

func TestBuildSecureNoteAccountNewlineFieldValue(t *testing.T) {
	_, err := BuildSecureNoteAccount(AddSecureNoteParams{
		Path:      "x",
		TypeShort: "server",
		Fields:    map[string]string{"Hostname": "a\nb"},
	})
	if err == nil || !strings.Contains(err.Error(), "newline") {
		t.Errorf("newline value: got %v, want Serialize newline error to propagate", err)
	}
}

func TestBuildSecureNoteAccountBadPath(t *testing.T) {
	_, err := BuildSecureNoteAccount(AddSecureNoteParams{Path: "Shared-IT/", TypeShort: "server"})
	if err == nil || !strings.Contains(err.Error(), "item name must not be empty") {
		t.Errorf("bad path: got %v, want SplitPath error", err)
	}
}

func TestBuildPasswordAccount(t *testing.T) {
	a, err := BuildPasswordAccount(AddPasswordParams{
		Path:     "Logins/Work/GitHub",
		Username: "octocat",
		Password: "hunter2",
		URL:      "https://github.com/login",
		Notes:    "work account",
	})
	if err != nil {
		t.Fatalf("BuildPasswordAccount: %v", err)
	}
	if a.Name != "GitHub" || a.Group != "Logins/Work" || a.Share != "" {
		t.Errorf("path split: got name=%q group=%q share=%q", a.Name, a.Group, a.Share)
	}
	if a.Username != "octocat" || a.Password != "hunter2" || a.Notes != "work account" {
		t.Errorf("fields: got %+v", a)
	}
	if a.URL != "https://github.com/login" {
		t.Errorf("URL must be verbatim: got %q", a.URL)
	}
}

func TestBuildPasswordAccountBadPath(t *testing.T) {
	_, err := BuildPasswordAccount(AddPasswordParams{Path: ""})
	if err == nil || !strings.Contains(err.Error(), "item name must not be empty") {
		t.Errorf("bad path: got %v, want SplitPath error", err)
	}
}
