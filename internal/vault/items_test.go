package vault

import (
	"errors"
	"strings"
	"testing"

	"github.com/zoltanf/lpx-cli/internal/lastpass"
)

func TestFromAccountRegular(t *testing.T) {
	a := &lastpass.Account{
		ID:              "1234",
		Name:            "GitHub",
		Username:        "octocat",
		Password:        "hunter2",
		URL:             "https://github.com/login",
		Group:           "Dev/Forges",
		Share:           "",
		Notes:           "some free text",
		LastModifiedGMT: "1718000000", // 2024-06-10T06:13:20Z
	}
	got := FromAccount(a)
	want := Item{
		ID:           "1234",
		Name:         "GitHub",
		FullPath:     "Dev/Forges/GitHub",
		Group:        "Dev/Forges",
		Share:        "",
		Username:     "octocat",
		URL:          "https://github.com/login",
		NoteType:     "",
		LastModified: "2024-06-10T06:13:20Z",
	}
	if got != want {
		t.Errorf("FromAccount:\n got %+v\nwant %+v", got, want)
	}
}

func TestFromAccountSharedFullPath(t *testing.T) {
	cases := []struct {
		name              string
		share, group, acc string
		want              string
	}{
		{"share+group+name", "Shared-IT", "Servers", "db01", "Shared-IT/Servers/db01"},
		{"share+name", "Shared-IT", "", "db01", "Shared-IT/db01"},
		{"group+name", "", "Servers", "db01", "Servers/db01"},
		{"name only", "", "", "db01", "db01"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := &lastpass.Account{Name: c.acc, Share: c.share, Group: c.group}
			if got := FromAccount(a).FullPath; got != c.want {
				t.Errorf("FullPath: got %q, want %q", got, c.want)
			}
		})
	}
}

func TestIsSecureNote(t *testing.T) {
	if !IsSecureNote(&lastpass.Account{URL: "http://sn"}) {
		t.Error("IsSecureNote(http://sn) = false, want true")
	}
	if IsSecureNote(&lastpass.Account{URL: "https://github.com"}) {
		t.Error("IsSecureNote(https://github.com) = true, want false")
	}
}

func TestFromAccountTypedSecureNote(t *testing.T) {
	a := &lastpass.Account{
		ID:    "9",
		Name:  "prod-db",
		URL:   "http://sn",
		Notes: "NoteType:Server\nHostname:db.example.com\nUsername:admin\nPassword:s3cret\nNotes:reachable via VPN only",
	}
	got := FromAccount(a)
	if got.NoteType != "Server" {
		t.Errorf("NoteType: got %q, want Server", got.NoteType)
	}
	if got.URL != "" {
		t.Errorf("URL: synthetic http://sn must be suppressed, got %q", got.URL)
	}
}

func TestFromAccountUntypedSecureNote(t *testing.T) {
	a := &lastpass.Account{
		ID:    "10",
		Name:  "scratchpad",
		URL:   "http://sn",
		Notes: "just some text\nwith lines",
	}
	got := FromAccount(a)
	// Pinned: a free-text Secure Note has no parsed type, so NoteType stays
	// empty; it is still a secure note (URL suppressed).
	if got.NoteType != "" {
		t.Errorf("NoteType: got %q, want empty for untyped note", got.NoteType)
	}
	if got.URL != "" {
		t.Errorf("URL: got %q, want empty", got.URL)
	}
}

func TestFromAccountTimestamps(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"1718000000", "2024-06-10T06:13:20Z"},
		{"", ""},
		{"not-a-number", ""},
		{"12.5", ""},
		{"0", ""},  // LastPass sends "0" for never-set timestamps
		{"-1", ""}, // negative epochs are equally meaningless here
	}
	for _, c := range cases {
		a := &lastpass.Account{Name: "x", LastModifiedGMT: c.in}
		if got := FromAccount(a).LastModified; got != c.want {
			t.Errorf("LastModified(%q): got %q, want %q", c.in, got, c.want)
		}
	}
}

func itemsFixture() []Item {
	return []Item{
		{ID: "1", Name: "GitHub", FullPath: "Dev/GitHub"},
		{ID: "2", Name: "VPN Login", FullPath: "Ops/VPN Login"},
		{ID: "3", Name: "db01", FullPath: "Shared-IT/db01"},
		{ID: "4", Name: "db02", FullPath: "Shared-IT/Servers/db02"},
		{ID: "5", Name: "Root", FullPath: "Root"},
	}
}

func pathsOf(items []Item) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.FullPath
	}
	return out
}

func TestFilterEmptyGlobReturnsAll(t *testing.T) {
	in := itemsFixture()
	got, err := Filter(in, "")
	if err != nil {
		t.Fatalf("Filter: %v", err)
	}
	if len(got) != len(in) {
		t.Errorf("empty glob: got %d items, want %d", len(got), len(in))
	}
}

func TestFilterGlobStarDoesNotCrossSlash(t *testing.T) {
	got, err := Filter(itemsFixture(), "Shared-*/*")
	if err != nil {
		t.Fatalf("Filter: %v", err)
	}
	want := []string{"Shared-IT/db01"}
	if g := pathsOf(got); strings.Join(g, ",") != strings.Join(want, ",") {
		t.Errorf("Shared-*/*: got %v, want %v (single * must not cross /)", g, want)
	}
}

func TestFilterGlobDoubleStarCrossesSlash(t *testing.T) {
	got, err := Filter(itemsFixture(), "Shared-*/**")
	if err != nil {
		t.Fatalf("Filter: %v", err)
	}
	want := []string{"Shared-IT/db01", "Shared-IT/Servers/db02"}
	if g := pathsOf(got); strings.Join(g, ",") != strings.Join(want, ",") {
		t.Errorf("Shared-*/**: got %v, want %v", g, want)
	}
}

func TestFilterSubstringFallbackCaseInsensitive(t *testing.T) {
	// No glob metacharacters: case-insensitive substring match on FullPath.
	got, err := Filter(itemsFixture(), "vpn")
	if err != nil {
		t.Fatalf("Filter: %v", err)
	}
	if len(got) != 1 || got[0].ID != "2" {
		t.Errorf("substring vpn: got %v", pathsOf(got))
	}
}

func TestFilterSubstringMatchesNothing(t *testing.T) {
	got, err := Filter(itemsFixture(), "zzz")
	if err != nil {
		t.Fatalf("Filter: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("substring zzz: got %v, want none", pathsOf(got))
	}
}

func TestFilterInvalidPattern(t *testing.T) {
	if _, err := Filter(itemsFixture(), "["); err == nil {
		t.Error("Filter(\"[\"): expected invalid-pattern error")
	}
}

func TestFindByID(t *testing.T) {
	it, err := Find(itemsFixture(), "3")
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if it.Name != "db01" {
		t.Errorf("Find by ID: got %+v", it)
	}
}

func TestFindByFullPath(t *testing.T) {
	it, err := Find(itemsFixture(), "Shared-IT/Servers/db02")
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if it.ID != "4" {
		t.Errorf("Find by path: got %+v", it)
	}
}

func TestFindByNameCaseInsensitive(t *testing.T) {
	it, err := Find(itemsFixture(), "github")
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if it.ID != "1" {
		t.Errorf("Find by name: got %+v", it)
	}
}

func TestFindIDWinsOverName(t *testing.T) {
	items := []Item{
		{ID: "42", Name: "a", FullPath: "a"},
		{ID: "7", Name: "42", FullPath: "42"},
	}
	it, err := Find(items, "42")
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if it.ID != "42" {
		t.Errorf("exact ID match must win, got %+v", it)
	}
}

func TestFindAmbiguousListsCandidates(t *testing.T) {
	items := []Item{
		{ID: "1", Name: "db", FullPath: "Dev/db"},
		{ID: "2", Name: "DB", FullPath: "Ops/DB"},
	}
	_, err := Find(items, "db")
	if err == nil {
		t.Fatal("Find ambiguous name: expected error")
	}
	msg := err.Error()
	for _, want := range []string{"ambiguous", "use the ID", "1", "Dev/db", "2", "Ops/DB"} {
		if !strings.Contains(msg, want) {
			t.Errorf("ambiguity error %q must contain %q", msg, want)
		}
	}
}

func TestFindDuplicateFullPathAmbiguous(t *testing.T) {
	// Two vault items can share the exact same FullPath; resolving by that
	// path must not silently pick the first one.
	items := []Item{
		{ID: "1", Name: "db", FullPath: "Ops/db"},
		{ID: "2", Name: "db", FullPath: "Ops/db"},
	}
	_, err := Find(items, "Ops/db")
	if err == nil {
		t.Fatal("Find duplicate path: expected ambiguity error")
	}
	msg := err.Error()
	for _, want := range []string{"ambiguous", "use the ID", "1", "2", "Ops/db"} {
		if !strings.Contains(msg, want) {
			t.Errorf("ambiguity error %q must contain %q", msg, want)
		}
	}
	// Resolving by ID still works.
	it, err := Find(items, "2")
	if err != nil {
		t.Fatalf("Find by ID: %v", err)
	}
	if it.ID != "2" {
		t.Errorf("Find by ID: got %+v, want ID 2", it)
	}
}

func TestFindNotFound(t *testing.T) {
	_, err := Find(itemsFixture(), "nope")
	if err == nil {
		t.Fatal("Find: expected not-found error")
	}
	var nf *NotFoundError
	if !errors.As(err, &nf) {
		t.Errorf("got %T, want *NotFoundError", err)
	}
	if !strings.Contains(err.Error(), "nope") {
		t.Errorf("not-found error should name the query, got %q", err)
	}
}

func accountsFixture() []*lastpass.Account {
	return []*lastpass.Account{
		{ID: "1", Name: "GitHub", Group: "Dev", Password: "hunter2"},
		{ID: "2", Name: "wifi", Share: "Shared-IT", Password: "wpa2pass"},
	}
}

func TestFindAccountByID(t *testing.T) {
	accounts := accountsFixture()
	a, err := FindAccount(accounts, "2")
	if err != nil {
		t.Fatalf("FindAccount: %v", err)
	}
	if a != accounts[1] {
		t.Errorf("FindAccount by ID must return the original *Account, got %+v", a)
	}
}

func TestFindAccountByName(t *testing.T) {
	accounts := accountsFixture()
	a, err := FindAccount(accounts, "github")
	if err != nil {
		t.Fatalf("FindAccount: %v", err)
	}
	if a != accounts[0] {
		t.Errorf("FindAccount by name must return the original *Account, got %+v", a)
	}
}

func TestFindAccountAmbiguousPropagates(t *testing.T) {
	accounts := []*lastpass.Account{
		{ID: "1", Name: "db", Group: "Dev"},
		{ID: "2", Name: "DB", Group: "Ops"},
	}
	_, err := FindAccount(accounts, "db")
	if err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Errorf("FindAccount ambiguous: got %v, want ambiguity error", err)
	}
}

func TestFindAccountNotFoundPropagates(t *testing.T) {
	_, err := FindAccount(accountsFixture(), "nope")
	var nf *NotFoundError
	if !errors.As(err, &nf) {
		t.Errorf("FindAccount not found: got %v, want *NotFoundError", err)
	}
}

func TestSortByFullPathCaseInsensitiveStable(t *testing.T) {
	items := []Item{
		{ID: "1", FullPath: "zeta"},
		{ID: "2", FullPath: "Alpha/b"},
		{ID: "3", FullPath: "alpha/B"}, // equal fold with ID 2 — stable: 2 stays first
		{ID: "4", FullPath: "beta"},
	}
	Sort(items)
	gotIDs := []string{items[0].ID, items[1].ID, items[2].ID, items[3].ID}
	wantIDs := []string{"2", "3", "4", "1"}
	if strings.Join(gotIDs, ",") != strings.Join(wantIDs, ",") {
		t.Errorf("Sort: got %v, want %v", gotIDs, wantIDs)
	}
}

func TestDetailFromAccountRegular(t *testing.T) {
	a := &lastpass.Account{
		ID:              "1234",
		Name:            "GitHub",
		Username:        "octocat",
		Password:        "hunter2",
		URL:             "https://github.com/login",
		Group:           "Dev",
		Notes:           "free text kept verbatim",
		LastModifiedGMT: "1718000000",
	}
	got := DetailFromAccount(a)
	if got.Password != "hunter2" {
		t.Errorf("Password: got %q", got.Password)
	}
	if got.URL != "https://github.com/login" {
		t.Errorf("URL: got %q", got.URL)
	}
	if got.Notes != "free text kept verbatim" {
		t.Errorf("Notes: got %q", got.Notes)
	}
	if got.Fields != nil {
		t.Errorf("Fields: got %v, want nil for non-secure-note", got.Fields)
	}
	if got.FullPath != "Dev/GitHub" {
		t.Errorf("FullPath: got %q", got.FullPath)
	}
	if got.LastModified != "2024-06-10T06:13:20Z" {
		t.Errorf("LastModified: got %q", got.LastModified)
	}
}

func TestDetailFromAccountTypedSecureNote(t *testing.T) {
	a := &lastpass.Account{
		ID:    "9",
		Name:  "prod-db",
		URL:   "http://sn",
		Notes: "NoteType:Server\nHostname:db.example.com\nUsername:admin\nPassword:s3cret\nNotes:reachable via VPN only",
	}
	got := DetailFromAccount(a)
	if got.NoteType != "Server" {
		t.Errorf("NoteType: got %q", got.NoteType)
	}
	if got.URL != "" {
		t.Errorf("URL: got %q, want suppressed", got.URL)
	}
	want := map[string]string{
		"Hostname": "db.example.com",
		"Username": "admin",
		"Password": "s3cret",
	}
	if len(got.Fields) != len(want) {
		t.Fatalf("Fields: got %v, want %v", got.Fields, want)
	}
	for k, v := range want {
		if got.Fields[k] != v {
			t.Errorf("Fields[%s]: got %q, want %q", k, got.Fields[k], v)
		}
	}
	if got.Notes != "reachable via VPN only" {
		t.Errorf("Notes body: got %q", got.Notes)
	}
}

func TestDetailFromAccountUntypedSecureNote(t *testing.T) {
	a := &lastpass.Account{
		ID:    "10",
		Name:  "scratchpad",
		URL:   "http://sn",
		Notes: "just some text",
	}
	got := DetailFromAccount(a)
	if got.NoteType != "" {
		t.Errorf("NoteType: got %q, want empty", got.NoteType)
	}
	if got.Fields != nil {
		t.Errorf("Fields: got %v, want nil", got.Fields)
	}
	if got.Notes != "just some text" {
		t.Errorf("Notes: got %q", got.Notes)
	}
}
