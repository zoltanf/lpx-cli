package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zoltanf/lpx-cli/internal/lastpass"
)

func testSession(t *testing.T) *StoredSession {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	return &StoredSession{
		Username:         "user@example.com",
		Token:            "TOKEN123",
		EncryptionKey:    []byte("0123456789abcdef0123456789abcdef"),
		PasswdIterations: 100100,
		PrivateKey:       x509.MarshalPKCS1PrivateKey(key),
		Cookies:          []Cookie{{Name: "PHPSESSID", Value: "sess-abc"}},
		BaseURL:          "https://lastpass.com",
		// UTC + truncate: JSON round-trips RFC 3339, which drops the
		// monotonic clock reading and the location name.
		CreatedAt: time.Now().UTC().Truncate(time.Second),
	}
}

func TestSessionRoundTrip(t *testing.T) {
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())

	want := testSession(t)
	if err := SaveSession(want); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	got, err := LoadSession()
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("round trip mismatch:\n got %+v\nwant %+v", got, want)
	}

	// The stored private key must parse back into a working *rsa.PrivateKey.
	client, err := got.Client(context.Background())
	if err != nil {
		t.Fatalf("Client from stored session: %v", err)
	}
	session, err := client.Session()
	if err != nil {
		t.Fatalf("Session: %v", err)
	}
	if session.OptPrivateKey == nil {
		t.Error("OptPrivateKey: got nil, want parsed key")
	}
	if session.Token != want.Token {
		t.Errorf("token: got %q, want %q", session.Token, want.Token)
	}
}

func TestSaveSessionPerms(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LPX_CONFIG_DIR", dir)

	s := testSession(t)
	s.PrivateKey = nil
	if err := SaveSession(s); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "session.json"))
	if err != nil {
		t.Fatalf("stat session.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("session.json perms: got %o, want 0600", perm)
	}
}

func TestLoadSessionNotLoggedIn(t *testing.T) {
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())

	_, err := LoadSession()
	if !errors.Is(err, ErrNotLoggedIn) {
		t.Fatalf("LoadSession on missing file: got %v, want ErrNotLoggedIn", err)
	}
	if !strings.Contains(err.Error(), "lpx vault login") {
		t.Errorf("error should tell the user to run `lpx vault login`, got %q", err)
	}
}

func TestLoadSessionCorrupt(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LPX_CONFIG_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "session.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}

	_, err := LoadSession()
	if err == nil {
		t.Fatal("LoadSession on corrupt file: got nil error")
	}
	if errors.Is(err, ErrNotLoggedIn) {
		t.Errorf("corrupt file must not be reported as ErrNotLoggedIn, got %v", err)
	}
}

func TestLoadSessionIncomplete(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LPX_CONFIG_DIR", dir)
	// Valid JSON, but missing token/encryption key/base URL.
	incomplete := []byte(`{"username":"user@example.com"}`)
	if err := os.WriteFile(filepath.Join(dir, "session.json"), incomplete, 0o600); err != nil {
		t.Fatalf("write incomplete file: %v", err)
	}

	_, err := LoadSession()
	if err == nil {
		t.Fatal("LoadSession on incomplete file: got nil error")
	}
	if errors.Is(err, ErrNotLoggedIn) {
		t.Errorf("incomplete file must not be reported as ErrNotLoggedIn, got %v", err)
	}
	if !strings.Contains(err.Error(), "incomplete or corrupt") || !strings.Contains(err.Error(), "lpx vault login") {
		t.Errorf("error should call the file incomplete/corrupt and tell the user to re-login, got %q", err)
	}
}

func TestClearSessionIdempotent(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LPX_CONFIG_DIR", dir)

	if err := ClearSession(); err != nil {
		t.Fatalf("ClearSession on missing file: %v", err)
	}

	s := testSession(t)
	s.PrivateKey = nil
	if err := SaveSession(s); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	if err := ClearSession(); err != nil {
		t.Fatalf("ClearSession: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "session.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("session.json should be gone, stat err: %v", err)
	}
}

func TestBaseURLOverride(t *testing.T) {
	t.Setenv("LPX_BASE_URL", "")
	if got := BaseURL(); got != "https://lastpass.com" {
		t.Errorf("default BaseURL: got %q", got)
	}
	t.Setenv("LPX_BASE_URL", "https://lastpass.eu/")
	if got := BaseURL(); got != "https://lastpass.eu" {
		t.Errorf("override BaseURL: got %q, want trailing slash stripped", got)
	}
}

func TestValidateBaseURL(t *testing.T) {
	t.Setenv(envAllowInsecure, "")

	// https always passes.
	for _, u := range []string{"https://lastpass.com", "https://lastpass.eu"} {
		if err := ValidateBaseURL(u); err != nil {
			t.Errorf("ValidateBaseURL(%q) = %v, want nil", u, err)
		}
	}

	// Loopback http passes without the env var (keeps httptest working).
	for _, u := range []string{"http://127.0.0.1:8080", "http://localhost:9000", "http://[::1]:1234"} {
		if err := ValidateBaseURL(u); err != nil {
			t.Errorf("ValidateBaseURL(%q) = %v, want nil (loopback exempt)", u, err)
		}
	}

	// Non-loopback http is rejected.
	if err := ValidateBaseURL("http://lastpass.example"); err == nil {
		t.Error("ValidateBaseURL(http://lastpass.example) = nil, want error")
	} else if !strings.Contains(err.Error(), envAllowInsecure) {
		t.Errorf("rejection should mention the override env var, got %q", err)
	}
}

func TestValidateBaseURLAllowInsecure(t *testing.T) {
	t.Setenv(envAllowInsecure, "1")
	buf := captureLogs(t)

	if err := ValidateBaseURL("http://lastpass.example"); err != nil {
		t.Fatalf("ValidateBaseURL with override set = %v, want nil", err)
	}
	if !strings.Contains(buf.String(), "cleartext") {
		t.Errorf("expected an insecure-base-URL warning, got logs: %q", buf.String())
	}
}

func TestLoadSessionWarnsOnLoosePerms(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LPX_CONFIG_DIR", dir)
	s := testSession(t)
	if err := SaveSession(s); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	if err := os.Chmod(filepath.Join(dir, "session.json"), 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	buf := captureLogs(t)

	if _, err := LoadSession(); err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if !strings.Contains(buf.String(), "chmod 600") {
		t.Errorf("expected loose-perms warning, got logs: %q", buf.String())
	}
}

func TestLoadSessionNoWarnOnTightPerms(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LPX_CONFIG_DIR", dir)
	s := testSession(t)
	if err := SaveSession(s); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}
	buf := captureLogs(t)

	if _, err := LoadSession(); err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if strings.Contains(buf.String(), "chmod") {
		t.Errorf("unexpected perms warning on 0600 session: %q", buf.String())
	}
}

func TestSaveSessionAtomicOverwrite(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LPX_CONFIG_DIR", dir)

	first := testSession(t)
	first.PrivateKey = nil
	first.Token = "FIRST"
	if err := SaveSession(first); err != nil {
		t.Fatalf("SaveSession #1: %v", err)
	}
	second := testSession(t)
	second.PrivateKey = nil
	second.Token = "SECOND"
	if err := SaveSession(second); err != nil {
		t.Fatalf("SaveSession #2: %v", err)
	}

	got, err := LoadSession()
	if err != nil {
		t.Fatalf("LoadSession: %v", err)
	}
	if got.Token != "SECOND" {
		t.Errorf("token after overwrite: got %q, want SECOND", got.Token)
	}

	// The temp file used for the atomic write must not linger.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, e := range entries {
		if e.Name() != "session.json" {
			t.Errorf("unexpected leftover file %q in config dir", e.Name())
		}
	}
}

// newFakeLastPass spins up an httptest server that mimics the LastPass
// endpoints used by login, login_check, and logout, and points lpx at it via
// LPX_BASE_URL and a temp LPX_CONFIG_DIR.
func newFakeLastPass(t *testing.T) (*httptest.Server, *fakeLastPassState) {
	t.Helper()
	state := &fakeLastPassState{}

	mux := http.NewServeMux()
	mux.HandleFunc("/login.php", func(w http.ResponseWriter, r *http.Request) {
		state.loginCalls++
		_ = r.ParseForm()
		state.loginMethod = r.PostForm.Get("method")
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "sess-xyz", Path: "/"})
		// The library decodes the root element's token/privatekeyenc
		// attributes (see its client_test.go fixtures), so <ok> is the root.
		_, _ = w.Write([]byte(`<ok token="TOKEN123" privatekeyenc=""/>`))
	})
	mux.HandleFunc("/login_check.php", func(w http.ResponseWriter, r *http.Request) {
		state.loginCheckCalls++
		if c, err := r.Cookie("PHPSESSID"); err == nil {
			state.loginCheckCookie = c.Value
		}
		_, _ = w.Write([]byte(`<response><ok accts_version="1"/></response>`))
	})
	mux.HandleFunc("/logout.php", func(w http.ResponseWriter, r *http.Request) {
		state.logoutCalls++
		_, _ = w.Write([]byte(`<response><ok/></response>`))
	})

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	t.Setenv("LPX_BASE_URL", server.URL)
	return server, state
}

type fakeLastPassState struct {
	loginCalls       int
	loginMethod      string
	loginCheckCalls  int
	loginCheckCookie string
	logoutCalls      int
}

// TestLoginMethodDefaultsToWeb pins that lpx logs in as method=web by default
// (so getaccts.php includes individually-shared "share offer" items) and that
// LPX_LOGIN_METHOD overrides it as an escape hatch.
func TestLoginMethodDefaultsToWeb(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		_, state := newFakeLastPass(t)
		if _, _, err := Login(context.Background(), "user@example.com", "pw", "", false); err != nil {
			t.Fatalf("Login: %v", err)
		}
		if state.loginMethod != "web" {
			t.Errorf("login method: got %q, want %q", state.loginMethod, "web")
		}
	})
	t.Run("override", func(t *testing.T) {
		_, state := newFakeLastPass(t)
		t.Setenv("LPX_LOGIN_METHOD", "cli")
		if _, _, err := Login(context.Background(), "user@example.com", "pw", "", false); err != nil {
			t.Fatalf("Login: %v", err)
		}
		if state.loginMethod != "cli" {
			t.Errorf("login method with override: got %q, want %q", state.loginMethod, "cli")
		}
	})
}

func TestLoginFlow(t *testing.T) {
	server, state := newFakeLastPass(t)
	ctx := context.Background()

	stored, _, err := Login(ctx, "user@example.com", "master-pw", "", false)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if state.loginCalls != 1 {
		t.Errorf("login.php calls: got %d, want 1", state.loginCalls)
	}
	if stored.Token != "TOKEN123" {
		t.Errorf("token: got %q, want TOKEN123", stored.Token)
	}
	if stored.Username != "user@example.com" {
		t.Errorf("username: got %q", stored.Username)
	}
	if stored.BaseURL != server.URL {
		t.Errorf("base URL: got %q, want %q", stored.BaseURL, server.URL)
	}
	foundCookie := false
	for _, c := range stored.Cookies {
		if c.Name == "PHPSESSID" && c.Value == "sess-xyz" {
			foundCookie = true
		}
	}
	if !foundCookie {
		t.Errorf("PHPSESSID cookie not captured, cookies: %+v", stored.Cookies)
	}

	// session.json must be on disk.
	onDisk, err := LoadSession()
	if err != nil {
		t.Fatalf("LoadSession after Login: %v", err)
	}
	if !reflect.DeepEqual(onDisk.Cookies, stored.Cookies) {
		t.Errorf("persisted cookies: got %+v, want %+v", onDisk.Cookies, stored.Cookies)
	}

	// A client rebuilt from the persisted session must replay the cookie.
	client, _, err := VaultClient(ctx)
	if err != nil {
		t.Fatalf("VaultClient: %v", err)
	}
	if err := client.Logout(ctx); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if state.loginCheckCalls == 0 {
		t.Fatal("login_check.php was never called")
	}
	if state.loginCheckCookie != "sess-xyz" {
		t.Errorf("login_check cookie: got %q, want sess-xyz", state.loginCheckCookie)
	}
	if state.logoutCalls != 1 {
		t.Errorf("logout.php calls: got %d, want 1", state.logoutCalls)
	}
}

func TestTranslateVaultError(t *testing.T) {
	if got := TranslateVaultError(nil); got != nil {
		t.Errorf("TranslateVaultError(nil): got %v, want nil", got)
	}

	plain := errors.New("connection refused")
	if got := TranslateVaultError(plain); got != plain {
		t.Errorf("TranslateVaultError(plain error): got %v, want the error unchanged", got)
	}

	// Obtain a real *lastpass.AuthenticationError from a failing login: the
	// type has no exported constructor.
	mux := http.NewServeMux()
	mux.HandleFunc("/login.php", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<response><error message="session expired" cause="unknown"/></response>`)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	t.Setenv("LPX_BASE_URL", server.URL)
	_, _, err := Login(context.Background(), "user@example.com", "pw", "", false)
	var authErr *lastpass.AuthenticationError
	if !errors.As(err, &authErr) {
		t.Fatalf("Login against failing server: got %T (%v), want *lastpass.AuthenticationError", err, err)
	}

	translated := TranslateVaultError(err)
	if !strings.Contains(translated.Error(), "vault session expired or invalid — run `lpx vault login` to re-authenticate") {
		t.Errorf("translated message: got %q", translated)
	}
	var unwrapped *lastpass.AuthenticationError
	if !errors.As(translated, &unwrapped) {
		t.Errorf("translated error must wrap the original AuthenticationError, errors.As failed on %q", translated)
	}
}

func TestVaultClientNotLoggedIn(t *testing.T) {
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	_, _, err := VaultClient(context.Background())
	if !errors.Is(err, ErrNotLoggedIn) {
		t.Fatalf("VaultClient without session: got %v, want ErrNotLoggedIn", err)
	}
}
