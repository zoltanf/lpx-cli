// Package auth handles vault session persistence and enterprise credential
// loading.
package auth

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ansd/lastpass-go"

	"github.com/zoltanf/lpx-cli/internal/config"
)

// ErrNotLoggedIn is returned by LoadSession when no persisted session exists.
var ErrNotLoggedIn = errors.New("not logged in — run `lpx vault login` first")

// envBaseURL overrides the LastPass server base URL (tests, EU datacenter).
const envBaseURL = "LPX_BASE_URL"

// StoredSession is the JSON-serializable form of a LastPass vault session.
// It carries both the lastpass.Session fields and the cookies of the http
// client's cookie jar: the library authenticates follow-up requests via the
// PHPSESSID cookie, so the Session struct alone is not enough to restore a
// working client.
//
// Cookies are captured once, at login time. This is deliberate: LastPass
// keeps PHPSESSID stable for the lifetime of a session, and upstream
// lastpass-cli behaves the same way — it persists the session only at login
// and never refreshes it afterwards. If the session dies server-side, the
// user re-runs `lpx vault login` (see TranslateVaultError, which turns the
// resulting authentication error into that exact instruction).
type StoredSession struct {
	Username         string    `json:"username"`
	Token            string    `json:"token"`
	EncryptionKey    []byte    `json:"encryption_key"` // base64 via encoding/json default
	PasswdIterations int       `json:"passwd_iterations"`
	PrivateKey       []byte    `json:"private_key,omitempty"` // PKCS#1 DER, nil if account has none
	Cookies          []Cookie  `json:"cookies"`               // name/value pairs for the base URL
	BaseURL          string    `json:"base_url"`
	CreatedAt        time.Time `json:"created_at"`
}

// Cookie is a persisted name/value cookie pair scoped to the session's base URL.
type Cookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// BaseURL returns the LastPass server base URL. It honors the LPX_BASE_URL
// environment variable (trailing slashes stripped) so that unit tests can
// point lpx at an httptest server and EU-datacenter users can set
// https://lastpass.eu; otherwise it defaults to https://lastpass.com.
func BaseURL() string {
	if v := os.Getenv(envBaseURL); v != "" {
		return strings.TrimRight(v, "/")
	}
	return "https://lastpass.com"
}

// SaveSession writes s atomically to session.json under the lpx config
// directory with permissions 0600 (parent dir 0700).
func SaveSession(s *StoredSession) error {
	if _, err := config.EnsureDir(); err != nil {
		return err
	}
	path, err := config.SessionPath()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("encode session: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(filepath.Dir(path), ".session-*.json")
	if err != nil {
		return fmt.Errorf("create temp session file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) //nolint:errcheck // best-effort cleanup; no-op after successful rename

	// os.CreateTemp already creates the file with 0600, but that is an
	// implementation detail of the stdlib; chmod explicitly as deliberate
	// belt-and-suspenders for a file holding key material.
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close() //nolint:errcheck,gosec // already failing
		return fmt.Errorf("chmod temp session file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close() //nolint:errcheck,gosec // already failing
		return fmt.Errorf("write temp session file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp session file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

// LoadSession reads the persisted session from disk. A missing file yields
// ErrNotLoggedIn; any other failure (unreadable file, corrupt JSON) is
// reported as-is so it is distinguishable from "not logged in".
func LoadSession() (*StoredSession, error) {
	path, err := config.SessionPath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path) //nolint:gosec // path comes from our own config dir
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotLoggedIn
		}
		return nil, fmt.Errorf("read session file %s: %w", path, err)
	}
	var s StoredSession
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse session file %s (run `lpx vault login` to recreate it): %w", path, err)
	}
	if s.Token == "" || s.BaseURL == "" || len(s.EncryptionKey) == 0 || s.Username == "" {
		return nil, fmt.Errorf("session file %s is incomplete or corrupt — run `lpx vault login` to recreate it", path)
	}
	return &s, nil
}

// ClearSession removes the persisted session file. A file that is already
// absent is not an error (logout is idempotent).
func ClearSession() error {
	path, err := config.SessionPath()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove session file %s: %w", path, err)
	}
	return nil
}

// newJarClient returns an http.Client with a fresh cookie jar. lpx owns the
// cookie jar (instead of letting lastpass-go create one internally) so that
// the PHPSESSID auth cookie can be persisted and restored across runs.
func newJarClient() (*http.Client, *cookiejar.Jar, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, nil, fmt.Errorf("create cookie jar: %w", err)
	}
	return &http.Client{Jar: jar}, jar, nil
}

// HTTPClient returns a fresh http.Client whose cookie jar is seeded with the
// persisted session cookies (PHPSESSID et al.) for the session's base URL.
// It exists for the endpoints lpx implements itself because lastpass-go has
// no API for them (share.php getinfo) and keeps its own http transport
// private; Client() reuses it for the lastpass-go path.
func (s *StoredSession) HTTPClient() (*http.Client, error) {
	httpClient, jar, err := newJarClient()
	if err != nil {
		return nil, err
	}
	base, err := url.Parse(s.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse stored base URL %q: %w", s.BaseURL, err)
	}
	cookies := make([]*http.Cookie, 0, len(s.Cookies))
	for _, c := range s.Cookies {
		cookies = append(cookies, &http.Cookie{Name: c.Name, Value: c.Value})
	}
	jar.SetCookies(base, cookies)
	return httpClient, nil
}

// Client rebuilds a lastpass.Client from the stored session without a server
// round-trip: it restores the persisted cookies into a fresh cookie jar and
// hands the reconstructed lastpass.Session to NewClientFromSession.
func (s *StoredSession) Client(ctx context.Context) (*lastpass.Client, error) {
	httpClient, err := s.HTTPClient()
	if err != nil {
		return nil, err
	}

	session := &lastpass.Session{
		PasswdIterations: s.PasswdIterations,
		Token:            s.Token,
		EncryptionKey:    s.EncryptionKey,
	}
	if len(s.PrivateKey) > 0 {
		key, err := x509.ParsePKCS1PrivateKey(s.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("parse stored private key: %w", err)
		}
		session.OptPrivateKey = key
	}

	configDir, err := config.Dir()
	if err != nil {
		return nil, err
	}
	client, err := lastpass.NewClientFromSession(ctx, session,
		lastpass.WithHTTPClient(httpClient),
		lastpass.WithBaseURL(s.BaseURL),
		lastpass.WithConfigDir(configDir),
	)
	if err != nil {
		return nil, fmt.Errorf("restore lastpass client: %w", err)
	}
	return client, nil
}

// Login performs a full LastPass login for username/password (plus optional
// one-time password and device-trust flag), persists the resulting session to
// disk, and returns it together with the live client. The caller owns prompt
// handling; on an *lastpass.AuthenticationError the session file is untouched.
func Login(ctx context.Context, username, password, otp string, trust bool) (*StoredSession, *lastpass.Client, error) {
	configDir, err := config.EnsureDir()
	if err != nil {
		return nil, nil, err
	}
	httpClient, jar, err := newJarClient()
	if err != nil {
		return nil, nil, err
	}
	baseURL := BaseURL()

	opts := []lastpass.ClientOption{
		lastpass.WithHTTPClient(httpClient),
		lastpass.WithBaseURL(baseURL),
		lastpass.WithConfigDir(configDir),
	}
	if otp != "" {
		opts = append(opts, lastpass.WithOneTimePassword(otp))
	}
	if trust {
		opts = append(opts, lastpass.WithTrust())
	}

	client, err := lastpass.NewClient(ctx, username, password, opts...)
	if err != nil {
		return nil, nil, err
	}
	session, err := client.Session()
	if err != nil {
		return nil, nil, fmt.Errorf("export session: %w", err)
	}

	stored := &StoredSession{
		Username:         username,
		Token:            session.Token,
		EncryptionKey:    session.EncryptionKey,
		PasswdIterations: session.PasswdIterations,
		BaseURL:          baseURL,
		CreatedAt:        time.Now().UTC(),
	}
	if session.OptPrivateKey != nil {
		stored.PrivateKey = x509.MarshalPKCS1PrivateKey(session.OptPrivateKey)
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil, nil, fmt.Errorf("parse base URL %q: %w", baseURL, err)
	}
	for _, c := range jar.Cookies(base) {
		stored.Cookies = append(stored.Cookies, Cookie{Name: c.Name, Value: c.Value})
	}

	if err := SaveSession(stored); err != nil {
		return nil, nil, fmt.Errorf("persist session: %w", err)
	}
	return stored, client, nil
}

// TranslateVaultError maps low-level lastpass-go errors to actionable lpx
// errors. In particular, an *lastpass.AuthenticationError surfacing on a
// vault operation after a client was rebuilt from session.json means the
// persisted session has expired or was revoked; tell the user to log in
// again. The original error is wrapped with %w, so errors.As for
// *lastpass.AuthenticationError keeps working on the result.
//
// Vault commands that talk to the LastPass API (ls/show/add/...) must wrap
// every vault operation error with this function.
func TranslateVaultError(err error) error {
	if err == nil {
		return nil
	}
	var authErr *lastpass.AuthenticationError
	if errors.As(err, &authErr) {
		return fmt.Errorf("vault session expired or invalid — run `lpx vault login` to re-authenticate: %w", err)
	}
	return err
}

// VaultClient loads the persisted session and rebuilds a lastpass.Client from
// it. It is the single entry point for every vault subcommand that talks to
// the LastPass API.
func VaultClient(ctx context.Context) (*lastpass.Client, *StoredSession, error) {
	stored, err := LoadSession()
	if err != nil {
		return nil, nil, err
	}
	client, err := stored.Client(ctx)
	if err != nil {
		return nil, nil, err
	}
	return client, stored, nil
}
