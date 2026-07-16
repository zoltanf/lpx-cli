package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/zoltanf/lpx-cli/internal/lastpass"

	"github.com/zoltanf/lpx-cli/internal/auth"
	"github.com/zoltanf/lpx-cli/internal/enterprise"
)

// executeCmd runs the root command with the given stdin and args, capturing
// stdout and stderr. Flag state is reset so tests stay independent.
func executeCmd(t *testing.T, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	GlobalFlags = Globals{}
	vaultLoginFlags.OTP = ""
	vaultLoginFlags.Trust = false
	vaultAddFlags = vaultAddOptions{}
	vaultEditFlags = vaultEditOptions{}
	enterpriseFlags = enterpriseOptions{Throttle: enterprise.DefaultThrottle}
	enterpriseUsersLsFilter = ""
	enterpriseUsersDelMode = ""
	enterpriseGroupsAddTo = ""
	enterpriseGroupsRemoveFrom = ""
	// Commands distinguish "flag not given" from "flag set to empty" via
	// pflag's Changed marker, which Cobra never clears between Execute calls —
	// reset it on every command in the tree.
	resetChangedFlags(rootCmd)

	var out, errBuf bytes.Buffer
	rootCmd.SetIn(strings.NewReader(stdin))
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errBuf)
	rootCmd.SetArgs(args)
	t.Cleanup(func() {
		rootCmd.SetIn(nil)
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	})
	err = rootCmd.Execute()
	return out.String(), errBuf.String(), err
}

// resetChangedFlags recursively clears pflag's Changed marker on cmd's flag
// sets and those of every subcommand.
func resetChangedFlags(cmd *cobra.Command) {
	clear := func(f *pflag.Flag) { f.Changed = false }
	cmd.Flags().VisitAll(clear)
	cmd.PersistentFlags().VisitAll(clear)
	for _, sub := range cmd.Commands() {
		resetChangedFlags(sub)
	}
}

// newFakeServer mocks the LastPass endpoints needed by login/logout and wires
// LPX_BASE_URL plus a temp LPX_CONFIG_DIR.
func newFakeServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login.php", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "sess-cli", Path: "/"})
		fmt.Fprint(w, `<ok token="CLITOKEN" privatekeyenc=""/>`)
	})
	mux.HandleFunc("/login_check.php", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<response><ok accts_version="1"/></response>`)
	})
	mux.HandleFunc("/logout.php", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<response><ok/></response>`)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	t.Setenv("LPX_BASE_URL", server.URL)
	return server
}

func TestVaultLoginPipedStdin(t *testing.T) {
	newFakeServer(t)

	// Username and password both come from piped stdin.
	stdout, stderr, err := executeCmd(t, "user@example.com\nmaster-pw\n", "vault", "login")
	if err != nil {
		t.Fatalf("vault login: %v", err)
	}
	if stdout != "Logged in as user@example.com.\n" {
		t.Errorf("stdout: got %q", stdout)
	}
	if !strings.Contains(stderr, "Username: ") || !strings.Contains(stderr, "Password: ") {
		t.Errorf("prompts should go to stderr, got %q", stderr)
	}

	s, err := auth.LoadSession()
	if err != nil {
		t.Fatalf("LoadSession after login: %v", err)
	}
	if s.Token != "CLITOKEN" {
		t.Errorf("token: got %q, want CLITOKEN", s.Token)
	}
}

func TestVaultLoginUsernameArg(t *testing.T) {
	newFakeServer(t)

	stdout, stderr, err := executeCmd(t, "master-pw\n", "vault", "login", "user@example.com")
	if err != nil {
		t.Fatalf("vault login: %v", err)
	}
	if stdout != "Logged in as user@example.com.\n" {
		t.Errorf("stdout: got %q", stdout)
	}
	if strings.Contains(stderr, "Username: ") {
		t.Errorf("username prompt must be skipped when given as arg, stderr: %q", stderr)
	}
}

func TestVaultLoginFailure(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login.php", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<response><error message="bad password" cause="unknown"/></response>`)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	t.Setenv("LPX_BASE_URL", server.URL)

	_, _, err := executeCmd(t, "user@example.com\nwrong\n", "vault", "login")
	if err == nil {
		t.Fatal("vault login with bad credentials: expected error")
	}
	if _, statErr := os.Stat(filepath.Join(os.Getenv("LPX_CONFIG_DIR"), "session.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("no session must be persisted on failed login, stat err: %v", statErr)
	}
}

func TestVaultStatusJSON(t *testing.T) {
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	created := time.Now().UTC().Add(-90 * time.Minute).Truncate(time.Second)
	if err := auth.SaveSession(&auth.StoredSession{
		Username:      "user@example.com",
		Token:         "TOKEN123",
		EncryptionKey: []byte("0123456789abcdef0123456789abcdef"),
		BaseURL:       "https://lastpass.com",
		CreatedAt:     created,
	}); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}

	stdout, _, err := executeCmd(t, "", "vault", "status", "-o", "json")
	if err != nil {
		t.Fatalf("vault status: %v", err)
	}
	var got struct {
		Username      string `json:"username"`
		LoggedInSince string `json:"logged_in_since"`
		SessionAge    string `json:"session_age"`
		BaseURL       string `json:"base_url"`
	}
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("parse status JSON %q: %v", stdout, err)
	}
	if got.Username != "user@example.com" {
		t.Errorf("username: got %q", got.Username)
	}
	if got.LoggedInSince != created.Format(time.RFC3339) {
		t.Errorf("logged_in_since: got %q, want %q", got.LoggedInSince, created.Format(time.RFC3339))
	}
	if !strings.HasPrefix(got.SessionAge, "1h3") {
		t.Errorf("session_age: got %q, want ~1h30m", got.SessionAge)
	}
	if got.BaseURL != "https://lastpass.com" {
		t.Errorf("base_url: got %q", got.BaseURL)
	}
}

func TestVaultStatusQuery(t *testing.T) {
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	if err := auth.SaveSession(&auth.StoredSession{
		Username:      "user@example.com",
		Token:         "TOKEN123",
		EncryptionKey: []byte("0123456789abcdef0123456789abcdef"),
		BaseURL:       "https://lastpass.com",
		CreatedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveSession: %v", err)
	}

	stdout, _, err := executeCmd(t, "", "vault", "status", "-o", "json", "-q", "username")
	if err != nil {
		t.Fatalf("vault status -q: %v", err)
	}
	if strings.TrimSpace(stdout) != `"user@example.com"` {
		t.Errorf("query output: got %q", stdout)
	}
}

func TestVaultStatusNotLoggedIn(t *testing.T) {
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	_, _, err := executeCmd(t, "", "vault", "status")
	if !errors.Is(err, auth.ErrNotLoggedIn) {
		t.Fatalf("vault status without session: got %v, want ErrNotLoggedIn", err)
	}
}

func TestVaultLogoutIdempotent(t *testing.T) {
	newFakeServer(t)

	// Logged out already: exit 0 with a friendly message.
	stdout, _, err := executeCmd(t, "", "vault", "logout")
	if err != nil {
		t.Fatalf("vault logout (no session): %v", err)
	}
	if stdout != "Not logged in.\n" {
		t.Errorf("stdout: got %q", stdout)
	}

	// Log in, then log out for real.
	if _, _, err := executeCmd(t, "user@example.com\nmaster-pw\n", "vault", "login"); err != nil {
		t.Fatalf("vault login: %v", err)
	}
	stdout, _, err = executeCmd(t, "", "vault", "logout")
	if err != nil {
		t.Fatalf("vault logout: %v", err)
	}
	if stdout != "Logged out.\n" {
		t.Errorf("stdout: got %q", stdout)
	}
	if _, err := auth.LoadSession(); !errors.Is(err, auth.ErrNotLoggedIn) {
		t.Errorf("session should be cleared, LoadSession err: %v", err)
	}

	// And logging out again is still fine.
	stdout, _, err = executeCmd(t, "", "vault", "logout")
	if err != nil {
		t.Fatalf("vault logout (repeat): %v", err)
	}
	if stdout != "Not logged in.\n" {
		t.Errorf("stdout: got %q", stdout)
	}
}

func TestVaultLogoutServerFailureStillClears(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login.php", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "sess-cli", Path: "/"})
		fmt.Fprint(w, `<ok token="CLITOKEN" privatekeyenc=""/>`)
	})
	mux.HandleFunc("/login_check.php", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	t.Setenv("LPX_BASE_URL", server.URL)

	if _, _, err := executeCmd(t, "user@example.com\nmaster-pw\n", "vault", "login"); err != nil {
		t.Fatalf("vault login: %v", err)
	}
	stdout, stderr, err := executeCmd(t, "", "vault", "logout")
	if err != nil {
		t.Fatalf("vault logout: %v", err)
	}
	if stdout != "Logged out.\n" {
		t.Errorf("stdout: got %q", stdout)
	}
	if !strings.Contains(stderr, "warning: could not reach server for logout") &&
		!strings.Contains(stderr, "warning: could not rebuild client") {
		t.Errorf("expected warning on stderr, got %q", stderr)
	}
	if strings.Contains(stderr, "local session cleared") {
		t.Errorf("warning must not pre-claim the local clear, got %q", stderr)
	}
	if _, err := auth.LoadSession(); !errors.Is(err, auth.ErrNotLoggedIn) {
		t.Errorf("local session must be cleared even when server logout fails, err: %v", err)
	}
}

// loginErr performs a login against a server that answers with the given
// authentication-error cause and returns the resulting error.
func loginErr(t *testing.T, cause string) error {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/login.php", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<response><error message="denied" cause=%q/></response>`, cause)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	t.Setenv("LPX_BASE_URL", server.URL)

	_, _, err := auth.Login(context.Background(), "user@example.com", "pw", "", false)
	if err == nil {
		t.Fatalf("login with cause %q: expected error", cause)
	}
	return err
}

func TestIsOTPRequired(t *testing.T) {
	for _, cause := range otpRequiredCauses {
		err := loginErr(t, cause)
		var authErr *lastpass.AuthenticationError
		if !errors.As(err, &authErr) {
			t.Fatalf("cause %q: got %T, want *lastpass.AuthenticationError", cause, err)
		}
		if !isOTPRequired(err) {
			t.Errorf("isOTPRequired(cause %q): got false, want true", cause)
		}
	}

	if isOTPRequired(loginErr(t, "unknownpassword")) {
		t.Error("isOTPRequired(unknownpassword): got true, want false")
	}
	if isOTPRequired(nil) {
		t.Error("isOTPRequired(nil): got true, want false")
	}
	// A plain error mentioning the cause text is not an AuthenticationError.
	if isOTPRequired(errors.New("googleauthrequired")) {
		t.Error("isOTPRequired(plain error): got true, want false")
	}
}

func TestVaultLoginWithOTPFlag(t *testing.T) {
	var gotOTP string
	mux := http.NewServeMux()
	mux.HandleFunc("/login.php", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		gotOTP = r.PostFormValue("otp")
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "sess-otp", Path: "/"})
		fmt.Fprint(w, `<ok token="OTPTOKEN" privatekeyenc=""/>`)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	t.Setenv("LPX_BASE_URL", server.URL)

	stdout, _, err := executeCmd(t, "master-pw\n", "vault", "login", "--otp", "123456", "user@example.com")
	if err != nil {
		t.Fatalf("vault login --otp: %v", err)
	}
	if stdout != "Logged in as user@example.com.\n" {
		t.Errorf("stdout: got %q", stdout)
	}
	if gotOTP != "123456" {
		t.Errorf("otp form value: got %q, want 123456", gotOTP)
	}
}

// stubTerminal overrides the isTerminal seam for the duration of the test so
// the OTP retry logic can be exercised without a real TTY.
func stubTerminal(t *testing.T, val bool) {
	t.Helper()
	orig := isTerminal
	isTerminal = func(int) bool { return val }
	t.Cleanup(func() { isTerminal = orig })
}

// newOTPGate returns a server whose /login.php rejects requests without an
// otp form value (cause googleauthrequired) and succeeds once one is present,
// recording every otp value it saw.
func newOTPGate(t *testing.T) (loginCalls *int, otps *[]string) {
	t.Helper()
	var calls int
	var seen []string
	mux := http.NewServeMux()
	mux.HandleFunc("/login.php", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		calls++
		otp := r.PostFormValue("otp")
		seen = append(seen, otp)
		if otp == "" {
			fmt.Fprint(w, `<response><error cause="googleauthrequired" message="Google Authenticator code required"/></response>`)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "sess-otp-retry", Path: "/"})
		fmt.Fprint(w, `<ok token="RETRYTOKEN" privatekeyenc=""/>`)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	t.Setenv("LPX_BASE_URL", server.URL)
	return &calls, &seen
}

func TestVaultLoginOTPRetryInteractive(t *testing.T) {
	loginCalls, otps := newOTPGate(t)
	stubTerminal(t, true)

	// Password and (after the first attempt fails) the OTP come from stdin.
	stdout, stderr, err := executeCmd(t, "master-pw\n654321\n", "vault", "login", "user@example.com")
	if err != nil {
		t.Fatalf("vault login with OTP retry: %v", err)
	}
	if stdout != "Logged in as user@example.com.\n" {
		t.Errorf("stdout: got %q", stdout)
	}
	if !strings.Contains(stderr, "One-time password: ") {
		t.Errorf("OTP prompt should go to stderr, got %q", stderr)
	}
	if *loginCalls != 2 {
		t.Errorf("login.php calls: got %d, want 2 (retry after googleauthrequired)", *loginCalls)
	}
	if got := *otps; len(got) != 2 || got[0] != "" || got[1] != "654321" {
		t.Errorf("otp form values: got %q, want [\"\" \"654321\"]", got)
	}

	s, err := auth.LoadSession()
	if err != nil {
		t.Fatalf("LoadSession after OTP retry login: %v", err)
	}
	if s.Token != "RETRYTOKEN" {
		t.Errorf("token: got %q, want RETRYTOKEN", s.Token)
	}
}

func TestVaultLoginOTPRequiredNonInteractive(t *testing.T) {
	loginCalls, _ := newOTPGate(t)
	stubTerminal(t, false)

	_, _, err := executeCmd(t, "master-pw\n", "vault", "login", "user@example.com")
	if err == nil {
		t.Fatal("vault login without TTY and OTP-required account: expected error")
	}
	if !strings.Contains(err.Error(), "an OTP is required — retry with --otp <code>") {
		t.Errorf("error should hint at --otp, got %q", err)
	}
	var authErr *lastpass.AuthenticationError
	if !errors.As(err, &authErr) {
		t.Errorf("hint must wrap the original error, errors.As failed on %q", err)
	}
	if *loginCalls != 1 {
		t.Errorf("login.php calls: got %d, want 1 (no retry without TTY)", *loginCalls)
	}
}
