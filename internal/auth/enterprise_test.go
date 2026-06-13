package auth

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// setupEnterpriseEnv points LPX_CONFIG_DIR at a temp dir and clears the
// enterprise env vars. Returns the enterprise.env path inside the dir.
func setupEnterpriseEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("LPX_CONFIG_DIR", dir)
	t.Setenv("LPX_ENTERPRISE_CID", "")
	t.Setenv("LPX_ENTERPRISE_PROVHASH", "")
	return filepath.Join(dir, "enterprise.env")
}

func writeEnvFile(t *testing.T, path, content string, perm os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), perm); err != nil {
		t.Fatal(err)
	}
	// WriteFile honors umask; force the exact mode.
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
}

func TestLoadEnterpriseCredsFromEnv(t *testing.T) {
	setupEnterpriseEnv(t)
	t.Setenv("LPX_ENTERPRISE_CID", "8771312")
	t.Setenv("LPX_ENTERPRISE_PROVHASH", "abc123def456")

	creds, err := LoadEnterpriseCreds()
	if err != nil {
		t.Fatalf("LoadEnterpriseCreds: %v", err)
	}
	if creds.CID != "8771312" || creds.ProvHash != "abc123def456" {
		t.Errorf("creds = %+v", creds)
	}
}

func TestLoadEnterpriseCredsEnvOverridesFile(t *testing.T) {
	path := setupEnterpriseEnv(t)
	writeEnvFile(t, path, "LPX_ENTERPRISE_CID=999\nLPX_ENTERPRISE_PROVHASH=filehash\n", 0o600)
	t.Setenv("LPX_ENTERPRISE_CID", "111")
	t.Setenv("LPX_ENTERPRISE_PROVHASH", "envhash")

	creds, err := LoadEnterpriseCreds()
	if err != nil {
		t.Fatalf("LoadEnterpriseCreds: %v", err)
	}
	if creds.CID != "111" || creds.ProvHash != "envhash" {
		t.Errorf("creds = %+v, want env values", creds)
	}
}

func TestLoadEnterpriseCredsPartialEnv(t *testing.T) {
	setupEnterpriseEnv(t)
	t.Setenv("LPX_ENTERPRISE_CID", "8771312")

	_, err := LoadEnterpriseCreds()
	if err == nil || !strings.Contains(err.Error(), "both") {
		t.Fatalf("error = %v, want partial-env error", err)
	}
}

func TestLoadEnterpriseCredsFromFile(t *testing.T) {
	path := setupEnterpriseEnv(t)
	writeEnvFile(t, path, "# creds\nLPX_ENTERPRISE_CID = 8771312\nLPX_ENTERPRISE_PROVHASH = filehash99\n", 0o600)

	creds, err := LoadEnterpriseCreds()
	if err != nil {
		t.Fatalf("LoadEnterpriseCreds: %v", err)
	}
	if creds.CID != "8771312" || creds.ProvHash != "filehash99" {
		t.Errorf("creds = %+v", creds)
	}
}

func TestLoadEnterpriseCredsMissingBoth(t *testing.T) {
	path := setupEnterpriseEnv(t)

	_, err := LoadEnterpriseCreds()
	if !errors.Is(err, ErrNoEnterpriseCreds) {
		t.Fatalf("error = %v, want ErrNoEnterpriseCreds", err)
	}
	msg := err.Error()
	for _, want := range []string{"LPX_ENTERPRISE_CID", "LPX_ENTERPRISE_PROVHASH", path, "Provisioning API"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q missing setup hint %q", msg, want)
		}
	}
}

func TestLoadEnterpriseCredsFileMissingKey(t *testing.T) {
	path := setupEnterpriseEnv(t)
	writeEnvFile(t, path, "LPX_ENTERPRISE_CID=123\n", 0o600)

	_, err := LoadEnterpriseCreds()
	if !errors.Is(err, ErrNoEnterpriseCreds) {
		t.Fatalf("error = %v, want ErrNoEnterpriseCreds", err)
	}
}

func TestLoadEnterpriseCredsNonNumericCID(t *testing.T) {
	setupEnterpriseEnv(t)
	t.Setenv("LPX_ENTERPRISE_CID", "not-a-number")
	t.Setenv("LPX_ENTERPRISE_PROVHASH", "abc")

	_, err := LoadEnterpriseCreds()
	if err == nil || !strings.Contains(err.Error(), "numeric") {
		t.Fatalf("error = %v, want numeric-cid error", err)
	}
}

func TestValidateCredsEmptyCID(t *testing.T) {
	_, err := validateCreds(EnterpriseCreds{CID: "", ProvHash: "abc"}, "test")
	if err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("validateCreds with empty CID = %v, want empty-cid error", err)
	}
}

// captureLogs redirects slog's default logger to a buffer for the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

func TestLoadEnterpriseCredsWarnsOnLoosePerms(t *testing.T) {
	path := setupEnterpriseEnv(t)
	writeEnvFile(t, path, "LPX_ENTERPRISE_CID=123\nLPX_ENTERPRISE_PROVHASH=abc\n", 0o644)
	buf := captureLogs(t)

	if _, err := LoadEnterpriseCreds(); err != nil {
		t.Fatalf("LoadEnterpriseCreds: %v", err)
	}
	if !strings.Contains(buf.String(), "chmod 600") {
		t.Errorf("expected loose-perms warning, got logs: %q", buf.String())
	}
}

func TestLoadEnterpriseCredsNoWarnOnTightPerms(t *testing.T) {
	path := setupEnterpriseEnv(t)
	writeEnvFile(t, path, "LPX_ENTERPRISE_CID=123\nLPX_ENTERPRISE_PROVHASH=abc\n", 0o600)
	buf := captureLogs(t)

	if _, err := LoadEnterpriseCreds(); err != nil {
		t.Fatalf("LoadEnterpriseCreds: %v", err)
	}
	if strings.Contains(buf.String(), "chmod") {
		t.Errorf("unexpected perms warning: %q", buf.String())
	}
}
