package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadEnvFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enterprise.env")
	contents := "# leading comment\n" +
		"\n" +
		"LPX_ENTERPRISE_CID=12345\n" +
		"  LPX_ENTERPRISE_PROVHASH = deadbeef  \n" +
		"# trailing comment\n"
	if err := writeFile(path, contents); err != nil {
		t.Fatalf("write: %v", err)
	}

	got, err := LoadEnvFile(path)
	if err != nil {
		t.Fatalf("LoadEnvFile: %v", err)
	}
	if got["LPX_ENTERPRISE_CID"] != "12345" {
		t.Errorf("cid: got %q, want %q", got["LPX_ENTERPRISE_CID"], "12345")
	}
	if got["LPX_ENTERPRISE_PROVHASH"] != "deadbeef" {
		t.Errorf("provhash: got %q, want %q", got["LPX_ENTERPRISE_PROVHASH"], "deadbeef")
	}
}

func TestLoadEnvFileMalformed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.env")
	if err := writeFile(path, "this line has no equals sign\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := LoadEnvFile(path); err == nil {
		t.Fatal("expected error for malformed line, got nil")
	}
}

func TestDirHonorsOverride(t *testing.T) {
	t.Setenv(envConfigDir, "/tmp/lpx-test-override")
	got, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if got != "/tmp/lpx-test-override" {
		t.Errorf("Dir: got %q, want override path", got)
	}
}

func writeFile(path, contents string) error {
	return os.WriteFile(path, []byte(contents), 0o600)
}
