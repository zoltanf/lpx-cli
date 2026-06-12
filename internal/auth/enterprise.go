package auth

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"

	"github.com/zoltanf/lpx-cli/internal/config"
)

const (
	// envEnterpriseCID and envEnterpriseProvHash override the enterprise.env
	// file; both must be set together.
	envEnterpriseCID      = "LPX_ENTERPRISE_CID"
	envEnterpriseProvHash = "LPX_ENTERPRISE_PROVHASH"
)

// ErrNoEnterpriseCreds is returned when neither the env vars nor the
// enterprise.env file provide provisioning API credentials.
var ErrNoEnterpriseCreds = errors.New("no enterprise credentials configured")

// EnterpriseCreds holds the company-id + provisioning-hash needed to call the
// LastPass Enterprise admin API.
type EnterpriseCreds struct {
	CID      string
	ProvHash string
}

// LoadEnterpriseCreds resolves provisioning API credentials, in order:
//
//  1. LPX_ENTERPRISE_CID + LPX_ENTERPRISE_PROVHASH env vars (both required)
//  2. <configdir>/enterprise.env, a KEY=VALUE file using the same key names
//
// Missing or partial credentials yield an error wrapping ErrNoEnterpriseCreds
// with setup instructions. On Unix a group/world-readable enterprise.env
// triggers a warning on stderr (it should be 0600).
func LoadEnterpriseCreds() (EnterpriseCreds, error) {
	envCID, envHash := os.Getenv(envEnterpriseCID), os.Getenv(envEnterpriseProvHash)
	if envCID != "" || envHash != "" {
		if envCID == "" || envHash == "" {
			return EnterpriseCreds{}, fmt.Errorf(
				"partial enterprise credentials in environment: %s and %s must both be set",
				envEnterpriseCID, envEnterpriseProvHash)
		}
		return validateCreds(EnterpriseCreds{CID: envCID, ProvHash: envHash}, "environment")
	}

	path, err := config.EnterpriseEnvPath()
	if err != nil {
		return EnterpriseCreds{}, err
	}
	kv, err := config.LoadEnvFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return EnterpriseCreds{}, noCredsError(path)
		}
		return EnterpriseCreds{}, fmt.Errorf("read %s: %w", path, err)
	}
	warnLoosePerms(path)

	creds := EnterpriseCreds{CID: kv[envEnterpriseCID], ProvHash: kv[envEnterpriseProvHash]}
	if creds.CID == "" || creds.ProvHash == "" {
		return EnterpriseCreds{}, noCredsError(path)
	}
	return validateCreds(creds, path)
}

// validateCreds applies lenient sanity checks: CID digits-only, ProvHash
// non-empty (already guaranteed by callers).
func validateCreds(c EnterpriseCreds, source string) (EnterpriseCreds, error) {
	for _, r := range c.CID {
		if r < '0' || r > '9' {
			return EnterpriseCreds{}, fmt.Errorf(
				"invalid %s from %s: company id must be numeric, got %q", envEnterpriseCID, source, c.CID)
		}
	}
	if c.CID == "" {
		return EnterpriseCreds{}, fmt.Errorf("invalid %s from %s: company id is empty", envEnterpriseCID, source)
	}
	return c, nil
}

// noCredsError builds the ErrNoEnterpriseCreds-wrapping error with setup
// instructions.
func noCredsError(path string) error {
	return fmt.Errorf(
		"%w: set %s and %s, or create %s with those keys as KEY=VALUE lines (file mode 0600); "+
			"cid and provhash come from the LastPass admin console under Settings → Provisioning API",
		ErrNoEnterpriseCreds, envEnterpriseCID, envEnterpriseProvHash, path)
}

// warnLoosePerms logs a warning if the enterprise.env file is group- or
// world-readable. Skipped on Windows, where Unix permission bits are not
// meaningful.
func warnLoosePerms(path string) {
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		slog.Warn("enterprise credentials file is readable by other users; run chmod 600",
			"path", path, "mode", fmt.Sprintf("%04o", perm))
	}
}
