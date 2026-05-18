// Package config resolves filesystem paths for lpx's session and credentials
// files, and parses the KEY=VALUE enterprise credentials file.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// dirName is the directory under the user's home (Unix) or AppData (Windows)
	// where lpx stores its state.
	dirName = "lpx-cli"

	// envConfigDir lets users override the config dir entirely (mostly for tests).
	envConfigDir = "LPX_CONFIG_DIR"
)

// Dir returns the absolute path to lpx's config directory.
//
//   - macOS/Linux: $HOME/.lpx-cli
//   - Windows:     os.UserConfigDir() / lpx-cli (typically %AppData%\lpx-cli)
//   - Override:    $LPX_CONFIG_DIR (if non-empty)
//
// The directory is NOT created; call EnsureDir before writing.
func Dir() (string, error) {
	if override := os.Getenv(envConfigDir); override != "" {
		return override, nil
	}

	if runtime.GOOS == "windows" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", fmt.Errorf("resolve user config dir: %w", err)
		}
		return filepath.Join(base, dirName), nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home dir: %w", err)
	}
	return filepath.Join(home, "."+dirName), nil
}

// EnsureDir resolves Dir() and creates it with mode 0700 if it does not exist.
func EnsureDir() (string, error) {
	d, err := Dir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", fmt.Errorf("create config dir %s: %w", d, err)
	}
	return d, nil
}

// SessionPath returns the path to the persisted vault session JSON.
func SessionPath() (string, error) {
	d, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "session.json"), nil
}

// EnterpriseEnvPath returns the path to the enterprise credentials file.
func EnterpriseEnvPath() (string, error) {
	d, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "enterprise.env"), nil
}

// LoadEnvFile parses a simple KEY=VALUE file. Blank lines and lines starting
// with '#' are ignored. Keys and values are trimmed of surrounding whitespace.
func LoadEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path) //nolint:gosec // path comes from caller-controlled config layout
	if err != nil {
		return nil, err
	}
	defer f.Close()

	out := make(map[string]string)
	scanner := bufio.NewScanner(f)
	lineno := 0
	for scanner.Scan() {
		lineno++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: expected KEY=VALUE, got %q", path, lineno, line)
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ErrNotConfigured is returned by callers when required keys are missing from
// the enterprise.env file and no overriding env vars are set.
var ErrNotConfigured = errors.New("not configured")
