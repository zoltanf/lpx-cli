// Package auth handles vault session persistence and enterprise credential
// loading. Real implementations land in M1 (vault) and M5 (enterprise).
package auth

import "errors"

// ErrNotImplemented is returned by every M0 stub.
var ErrNotImplemented = errors.New("not implemented yet — see project plan milestone M1")

// Session represents a persisted LastPass vault session. The shape stabilises
// in M1; M0 only declares the type so that other packages can compile.
type Session struct {
	Token         string `json:"token"`
	EncryptionKey string `json:"encryption_key"` // base64
	BaseURL       string `json:"base_url"`
	Username      string `json:"username"`
}

// LoadSession reads the persisted session from disk. M0: stub.
func LoadSession() (*Session, error) {
	return nil, ErrNotImplemented
}

// SaveSession writes the session atomically with permissions 0600. M0: stub.
func SaveSession(*Session) error {
	return ErrNotImplemented
}

// ClearSession removes the persisted session file. M0: stub.
func ClearSession() error {
	return ErrNotImplemented
}
