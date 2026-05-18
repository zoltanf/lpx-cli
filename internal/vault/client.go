// Package vault wraps the ansd/lastpass-go client with lpx-specific helpers
// for typed Secure Notes. Real client lands in M1; Secure-Note support in M2.
package vault

import "errors"

// ErrNotImplemented is returned by every M0 stub.
var ErrNotImplemented = errors.New("not implemented yet — see project plan milestone M1+")

// Client is the vault client. M0: empty struct so dependent packages compile.
type Client struct{}

// NewClient logs in and returns a usable client. M0: stub.
func NewClient() (*Client, error) {
	return nil, ErrNotImplemented
}
