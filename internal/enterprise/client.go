// Package enterprise wraps the LastPass Enterprise admin API
// (enterpriseapi.php) with cid+provhash auth.
//
// M0 stubs the package; the HTTP client lands in M5 per project plan §5.4.
package enterprise

import "errors"

// ErrNotImplemented is returned by every M0 stub in this package.
var ErrNotImplemented = errors.New("not implemented yet — see project plan milestone M5+")

// Client is the enterprise API HTTP client. M0: empty struct.
type Client struct{}

// NewClient constructs an enterprise client from credentials. M0: stub.
func NewClient(_, _ string) (*Client, error) {
	return nil, ErrNotImplemented
}
