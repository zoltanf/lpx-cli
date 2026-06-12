package auth

import "errors"

// ErrNotImplemented is returned by stubs that land in a later milestone.
var ErrNotImplemented = errors.New("not implemented yet — see project plan milestone M5")

// EnterpriseCreds holds the company-id + provisioning-hash needed to call the
// LastPass Enterprise admin API.
type EnterpriseCreds struct {
	CID      string
	ProvHash string
}

// LoadEnterprise reads credentials from the enterprise.env file and merges
// LPX_ENTERPRISE_CID / LPX_ENTERPRISE_PROVHASH env-var overrides. M0: stub.
func LoadEnterprise() (*EnterpriseCreds, error) {
	return nil, ErrNotImplemented
}
