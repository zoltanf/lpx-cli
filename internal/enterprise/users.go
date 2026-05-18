package enterprise

// User represents one LastPass Enterprise user. Fields populated by getuserdata.
type User struct {
	Username string
	Email    string
	FullName string
	Disabled bool
	Groups   []string
}

// ListUsers returns all users (or those matching filter). M0: stub.
func (*Client) ListUsers(_ string) ([]User, error) {
	return nil, ErrNotImplemented
}
