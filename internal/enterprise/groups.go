package enterprise

// Group represents one LastPass Enterprise group.
type Group struct {
	Name    string
	Members []string
}

// ListGroups returns every group in the org. M0: stub.
func (*Client) ListGroups() ([]Group, error) {
	return nil, ErrNotImplemented
}
