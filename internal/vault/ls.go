package vault

// Item is one row of the vault listing. M0: shape declared only.
type Item struct {
	ID           string
	Group        string
	Name         string
	Username     string
	LastModified string
}

// List enumerates vault items matching the optional path glob. M0: stub.
func (*Client) List(_ string) ([]Item, error) {
	return nil, ErrNotImplemented
}
