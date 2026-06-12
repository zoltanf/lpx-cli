// Share listing for `lpx vault shares ls`.

package vault

import (
	"sort"
	"strings"
)

// Share is a shared folder visible to the user, as rendered by
// `vault shares ls`.
type Share struct {
	Name     string `json:"name"`
	ID       string `json:"id"`
	ReadOnly bool   `json:"read_only"`
	Items    int    `json:"items"`
	Pending  bool   `json:"pending"`
}

// BuildShares converts the blob-derived ShareInfos into the rendered Share
// list, sorted case-insensitively by name (pending shares have no name and
// therefore sort first, by ID among themselves).
//
// Item counts come straight from the blob walk (ParseShareList counts ACCT
// chunks per SHAR) rather than from a second pass over client.Accounts():
// that keeps `shares ls` to a single getaccts fetch and — unlike the library
// parse — keeps working when a pending share is present (lastpass-go's
// Accounts() fails outright on a pending share when no private key is
// available).
func BuildShares(infos []ShareInfo) []Share {
	shares := make([]Share, 0, len(infos))
	for _, info := range infos {
		shares = append(shares, Share{
			Name:     info.Name,
			ID:       info.ID,
			ReadOnly: info.ReadOnly,
			Items:    info.Items,
			Pending:  info.Pending,
		})
	}
	sort.SliceStable(shares, func(i, j int) bool {
		ni, nj := strings.ToLower(shares[i].Name), strings.ToLower(shares[j].Name)
		if ni != nj {
			return ni < nj
		}
		return shares[i].ID < shares[j].ID
	})
	return shares
}
