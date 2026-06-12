package enterprise

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
)

// Group is a LastPass Enterprise group with its member usernames.
type Group struct {
	Name  string   `json:"name"`
	Users []string `json:"users,omitempty"`
}

// GetGroups lists every group in the org, sorted by name.
//
// Plan §5.4 lists a dedicated "getgroups" command, but the lpconnector
// reference client (get_group_data) demonstrably obtains groups from the
// "Groups" key of a plain getuserdata response — that is the only shape
// proven against the real API, so lpx follows it (deliberate plan deviation).
// Two value encodings are tolerated: the official doc's
// {"<name>": ["user1", ...]} and lpconnector's {"name": ..., "users": [...]}
// objects; unrecognized values keep the map key as the name with no members.
func (c *Client) GetGroups(ctx context.Context) ([]Group, error) {
	raw, err := c.Post(ctx, "getuserdata", struct{}{})
	if err != nil {
		return nil, err
	}

	var resp struct {
		Groups map[string]json.RawMessage `json:"Groups"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("getuserdata: unexpected response shape (%v): %s", err, c.snippet(raw))
	}

	groups := make([]Group, 0, len(resp.Groups))
	for name, rawGroup := range resp.Groups {
		g := Group{Name: name}
		var members []string
		var obj struct {
			Name  string   `json:"name"`
			Users []string `json:"users"`
		}
		switch {
		case json.Unmarshal(rawGroup, &members) == nil:
			g.Users = members
		case json.Unmarshal(rawGroup, &obj) == nil:
			if obj.Name != "" {
				g.Name = obj.Name
			}
			g.Users = obj.Users
		}
		groups = append(groups, g)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })
	return groups, nil
}

// SyncGroups adds the user to the add groups and removes them from the
// remove groups in one call.
//
// Wire command is "batchchangegrp" with data
// [{"username": u, "add": [...], "del": [...]}]. Plan §5.4 lists this as
// "syncgroups" with {"username","groups":[...]}, but the lpconnector
// reference (commands/sync.py sync_user_groups + CMD_SYNC_GROUPS) clearly
// shows batchchangegrp with add/del lists — followed here because explicit
// add/remove semantics are what the CLI needs (deliberate plan deviation).
func (c *Client) SyncGroups(ctx context.Context, username string, add, remove []string) error {
	change := map[string]any{"username": username}
	if len(add) > 0 {
		change["add"] = add
	}
	if len(remove) > 0 {
		change["del"] = remove
	}
	_, err := c.Post(ctx, "batchchangegrp", []map[string]any{change})
	return err
}
