package enterprise

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// User is a LastPass Enterprise user record — the subset of getuserdata
// fields lpx renders (field names per the official API response, see the
// lpconnector reference client's LastPassUser).
type User struct {
	Username      string   `json:"username"`
	FullName      string   `json:"fullname,omitempty"`
	Disabled      bool     `json:"disabled"`
	NeverLoggedIn bool     `json:"neverloggedin,omitempty"`
	LastLogin     string   `json:"last_login,omitempty"`
	Groups        []string `json:"groups,omitempty"`
}

// Delete actions for DeleteUser, per plan §5.4: deluser's "deleteaction".
const (
	// DeleteActionDeactivate blocks login but keeps the account and its
	// vault data in the company.
	DeleteActionDeactivate = 0
	// DeleteActionRemove detaches the account from the company but leaves
	// it alive as a personal LastPass account.
	DeleteActionRemove = 1
	// DeleteActionDelete destroys the account entirely.
	DeleteActionDelete = 2
)

// flexBool tolerates the API's mixed boolean encodings: true/false, 0/1
// numbers, and "0"/"1" strings. Anything unrecognized decodes as false
// rather than failing the whole user list.
type flexBool bool

// UnmarshalJSON implements tolerant boolean decoding; it never errors.
func (b *flexBool) UnmarshalJSON(data []byte) error {
	switch strings.Trim(string(data), `"`) {
	case "true", "1":
		*b = true
	default:
		*b = false
	}
	return nil
}

// flexString tolerates string fields the API sometimes sends as numbers
// (e.g. last_login as a Unix timestamp on some deployments).
type flexString string

// UnmarshalJSON implements tolerant string decoding; it never errors.
func (s *flexString) UnmarshalJSON(data []byte) error {
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		*s = flexString(str)
		return nil
	}
	if raw := string(data); raw != "null" {
		*s = flexString(raw)
	}
	return nil
}

// wireUser is the tolerant decoding shape for one getuserdata "Users" value;
// unknown fields are ignored, missing fields stay zero.
type wireUser struct {
	Username      string     `json:"username"`
	FullName      string     `json:"fullname"`
	Disabled      flexBool   `json:"disabled"`
	NeverLoggedIn flexBool   `json:"neverloggedin"`
	LastLogin     flexString `json:"last_login"`
	Groups        []string   `json:"groups"`
}

// GetUsers lists users via getuserdata. usernameFilter, when non-empty, is
// passed as the "username" data field — the server treats it as an exact
// username (email) lookup, not a substring match. The response's uid-keyed
// "Users" map is flattened and sorted by username; entries that fail to
// decode individually are skipped rather than failing the call.
func (c *Client) GetUsers(ctx context.Context, usernameFilter string) ([]User, error) {
	data := map[string]string{}
	if usernameFilter != "" {
		data["username"] = usernameFilter
	}
	raw, err := c.Post(ctx, "getuserdata", data)
	if err != nil {
		return nil, err
	}

	var resp struct {
		Users map[string]json.RawMessage `json:"Users"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("getuserdata: unexpected response shape (%v): %s", err, c.snippet(raw))
	}

	users := make([]User, 0, len(resp.Users))
	for _, rawUser := range resp.Users {
		var wu wireUser
		if err := json.Unmarshal(rawUser, &wu); err != nil || wu.Username == "" {
			continue
		}
		users = append(users, User{
			Username:      wu.Username,
			FullName:      wu.FullName,
			Disabled:      bool(wu.Disabled),
			NeverLoggedIn: bool(wu.NeverLoggedIn),
			LastLogin:     string(wu.LastLogin),
			Groups:        wu.Groups,
		})
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
	return users, nil
}

// SetUserDisabled disables (true) or re-enables (false) a user via the
// "disableduser" command, data {"username","disabled"} per plan §5.4. The
// lpconnector reference client has no equivalent (it only deactivates via
// deluser deleteaction=0); the plan table is authoritative here.
func (c *Client) SetUserDisabled(ctx context.Context, username string, disabled bool) error {
	_, err := c.Post(ctx, "disableduser", map[string]any{
		"username": username,
		"disabled": disabled,
	})
	return err
}

// DeleteUser deactivates, removes, or deletes a user via "deluser" with
// data {"username","deleteaction"}; action is one of the DeleteAction*
// constants.
func (c *Client) DeleteUser(ctx context.Context, username string, action int) error {
	if action < DeleteActionDeactivate || action > DeleteActionDelete {
		return fmt.Errorf("invalid deleteaction %d (valid: 0=deactivate, 1=remove, 2=delete)", action)
	}
	_, err := c.Post(ctx, "deluser", map[string]any{
		"username":     username,
		"deleteaction": action,
	})
	return err
}
