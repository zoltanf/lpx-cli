// share.php client for `lpx vault shares members`. lastpass-go has no
// share-member API at all, so this replicates the upstream lastpass-cli wire
// format.
//
// Wire format (verified against lastpass/lastpass-cli @ master, 2026-06):
//
//   - Request — endpoints-share.c, lastpass_share_getinfo():
//     POST /share.php with form fields
//     sharejs=1, getinfo=1, id=<share id>, xmlr=1.
//     Authentication is the PHPSESSID session cookie only; unlike most other
//     share.php operations in that file (user_add/user_mod/...), getinfo
//     does not send the token form field (http.c http_post_lastpass_v_noexit
//     sets the cookie, the token is per-call).
//
//   - Response — xml.c, xml_parse_share_getinfo() / xml_parse_share_user():
//     <xmlresponse>
//       <users>
//         <item>
//           <realname>...</realname> <uid>...</uid> <group>0|1</group>
//           <username>...</username>
//           <permissions>
//             <readonly>0|1</readonly> <canadminister>0|1</canadminister>
//             <give>0|1</give>
//           </permissions>
//           <outsideenterprise>0|1</outsideenterprise> <accepted>0|1</accepted>
//         </item>
//         ...
//       </users>
//     </xmlresponse>
//     Booleans are "0"/"1" strings parsed with atoi (any non-zero integer is
//     true, anything unparsable is false); hide_passwords is the negation of
//     <give>.

package vault

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Member is one user's (or group's) access to a shared folder.
type Member struct {
	Username      string `json:"username"`
	RealName      string `json:"realname"`
	ReadOnly      bool   `json:"read_only"`
	Admin         bool   `json:"admin"`
	HidePasswords bool   `json:"hide_passwords"`
	Group         bool   `json:"group"`
	Accepted      bool   `json:"accepted"`
}

// getInfoResponse mirrors the share.php getinfo XML envelope (see the wire
// format comment above).
type getInfoResponse struct {
	XMLName xml.Name      `xml:"xmlresponse"`
	Users   *getInfoUsers `xml:"users"`
}

// getInfoUsers holds the <users> element and its <item> children.
type getInfoUsers struct {
	Items []getInfoMember `xml:"item"`
}

type getInfoMember struct {
	Username    string `xml:"username"`
	RealName    string `xml:"realname"`
	Group       string `xml:"group"`
	Accepted    string `xml:"accepted"`
	Permissions struct {
		ReadOnly      string `xml:"readonly"`
		CanAdminister string `xml:"canadminister"`
		Give          string `xml:"give"`
	} `xml:"permissions"`
}

// FetchMembers lists the members of the shared folder with the given numeric
// id via share.php getinfo. httpClient must carry the session's PHPSESSID
// cookie (auth.StoredSession.HTTPClient) — the lastpass-go client keeps its
// transport private, so this call cannot go through it.
func FetchMembers(ctx context.Context, httpClient *http.Client, baseURL, shareID string) ([]Member, error) {
	form := url.Values{
		"sharejs": {"1"},
		"getinfo": {"1"},
		"id":      {shareID},
		"xmlr":    {"1"},
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/share.php"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build share.php request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	res, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("share.php getinfo: %w", err)
	}
	defer res.Body.Close() //nolint:errcheck // response body close error is irrelevant after full read
	body, err := io.ReadAll(io.LimitReader(res.Body, 10<<20))
	if err != nil {
		return nil, fmt.Errorf("read share.php response: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("share.php getinfo: %s", res.Status)
	}

	var parsed getInfoResponse
	if err := xml.Unmarshal(body, &parsed); err != nil {
		preview := body
		if len(preview) > 100 {
			preview = preview[:100]
		}
		return nil, fmt.Errorf("parse share.php getinfo response: %w — unexpected response — vault session may have expired (body prefix: %q)", err, preview)
	}
	if parsed.Users == nil {
		return nil, fmt.Errorf("share.php getinfo: response contained no users element")
	}
	members := make([]Member, 0, len(parsed.Users.Items))
	for _, u := range parsed.Users.Items {
		members = append(members, Member{
			Username:      u.Username,
			RealName:      u.RealName,
			ReadOnly:      xmlBool(u.Permissions.ReadOnly),
			Admin:         xmlBool(u.Permissions.CanAdminister),
			HidePasswords: !xmlBool(u.Permissions.Give),
			Group:         xmlBool(u.Group),
			Accepted:      xmlBool(u.Accepted),
		})
	}
	return members, nil
}

// xmlBool parses the upstream "0"/"1" string booleans with atoi semantics
// (xml.c xml_parse_bool): any non-zero integer is true, missing or
// unparsable values are false.
func xmlBool(s string) bool {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	return err == nil && n != 0
}
