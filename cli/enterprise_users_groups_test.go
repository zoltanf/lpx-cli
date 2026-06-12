package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// enterpriseRequest is one captured enterpriseapi.php call.
type enterpriseRequest struct {
	Cmd  string          `json:"cmd"`
	Data json.RawMessage `json:"data"`
}

// newCountingEnterpriseServer mocks the API, counts calls, and records the
// last request. respond maps cmd → response body; unknown cmds get a FAIL.
func newCountingEnterpriseServer(t *testing.T, respond map[string]string) (*int64, *enterpriseRequest) {
	t.Helper()
	var calls int64
	last := &enterpriseRequest{}
	newEnterpriseServer(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		if err := json.NewDecoder(r.Body).Decode(last); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if body, ok := respond[last.Cmd]; ok {
			fmt.Fprint(w, body)
			return
		}
		fmt.Fprintf(w, `{"status":"FAIL","errors":["unexpected cmd %s"]}`, last.Cmd)
	})
	return &calls, last
}

const usersLsResponse = `{"status":"OK","Users":{
	"2":{"username":"bob@x.com","fullname":"Bob B","disabled":true,"last_login":"2026-01-01 10:00:00"},
	"1":{"username":"alice@x.com","fullname":"Alice A","disabled":0,"last_login":"2026-02-01 09:00:00","groups":["Ops"]},
	"3":{"username":"carol@y.org","disabled":"1","neverloggedin":true}
},"Groups":{"Ops":["alice@x.com"],"Admins":["alice@x.com","bob@x.com"]}}`

func TestEnterpriseUsersLs(t *testing.T) {
	_, last := newCountingEnterpriseServer(t, map[string]string{"getuserdata": usersLsResponse})

	stdout, _, err := executeCmd(t, "", "enterprise", "users", "ls", "-o", "json")
	if err != nil {
		t.Fatalf("users ls: %v", err)
	}
	if last.Cmd != "getuserdata" || string(last.Data) != "{}" {
		t.Errorf("request = %s %s, want getuserdata {}", last.Cmd, last.Data)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
		t.Fatalf("output not JSON: %v\n%s", err, stdout)
	}
	if len(rows) != 3 || rows[0]["username"] != "alice@x.com" || rows[2]["username"] != "carol@y.org" {
		t.Errorf("rows = %v, want 3 rows sorted by username", rows)
	}
	if rows[1]["disabled"] != true || rows[2]["disabled"] != true {
		t.Errorf("disabled flags not parsed: %v", rows)
	}
}

func TestEnterpriseUsersLsFilter(t *testing.T) {
	newCountingEnterpriseServer(t, map[string]string{"getuserdata": usersLsResponse})

	stdout, _, err := executeCmd(t, "", "enterprise", "users", "ls", "--filter", "@X.COM", "-o", "json")
	if err != nil {
		t.Fatalf("users ls --filter: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
		t.Fatalf("output not JSON: %v\n%s", err, stdout)
	}
	if len(rows) != 2 || rows[0]["username"] != "alice@x.com" || rows[1]["username"] != "bob@x.com" {
		t.Errorf("filtered rows = %v, want alice and bob", rows)
	}
}

func TestEnterpriseUsersShow(t *testing.T) {
	_, last := newCountingEnterpriseServer(t, map[string]string{
		"getuserdata": `{"status":"OK","Users":{"1":{"username":"alice@x.com","fullname":"Alice A","disabled":false,"groups":["Ops"]}}}`,
	})

	stdout, _, err := executeCmd(t, "", "enterprise", "users", "show", "alice@x.com", "-o", "json")
	if err != nil {
		t.Fatalf("users show: %v", err)
	}
	if !strings.Contains(string(last.Data), `"username":"alice@x.com"`) {
		t.Errorf("request data = %s, want exact username lookup", last.Data)
	}
	var user map[string]any
	if err := json.Unmarshal([]byte(stdout), &user); err != nil {
		t.Fatalf("output not JSON: %v\n%s", err, stdout)
	}
	if user["username"] != "alice@x.com" || user["fullname"] != "Alice A" {
		t.Errorf("user = %v", user)
	}
}

func TestEnterpriseUsersShowNotFound(t *testing.T) {
	newCountingEnterpriseServer(t, map[string]string{"getuserdata": `{"status":"OK","Users":{}}`})

	_, _, err := executeCmd(t, "", "enterprise", "users", "show", "ghost@x.com")
	if err == nil || !strings.Contains(err.Error(), `"ghost@x.com" not found`) {
		t.Fatalf("error = %v, want not-found", err)
	}
}

func TestEnterpriseUsersDisable(t *testing.T) {
	t.Run("confirmed with y", func(t *testing.T) {
		_, last := newCountingEnterpriseServer(t, map[string]string{"disableduser": `{"status":"OK"}`})

		stdout, stderr, err := executeCmd(t, "y\n", "enterprise", "users", "disable", "bob@x.com")
		if err != nil {
			t.Fatalf("users disable: %v", err)
		}
		if !strings.Contains(stderr, `Disable "bob@x.com"? [y/N]`) {
			t.Errorf("stderr = %q, want confirmation prompt", stderr)
		}
		if !strings.Contains(stdout, "Disabled bob@x.com.") {
			t.Errorf("stdout = %q", stdout)
		}
		if last.Cmd != "disableduser" || string(last.Data) != `{"disabled":true,"username":"bob@x.com"}` {
			t.Errorf("request = %s %s", last.Cmd, last.Data)
		}
	})

	t.Run("declined with n", func(t *testing.T) {
		calls, _ := newCountingEnterpriseServer(t, map[string]string{"disableduser": `{"status":"OK"}`})

		_, _, err := executeCmd(t, "n\n", "enterprise", "users", "disable", "bob@x.com")
		if err == nil || err.Error() != "aborted" {
			t.Fatalf("error = %v, want aborted", err)
		}
		if *calls != 0 {
			t.Errorf("API calls = %d, want 0 after decline", *calls)
		}
	})

	t.Run("assume yes skips prompt", func(t *testing.T) {
		_, last := newCountingEnterpriseServer(t, map[string]string{"disableduser": `{"status":"OK"}`})

		_, stderr, err := executeCmd(t, "", "enterprise", "users", "disable", "bob@x.com", "-y")
		if err != nil {
			t.Fatalf("users disable -y: %v", err)
		}
		if strings.Contains(stderr, "[y/N]") {
			t.Errorf("stderr = %q, want no prompt with -y", stderr)
		}
		if last.Cmd != "disableduser" {
			t.Errorf("cmd = %s", last.Cmd)
		}
	})

	t.Run("dry-run makes zero API calls", func(t *testing.T) {
		calls, _ := newCountingEnterpriseServer(t, map[string]string{"disableduser": `{"status":"OK"}`})

		stdout, stderr, err := executeCmd(t, "", "enterprise", "users", "disable", "bob@x.com", "--dry-run", "-o", "json")
		if err != nil {
			t.Fatalf("users disable --dry-run: %v", err)
		}
		if *calls != 0 {
			t.Errorf("API calls = %d, want 0 in dry-run", *calls)
		}
		if strings.Contains(stderr, "[y/N]") {
			t.Errorf("stderr = %q, want no prompt in dry-run", stderr)
		}
		var preview map[string]any
		if err := json.Unmarshal([]byte(stdout), &preview); err != nil {
			t.Fatalf("preview not JSON: %v\n%s", err, stdout)
		}
		if preview["action"] != "disable" || preview["username"] != "bob@x.com" {
			t.Errorf("preview = %v", preview)
		}
	})
}

func TestEnterpriseUsersEnableNoConfirm(t *testing.T) {
	_, last := newCountingEnterpriseServer(t, map[string]string{"disableduser": `{"status":"OK"}`})

	// Empty stdin: enable must not prompt (it is not destructive).
	stdout, stderr, err := executeCmd(t, "", "enterprise", "users", "enable", "bob@x.com")
	if err != nil {
		t.Fatalf("users enable: %v", err)
	}
	if strings.Contains(stderr, "[y/N]") {
		t.Errorf("stderr = %q, want no prompt for enable", stderr)
	}
	if !strings.Contains(stdout, "Enabled bob@x.com.") {
		t.Errorf("stdout = %q", stdout)
	}
	if string(last.Data) != `{"disabled":false,"username":"bob@x.com"}` {
		t.Errorf("data = %s", last.Data)
	}
}

func TestEnterpriseUsersDelete(t *testing.T) {
	t.Run("action mapped and named in prompt", func(t *testing.T) {
		_, last := newCountingEnterpriseServer(t, map[string]string{"deluser": `{"status":"OK"}`})

		stdout, stderr, err := executeCmd(t, "y\n", "enterprise", "users", "delete", "bob@x.com", "--action", "remove")
		if err != nil {
			t.Fatalf("users delete: %v", err)
		}
		if !strings.Contains(stderr, `Delete "bob@x.com" (action: remove)? [y/N]`) {
			t.Errorf("stderr = %q", stderr)
		}
		if !strings.Contains(stdout, "Deleted bob@x.com (action: remove).") {
			t.Errorf("stdout = %q", stdout)
		}
		if last.Cmd != "deluser" || string(last.Data) != `{"deleteaction":1,"username":"bob@x.com"}` {
			t.Errorf("request = %s %s", last.Cmd, last.Data)
		}
	})

	t.Run("invalid action lists valid values", func(t *testing.T) {
		calls, _ := newCountingEnterpriseServer(t, map[string]string{"deluser": `{"status":"OK"}`})

		_, _, err := executeCmd(t, "", "enterprise", "users", "delete", "bob@x.com", "--action", "nuke", "-y")
		if err == nil || !strings.Contains(err.Error(), "deactivate, remove, delete") {
			t.Fatalf("error = %v, want valid actions listed", err)
		}
		if *calls != 0 {
			t.Errorf("API calls = %d, want 0 on invalid action", *calls)
		}
	})

	t.Run("action flag is required", func(t *testing.T) {
		newCountingEnterpriseServer(t, map[string]string{"deluser": `{"status":"OK"}`})

		_, _, err := executeCmd(t, "", "enterprise", "users", "delete", "bob@x.com", "-y")
		if err == nil || !strings.Contains(err.Error(), "action") {
			t.Fatalf("error = %v, want missing --action", err)
		}
	})

	t.Run("dry-run previews without API calls", func(t *testing.T) {
		calls, _ := newCountingEnterpriseServer(t, map[string]string{"deluser": `{"status":"OK"}`})

		stdout, _, err := executeCmd(t, "", "enterprise", "users", "delete", "bob@x.com", "--action", "delete", "--dry-run", "-o", "json")
		if err != nil {
			t.Fatalf("users delete --dry-run: %v", err)
		}
		if *calls != 0 {
			t.Errorf("API calls = %d, want 0 in dry-run", *calls)
		}
		var preview map[string]any
		if err := json.Unmarshal([]byte(stdout), &preview); err != nil {
			t.Fatalf("preview not JSON: %v\n%s", err, stdout)
		}
		if preview["action"] != "delete" || preview["delete_action"] != "delete" {
			t.Errorf("preview = %v", preview)
		}
	})
}

func TestEnterpriseGroupsLs(t *testing.T) {
	newCountingEnterpriseServer(t, map[string]string{"getuserdata": usersLsResponse})

	stdout, _, err := executeCmd(t, "", "enterprise", "groups", "ls", "-o", "json")
	if err != nil {
		t.Fatalf("groups ls: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(stdout), &rows); err != nil {
		t.Fatalf("output not JSON: %v\n%s", err, stdout)
	}
	if len(rows) != 2 || rows[0]["name"] != "Admins" || rows[0]["members"] != float64(2) ||
		rows[1]["name"] != "Ops" || rows[1]["members"] != float64(1) {
		t.Errorf("rows = %v", rows)
	}
}

func TestEnterpriseGroupsShow(t *testing.T) {
	newCountingEnterpriseServer(t, map[string]string{"getuserdata": usersLsResponse})

	stdout, _, err := executeCmd(t, "", "enterprise", "groups", "show", "Admins", "-o", "json")
	if err != nil {
		t.Fatalf("groups show: %v", err)
	}
	var group map[string]any
	if err := json.Unmarshal([]byte(stdout), &group); err != nil {
		t.Fatalf("output not JSON: %v\n%s", err, stdout)
	}
	users, _ := group["users"].([]any)
	if group["name"] != "Admins" || len(users) != 2 {
		t.Errorf("group = %v", group)
	}
}

func TestEnterpriseGroupsShowNotFound(t *testing.T) {
	newCountingEnterpriseServer(t, map[string]string{"getuserdata": usersLsResponse})

	_, _, err := executeCmd(t, "", "enterprise", "groups", "show", "Nope")
	if err == nil || !strings.Contains(err.Error(), "Admins, Ops") {
		t.Fatalf("error = %v, want available group names listed", err)
	}
}

func TestEnterpriseGroupsAddUser(t *testing.T) {
	_, last := newCountingEnterpriseServer(t, map[string]string{"batchchangegrp": `{"status":"OK"}`})

	stdout, _, err := executeCmd(t, "", "enterprise", "groups", "add-user", "alice@x.com", "--to", "Ops")
	if err != nil {
		t.Fatalf("groups add-user: %v", err)
	}
	if !strings.Contains(stdout, `Added alice@x.com to "Ops".`) {
		t.Errorf("stdout = %q", stdout)
	}
	if last.Cmd != "batchchangegrp" || string(last.Data) != `[{"add":["Ops"],"username":"alice@x.com"}]` {
		t.Errorf("request = %s %s", last.Cmd, last.Data)
	}
}

func TestEnterpriseGroupsRemoveUser(t *testing.T) {
	_, last := newCountingEnterpriseServer(t, map[string]string{"batchchangegrp": `{"status":"OK"}`})

	stdout, _, err := executeCmd(t, "", "enterprise", "groups", "remove-user", "alice@x.com", "--from", "Ops")
	if err != nil {
		t.Fatalf("groups remove-user: %v", err)
	}
	if !strings.Contains(stdout, `Removed alice@x.com from "Ops".`) {
		t.Errorf("stdout = %q", stdout)
	}
	if string(last.Data) != `[{"del":["Ops"],"username":"alice@x.com"}]` {
		t.Errorf("data = %s", last.Data)
	}
}

func TestEnterpriseGroupsAddUserDryRun(t *testing.T) {
	calls, _ := newCountingEnterpriseServer(t, map[string]string{"batchchangegrp": `{"status":"OK"}`})

	stdout, _, err := executeCmd(t, "", "enterprise", "groups", "add-user", "alice@x.com", "--to", "Ops", "--dry-run", "-o", "json")
	if err != nil {
		t.Fatalf("groups add-user --dry-run: %v", err)
	}
	if *calls != 0 {
		t.Errorf("API calls = %d, want 0 in dry-run", *calls)
	}
	var preview map[string]any
	if err := json.Unmarshal([]byte(stdout), &preview); err != nil {
		t.Fatalf("preview not JSON: %v\n%s", err, stdout)
	}
	if preview["action"] != "add-user" || preview["group"] != "Ops" || preview["username"] != "alice@x.com" {
		t.Errorf("preview = %v", preview)
	}
}

func TestEnterpriseUsersFailSurfaces(t *testing.T) {
	newCountingEnterpriseServer(t, map[string]string{
		"disableduser": `{"status":"FAIL","errors":["user not in company"]}`,
	})

	_, _, err := executeCmd(t, "", "enterprise", "users", "disable", "ghost@x.com", "-y")
	if err == nil || !strings.Contains(err.Error(), "user not in company") {
		t.Fatalf("error = %v, want API failure text", err)
	}
	if strings.Contains(err.Error(), "testhash123") {
		t.Errorf("error leaks provhash: %v", err)
	}
}

// TestEnterpriseUsersShowMismatchedResult pins that show never renders an
// arbitrary user when the server ignores the exact-username filter.
func TestEnterpriseUsersShowMismatchedResult(t *testing.T) {
	newCountingEnterpriseServer(t, map[string]string{
		"getuserdata": `{"status":"OK","Users":{"1":{"username":"other@x.com","disabled":false}}}`,
	})

	_, _, err := executeCmd(t, "", "enterprise", "users", "show", "alice@x.com")
	if err == nil || !strings.Contains(err.Error(), `"alice@x.com" not found`) {
		t.Fatalf("error = %v, want not-found despite non-matching server result", err)
	}
}
