package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zoltanf/lpx-cli/internal/auth"
)

// newEnterpriseServer mocks /enterpriseapi.php and wires LPX_BASE_URL, a temp
// LPX_CONFIG_DIR, and env-var credentials.
func newEnterpriseServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/enterpriseapi.php", handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	t.Setenv("LPX_BASE_URL", srv.URL)
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	t.Setenv("LPX_ENTERPRISE_CID", "8771312")
	t.Setenv("LPX_ENTERPRISE_PROVHASH", "testhash123")
	return srv
}

func TestEnterprisePing(t *testing.T) {
	var gotReq map[string]any
	newEnterpriseServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		fmt.Fprint(w, `{"status":"OK","Users":{"1":{"username":"a@b.c"},"2":{"username":"d@e.f"},"3":{"username":"g@h.i"}}}`)
	})

	stdout, _, err := executeCmd(t, "", "enterprise", "ping", "-o", "json")
	if err != nil {
		t.Fatalf("enterprise ping: %v", err)
	}
	if gotReq["cmd"] != "getuserdata" || gotReq["cid"] != "8771312" || gotReq["provhash"] != "testhash123" {
		t.Errorf("request payload = %v", gotReq)
	}
	var out struct {
		Status string `json:"status"`
		Users  int    `json:"users"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("output not JSON: %v\n%s", err, stdout)
	}
	if out.Status != "ok" || out.Users != 3 {
		t.Errorf("output = %+v, want status ok, 3 users", out)
	}
}

func TestEnterprisePingFail(t *testing.T) {
	newEnterpriseServer(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"FAIL","errors":["authorization failed"]}`)
	})

	_, _, err := executeCmd(t, "", "enterprise", "ping")
	if err == nil || !strings.Contains(err.Error(), "authorization failed") {
		t.Fatalf("error = %v, want API failure text", err)
	}
	if strings.Contains(err.Error(), "testhash123") {
		t.Errorf("error leaks provhash: %v", err)
	}
}

func TestEnterprisePingMissingCreds(t *testing.T) {
	t.Setenv("LPX_CONFIG_DIR", t.TempDir())
	t.Setenv("LPX_ENTERPRISE_CID", "")
	t.Setenv("LPX_ENTERPRISE_PROVHASH", "")

	_, _, err := executeCmd(t, "", "enterprise", "ping")
	if !errors.Is(err, auth.ErrNoEnterpriseCreds) {
		t.Fatalf("error = %v, want ErrNoEnterpriseCreds", err)
	}
	if !strings.Contains(err.Error(), "LPX_ENTERPRISE_CID") {
		t.Errorf("error %q lacks setup instructions", err)
	}
}

func TestEnterprisePingThrottleFlag(t *testing.T) {
	newEnterpriseServer(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"OK","Users":{}}`)
	})

	_, _, err := executeCmd(t, "", "enterprise", "ping", "--throttle", "1ms")
	if err != nil {
		t.Fatalf("enterprise ping --throttle: %v", err)
	}
	if got := enterpriseFlags.Throttle.String(); got != "1ms" {
		t.Errorf("parsed throttle = %s, want 1ms", got)
	}

	_, _, err = executeCmd(t, "", "enterprise", "ping", "--throttle", "bogus")
	if err == nil || !strings.Contains(err.Error(), "throttle") {
		t.Fatalf("error = %v, want flag parse error", err)
	}
}
