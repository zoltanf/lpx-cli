package enterprise

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testCID      = "12345"
	testProvHash = "deadbeefcafe0123"
)

// newTestClient starts an httptest server with handler at the API path and
// returns a client pointed at it with a tiny throttle/backoff for speed.
func newTestClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc(apiPath, handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := New(testCID, testProvHash, WithBaseURL(srv.URL), WithThrottle(0))
	c.backoffBase = time.Millisecond
	return c
}

func TestPostRequestShape(t *testing.T) {
	var gotPath, gotContentType string
	var gotBody map[string]any
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotContentType = r.Header.Get("Content-Type")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		fmt.Fprint(w, `{"status":"OK"}`)
	})

	raw, err := c.Post(context.Background(), "getuserdata", map[string]string{"username": "a@b.c"})
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	if string(raw) != `{"status":"OK"}` {
		t.Errorf("raw body = %q", raw)
	}
	if gotPath != "/enterpriseapi.php" {
		t.Errorf("path = %q, want /enterpriseapi.php", gotPath)
	}
	if gotContentType != "application/json" {
		t.Errorf("content-type = %q", gotContentType)
	}
	want := map[string]any{
		"cid":      testCID,
		"provhash": testProvHash,
		"cmd":      "getuserdata",
		"data":     map[string]any{"username": "a@b.c"},
	}
	for k, v := range want {
		if fmt.Sprint(gotBody[k]) != fmt.Sprint(v) {
			t.Errorf("body[%q] = %v, want %v", k, gotBody[k], v)
		}
	}
}

func TestPostNilDataSendsEmptyObject(t *testing.T) {
	var gotBody map[string]json.RawMessage
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		fmt.Fprint(w, `{"status":"OK"}`)
	})
	if _, err := c.Post(context.Background(), "getgroups", nil); err != nil {
		t.Fatalf("Post: %v", err)
	}
	if string(gotBody["data"]) != "{}" {
		t.Errorf("data = %s, want {}", gotBody["data"])
	}
}

func TestPostFailWithErrorsArray(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"FAIL","errors":["bad cid","bad hash"]}`)
	})
	_, err := c.Post(context.Background(), "getuserdata", nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *APIError", err)
	}
	if got := apiErr.Error(); !strings.Contains(got, "bad cid") || !strings.Contains(got, "bad hash") {
		t.Errorf("APIError.Error() = %q, want both messages", got)
	}
}

func TestPostFailWithErrorString(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"FAIL","error":"authorization failed"}`)
	})
	_, err := c.Post(context.Background(), "getuserdata", nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *APIError", err)
	}
	if !strings.Contains(apiErr.Error(), "authorization failed") {
		t.Errorf("APIError.Error() = %q", apiErr.Error())
	}
}

func TestPostFailNoMessages(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"FAIL"}`)
	})
	_, err := c.Post(context.Background(), "getuserdata", nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *APIError", err)
	}
	if apiErr.Error() == "" {
		t.Error("APIError.Error() is empty")
	}
}

func TestPostHTTPError(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal", http.StatusInternalServerError)
	})
	_, err := c.Post(context.Background(), "getuserdata", nil)
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("error = %v, want HTTP 500", err)
	}
}

func TestPostNonJSONBody(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html>nope</html>")
	})
	_, err := c.Post(context.Background(), "getuserdata", nil)
	if err == nil || !strings.Contains(err.Error(), "not a JSON object") {
		t.Fatalf("error = %v, want JSON decode failure", err)
	}
}

func TestPost429BackoffThenSuccess(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n <= 2 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, `{"status":"OK"}`)
	})
	if _, err := c.Post(context.Background(), "getuserdata", nil); err != nil {
		t.Fatalf("Post: %v", err)
	}
	if calls != 3 {
		t.Errorf("calls = %d, want 3 (two 429s then success)", calls)
	}
}

func TestPost429GivesUpAfterRetries(t *testing.T) {
	calls := 0
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusTooManyRequests)
	})
	_, err := c.Post(context.Background(), "getuserdata", nil)
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("error = %v, want rate-limit give-up", err)
	}
	if calls != max429Retries+1 {
		t.Errorf("calls = %d, want %d", calls, max429Retries+1)
	}
}

func TestPost429HonorsRetryAfter(t *testing.T) {
	var mu sync.Mutex
	var times []time.Time
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		n := len(times)
		mu.Unlock()
		if n == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprint(w, `{"status":"OK"}`)
	})
	start := time.Now()
	if _, err := c.Post(context.Background(), "getuserdata", nil); err != nil {
		t.Fatalf("Post: %v", err)
	}
	if elapsed := time.Since(start); elapsed < time.Second {
		t.Errorf("elapsed = %v, want >= 1s (Retry-After honored)", elapsed)
	}
}

func TestPostContextCanceledDuringBackoff(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})
	c.backoffBase = 10 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := c.Post(ctx, "getuserdata", nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want context.DeadlineExceeded", err)
	}
}

func TestPostThrottleSpacing(t *testing.T) {
	var mu sync.Mutex
	var times []time.Time
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		fmt.Fprint(w, `{"status":"OK"}`)
	})
	c.throttle = 50 * time.Millisecond

	for i := 0; i < 2; i++ {
		if _, err := c.Post(context.Background(), "getuserdata", nil); err != nil {
			t.Fatalf("Post #%d: %v", i, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(times) != 2 {
		t.Fatalf("server saw %d requests, want 2", len(times))
	}
	if gap := times[1].Sub(times[0]); gap < 50*time.Millisecond {
		t.Errorf("gap between requests = %v, want >= 50ms", gap)
	}
}

func TestPostContextCanceledDuringThrottle(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"OK"}`)
	})
	c.throttle = 10 * time.Second
	if _, err := c.Post(context.Background(), "getuserdata", nil); err != nil {
		t.Fatalf("first Post: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := c.Post(ctx, "getuserdata", nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want context.DeadlineExceeded", err)
	}
}

func TestErrorsNeverContainProvHash(t *testing.T) {
	cases := map[string]http.HandlerFunc{
		"fail envelope": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"status":"FAIL","errors":["nope"]}`)
		},
		"http 500": func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		},
		"garbage body": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "garbage")
		},
	}
	for name, handler := range cases {
		t.Run(name, func(t *testing.T) {
			c := newTestClient(t, handler)
			_, err := c.Post(context.Background(), "getuserdata", nil)
			if err == nil {
				t.Fatal("expected error")
			}
			if strings.Contains(err.Error(), testProvHash) {
				t.Errorf("error %q leaks provhash", err)
			}
		})
	}
}

func TestPingCountsUsersMap(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"Users":{"101":{"username":"a@b.c"},"102":{"username":"d@e.f"}},"Groups":{}}`)
	})
	n, err := c.Ping(context.Background())
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if n != 2 {
		t.Errorf("Ping = %d, want 2", n)
	}
}

func TestPingUsesTotalWhenNoUsersMap(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"OK","total":42}`)
	})
	n, err := c.Ping(context.Background())
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if n != 42 {
		t.Errorf("Ping = %d, want 42", n)
	}
}

func TestPingUnexpectedShape(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"OK","something":"else"}`)
	})
	_, err := c.Ping(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Users") {
		t.Fatalf("error = %v, want unexpected-shape error mentioning Users", err)
	}
}

func TestNewDefaults(t *testing.T) {
	c := New(testCID, testProvHash)
	if c.baseURL != "https://lastpass.com" {
		t.Errorf("baseURL = %q", c.baseURL)
	}
	if c.throttle != DefaultThrottle {
		t.Errorf("throttle = %v, want %v", c.throttle, DefaultThrottle)
	}
	c = New(testCID, testProvHash, WithBaseURL("https://example.com/"))
	if c.baseURL != "https://example.com" {
		t.Errorf("baseURL = %q, want trailing slash stripped", c.baseURL)
	}
}

// TestSnippetRedactsProvhash pins the carry-over fix from the T8 review: a
// proxy or broken server that echoes the request body back must not leak the
// provisioning hash through error messages.
func TestSnippetRedactsProvhash(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write(body) // echo the request, provhash included
	})

	_, err := c.Post(context.Background(), "getuserdata", struct{}{})
	if err == nil {
		t.Fatal("Post: want error on HTTP 500")
	}
	if strings.Contains(err.Error(), testProvHash) {
		t.Errorf("error leaks provhash: %v", err)
	}
	if !strings.Contains(err.Error(), "***") {
		t.Errorf("error %q lacks redaction marker", err)
	}
}
