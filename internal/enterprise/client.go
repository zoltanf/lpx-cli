// Package enterprise wraps the LastPass Enterprise admin API
// (enterpriseapi.php) with cid+provhash auth.
//
// The package is a pure HTTP client: it takes credentials as parameters and
// has no dependency on the CLI or config layers. Protocol per project plan
// §5.4: JSON POST to /enterpriseapi.php with a {"cid","provhash","cmd","data"}
// body; responses carry a {"status":"OK"|"FAIL"} envelope.
package enterprise

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// apiPath is the provisioning API endpoint path on the LastPass server.
	apiPath = "/enterpriseapi.php"

	// DefaultThrottle is the minimum gap enforced between consecutive API
	// requests (plan §9 decision 3: rate limits are undocumented, default to
	// 100ms and surface as --throttle).
	DefaultThrottle = 100 * time.Millisecond

	// max429Retries is how many times a 429 response is retried before
	// giving up.
	max429Retries = 3

	// defaultBackoffBase is the first 429 retry delay; it doubles per retry.
	defaultBackoffBase = time.Second
)

// APIError is a {"status":"FAIL"} response from the enterprise API.
type APIError struct {
	// Errors holds the messages from the response's "errors" array (or its
	// single "error" string — the API is inconsistent between commands).
	Errors []string
}

// Error implements the error interface by joining all API messages.
func (e *APIError) Error() string {
	if len(e.Errors) == 0 {
		return "enterprise API returned status FAIL"
	}
	return "enterprise API: " + strings.Join(e.Errors, "; ")
}

// HTTPError is a non-2xx response from the enterprise API. It carries the
// status code so callers (notably TranslateError) can recognize an auth
// rejection (401/403) without string matching.
type HTTPError struct {
	StatusCode int
	Cmd        string
	// Body is a redacted, truncated snippet of the response body.
	Body string
}

// Error implements the error interface.
func (e *HTTPError) Error() string {
	return fmt.Sprintf("%s: HTTP %d: %s", e.Cmd, e.StatusCode, e.Body)
}

// Client talks to the LastPass Enterprise provisioning API. It is safe for
// concurrent use; requests are serialized to enforce the throttle.
type Client struct {
	cid        string
	provhash   string
	baseURL    string
	httpClient *http.Client
	throttle   time.Duration

	// backoffBase is the initial 429 retry delay; tests shrink it.
	backoffBase time.Duration

	mu       sync.Mutex // serializes requests; guards lastDone
	lastDone time.Time  // when the previous request finished
}

// Option customizes a Client at construction time.
type Option func(*Client)

// WithBaseURL points the client at a server other than https://lastpass.com
// (tests, EU datacenter). Trailing slashes are stripped.
func WithBaseURL(u string) Option {
	return func(c *Client) {
		if u != "" {
			c.baseURL = strings.TrimRight(u, "/")
		}
	}
}

// WithHTTPClient substitutes the underlying *http.Client.
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		if h != nil {
			c.httpClient = h
		}
	}
}

// WithThrottle sets the minimum gap between consecutive requests, measured
// from when the previous request finished. Zero or negative disables it.
func WithThrottle(d time.Duration) Option {
	return func(c *Client) { c.throttle = d }
}

// New constructs a client for the given company id and provisioning hash.
// The base URL defaults to https://lastpass.com and the throttle to
// DefaultThrottle.
func New(cid, provhash string, opts ...Option) *Client {
	c := &Client{
		cid:         cid,
		provhash:    provhash,
		baseURL:     "https://lastpass.com",
		httpClient:  &http.Client{Timeout: 60 * time.Second},
		throttle:    DefaultThrottle,
		backoffBase: defaultBackoffBase,
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// envelope is the part of every response body the client itself inspects.
type envelope struct {
	Status string          `json:"status"`
	Errors json.RawMessage `json:"errors"`
	Error  json.RawMessage `json:"error"`
}

// Post sends {"cid","provhash","cmd","data"} as JSON and returns the raw
// response body for the caller to unmarshal into a typed payload.
//
// It enforces the throttle between consecutive requests, retries HTTP 429 up
// to 3 times with doubling backoff (honoring Retry-After), and returns an
// error for transport failures, non-200 statuses, and "status":"FAIL"
// envelopes (as *APIError). The provisioning hash never appears in errors.
func (c *Client) Post(ctx context.Context, cmd string, data any) (json.RawMessage, error) {
	payload := struct {
		CID      string `json:"cid"`
		ProvHash string `json:"provhash"`
		Cmd      string `json:"cmd"`
		Data     any    `json:"data"`
	}{CID: c.cid, ProvHash: c.provhash, Cmd: cmd, Data: data}
	if payload.Data == nil {
		payload.Data = struct{}{}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode %s request: %w", cmd, err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	defer func() { c.lastDone = time.Now() }()

	if err := c.waitThrottle(ctx); err != nil {
		return nil, err
	}

	backoff := c.backoffBase
	for attempt := 0; ; attempt++ {
		raw, retryAfter, err := c.doOnce(ctx, cmd, body)
		if !errors.Is(err, errRateLimited) {
			return raw, err
		}
		if attempt == max429Retries {
			return nil, fmt.Errorf("%s: rate limited (HTTP 429) %d times, giving up", cmd, attempt+1)
		}
		delay := backoff
		if retryAfter > 0 {
			delay = retryAfter
		}
		backoff *= 2
		if err := sleepCtx(ctx, delay); err != nil {
			return nil, fmt.Errorf("%s: canceled during 429 backoff: %w", cmd, err)
		}
	}
}

// errRateLimited signals a 429 response internally to the retry loop.
var errRateLimited = errors.New("rate limited")

// doOnce performs a single HTTP round trip and envelope decode. A 429
// response is reported as errRateLimited together with any Retry-After delay.
func (c *Client) doOnce(ctx context.Context, cmd string, body []byte) (json.RawMessage, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+apiPath, bytes.NewReader(body))
	if err != nil {
		return nil, 0, fmt.Errorf("build %s request: %w", cmd, err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%s request: %w", cmd, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, 0, fmt.Errorf("%s: read response: %w", cmd, err)
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		var retryAfter time.Duration
		if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
			retryAfter = time.Duration(secs) * time.Second
		}
		return nil, retryAfter, errRateLimited
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, &HTTPError{StatusCode: resp.StatusCode, Cmd: cmd, Body: c.snippet(respBody)}
	}

	var env envelope
	if err := json.Unmarshal(respBody, &env); err != nil {
		return nil, 0, fmt.Errorf("%s: response is not a JSON object: %s", cmd, c.snippet(respBody))
	}
	// Some commands (e.g. getuserdata in some deployments) omit "status" on
	// success and just return the payload — only "FAIL" is an error.
	if env.Status == "FAIL" {
		return nil, 0, &APIError{Errors: apiMessages(env)}
	}
	return respBody, 0, nil
}

// waitThrottle blocks until at least c.throttle has passed since the previous
// request finished. The first request goes through immediately.
func (c *Client) waitThrottle(ctx context.Context) error {
	if c.throttle <= 0 || c.lastDone.IsZero() {
		return nil
	}
	remaining := c.throttle - time.Since(c.lastDone)
	if remaining <= 0 {
		return nil
	}
	if err := sleepCtx(ctx, remaining); err != nil {
		return fmt.Errorf("canceled during throttle wait: %w", err)
	}
	return nil
}

// sleepCtx sleeps for d or until ctx is done, whichever comes first.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// apiMessages collects FAIL messages from either the "errors" array or the
// "error" string — the API uses both shapes depending on the command.
func apiMessages(env envelope) []string {
	var msgs []string
	if len(env.Errors) > 0 {
		var arr []string
		if err := json.Unmarshal(env.Errors, &arr); err == nil {
			msgs = append(msgs, arr...)
		} else {
			var one string
			if err := json.Unmarshal(env.Errors, &one); err == nil && one != "" {
				msgs = append(msgs, one)
			}
		}
	}
	if len(env.Error) > 0 {
		var one string
		if err := json.Unmarshal(env.Error, &one); err == nil && one != "" {
			msgs = append(msgs, one)
		}
	}
	return msgs
}

// snippet returns the first ~100 bytes of b for error messages, with
// newlines collapsed and any occurrence of the provisioning hash redacted —
// proxies and broken servers sometimes echo the request body back, and that
// echo must not leak the credential into logs.
func (c *Client) snippet(b []byte) string {
	s := string(b)
	if c.provhash != "" {
		s = strings.ReplaceAll(s, c.provhash, "***")
	}
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 100 {
		s = s[:100] + "…"
	}
	if s == "" {
		s = "(empty body)"
	}
	return s
}

// Ping validates credentials by calling getuserdata with no filter and
// returning the number of users in the org.
func (c *Client) Ping(ctx context.Context) (int, error) {
	raw, err := c.Post(ctx, "getuserdata", struct{}{})
	if err != nil {
		return 0, err
	}
	var resp struct {
		Users map[string]json.RawMessage `json:"Users"`
		Total *int                       `json:"total"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return 0, fmt.Errorf("getuserdata: unexpected response shape (%v): %s", err, c.snippet(raw))
	}
	switch {
	case resp.Users != nil:
		return len(resp.Users), nil
	case resp.Total != nil:
		return *resp.Total, nil
	default:
		return 0, fmt.Errorf("getuserdata: response has neither a Users map nor a total count: %s", c.snippet(raw))
	}
}
