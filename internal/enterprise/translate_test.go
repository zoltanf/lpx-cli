package enterprise

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestTranslateErrorNil(t *testing.T) {
	if got := TranslateError(nil); got != nil {
		t.Errorf("TranslateError(nil) = %v, want nil", got)
	}
}

func TestTranslateErrorHTTPAuthRejected(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		orig := &HTTPError{StatusCode: code, Cmd: "getuserdata", Body: "denied"}
		got := TranslateError(orig)
		if got == nil {
			t.Fatalf("TranslateError(HTTP %d) = nil, want actionable error", code)
		}
		if !strings.Contains(got.Error(), "credentials rejected") {
			t.Errorf("HTTP %d: message %q lacks actionable text", code, got)
		}
		// %w must preserve the original for errors.As.
		var he *HTTPError
		if !errors.As(got, &he) {
			t.Errorf("HTTP %d: translated error must wrap *HTTPError", code)
		}
	}
}

func TestTranslateErrorHTTPOtherStatusPassesThrough(t *testing.T) {
	orig := &HTTPError{StatusCode: http.StatusInternalServerError, Cmd: "getuserdata", Body: "boom"}
	if got := TranslateError(orig); got != orig {
		t.Errorf("TranslateError(HTTP 500) = %v, want the error unchanged", got)
	}
}

func TestTranslateErrorAPIErrorPassesThrough(t *testing.T) {
	orig := &APIError{Errors: []string{"bad cid"}}
	got := TranslateError(orig)
	if got != orig {
		t.Errorf("TranslateError(APIError) = %v, want the error unchanged (it already carries a message)", got)
	}
}

func TestTranslateErrorOtherPassesThrough(t *testing.T) {
	orig := fmt.Errorf("connection refused")
	if got := TranslateError(orig); got != orig {
		t.Errorf("TranslateError(plain) = %v, want the error unchanged", got)
	}
}
