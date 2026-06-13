package enterprise

import (
	"errors"
	"fmt"
	"net/http"
)

// TranslateError maps low-level enterprise client errors to actionable lpx
// errors, mirroring auth.TranslateVaultError on the vault side. Every
// enterprise CLI command must wrap its API-call error with this function.
//
// An *HTTPError carrying 401 or 403 means the cid/provhash were rejected; the
// translated message tells the user where to fix them. All other errors
// (including *APIError, which already carries a server-supplied message, and
// transport failures) pass through unchanged. The original error is wrapped
// with %w, so errors.As keeps working on the result. nil maps to nil.
func TranslateError(err error) error {
	if err == nil {
		return nil
	}
	var httpErr *HTTPError
	if errors.As(err, &httpErr) &&
		(httpErr.StatusCode == http.StatusUnauthorized || httpErr.StatusCode == http.StatusForbidden) {
		return fmt.Errorf(
			"enterprise credentials rejected — check cid/provhash in <configdir>/enterprise.env "+
				"or the LPX_ENTERPRISE_CID / LPX_ENTERPRISE_PROVHASH env vars: %w", err)
	}
	return err
}
