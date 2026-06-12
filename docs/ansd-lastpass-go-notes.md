# ansd/lastpass-go v0.4.0 — API findings for lpx

Findings from reading the library source (`$GOMODCACHE/github.com/ansd/lastpass-go@v0.4.0/`).
These resolve the open questions in [project-plan.md](project-plan.md) §9.

## Decision: no fork needed (plan §9.2 → resolved)

`Client.upsert` (client.go:317) maps `Account.Notes` directly to the encrypted `extra`
form field and `Account.URL` to the hex-encoded `url` field. A typed Secure Note is
therefore created with the **stock** `Add`/`Update` methods:

```go
acct := &lastpass.Account{
    Name:     title,
    URL:      "http://sn",        // hex-encoded by upsert automatically
    Notes:    serializedExtraBody, // the NoteType:... block
    Username: "",
    Password: "",
    Group:    subPath,             // path inside the (shared) folder
    Share:    "Shared-Team",       // empty for personal vault
}
client.Add(ctx, acct)
```

Encryption key selection (personal vs. shared-folder key) and read-only-folder
refusal are handled inside `upsert`/`getShare` (client.go:330-343).

## Public API surface we use

| Symbol | Notes |
|---|---|
| `NewClient(ctx, user, password, opts...)` | Full login. Handles iteration-count discovery, OTP, out-of-band retry loop (7 retries). |
| `NewClientFromSession(ctx, *Session, opts...)` | Rebuild client from persisted session — **no re-login**. |
| `Client.Session() (*Session, error)` | Export session for persistence. |
| `Client.Accounts(ctx)` | Fetch + decrypt all accounts incl. shared folders. |
| `Client.Add / Update / Delete` | Write ops via `show_website.php`. `Update` cannot move across shared folders (use Delete+Add). |
| `Client.Logout(ctx)` | Invalidates session server-side. |
| `WithOneTimePassword(otp)` | TOTP second factor. |
| `WithTrust()` + `WithConfigDir(dir)` | Persists `trusted_id` file; future logins skip MFA. |
| `WithBaseURL(url)` | Point at httptest server in unit tests. |
| `WithHTTPClient(c)` | **Critical**: lets lpx own the `http.Client`+cookie jar. |
| `WithLogger(l)` | `Logger` interface: `Printf(format string, v ...interface{})`. |

## Session persistence gotcha: the cookie jar

`Client.loggedIn()` (used by every read/write op) calls `login_check.php` with **no
token in the form** — auth is carried by the `PHPSESSID` cookie in the http client's
cookie jar. Persisting only the `Session` struct is NOT enough.

lpx must therefore:
1. Construct its own `http.Client` with a `cookiejar.Jar`, pass via `WithHTTPClient`.
2. On login: persist `Session` fields **and** `jar.Cookies("https://lastpass.com")`.
3. On restore: re-populate a fresh jar with the saved cookies (`jar.SetCookies`),
   then `NewClientFromSession`.

`Session` fields to persist: `PasswdIterations int`, `Token string`,
`EncryptionKey []byte` (base64), `OptPrivateKey *rsa.PrivateKey` (PKCS#1 DER,
base64; may be nil — required for decrypting shared-folder keys that were
RSA-shared to us).

## Account semantics

- `Account.Share`: shared folder name incl. `Shared-` prefix; empty = personal vault.
  Read-only metadata is enforced by the library on write (error mentions "read-only").
- `Account.Group`: folder path *within* the vault or share (without the share name).
- `Account.URL == "http://group"`: synthetic folder placeholder accounts — the
  library already filters them out of `Accounts()`.
- Secure Notes have `URL == "http://sn"`.
- `LastModifiedGMT`, `LastTouch`: unix-seconds strings set by the server.

## Listing shared folders / members

The library has no public "list shares" API (the `share` struct is unexported), but
every `Account` carries its `Share` name, so `lpx vault shares ls` derives the set of
shares from `Accounts()`. Member listing is not in the library at all → lpx implements
the `share.php` getinfo call itself, reusing the owned http client + session token
(reference: lastpass-cli `endpoints-share.c`, `lastpass_share_get_users`).

## Testing approach

`WithBaseURL` + `WithHTTPClient` + `httptest.NewServer` lets unit tests mock the whole
LastPass API. The library's own `client_test.go` and `test/unit/` show how to fake
`login.php` (XML `<response><ok token=... privatekeyenc=.../></response>`),
`login_check.php`, `getaccts.php` (chunked blob: `[4-byte ASCII id][4-byte BE len][payload]`,
items inside ACCT/SHAR are `[4-byte BE len][bytes]`), and `show_website.php`
(XML `<xmlresponse><result aid=... msg=accountadded/></xmlresponse>`).
AES-256-CBC ciphertext format: `!<16-byte IV><ciphertext>` raw, or
`!<base64 IV>|<base64 ct>` in base64 contexts; key = 32-byte session encryption key.
