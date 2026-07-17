# lpx configuration reference

Exhaustive reference for where `lpx` keeps its state, every environment variable
it honours, and the security model of the files it writes. For the quickstart,
see the [README](../README.md).

## Config directory resolution

`lpx` stores all state in a single directory, resolved in this order:

1. **`$LPX_CONFIG_DIR`** — if set and non-empty, used verbatim. (Primarily for
   tests and for pinning state to a non-default location.)
2. **Windows** — `os.UserConfigDir()/lpx-cli`, i.e. typically
   `%AppData%\lpx-cli\`.
3. **macOS / Linux** — `$HOME/.lpx-cli`.

The directory is created on first write with mode `0700` (owner-only). It is
never created just by reading.

## Files

| File | Created by | Contents | Mode |
|------|-----------|----------|------|
| `session.json` | `vault login` | Persisted vault session (see below) | `0600` |
| `enterprise.env` | you, by hand | `LPX_ENTERPRISE_CID` / `LPX_ENTERPRISE_PROVHASH` as `KEY=VALUE` | `0600` (you set this) |

The config directory itself is `0700`.

## Environment variables

| Variable | Used by | Effect |
|----------|---------|--------|
| `LPX_CONFIG_DIR` | everything | Override the config directory entirely (see above). |
| `LPX_BASE_URL` | vault + enterprise commands | Override the LastPass server base URL. Set to `https://lastpass.eu` for EU-datacenter accounts. Defaults to `https://lastpass.com`. The value used at login is also persisted into `session.json` and reused by later commands. A non-`https://` value is **rejected** unless the host is loopback or `LPX_ALLOW_INSECURE=1` is set (see below). |
| `LPX_ALLOW_INSECURE` | vault + enterprise commands | Set to `1` to permit a non-`https://` `LPX_BASE_URL`. **This transmits the master password, session token, and provhash in cleartext** and is only intended for loopback proxying/debugging; a warning is logged when it takes effect. Loopback hosts (`127.0.0.1`, `localhost`, `::1`) are always allowed without it. |
| `LPX_LOGIN_METHOD` | `vault login` | Overrides the login client-type sent to LastPass. Defaults to `web`, which makes items shared with you individually ("share offers", under the synthetic `(Accepted Share Offers)` group) visible to `vault ls`/`show`. Set to `cli` to log in as the old lpass did — such a session cannot see individually-shared items. Only affects how the server classifies the session; does not change your credentials. |
| `LPX_ENTERPRISE_CID` | enterprise commands | Numeric company id. If set, takes precedence over `enterprise.env`. Must be set together with `LPX_ENTERPRISE_PROVHASH`. |
| `LPX_ENTERPRISE_PROVHASH` | enterprise commands | Provisioning hash (secret). Must be set together with `LPX_ENTERPRISE_CID`. |

Setting only one of the two `LPX_ENTERPRISE_*` variables is an error (partial
credentials); set both or neither.

## `session.json` — fields and security model

Written by `vault login`, read by every other vault command, removed by
`vault logout`.

| Field (JSON) | Meaning |
|--------------|---------|
| `username` | The logged-in account email. |
| `token` | LastPass session token. |
| `encryption_key` | **The derived vault key** (base64). Decrypts every personal-vault item. |
| `passwd_iterations` | PBKDF2 iteration count for the account. |
| `private_key` | PKCS#1 DER RSA private key (base64), used to decrypt shared-folder keys that were RSA-shared to the user. Absent if the account has none. |
| `cookies` | `PHPSESSID` (and friends) for the base URL — auth for read/write ops is carried by this cookie, not just the token. |
| `base_url` | The LastPass server this session is bound to. |
| `created_at` | Login timestamp (used by `vault status` to show session age). |

### What an attacker with this file can do

`session.json` holds the **derived vault key and a live session cookie**.
Anyone who can read it can decrypt every personal-vault secret and act as the
logged-in user against LastPass until the session is invalidated — without
knowing the master password. Treat it exactly like a plaintext password file:

- It is written `0600` and lives in a `0700` directory. Do not loosen those, do
  not copy it onto shared storage, and do not commit it.
- On shared or multi-user machines, keep sessions **short-lived**: run
  `lpx vault logout` when you finish, which invalidates the session
  server-side and removes the file. A stolen file whose session has been logged
  out is no longer usable for live API calls (though a key extracted while it
  was valid could still decrypt data the attacker already copied).
- There is no master-password re-prompt for cached sessions; logout is the
  control.

## `enterprise.env` — format and security model

A simple `KEY=VALUE` file. Blank lines and `#` comments are ignored; keys and
values are whitespace-trimmed.

```sh
# ~/.lpx-cli/enterprise.env   (chmod 600)
LPX_ENTERPRISE_CID=123456
LPX_ENTERPRISE_PROVHASH=0123456789abcdef0123456789abcdef...
```

`cid` and `provhash` come from the LastPass admin console under
**Settings → Provisioning API**. The `provhash` is an org-wide admin credential
— treat it like a service-account password. `lpx` warns on stderr if it finds
`enterprise.env` group- or world-readable (any of the `0077` bits set); fix with
`chmod 600`. The environment variables of the same names override this file.

## File-permission summary

| Path | Mode | Why |
|------|------|-----|
| config dir | `0700` | owner-only directory |
| `session.json` | `0600` | holds the derived vault key + session cookie |
| `enterprise.env` | `0600` (enforce yourself) | holds the org provisioning hash |
