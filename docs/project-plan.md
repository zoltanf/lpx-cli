# lpx — LastPass CLI replacement

**Status:** Draft plan, ready to start
**Date:** 2026-05-15
**Estimated effort:** 2-3 weeks for milestones 0-6 by a single engineer

---

## 0. TL;DR for the picking-up agent

You are building a Go CLI named `lpx` that replaces the abandoned `lastpass-cli` (`lpass`). It has two distinct domains:

1. **Vault operations** — login, list, show, add, edit (incl. real Secure Notes), delete on the signed-in user's own vault and shared folders.
2. **Enterprise admin** — user/group provisioning against the LastPass Enterprise API.

These are two separate auth models against two separate endpoints. Treat them as two subcommand trees under one binary.

**Why this exists:** Upstream `lastpass-cli` is dormant (6 commits in 2025), cannot reliably create real Secure Notes, and has no Enterprise API support. We need a maintainable tool we can iterate on.

**Why Go:** The library `ansd/lastpass-go` has already solved the hard parts (blob parsing, key derivation, AES-CBC encryption, shared folder keys). We build on top of it instead of re-deriving the binary format. SSO/federated login is out of scope — the target environment uses master password + TOTP.

**Hard non-goals:**
- ❌ SSO / SAML / federated login
- ❌ File attachments (lpass-cli has them; not needed via CLI here)
- ❌ macOS keychain integration in v1
- ❌ Drop-in compatibility with `lpass` command syntax (we'll borrow ergonomics but our flags can be cleaner)

---

## 1. Background context

The tool targets an IT/infra team that uses LastPass Enterprise to share credentials between admins (VPN configs, server credentials, onboardings/offboardings, etc.).

**Concrete pain points the current `lpass` cannot solve:**

1. **"Create real Secure Note" doesn't work.** `lpass add --note-type=server "Folder/Name"` either fails or produces a malformed item that the web vault does not render as a typed Secure Note. The workaround is creating Secure Notes manually in the web UI.
2. **No Enterprise API.** Tasks like "list all users", "deactivate a leaver in LastPass", "force-sync a group" require the web admin console. There's no scriptable path.
3. **Codebase is dead.** Upstream had 6 commits in 2025; none address the above. Forks have at most 1-2 patches each.

**What we already use upstream `lpass` for that works:**
- `lpass show` to retrieve secrets in scripts (works)
- `lpass ls` to list (works)
- One-time bulk export (works)

Keep using upstream `lpass` for those operations until `lpx` reaches feature parity. Don't try to be a drop-in replacement on day one.

---

## 2. Goals (in priority order)

| # | Goal | Acceptance |
|---|------|-----------|
| G1 | Create a real typed Secure Note in a shared folder | Web vault opens it as a typed item with all template fields rendered |
| G2 | List/show/edit/delete typed Secure Notes | Round-trip: create via `lpx`, edit in web UI, re-read via `lpx`, all fields intact |
| G3 | Enterprise: list users, deactivate user, list groups, add user to group | Same effect as web admin console; reflected within 60s |
| G4 | Single-binary distribution to admin laptops (macOS arm64 + amd64, Linux amd64) | `lpx version` works after install via Homebrew tap or curl pipe |
| G5 | Output format conventions: table on TTY, JSON when piped, `-q` JMESPath filter | `lpx vault ls -o json \| jq …` works |

---

## 3. Resources / prior art (read these first)

### 3.1 Repositories to read

| Repo | Why | Pin to |
|------|-----|--------|
| https://github.com/ansd/lastpass-go | **Build on this as a library.** Implements login + blob parse + account CRUD in shared folders. Apache 2.0 / MIT. | Latest tagged release, or commit at time of project start (vendor it if you want stability) |
| https://github.com/lastpass/lastpass-cli | Reference only — the `notes.c`/`edit.c`/`endpoints.c` files document the LP wire format we need to match. **Don't fork; just read.** | `master` @ commit `667da1f` (2025-04-22) |
| https://github.com/OctaneLending/lpconnector | Reference Python client for **LastPass Enterprise API** (`enterpriseapi.php`). Has methods for batch user add, delete, get users/groups, sync groups. Port the patterns into Go. | `master` as of 2025-06 |
| https://github.com/konomae/lastpass-python | Backup reference for blob parsing. Read-only. Not used directly. | — |
| https://github.com/mattn/lastpass-go | The original Go port ansd's library descends from. Useful if ansd seems wrong. | — |

### 3.2 Upstream protocol documentation

- **LastPass Enterprise API doc:** https://lastpass.com/enterprise_apidoc.php — covers `cid` + `provhash` auth, full command list. You must obtain the `cid` and `provhash` from the LastPass admin console under Settings → Provisioning API.
- **Vault API:** Undocumented. Reverse-engineered. The endpoints we hit are all under `https://lastpass.com/` and accept `application/x-www-form-urlencoded` POST bodies. See §5 below for the cheat sheet.

---

## 4. Architecture

### 4.1 Repository layout

```
lpx-cli/
├── README.md
├── go.mod
├── go.sum
├── cmd/
│   └── lpx/
│       └── main.go                 # entry point; just wires Cobra root
├── internal/
│   ├── auth/
│   │   ├── vault.go                # wraps ansd login + token persistence
│   │   └── enterprise.go           # loads cid+provhash from ~/.lpx-cli/enterprise.env
│   ├── vault/
│   │   ├── client.go               # thin wrapper over ansd Client; adds NoteType support
│   │   ├── notes/
│   │   │   ├── templates.go        # the 19 secure-note templates (verbatim from notes.c)
│   │   │   ├── serialize.go        # render fields → "extra" body string
│   │   │   └── parse.go            # parse "extra" body → typed fields struct
│   │   └── ls.go                   # list/filter logic
│   ├── enterprise/
│   │   ├── client.go               # HTTP client for enterpriseapi.php (cid+provhash auth)
│   │   ├── users.go                # get/add/disable/delete user methods
│   │   └── groups.go               # get/add/sync group methods
│   ├── output/
│   │   ├── table.go                # TTY-aware table renderer
│   │   ├── json.go
│   │   └── jmespath.go             # -q filter
│   └── config/
│       └── config.go               # paths, env loading
├── cli/                             # Cobra command tree
│   ├── root.go                     # `lpx` root
│   ├── vault.go                    # `lpx vault` parent
│   ├── vault_login.go              # `lpx vault login`
│   ├── vault_ls.go
│   ├── vault_show.go
│   ├── vault_add.go                # primary battleground for Secure Notes
│   ├── vault_edit.go
│   ├── vault_rm.go
│   ├── enterprise.go               # `lpx enterprise` parent
│   ├── enterprise_users.go         # list/get/disable/delete
│   ├── enterprise_groups.go
│   └── version.go
├── testdata/
│   └── fixtures/                   # sample encrypted blobs, sample API responses
├── scripts/
│   ├── release.sh                  # goreleaser invocation
│   └── install.sh                  # one-line installer
└── .goreleaser.yml
```

### 4.2 Configuration

**Vault auth state:** `~/.lpx-cli/session.json` — stores `Token`, `EncryptionKey` (base64), `BaseURL`. Permissions 0600. Re-login on expiry.

**Enterprise credentials:** `~/.lpx-cli/enterprise.env`, gitignored, 0600:
```
LPX_ENTERPRISE_CID=<numeric company id>
LPX_ENTERPRISE_PROVHASH=<hex provisioning hash>
```
Override via env vars of the same names.

On Windows, both files live under `%AppData%\lpx-cli\` instead. Override the entire location via `LPX_CONFIG_DIR=/some/path`.

### 4.3 CLI conventions

Every command supports:
- `-o table|json|yaml|csv` (default: table on TTY, json otherwise)
- `-q '<jmespath>'`
- `--dry-run` on every mutation
- `-y` to skip confirmation prompts (which default ON for delete/disable)
- `-v` verbose logging

---

## 5. Protocol cheat sheet

### 5.1 Vault auth (already done by ansd/lastpass-go — read only if debugging)

```
POST https://lastpass.com/iterations.php
Body: email=<user>
Response: integer iteration count

key = PBKDF2-SHA256(password=password, salt=username, iters=<from above>, dklen=32)
loginHash = hex(PBKDF2-SHA256(password=key, salt=password, iters=1, dklen=32))

POST https://lastpass.com/login.php
Body: xml=1 & username=<user> & hash=<loginHash> & iterations=<n> & method=cli
      [& otp=<6-digit>]   # if TOTP
Response: <response><ok token="..." sessionid="..." ... /></response>
```

ansd handles OTP, OOB push, and trust automatically. Use `lastpass.NewClient(ctx, user, pwd, lastpass.WithOneTimePassword("123456"))`.

### 5.2 Encryption (already done by ansd)

- AES-256-CBC with PKCS#7 padding
- Random 16-byte IV, prefixed with literal `!`, base64'd alongside the ciphertext as `!<base64-iv>|<base64-ct>`
- The `EncryptionKey` you derived above is the key for **personal vault** items
- **Shared folder items use a per-folder key.** ansd fetches and decrypts these from the blob automatically; for each shared folder you need to pass the folder name (with `Shared-` prefix) and ansd looks up the key.

### 5.3 Vault item write — the endpoint that matters

```
POST https://lastpass.com/show_website.php
Body (form-encoded):
  extjs=1
  token=<session token>
  method=cli
  pwprotect=off
  aid=0                              # "0" means create new; otherwise the existing UUID
  url=<hex(plaintext URL)>           # for Secure Notes: hex of literal "http://sn"
  name=<encrypted(name)>
  grouping=<encrypted(folder path, "" if root)>
  username=<encrypted(username, "" if note)>
  password=<encrypted(password, "" if note)>
  extra=<encrypted(extra body)>      # **this is where Secure Note magic happens**
  [sharedfolderid=<id>]              # if writing into shared folder
```

Response is XML: `<xmlresponse><result accountid="..." msg="accountadded"/></xmlresponse>`.

**For a typed Secure Note:**

1. The `url` field must be the hex encoding of the literal ASCII string `http://sn` (9 bytes → 18 hex chars: `687474703a2f2f736e`).
2. The `extra` body has a specific multi-line format (§6 below).
3. `username` and `password` should be empty strings (still encrypted — encrypt empty `""`).
4. `name` is just the Secure Note title.

This is the only thing missing from ansd that you need to add.

### 5.4 Enterprise API

```
POST https://lastpass.com/enterpriseapi.php
Content-Type: application/json
Body:
{
  "cid": "<numeric company id>",
  "provhash": "<hex hash>",
  "cmd": "<command name>",
  "data": { ... command-specific ... }
}
```

Commands documented at https://lastpass.com/enterprise_apidoc.php. The ones we care about:

| Command | Purpose | Data shape |
|---------|---------|-----------|
| `getuserdata` | List or look up users | `{"username": "user@x.com"}` (or omit for all) |
| `getgroups` | List groups | `{}` |
| `batchadd` | Create users | `{"data": [{username,email,fullname,groups:[]}, ...]}` |
| `deluser` | Deactivate / remove | `{"username": "...", "deleteaction": 0\|1\|2}` (0=deactivate, 1=remove, 2=delete) |
| `disableduser` | Disable | `{"username": "...", "disabled": true}` |
| `syncgroups` | Add/remove user from groups | `{"username":"...","groups":["g1","g2"]}` |

`OctaneLending/lpconnector/src/lpconnector/lastpass/client.py` is the working reference — read `build_payload()`, `post_data()`, `batch_add()`, `delete_user()`. Port these to Go straight.

Errors come back as `{"status": "FAIL", "errors": ["..."]}`. Success is `{"status": "OK", ...}`.

---

## 6. Secure Note format spec (authoritative)

This is the only piece of new work to make Secure Notes work. It is **payload formatting**, not protocol — once you serialize correctly, ansd's existing write path uploads it.

### 6.1 The `extra` body format

For a typed Secure Note, the `extra` body (BEFORE encryption) is a plain-text block:

```
NoteType:<Type Name>
Language:en-US
<FieldName>:<single-line value>
<FieldName>:<single-line value>
Notes:<free-text body, may contain newlines>
```

Rules:
- `NoteType` must come first.
- `Language:en-US` is what the web vault emits; safe to always include.
- Each templated field is `FieldName:Value` on its own line. **`FieldName` must match the template exactly, including spaces and case.** See §6.3.
- For single-line fields, value is everything after the colon up to `\n`.
- `Notes:` is the catch-all free-text "Notes" body, and it's the **only** multi-line field for most types. Everything after `Notes:` up to end-of-string is its value.
- **Exception:** for `NoteType:SSH Key`, the `Private Key` field is multi-line and uses a literal `\n` (escaped). See lpass-cli `notes.c:note_field_is_multiline` — keep this special case.

Then the entire body is AES-CBC-encrypted with the personal-vault (or shared-folder) key, same as any other `extra` field.

### 6.2 Edge cases observed from upstream

- If a templated field is empty, **omit the line entirely** (don't emit `FieldName:`). Some renderers panic on empty-value lines.
- Custom user fields (added via web UI) appear as additional `FieldName:Value` lines that don't match the template. Preserve them on round-trip.
- The web vault tolerates Unix `\n` line endings everywhere; don't use `\r\n`.

### 6.3 The 19 templates (verbatim from upstream `notes.c`)

Copy these into `internal/vault/notes/templates.go` as a Go map literal. Source: `lastpass-cli/notes.c` lines 39–123, commit `667da1f`.

```go
// templates.go
package notes

type Template struct {
    Name      string   // displayed name; what goes into "NoteType:<this>"
    ShortName string   // CLI flag value: --note-type=<this>
    Fields    []string // ordered list, matters for serialization order
}

var Templates = []Template{
    {"American Express", "amex", nil},
    {"Bank Account", "bank", []string{
        "Bank Name", "Account Type", "Routing Number", "Account Number",
        "SWIFT Code", "IBAN Number", "Pin", "Branch Address", "Branch Phone",
    }},
    {"Credit Card", "credit-card", []string{
        "Name on Card", "Type", "Number", "Security Code",
        "Start Date", "Expiration Date",
    }},
    {"Database", "database", []string{
        "Type", "Hostname", "Port", "Database",
        "Username", "Password", "SID", "Alias",
    }},
    {"Driver's License", "drivers-license", []string{
        "Number", "Expiration Date", "License Class", "Name", "Address",
        "City / Town", "State", "ZIP / Postal Code", "Country",
        "Date of Birth", "Sex", "Height",
    }},
    {"Email Account", "email", []string{
        "Username", "Password", "Server", "Port", "Type",
        "SMTP Server", "SMTP Port",
    }},
    {"Health Insurance", "health-insurance", []string{
        "Company", "Company Phone", "Policy Type", "Policy Number",
        "Group ID", "Member Name", "Member ID",
        "Physician Name", "Physician Phone", "Physician Address", "Co-pay",
    }},
    {"Instant Messenger", "im", []string{
        "Type", "Username", "Password", "Server", "Port",
    }},
    {"Insurance", "insurance", []string{
        "Company", "Policy Type", "Policy Number", "Expiration",
        "Agent Name", "Agent Phone", "URL",
    }},
    {"Mastercard", "mastercard", nil},
    {"Membership", "membership", []string{
        "Organization", "Membership Number", "Member Name",
        "Start Date", "Expiration Date", "Website", "Telephone", "Password",
    }},
    {"Passport", "passport", []string{
        "Type", "Name", "Country", "Number", "Sex", "Nationality",
        "Date of Birth", "Issued Date", "Expiration Date",
    }},
    {"Server", "server", []string{
        "Hostname", "Username", "Password",
    }},
    {"Social Security", "ssn", []string{"Name", "Number"}},
    {"Software License", "software-license", []string{
        "License Key", "Licensee", "Version", "Publisher",
        "Support Email", "Website", "Price",
        "Purchase Date", "Order Number", "Number of Licenses", "Order Total",
    }},
    {"SSH Key", "ssh-key", []string{
        "Bit Strength", "Format", "Passphrase", "Private Key",
        "Public Key", "Hostname", "Date",
    }},
    {"VISA", "visa", nil},
    {"Wi-Fi Password", "wifi", []string{
        "SSID", "Password", "Connection Type", "Connection Mode",
        "Authentication", "Encryption", "Use 802.1X", "FIPS Mode",
        "Key Type", "Protected", "Key Index",
    }},
    {"Generic", "generic", nil}, // free-text only; NoteType:Generic
}
```

### 6.4 Serialize/parse contract

```go
// Serialize renders a Secure Note's structured fields into the "extra" body
// string that LastPass expects, ready for AES-CBC encryption.
// fields is keyed by template field name; unknown keys are written after templated ones.
func Serialize(noteType string, fields map[string]string, notesBody string) string

// Parse takes a decrypted "extra" body and returns (noteType, fields, notesBody).
// If the body does not begin with "NoteType:", it's treated as a free-text note
// and returned as noteType="", fields=nil, notesBody=<entire body>.
func Parse(extra string) (noteType string, fields map[string]string, notesBody string)
```

Round-trip property: `Parse(Serialize(t, f, n)) == (t, f, n)` for any inputs that don't contain newlines in templated values.

---

## 7. Milestones

Each milestone is independently shippable. Acceptance = the agent must demonstrate the listed test passes.

### M0 — Bootstrap (½ day)

- [ ] `go mod init github.com/zoltanf/lpx-cli`
- [ ] `go get github.com/ansd/lastpass-go github.com/spf13/cobra github.com/jmespath/go-jmespath`
- [ ] Scaffold the directory layout in §4.1 with empty stubs
- [ ] `cli/version.go` — `lpx version` prints a hardcoded `0.1.0-dev`
- [ ] `.goreleaser.yaml` builds darwin/arm64, darwin/amd64, linux/amd64, linux/arm64, windows/amd64
- [ ] CI: GitHub Actions runs `go build ./... && go test ./... && golangci-lint run` plus cross-compile matrix
- [ ] README with quickstart

**Acceptance:** `go build -o lpx ./cmd/lpx && ./lpx version` prints `0.1.0-dev`.

### M1 — Vault read parity (1 day)

- [ ] `lpx vault login` — prompts for user/password/TOTP, stores session
- [ ] `lpx vault status` — shows logged-in user + token age
- [ ] `lpx vault logout` — clears session
- [ ] `lpx vault ls [path-glob]` — list accounts; columns: id, group, name, username, last-modified
- [ ] `lpx vault show <id|name>` — pretty-prints one account
- [ ] All commands honor `-o` and `-q` per §4.3

**Acceptance:** With a populated test account, `lpx vault ls 'Shared-*/*' -o json | jq '.[].name'` lists names of all shared items.

### M2 — Secure Note write (the unlock — 1-2 days)

- [ ] `internal/vault/notes/templates.go` per §6.3
- [ ] `internal/vault/notes/serialize.go` + `parse.go` per §6.4 with full unit tests covering round-trip
- [ ] `internal/vault/client.go` adds a `CreateSecureNote(ctx, params)` method that:
  1. Builds the `extra` body via `notes.Serialize`
  2. Sets `name=<title>`, `username=""`, `password=""`, `url="http://sn"`
  3. Picks correct encryption key (personal or shared folder)
  4. Calls ansd's internal upsert. **You will likely need to either fork ansd or copy the `upsert` function from `client.go` into `internal/vault/client.go` and modify it to accept a raw `extra` body string instead of a `Notes` field.** Vendor the fork under `internal/vault/upstream/` if needed.
- [ ] `lpx vault add --type=server --field='Hostname=host01' --field='Username=admin' --field='Password=...' 'Shared-Team/Test/Server Note'`
- [ ] `lpx vault add --type=generic --notes='free text' 'Shared-Team/Test/Free Note'`

**Acceptance:** Create one of each via `lpx`, open the LastPass web vault, and confirm both render as typed Secure Notes with every field populated. Edit one in the web vault; `lpx vault show` reflects the edit.

### M3 — Vault edit / delete (½ day)

- [ ] `lpx vault edit <id> --field=Hostname=newhost` (in-place field updates)
- [ ] `lpx vault edit <id> --rename 'Shared-Team/Renamed'`
- [ ] `lpx vault rm <id>` with confirmation
- [ ] `--dry-run` works on both

**Acceptance:** Round-trip create → edit one field → show → confirm only that field changed.

### M4 — Shared folder operations (1 day)

- [ ] `lpx vault shares ls` — list shared folders the user can access (uses ansd's existing share enumeration)
- [ ] `lpx vault shares members <folder>` — list members + their access (read-only vs read-write)
- [ ] Confirm M2 + M3 operations work against `Shared-*` paths
- [ ] Refuse writes to folders flagged read-only with a clear error

**Acceptance:** Create a Secure Note in an existing team-shared folder; confirm via web UI it appears for other team members.

### M5 — Enterprise API foundation (1 day)

- [ ] `internal/enterprise/client.go` — HTTP client mirroring `lpconnector/src/lpconnector/lastpass/client.py`:
  - Constructor takes `cid`, `provhash`, optional `baseURL`
  - `Post(ctx, cmd, data) (response, error)` low-level method
  - JSON request/response handling
  - Error envelope parsing (`status=="OK"` vs `"FAIL"`)
- [ ] Load credentials from `~/.lpx-cli/enterprise.env` and env vars
- [ ] `lpx enterprise ping` — calls `getuserdata` with no filter and reports the count, just to validate credentials

**Acceptance:** `lpx enterprise ping` against valid creds returns the number of LP users in the org.

### M6 — Enterprise user/group operations (2-3 days)

- [ ] `lpx enterprise users ls [--filter='@example.com']`
- [ ] `lpx enterprise users show <email>`
- [ ] `lpx enterprise users disable <email>` (sets `disabled=true`)
- [ ] `lpx enterprise users enable <email>`
- [ ] `lpx enterprise users delete <email> --action=deactivate|remove|delete`
- [ ] `lpx enterprise groups ls`
- [ ] `lpx enterprise groups show <name>` — list members
- [ ] `lpx enterprise groups add-user <email> --to=<group>`
- [ ] `lpx enterprise groups remove-user <email> --from=<group>`
- [ ] All mutations: `--dry-run`, confirmation prompt unless `-y`

**Acceptance:** Disable a test user via `lpx enterprise users disable`; confirm in LP admin console within 60s; re-enable via `lpx`.

### M7 — Distribution & docs (½ day)

- [ ] `goreleaser` builds + uploads to GitHub Releases on tag
- [ ] Homebrew tap (`brew tap zoltanf/tools && brew install lpx`) — or curl-pipe installer if no public tap
- [ ] README has install + auth-setup + 5-command tour
- [ ] Audit log entry for the rollout

**Acceptance:** Fresh laptop: install → `lpx vault login` → `lpx vault ls` works in under 2 minutes.

---

## 8. Testing strategy

### 8.1 Unit tests (must)

Focus on the parts that are pure logic:

- `internal/vault/notes/serialize_test.go` — round-trip property tests with table-driven cases covering every template, plus edge cases (empty fields, embedded colons, multi-line `Notes:` bodies, SSH-Key `Private Key` multi-line, unknown custom fields).
- `internal/enterprise/client_test.go` — using `httptest.NewServer` to mock the Enterprise API. Test request shape (cid+provhash inclusion), success/error envelope handling.
- `internal/output/*_test.go` — output formatters.

Target: 80%+ coverage on `internal/vault/notes` and `internal/enterprise`.

### 8.2 Integration tests (should)

Build-tag-gated (`//go:build integration`), only run when `LPX_TEST_USERNAME` + `LPX_TEST_PASSWORD` are set, against a **dedicated LastPass test account** (do not use a real admin account):

- Login round-trip
- Create-show-edit-delete one of each note type
- Shared folder write requires a test folder, e.g. `Shared-LPX-CI/`

Provision the test LP account before starting M2.

### 8.3 Manual smoke tests (must, before each release)

A `SMOKE.md` checklist of 10-15 manual commands the human runs against a real account. Items M1-M6 acceptance criteria are the starting list.

---

## 9. Open decisions

These are real choices that affect M2 onwards. Resolve before starting that milestone.

1. **Should `lpx` ALSO read `~/.lpass/` session files written by the C `lpass`?** Convenient for users mid-migration. Default: no — separate tool, separate auth state.
2. **The ansd vs fork question.** If the upsert function in ansd can't be reused as-is (because it hardcodes the `Notes` → `extra` mapping), do you (a) PR the change upstream, (b) vendor a fork in `internal/vault/upstream/`, (c) reimplement upsert ourselves? Recommendation: **(c) reimplement** — it's ~80 lines including the encryption helpers and gives us full control over the `extra` field. The crypto helpers in ansd are small enough to copy with attribution.
3. **Enterprise API rate limits.** Unknown. Apply a default 100ms throttle between calls, surface as `--throttle` flag. Watch for `429` and back off.
4. **Should `lpx vault add` for non-Secure-Note items be supported?** Probably yes for symmetry. The work is "same as M2 but `extra` body is just free text". One extra ½ day.
5. **Telemetry?** No.

---

## 10. Bootstrap checklist for the picking-up agent

Day 1, before writing any code:

- [ ] Read this entire plan top to bottom.
- [ ] Clone ansd/lastpass-go and read `client.go`, `account.go`, `session.go`, `encoding.go`. ~600 lines total.
- [ ] Clone lpconnector and read `src/lpconnector/lastpass/client.py`. ~200 lines.
- [ ] Skim `lastpass-cli/notes.c` and `edit.c` for the wire format (you already have it captured in §6 but go look once to internalize).
- [ ] Provision:
    1. A dedicated LastPass test account (with TOTP set up)
    2. The Enterprise API `cid` and `provhash` (from LP admin → Settings → Provisioning API)
    3. A test shared folder (e.g. `Shared-LPX-CI/`) accessible to the test account
- [ ] Set up local dev: Go 1.26+, `gh` CLI authenticated, ability to run integration tests.
- [ ] Confirm the test account works: `lpass login <test-user>` with the upstream `lpass`, then `lpass ls` — this is your baseline.

Once those blockers are clear, execute M0 → M2 in order. M3-M6 can be parallelized if needed; M2 must finish first because it proves the core hypothesis (we can write typed Secure Notes through the show_website.php endpoint).

---

## 11. Glossary

| Term | Meaning |
|------|---------|
| Vault | The signed-in user's password store + accessible shared folders. Personal API. |
| Shared folder | Folder whose contents are encrypted with a per-folder key, sharable between LP users. Names always prefixed `Shared-`. |
| Secure Note | A typed item with template fields (Server, Bank, SSH Key, …) rather than just a free-text password entry. Encoded inside the `extra` field of an otherwise password-shaped item. |
| `extra` field | The encrypted free-text/structured payload of an account. For Secure Notes, contains the `NoteType:...` block. |
| Enterprise API | The admin-plane API at `enterpriseapi.php`. Auth by company-id + provisioning-hash, NOT user master password. Manages users/groups org-wide. |
| `cid` | LastPass Enterprise customer/company ID, integer. |
| `provhash` | Provisioning hash, secret. From LP admin console. Treat like a service-account password. |
| Iteration count | PBKDF2 iteration count for the user's password. Per-user; fetched from `/iterations.php`. ansd handles this. |
| Trust | After a successful TOTP login, the session can be marked "trusted" so future logins skip TOTP. ansd supports this. |

---

## 12. Out of scope (explicitly)

- File attachments
- App-type entries (`lpass add --app`)
- macOS Keychain integration
- SSO / federated login
- Vault sharing key rotation
- Password generator (use `pwgen`/`openssl rand`)
- Browser extension API
- Folder-level permissions UI (use web admin for now)
- Audit log retrieval
- Reports (login history, etc.)

These are valid future work but not v1.

---

## 13. Risk register

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|-----------|
| LastPass changes `show_website.php` payload format | Low (it's been stable since 2014) | High | Manual smoke tests before release; pin to a known-working web vault build by inspecting their JS hash; consider one-shot HTTP capture from current web vault as ground truth before M2 |
| Enterprise API credentials lockout or rate-limit | Medium | Medium | Throttle by default; use read-only test creds for CI |
| ansd library bug / abandonment | Medium | Low | Vendor the dependency; only ~1000 lines of code we'd own |
| Secure Note format has undocumented edge cases | High | Medium | Capture real Secure Note `extra` bodies by `lpass show -x` first; use those as fixtures for round-trip tests |
| Federated login becomes mandatory | Low | Catastrophic | Document the auth flow in code so a SSO add-on is a discrete project, not a rewrite |

---

End of plan.
