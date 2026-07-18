# lpx

[![CI](https://github.com/zoltanf/lpx-cli/actions/workflows/ci.yaml/badge.svg)](https://github.com/zoltanf/lpx-cli/actions/workflows/ci.yaml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A Go CLI replacing the abandoned [`lastpass-cli`](https://github.com/lastpass/lastpass-cli) (`lpass`). Handles vault operations (login, list, show, add typed Secure Notes, edit, delete, and share items with other users) and LastPass Enterprise admin operations (users, groups).

The original `lpass` upstream is dormant, can't reliably create typed Secure Notes, and has no Enterprise API support. `lpx` builds on [`ansd/lastpass-go`](https://github.com/ansd/lastpass-go) and fills those gaps.

## Status

**All v1 milestones (M1–M7) implemented; pre-release.** Vault read/write/edit/delete, shared-folder inspection, individual item sharing (send/accept/reject offers — see [docs/individual-sharing.md](docs/individual-sharing.md)), and the full Enterprise users/groups surface are in place and unit/integration-tested. A live manual smoke test against a real account ([SMOKE.md](SMOKE.md)) is the remaining gate before the first tagged release. The full project plan lives in [`docs/project-plan.md`](docs/project-plan.md).

## Install

### One-line installer (macOS / Linux)

Downloads the latest release for your OS/arch, verifies its sha256, and installs to `/usr/local/bin`:

```sh
curl -sSL https://raw.githubusercontent.com/zoltanf/lpx-cli/main/scripts/install.sh | sh
```

Overrides: `LPX_VERSION=v0.1.0` pins a version; `LPX_INSTALL_DIR=$HOME/bin` changes the target (sudo is used only when the target isn't writable). See [`scripts/install.sh`](scripts/install.sh).

### Homebrew (once the tap exists)

```sh
brew install --cask zoltanf/tools/lpx
```

> The tap `zoltanf/homebrew-tools` is published by GoReleaser on the first tagged release; until then this command will not resolve — use the installer or `go install`.

### go install

```sh
go install github.com/zoltanf/lpx-cli/cmd/lpx@latest
```

### Build from source

```sh
git clone https://github.com/zoltanf/lpx-cli
cd lpx-cli
go build -o lpx ./cmd/lpx
./lpx version
# lpx 0.1.0-dev (none, built unknown, go1.26.3, darwin/arm64)
```

## Quickstart

```sh
# 1. Log in (prompts for the master password; --otp for MFA accounts).
$ lpx vault login you@example.com --otp 123456

# 2. List items (table on a TTY, JSON when piped).
$ lpx vault ls 'Shared-IT/*'
ID            GROUP            NAME          USERNAME      LAST MODIFIED
1234567890    Shared-IT/VPN    gw-prod       admin         2026-06-10

# 3. Show one item in full.
$ lpx vault show 'Shared-IT/VPN/gw-prod'

# 4. Create a typed Server Secure Note in a shared folder.
$ lpx vault add --type server \
    --field 'Hostname=host01.example.com' \
    --field 'Username=admin' \
    --field 'Password=s3cret' \
    'Shared-IT/Servers/host01'

# 5. Edit one field (everything else is preserved).
$ lpx vault edit 'Shared-IT/Servers/host01' --field 'Hostname=host02.example.com'

# 6. Delete it (prompts unless -y; --dry-run to preview).
$ lpx vault rm 'Shared-IT/Servers/host01'
```

Items are addressed by exact id, then exact path (`Share/Group/Name`), then case-insensitive name; an ambiguous name lists candidate IDs rather than guessing.

## Output formats & filtering

Every command takes `-o` and `-q`:

- `-o table|json|yaml|csv` — defaults to a table on a TTY, JSON when piped.
- `-q '<jmespath>'` — a [JMESPath](https://jmespath.org/) expression applied before rendering.

```sh
# All names of shared items, via jq:
lpx vault ls 'Shared-*/**' -o json | jq '.[].name'

# Same, filtered in-process with JMESPath:
lpx vault ls 'Shared-*/**' -q '[].name'

# Enterprise users at one domain, as CSV:
lpx enterprise users ls --filter '@example.com' -o csv
```

## Configuration

State lives in one directory, resolved as: `$LPX_CONFIG_DIR` if set, else `%AppData%\lpx-cli\` on Windows, else `$HOME/.lpx-cli` on macOS/Linux. The directory is created `0700` on first write.

- `session.json` — the persisted vault session. **It holds the derived vault key and a live session cookie**, written `0600`. Treat it like a plaintext password file: anyone who can read it can decrypt your vault and act as you until logout. On shared machines keep sessions short and run `lpx vault logout` when done.
- `LPX_BASE_URL` — override the LastPass server. Set to `https://lastpass.eu` for EU-datacenter accounts (default `https://lastpass.com`). A non-`https://` value is rejected unless the host is loopback or `LPX_ALLOW_INSECURE=1` is set, which transmits secrets in cleartext.

Full reference, including every `session.json` field and the security model: [`docs/configuration.md`](docs/configuration.md).

## Enterprise setup

Enterprise commands authenticate with a **company id + provisioning hash**, not your master password. Get both from the LastPass admin console under **Settings → Provisioning API**.

Create `~/.lpx-cli/enterprise.env` (mode `0600`):

```sh
LPX_ENTERPRISE_CID=123456
LPX_ENTERPRISE_PROVHASH=0123456789abcdef...
```

…or export `LPX_ENTERPRISE_CID` / `LPX_ENTERPRISE_PROVHASH` as environment variables (they override the file). Verify:

```sh
$ lpx enterprise ping
# prints the number of users in the org if the credentials work
```

The `provhash` is an org-wide admin credential — treat it like a service-account password. Enterprise calls are throttled to one per 100 ms by default; tune with `--throttle` (e.g. `--throttle 250ms`).

## Command reference

Global flags (valid on every command): `-o/--output`, `-q/--query`, `--dry-run`, `-y/--yes`, `-v/--verbose`. `enterprise` and its subcommands also accept `--throttle`.

| Command | Purpose | Notable flags |
|---------|---------|---------------|
| `lpx version` | Print version / commit / build info | — |
| `lpx vault login [username]` | Log in; persist session | `--otp`, `--trust` |
| `lpx vault status` | Show session user + age (local only) | — |
| `lpx vault logout` | Invalidate session, clear local state | — |
| `lpx vault ls [path-glob]` | List accounts (`*` ≠ `/`, `**` crosses `/`) | — |
| `lpx vault show <id\|name\|path>` | Pretty-print one item incl. password | — |
| `lpx vault add <path>` | Create a Secure Note, password item, or free-text note | `--type`, `--field`, `--notes`, `--username`, `--password`, `--password-prompt`, `--url` |
| `lpx vault edit <id\|name\|path>` | Edit fields / notes / rename in place | `--field`, `--notes`, `--rename`, `--username`, `--password`, `--password-prompt`, `--url` |
| `lpx vault rm <id\|name\|path>` | Delete one item (alias `delete`) | (`-y`, `--dry-run`) |
| `lpx vault shares ls` | List accessible shared folders | — |
| `lpx vault shares members <folder>` | List a folder's members + access | — |
| `lpx vault share <id\|name\|path>` | Share one item with another LastPass user | `--with` (required), `--allow-reshare`, `--message` |
| `lpx vault shares offers` | List pending incoming share offers | — |
| `lpx vault shares accept <offer>` | Accept an offer (materializes the item) | `--into <folder>` |
| `lpx vault shares reject <offer>` | Decline an offer | (`-y`, `--dry-run`) |
| `lpx enterprise ping` | Validate credentials by counting users | — |
| `lpx enterprise users ls` | List org users | `--filter` |
| `lpx enterprise users show <email>` | Show one user | — |
| `lpx enterprise users disable <email>` | Disable a user | (`-y`, `--dry-run`) |
| `lpx enterprise users enable <email>` | Re-enable a user | — |
| `lpx enterprise users delete <email>` | Deactivate / remove / delete a user | `--action` (required) |
| `lpx enterprise groups ls` | List groups | — |
| `lpx enterprise groups show <name>` | Show a group + members | — |
| `lpx enterprise groups add-user <email>` | Add user to a group | `--to` (required) |
| `lpx enterprise groups remove-user <email>` | Remove user from a group | `--from` (required) |

Mutations support `--dry-run`; destructive ones (`vault rm`, `users disable`, `users delete`) prompt for confirmation unless `-y` is given.

## Secure Note types

Pass one of these short names to `vault add --type` / use them when editing typed notes:

```
amex          bank             credit-card   database   drivers-license
email         health-insurance im            insurance  mastercard
membership    passport         server        ssn        software-license
ssh-key       visa             wifi          generic
```

`generic` is a typed free-text note; the others carry template fields set with repeatable `--field 'Name=Value'`.

## Development

Requirements: Go 1.26+, `golangci-lint`, `goreleaser`.

```sh
go build -o lpx ./cmd/lpx          # build
go test ./...                      # all tests
go test -race ./...                # what CI runs
golangci-lint run                  # lint
goreleaser build --snapshot --clean  # local cross-platform build into ./dist/
```

Integration tests are build-tag-gated (`//go:build integration`) and run only when `LPX_TEST_USERNAME` / `LPX_TEST_PASSWORD` are set against a **dedicated test account** — never a real admin account. Before each release, run the manual [SMOKE.md](SMOKE.md) checklist.

CI (GitHub Actions) runs `go vet`, `go test -race`, golangci-lint, and a cross-compile matrix (darwin/linux/windows × amd64/arm64) on every push and PR. Tagged pushes (`v*`) trigger a GoReleaser release.

## License

[MIT](LICENSE) — Zoltan Fekete, 2026.
