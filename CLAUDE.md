# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`lpx` is a Go CLI replacing the abandoned `lastpass-cli` (`lpass`). Two distinct domains under one binary: **vault operations** (login, ls, show, add typed Secure Notes, edit, rm — user master-password auth) and **LastPass Enterprise admin** (users/groups — `cid`+`provhash` auth against `enterpriseapi.php`). These are two separate auth models against two separate endpoints; keep them as two subcommand trees.

**The authoritative spec is [docs/project-plan.md](docs/project-plan.md).** Read it before implementing anything — it contains the wire-protocol cheat sheet (§5), the Secure Note `extra`-body format spec and all 19 note templates (§6), milestone acceptance criteria (§7), and resolved/open design decisions (§9). Do not re-derive protocol details; they are already captured there.

## Current status: M1–M7 implemented (pre-release)

All v1 milestones are implemented on `feature/m1-m7`: vault read (`login`/`status`/`logout`/`ls`/`show`), typed Secure Note + password-item write (`add`), `edit`/`rm`, shared-folder inspection (`shares ls`/`members`), the Enterprise API client (`ping`), and the full Enterprise `users`/`groups` surface — plus distribution (M7): `scripts/install.sh`, `scripts/release.sh`, a GoReleaser Homebrew-cask tap config, README, `SMOKE.md`, and `docs/configuration.md`. The command tree and package layout described below are final; no Cobra stubs remain. The remaining work is the final whole-branch review (T11) and a live-account smoke test (see [docs/execution-status.md](docs/execution-status.md)). The LastPass protocol library lives in-tree at `internal/lastpass/` — a patched copy of `ansd/lastpass-go` v0.4.0 (upstream is dormant and lacked the v2 `!`-prefixed private-key format, which broke login on newer accounts; see `decryptPrivateKey` in `internal/lastpass/encoding.go`).

## Commands

```bash
go build -o lpx ./cmd/lpx        # build
go test ./...                    # all tests
go test -race ./...              # what CI runs
go test ./internal/config/ -run TestDir   # single package / single test
golangci-lint run                # lint (v2 config in .golangci.yaml)
goreleaser build --snapshot --clean       # local cross-platform release build into ./dist/
```

CI (`.github/workflows/ci.yaml`) runs `go vet`, `go test -race`, golangci-lint, and a cross-compile matrix (darwin/linux/windows, amd64/arm64, CGO disabled). Go version is pinned to 1.26.3 in both go.mod and CI.

Integration tests (M2+) are build-tag-gated (`//go:build integration`) and require `LPX_TEST_USERNAME`/`LPX_TEST_PASSWORD` against a dedicated test account — never a real admin account.

## Live protocol debugging

- `~/.lpx-cli/session.json` holds the live session `token` + `cookies` — probe undocumented LastPass endpoints directly with curl (not only through lpx). This is how the accept protocol was mapped. `getReceivedShareInfo.php` (JSON, `state` 0/1) is the authoritative check for whether an incoming offer was accepted; `getSentShareInfo.php` for outgoing.
- `getaccts.php` rate-limits: a rapid burst of vault commands returns HTTP 429; wait ~1–2 min. Space out live test runs.

## Architecture

- `cmd/lpx/main.go` — entry point only; wires `cli.Execute()`.
- `cli/` — the Cobra command tree, one file per command (`vault_add.go`, `enterprise_users.go`, …). Commands parse flags and delegate to `internal/`; no business logic here. Global persistent flags (`-o`, `-q`, `--dry-run`, `-y`, `-v`) live in the `cli.GlobalFlags` singleton (`cli/root.go`) — subcommands read those fields rather than re-reading flags.
- `internal/lastpass/` — in-tree patched copy of `ansd/lastpass-go` v0.4.0 (Apache/MIT, LICENSE kept). Deliberate divergences from upstream, all marked with `lpx patch` comments: the v2 `!`-prefixed private-key format fix; the URL-field encryption on upsert (sentinel URLs stay plaintext-hex, real URLs AES-encrypted) plus dual-format URL read; `method=web` at login (overridable via `LPX_LOGIN_METHOD`) so `getaccts.php` includes items shared to the user individually — a `method=cli` session omits them, same as the old lpass; server-reply surfacing in Add/Update errors; `io/ioutil` → `io`/`os`; and lint-driven error-string casing. Keep changes here minimal. `sharing.go` is a net-new lpx addition (not from upstream): individual item sharing — send (`showshare.php`), list offers (`PNDG` blob chunk), reject (`showacceptshare.php` `rejectshare=1`), and the RSA-OAEP-SHA1 sharing-key wrap/unwrap. **Accept** is a three-call sequence (no single legacy endpoint does the whole job on the current server): (1) `show_website.php` upsert with `sharedfromaid`+`individualshare=1` creates the correctly-named item but leaves the offer pending; (2) `showacceptshare.php cmd=acceptshare` marks it accepted but spawns a read-only blank placeholder at the offer aid; (3) `show_website.php` delete removes that placeholder. The modern web vault does it in one `lastpass/api.php` call whose envelope wasn't reconstructable from the minified source. See [docs/individual-sharing.md](docs/individual-sharing.md).
- `reference/lastpass-extension/` (gitignored, **never commit** — LastPass proprietary code) holds decompiled extension bundles used to reverse-engineer undocumented wire behavior; regeneration steps + provenance in `reference/README.md`. Write protocol *facts* up in `docs/individual-sharing.md`, not the code.
- `internal/vault/` — wraps `internal/lastpass`; `notes/` is the pure-logic core: `templates.go` (19 Secure Note templates), `serialize.go`/`parse.go` (the `extra`-body format, with the round-trip property `Parse(Serialize(t,f,n)) == (t,f,n)`).
- `internal/enterprise/` — standalone HTTP client for `enterpriseapi.php` (JSON POST, `status: OK|FAIL` envelope).
- `internal/auth/` — session persistence (`session.json`) and enterprise credential loading (`enterprise.env`), both under the config dir.
- `internal/output/` — `-o table|json|yaml|csv` rendering (table on TTY, JSON when piped) and `-q` JMESPath filtering.
- `internal/config/` — config dir resolution: `~/.lpx-cli` (Unix), `%AppData%\lpx-cli` (Windows), overridable via `LPX_CONFIG_DIR` (used by tests). Secret-bearing files are mode 0600, dir 0700.

Version metadata (`Version`, `Commit`, `BuildDate` in `cli/version.go`) is injected via ldflags by GoReleaser — keep the variable paths in `.goreleaser.yaml` in sync if they move.

## Conventions

- Module path is `github.com/zoltanf/lpx-cli`; the local checkout is named `lpx` — imports always use the module path.
- CLI UX rules from plan §4.3: every mutation supports `--dry-run`; delete/disable prompt for confirmation unless `-y`.
- Out of scope for v1 (plan §12): SSO/federated login, file attachments, macOS Keychain, drop-in `lpass` syntax compatibility.
- Logging goes through `slog` to stderr; `-v` switches to debug level (set up in root's `PersistentPreRun`).
- Treat decrypted vault fields as untrusted input: bounds-check before slicing (see `pkcs7Unpad`), and skip-and-warn rather than abort a whole-vault read — a live vault can hold items encrypted under keys you don't hold (e.g. a half-materialized individual share).
