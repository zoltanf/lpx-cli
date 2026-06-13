# lpx implementation — execution status

Tracks execution of [project-plan.md](project-plan.md) milestones M1–M7.
Branch: `feature/m1-m7`. Method: one implementer subagent per task, followed by a
spec-compliance review and a code-quality review; commit per task.

## Task board

| # | Task | Milestone | Status |
|---|------|-----------|--------|
| T1 | Output layer: `-o table\|json\|yaml\|csv` + `-q` JMESPath, TTY auto-detect | M1 | done (`fd91c49`) |
| T2 | Secure Note templates + serialize/parse round-trip | M2 (pure logic) | done (`569b25e`) |
| T3 | Vault session persistence + `login`/`status`/`logout` | M1 | done (`e7f00b3`) |
| T4 | `vault ls` + `vault show` | M1 | done (`069a7a4`) |
| T5 | Secure Note / item creation: `vault add` | M2 | done (`59a556d`) |
| T6 | `vault edit` + `vault rm` (`--dry-run`, confirm) | M3 | done (`e83a7e3`) |
| T7 | `vault shares ls` + `shares members` | M4 | done (`d3c228b`) |
| T8 | Enterprise API client + credentials + `enterprise ping` | M5 | done (`8808d64`) |
| T9 | Enterprise `users` + `groups` commands | M6 | done (`8fbbf09`) |
| T10 | Distribution: installer, SMOKE.md, README, docs | M7 | done |
| T11 | Final whole-branch code review + fixes | — | done (`6482786`) |

Statuses: pending → in-progress → spec-review → quality-review → done.

## Resolved plan decisions (§9)

1. Read `~/.lpass/` sessions from the C lpass: **no** (per plan default).
2. ansd fork vs reimplement upsert: **neither** — stock `Add`/`Update` already map
   `Notes`→`extra`; see [ansd-lastpass-go-notes.md](ansd-lastpass-go-notes.md).
3. Enterprise rate limits: default 100 ms throttle, `--throttle` flag, back off on 429.
4. `vault add` for plain password items: **yes** (`--username/--password/--url`).
5. Telemetry: no.

## Final state

Vault read (M1), typed Secure Note + password-item write (M2), edit/delete (M3),
shared-folder inspection (M4), the Enterprise API foundation (M5), and the full
Enterprise users/groups surface (M6) are all implemented. Distribution (M7) adds
`scripts/install.sh` (checksum-verified one-line installer), `scripts/release.sh`
(manual GoReleaser wrapper), a GoReleaser `homebrew_casks` tap config (gated on
`HOMEBREW_TAP_GITHUB_TOKEN`, safe to ship before the tap exists), a full README,
`SMOKE.md`, and `docs/configuration.md`. Only the live smoke test against a real
account remains before tagging the first release.

## Live-test gate

All eleven tasks (M1–M7 + final review) are **done**. The whole branch passed a
four-axis final review — architecture/consistency, security, test integrity, and a
full gate run (build, vet, gofmt, `go test -race`, golangci-lint 0 issues, goreleaser
build of all 5 targets) — with the surfaced hardening items fixed in `6482786`
(TLS-downgrade guard on `LPX_BASE_URL`, session-file perms check on read, an
enterprise error-translation seam mirroring the vault one, plus minor cleanups).

Everything is exercised against mock LastPass endpoints (the M2/M3 tests genuinely
AES-decrypt the `show_website.php` payload and assert exact wire bytes). The one
remaining step is the **real-account smoke test** ([../SMOKE.md](../SMOKE.md)), which
needs credentials from the human: a dedicated LastPass test account (with TOTP) and an
enterprise `cid`/`provhash` against a non-production org. That is the live test to run
together when ready.
