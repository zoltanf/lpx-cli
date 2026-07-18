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

## Live smoke test (2026-07-16)

Run against a dedicated fresh account (`zoltan.fekete.2@marktguru.com`) per
[SMOKE.md](../SMOKE.md). **Vault sections A–D + G all pass**, including the
core-hypothesis check: the typed Server note renders as a real typed Secure
Note in the web vault (verified by screenshot), the generic note and the
password item render correctly too. The test flushed out three live-protocol
bugs, each fixed + committed with regression tests:

1. **Login failed on newer accounts** (`encoding/hex: invalid byte: U+0021`):
   LastPass serves the account RSA private key in a v2 format
   (`!base64(iv)|base64(ct)`) that upstream `ansd/lastpass-go` v0.4.0 cannot
   parse. Fixed by carrying the library in-tree (`internal/lastpass/`) with a
   patched `decryptPrivateKey` (`e7bcd00`).
2. **Password-item writes rejected** ("make sure the source vault has been
   enhanced for privacy"): since the LastPass URL-encryption migration, real
   URLs must be uploaded AES-encrypted, and blobs can contain a mix of
   encrypted and legacy hex URLs on read (`61f2409`).
3. **Typed notes degraded to sites on edit**: the Secure Note sentinel URL
   `http://sn` is how clients classify notes and must stay plaintext-hex on
   upsert — only real URLs get encrypted (`2f964cd`).

4. **Individually-shared items were invisible** (`vault ls` empty after
   accepting a person-to-person share): a `method=cli` login produces a
   server-side session whose `getaccts.php` omits share-offer items — the same
   limitation the abandoned lpass had. Isolated by capturing the web client's
   `login.php` params (via the in-app browser + a redacting network hook): the
   web vault logs in as `method=web`. lpx now defaults to `method=web`
   (overridable via `LPX_LOGIN_METHOD`); the shared note then appears as an
   ordinary ACCT under the synthetic `(Accepted Share Offers)` group and
   decrypts with the account key — no new endpoint, parser, or crypto. Verified
   live end-to-end (`vault ls`/`show`). This also covers smoke step 12a.

Also observed: `getaccts.php` is rate-limited (429 after a rapid burst of
commands; clears in ~1–2 min). Untested for lack of fixtures: `shares
members` (account has no shared folder yet), and section F (enterprise) —
deferred by decision, needs `cid`/`provhash` against a non-production org.

## Individual item sharing (new feature, beyond original v1 scope)

Added `vault share` and `vault shares offers`/`accept`/`reject`, reverse-
engineered live from the web vault (protocol in
[individual-sharing.md](individual-sharing.md)). **Send** is fully validated
cross-account (a real recipient decrypted an lpx-shared item, name+body intact).
**Offers** and **reject** work. **Accept** now materializes the item with its
**name, body, group, and username** all correct and clears the pending offer —
validated live cross-account on 2026-07-18. It is a three-call sequence
(`show_website.php` upsert with `sharedfromaid`+`individualshare` to create the
named item; `showacceptshare.php cmd=acceptshare` to mark the offer accepted;
`show_website.php` delete to remove the read-only placeholder the mark step
leaves behind) — no single legacy endpoint does the whole job on the current
server, established with `getReceivedShareInfo.php` state probes. Two robustness
bugs surfaced live and were fixed: `pkcs7Unpad` panicked on a wrong-key/corrupt
field (now errors), and one undecryptable item aborted the entire `vault ls`
(now skips-and-warns). The only new crypto is RSA-OAEP-SHA1 (sharing-key
wrap/unwrap), unit-tested. Future simplification: the web vault's single
`lastpass/api.php` accept call (envelope not yet reconstructed).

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
