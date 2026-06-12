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
| T9 | Enterprise `users` + `groups` commands | M6 | pending |
| T10 | Distribution: installer, SMOKE.md, README, docs | M7 | pending |
| T11 | Final whole-branch code review + fixes | — | pending |

Statuses: pending → in-progress → spec-review → quality-review → done.

## Resolved plan decisions (§9)

1. Read `~/.lpass/` sessions from the C lpass: **no** (per plan default).
2. ansd fork vs reimplement upsert: **neither** — stock `Add`/`Update` already map
   `Notes`→`extra`; see [ansd-lastpass-go-notes.md](ansd-lastpass-go-notes.md).
3. Enterprise rate limits: default 100 ms throttle, `--throttle` flag, back off on 429.
4. `vault add` for plain password items: **yes** (`--username/--password/--url`).
5. Telemetry: no.

## Live-test gate

After T11 everything is unit/integration tested against mocks. Real-account smoke
test (SMOKE.md) requires credentials from the human and runs last.
