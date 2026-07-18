# lpx manual smoke test

Run this checklist by hand against a **real LastPass account** before tagging a
release. It exercises every command path that unit/integration tests cover only
against mocks. Pure-logic behaviour (note serialization, output formatting) is
already covered by `go test ./...`; this list is about the live wire protocol.

> [!WARNING]
> **Use a DEDICATED TEST ACCOUNT for the enterprise steps — never a real admin
> account.** `users delete`, `users disable`, and group changes hit the live
> org. For the vault steps, write only into a disposable test folder such as
> `Shared-LPX-CI/` so a mistake never touches production secrets.

Conventions below:

- `$LPX` is the binary under test (`./lpx`, `/tmp/lpx`, or an installed `lpx`).
- Replace `Shared-LPX-CI` with your test folder and `test.user@example.com`
  with your enterprise test user.
- "web vault" means https://lastpass.com/ (or https://lastpass.eu/) opened in a
  browser, logged in as the same account.

---

## A. Build / install

1. **Build the binary and confirm the version string.**
   ```sh
   go build -o ./lpx ./cmd/lpx && ./lpx version
   ```
   Expect: `lpx <version> (<commit>, built <date>, go1.26.x, <os>/<arch>)`. On a
   release build (via the installer) the version/commit/date are real, not
   `0.1.0-dev`/`none`/`unknown`.

## B. Vault session

2. **Log in (interactive password + TOTP).**
   ```sh
   ./lpx vault login test.user@example.com --otp 123456
   ```
   Expect: a password prompt on stderr, then a success line. A
   `session.json` (mode `0600`) appears in the config dir. Omit `--otp` and the
   tool should still complete MFA via the out-of-band/retry path.

3. **Show session status (local only).**
   ```sh
   ./lpx vault status
   ```
   Expect: the username, a recent `created_at`, a small age, and the base URL —
   no network call.

## C. Vault read

4. **List everything.**
   ```sh
   ./lpx vault ls
   ```
   Expect: a table with id, group, name, username, last-modified columns.

5. **List with a glob and pipe to jq (JSON-when-piped + `-o`/`-q`).**
   ```sh
   ./lpx vault ls 'Shared-LPX-CI/*' -o json | jq '.[].name'
   ./lpx vault ls 'Shared-*/**' -q '[].name'
   ```
   Expect: only items under matching paths; `*` does not cross `/`, `**` does.

6. **Show one item.**
   ```sh
   ./lpx vault show 'Shared-LPX-CI/Existing Item'
   ```
   Expect: full detail including the password. Try an ambiguous bare name and
   confirm it lists candidate IDs instead of guessing.

## D. Vault write — the M2 acceptance

7. **Add a typed Server Secure Note, then verify in the web vault.**
   ```sh
   ./lpx vault add --type server \
     --field 'Hostname=host01.example.com' \
     --field 'Username=admin' \
     --field 'Password=s3cret' \
     'Shared-LPX-CI/Smoke/Server Note'
   ```
   Expect: success. **Open the web vault** and confirm it renders as a typed
   *Server* Secure Note with Hostname/Username/Password populated — not a plain
   note. This is the core hypothesis of the whole project.

8. **Add a generic free-text note.**
   ```sh
   ./lpx vault add --type generic --notes 'just some free text' \
     'Shared-LPX-CI/Smoke/Free Note'
   ```
   Expect: success; opens in the web vault as a generic note with that body.

9. **Edit a single field, then verify in the web vault.**
   ```sh
   ./lpx vault edit 'Shared-LPX-CI/Smoke/Server Note' --field 'Hostname=host02.example.com'
   ./lpx vault show 'Shared-LPX-CI/Smoke/Server Note'
   ```
   Expect: only Hostname changed; Username/Password intact. Confirm the new
   Hostname in the web vault too.

10. **Rename / move within the same share.**
    ```sh
    ./lpx vault edit 'Shared-LPX-CI/Smoke/Server Note' --rename 'Shared-LPX-CI/Smoke/Server Note Renamed'
    ```
    Expect: success; `vault ls 'Shared-LPX-CI/**'` shows the new path.

11. **Delete with confirmation (and `--dry-run` first).**
    ```sh
    ./lpx vault rm 'Shared-LPX-CI/Smoke/Free Note' --dry-run
    ./lpx vault rm 'Shared-LPX-CI/Smoke/Free Note'
    ```
    Expect: dry-run previews and writes nothing; the real run prompts on stderr
    and deletes only after `y`. Repeat the create+delete for the Server note to
    leave the folder clean.

## E. Shared folders

12. **List shared folders and inspect members.**
    ```sh
    ./lpx vault shares ls
    ./lpx vault shares members Shared-LPX-CI
    ```
    Expect: `shares ls` lists each folder with id, read-only flag, item count;
    `members` lists users/groups with read-only vs read-write access.

12a. **Individually-shared item (share offer).** Have a second account share a
    single note/site with the test account, and accept it in the test account's
    web vault (Sharing Center → accept). Then:
    ```sh
    ./lpx vault ls '(Accepted Share Offers)/**'
    ./lpx vault show '(Accepted Share Offers)/<name>'
    ```
    Expect: the item lists under the synthetic `(Accepted Share Offers)` group
    and `show` decrypts it. This works only because lpx logs in as
    `method=web`; a `method=cli` session (`LPX_LOGIN_METHOD=cli`) omits these
    items entirely, so a mismatch here points at the login method.

12b. **Individual item sharing (needs a second account).** Send an item and
    accept an incoming offer, verifying cross-account.
    ```sh
    # Send: share an item with a second account, then accept it there and
    # confirm the name + body arrive intact (validates lpx's send crypto).
    ./lpx vault share 'LPX-Smoke/Server Note Renamed' --with second.user@example.com

    # Receive: have the second account share an item back (leave it pending).
    ./lpx vault shares offers                 # lists it with decrypted name/body
    ./lpx vault shares accept <id>            # materializes it (3-call flow)
    ./lpx vault shares offers                 # the accepted offer is now gone
    ./lpx vault ls                            # the item appears, name populated
    ./lpx vault shares reject <id>            # (on a different offer) declines it
    ```
    Expect: the recipient decrypts the sent item; `offers` shows pending offers
    with their real names; `accept` adds the item with its **name, body, group,
    and username all correct** and clears the offer (the second `offers` no
    longer lists it), leaving no stray/blank duplicate in `vault ls`. Accept is a
    three-call sequence — create the named item, mark the offer accepted, delete
    the read-only placeholder the mark step leaves behind — all handled
    internally; see [docs/individual-sharing.md](docs/individual-sharing.md).

## F. Enterprise (DEDICATED TEST ACCOUNT ONLY)

13. **Verify credentials.**
    ```sh
    ./lpx enterprise ping
    ```
    Expect: the count of users in the org. A FAIL here means bad `cid`/`provhash`.

14. **List and show users.**
    ```sh
    ./lpx enterprise users ls --filter '@example.com'
    ./lpx enterprise users show test.user@example.com
    ```
    Expect: filtered user list (client-side substring match) and one user's
    detail.

15. **Disable → enable round-trip.**
    ```sh
    ./lpx enterprise users disable test.user@example.com
    # confirm in the LP admin console within 60s, then:
    ./lpx enterprise users enable test.user@example.com
    ```
    Expect: disable prompts for confirmation (unless `-y`); the admin console
    reflects the change; enable restores it. Leave the user enabled.

16. **Group membership round-trip.**
    ```sh
    ./lpx enterprise groups ls
    ./lpx enterprise groups show 'LPX CI Test Group'
    ./lpx enterprise groups add-user test.user@example.com --to 'LPX CI Test Group'
    ./lpx enterprise groups remove-user test.user@example.com --from 'LPX CI Test Group'
    ```
    Expect: add then remove both succeed; `groups show` reflects the membership
    between the two calls.

## G. Cleanup

17. **Log out.**
    ```sh
    ./lpx vault logout
    ```
    Expect: server-side session invalidated and `session.json` removed. Running
    it again while logged out is not an error.
