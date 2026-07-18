# Individual item sharing — captured protocol + implementation plan

Status: **implemented** (`vault share`, `vault shares offers`/`accept`/`reject`),
live-validated cross-account on 2026-07-17. This documents the wire protocol
for both **sending** and **accepting**, captured from the LastPass web vault.
Reading *already-accepted* offers works because lpx logs in as `method=web`
(see [configuration.md](configuration.md), `LPX_LOGIN_METHOD`); **pending**
offers arrive in the vault blob under a `PNDG` chunk (below).

## Implementation status

- **Send** (`vault share`): fully working, verified live — a real recipient
  (the web vault) decrypted an item lpx shared, name and body intact.
- **List offers** (`vault shares offers`): fully working — decrypts each
  pending offer (name, group, body, sharer) from the `PNDG` chunk.
- **Reject** (`vault shares reject`): implemented.
- **Accept** (`vault shares accept`): materializes the item into the vault with
  its **name, body, and group** all correct, and clears the offer.

### How accept works — the three-call sequence

Accept is genuinely subtle: **no single legacy endpoint does the whole job on
the current server.** This was established with live `getReceivedShareInfo.php`
probes (which report each offer's authoritative `state`: `0` pending, `1`
accepted) against a real cross-account offer. Two endpoints each do half:

| Call | Item name | Marks offer accepted | Side effect |
|------|-----------|----------------------|-------------|
| `show_website.php` upsert + `sharedfromaid` + `individualshare=1` | ✅ correct, editable item | ❌ offer stays `state=0` | none |
| `showacceptshare.php cmd=acceptshare` (aid + token only) | — | ✅ `state=1`, drops from `PNDG` | creates a **read-only** placeholder item at the offer's aid: empty name, and for a login item a URL encrypted under a key we don't hold (won't decrypt) |

So `AcceptShare` (in `internal/lastpass/sharing.go`) does three POSTs, all
verified live:

1. **`show_website.php` upsert** of a new personal item (`aid=0`) with the
   offer's decrypted fields re-encrypted under the account's own vault key, plus
   `sharedfromaid=<offer aid>` and `individualshare=1`. This reuses the same
   upsert `add`/`edit` use — which already sets the name correctly — via the
   `shareSourceAID` field on `Account`. Produces the real, owner-editable item.
2. **`showacceptshare.php cmd=acceptshare`** (aid + token, no field data) to flip
   the offer to accepted and clear it from the pending list.
3. **`show_website.php` delete** of the read-only placeholder that step 2 leaves
   at the offer's aid (`deleteByID`). Deleting it does **not** revert the
   acceptance (confirmed live: the offer stays gone), so only the good item
   from step 1 remains. Best-effort — a failure here only strands a name-less,
   non-decrypting item, which vault reads now skip gracefully (see the
   `pkcs7Unpad`/`ParseEncryptedAccounts` hardening).

Ruled out along the way: `aid=<offer aid>` on the upsert (server rejects — "can
only be edited by its owner"); `saveall=1` on the upsert (does not clear the
offer); and editing the step-2 placeholder in place (it is read-only).

The modern web vault (extension 4.154+) collapses all of this into one
`lastpass/api.php` call — the ACCT field enum there lists `sharedfromaid`
(index 6) and `individualshare` (index 28) as first-class account fields, and
the save builders emit `encname`/`extra`/`encgroup` plus those pointers. Its
handler both creates the named item and marks the offer accepted. Replicating
that single call would remove step 3, but the exact `api.php` request envelope
could not be reconstructed from the minified source (a bare replay returned an
empty body). The three-call sequence reaches the same end state using only
endpoints lpx already speaks. A reference copy of the decompiled extension
bundles is kept (uncommitted) under `reference/lastpass-extension/` for future
protocol work.

## Key discovery: an accepted item is re-encrypted into your own vault

A pending share is not stored in your vault. Its fields are encrypted with a
per-share AES key that is itself RSA-encrypted with *your* public key.
Accepting **decrypts the item with that sharing key, re-encrypts every field
with your own vault key, and uploads it as an ordinary personal item** (via the
`show_website.php` upsert, step 1 of the three-call sequence above). Only then
does it appear in `getaccts.php` as a normal `ACCT`. This is why:

- a `method=web` session still cannot see a *pending* offer (verified live) —
  it is not yet in the blob; and
- the accept produced no request visible to page/iframe `fetch`/XHR hooks — the
  webclient routes it through a worker realm. The endpoint name was recovered
  by grepping `background.bundle.js` instead.

## How it was captured

The web vault performs all data operations inside a same-origin
`background-spa.html` iframe (frame name `webclient`), not the top page — which
is why top-level network inspection shows nothing. A `fetch`/XHR hook injected
into that iframe recorded request URLs and parameter **names**, with values
captured only for structural fields and reduced to type+length summaries for
anything ciphertext-shaped. No plaintext secrets or key material were recorded.

## The flow — endpoint `showshare.php`

Sharing item `aid` with recipient `email` is two POSTs to
`/showshare.php` (form-encoded; `method=spa`, `token=<session token>`,
`lpversion` on every call). A `getSentShareInfo.php` POST (`aid`, `token`)
precedes it to render the current share list — not needed to *create* a share.

### Step 1 — fetch the recipient's public key: `cmd=getclientdata`

```
cmd=getclientdata
shareeusername=<recipient email>
numaids=1
aid0=<account id being shared>
lpversion, method=spa, token
```

Response (not captured — request hook only) carries the recipient's RSA
**public key** and account status. lastpass-cli's `endpoints-share.c`
(`lastpass_get_pubkey`) parses the equivalent; verify the exact response field
names against it. If the recipient has no sharing key yet, this is where you
detect it.

### Step 2 — create the share: `cmd=share`

30 parameters. Grouped:

**Envelope**
```
cmd=share
sharemessage=<optional text, was empty>
giveshare=<0|1>          # grant admin/re-share rights
numemails=1
numaids=1
fromrole=<0|1>
sharesyncpush=<0|1>
shareautopull=<0|1>
lpversion, method=spa, token
```

**Per recipient (index 0 = `email0`)**
```
email0=<recipient email>
sharekeyenchex0=<HEX, 512 chars>      # the 32-byte AES sharing key,
                                      # RSA-encrypted with the recipient's
                                      # public key, hex-encoded (512 hex =
                                      # 256 bytes = RSA-2048 block)
sharekeyenchexsig0=<empty in capture> # signature slot; empty here
```

**Per (recipient, item) — index `email0aid0`**, every field re-encrypted with
the **new sharing key** (AES-256-CBC, the `!base64(iv)|base64(ct)` form
`encryptAESCBC` already produces), not the user's vault key:
```
email0aid0=<account id>
email0aid0name        = ENC-cbc   # item name
email0aid0username    = ENC-cbc   # empty for a Secure Note
email0aid0password    = ENC-cbc   # empty for a Secure Note
email0aid0extra       = ENC-cbc   # note body / typed-note extra
email0aid0grouping    = ENC-cbc
email0aid0url         = ENC-cbc   # (note: sharing re-encrypts url too)
email0aid0totp        = ENC-cbc
email0aid0attachkey   = ENC-cbc
email0aid0template
email0aid0simpleNote  = <flag, len 4>
email0aid0numafid=0
email0aid0numotherafid=0
email0aid0numaccts_notes=…
email0aid0numaccts_usernames=…
email0aid0numaccts_passwords=…
```
(The `num*` counts cover attachments/history and are 0 for a plain note.)

## Where pending offers live — the `PNDG` blob chunk

A pending offer's encrypted content is **not** in `getReceivedShareInfo.php`
(that returns metadata only: `{aid: {email, state, sharedate, date}}`, `state`
0=pending/1=accepted) and **not** in the default cli `getaccts` fetch. It rides
`getaccts.php` **only when the web include params are sent** (lpx uses a
dedicated fetch: `includependingsharedfolders=1`, `includelinkedsharedfolders=1`,
`shap=1`, `requestsrc=newvault`, …), under a `PNDG` chunk. Each record is a
flat list of length-prefixed items (indices confirmed live, no-attachment case
= 20 items): `0` aid, `2` hex(sharer email), `5` the sharing key
RSA-OAEP-SHA1-encrypted with your public key (512 hex = raw 32 bytes, **not**
hex-encoded first), `7` name, `8` grouping, `9` username, `10` password, `11`
extra, `19` url (plaintext `http://sn` for the note sentinel). lpx RSA-unwraps
the key with `OptPrivateKey` and AES-decrypts the fields — the whole read path
is unit-tested (`TestParsePNDGRoundTrip`) and verified live.

## Accepting a share offer

**Current path (implemented):** an ordinary account upsert to `show_website.php`
with `sharedfromaid`=offer-aid and `individualshare=1` — see "How accept works"
above. What follows documents the **legacy** `showacceptshare.php` protocol for
history; lpx no longer uses it because the current server drops the name there.

### Legacy endpoint `showacceptshare.php` (superseded)

Recovered from `background.bundle.js` (the accept runs in a worker, so it is not
capturable via page hooks). `cmd=acceptshare`; the item fields are
**re-encrypted with the recipient's own vault key** (AES-256-CBC, `encryptAESCBC`):

```
cmd=acceptshare
aid=<shared item account id>
newgroup=<target folder, e.g. the "(Accepted Share Offers)" group or empty>
msgtosharer=<optional>
name        = ENC-cbc(own key)
grouping    = ENC-cbc(own key)
username    = ENC-cbc(own key)
password    = ENC-cbc(own key)
extra       = ENC-cbc(own key)
url         = ENC-cbc(own key)   # or plaintext-hex for the note sentinel
totp        = ENC-cbc(own key)
attachkey   = ENC-cbc(own key)
integrity_fingerprint, data      # misc
lpversion, method, token
```

Related read endpoints: `getReceivedShareInfo.php` (pending incoming offers —
carries each offer's `aid`, the sharing key RSA-encrypted with your public key,
and the fields encrypted with that sharing key), `getSentShareInfo.php`,
`getSharedFolderInfo.php`. `showacceptshare.php` also handles reject
(`rejectshare=1`) and auto-accept settings (`autoacceptshares`).

To accept, lpx must: (1) `getReceivedShareInfo.php` to list pending offers;
(2) RSA-OAEP-**decrypt** the offer's sharing key with the account private key
(`session.OptPrivateKey`, which lpx already recovers — including the v2 format);
(3) AES-decrypt each field with that sharing key; (4) AES-**re-encrypt** each
field with the session's own `EncryptionKey`; (5) POST `cmd=acceptshare`.

## What lpx already has vs. needs

Already present in `internal/lastpass`:
- AES-256-CBC field encryption (`encryptAESCBC`) — reuse verbatim for the
  `email0aid0*` fields, keyed by the fresh sharing key.
- The session token, `method`, and form-POST plumbing (`postForm`).
- Item lookup by path/id (to resolve `aid` and read the plaintext fields to
  re-encrypt).

Already reusable for **accepting**: `session.OptPrivateKey` (RSA private key,
v2 format included) and `decryptItem` — lpx can unwrap the sharing key and read
the offer entirely on its own.

Needs to be added (RSA is the only new primitive — both directions):
1. **RSA-OAEP-SHA-1** encrypt (send: `rsa.EncryptOAEP(sha1.New(), …)` over the
   hex-encoded sharing key) and decrypt (accept: `rsa.DecryptOAEP`). Confirmed
   against lastpass-cli `cipher.c` (`RSA_PKCS1_OAEP_PADDING`, OpenSSL default
   SHA-1).
2. **Fresh 32-byte sharing-key generation** (`crypto/rand`) — send only.
3. **`showshare.php` client** — `cmd=getclientdata` (recipient pubkey) then
   `cmd=share` (the 30 params above).
4. **`getReceivedShareInfo.php` + `showacceptshare.php` client** — list pending
   offers, then `cmd=acceptshare` with fields re-encrypted under the own key.

Still to capture before coding (both are server *responses*, which route
through the webclient worker and so were not in the request hooks):
- **`getclientdata` response** — the recipient RSA public-key encoding.
- **`getReceivedShareInfo.php` response** — the pending-offer record layout
  (aid, RSA-wrapped sharing key, encrypted fields).
Cleanest way to get both: a temporary lpx probe that calls the endpoints with
the live session and dumps the (still-encrypted) structure — lpx already holds
the session token and cookies, so no browser worker-hooking needed. Requires a
live pending offer present for the getReceivedShareInfo shape.

## Proposed CLI surface

```
lpx vault share  <path-or-id> --with <email> [--read-only] [--can-reshare] [--message TEXT]
lpx vault shares offers                       # list pending incoming share offers
lpx vault shares accept <offer>  [--into GROUP]
lpx vault shares reject <offer>
```
- `share --read-only` → `giveshare=0` / read-only role; default read-write.
- Both mutations honor `--dry-run` and the confirm prompt, like the others.
- Multi-recipient / multi-item (`numemails>1`, `numaids>1`) is a later
  extension; v1 does one item ↔ one recipient.

## Scope note

This is a **new feature beyond the original v1 plan** (plan §12 listed sharing
as out of scope), and it is a real chunk of work: two directions, RSA-OAEP both
ways, four endpoints with request **and** response parsing, and cross-account
live testing (a second account to verify a real recipient can decrypt what lpx
sends, and that lpx can accept what another client shares). The individual
primitives are understood and low-risk; the cost is breadth + live verification,
not any single hard unknown. Reasonable to land as a fast-follow after the v1
release rather than blocking it.
