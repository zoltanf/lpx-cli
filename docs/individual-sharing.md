# Individual item sharing — LastPass protocol reference

Authoritative, live-verified reference for how lpx implements person-to-person
**individual item sharing** (as opposed to shared *folders*): sending an item to
someone, listing/rejecting incoming offers, and accepting an offer. Everything
here was confirmed against the live LastPass servers on a dedicated test account
pair (2026-07-17 and 2026-07-18), and by reading the current LastPass Chrome
extension (v4.154.2) where the wire format was otherwise opaque.

> Provenance note: the decompiled extension bundles used for this reference are
> kept **locally and gitignored** under `reference/lastpass-extension/` (see
> `reference/README.md`). They are LastPass's proprietary code and must never be
> committed. This document records **protocol facts** described independently —
> endpoint names, field names, observed behavior — which is the same
> interoperability basis the original `lastpass-cli` was built on.

Implemented in [`internal/lastpass/sharing.go`](../internal/lastpass/sharing.go);
CLI in [`cli/vault_share.go`](../cli/vault_share.go) and
[`cli/vault_shares.go`](../cli/vault_shares.go).

---

## 1. Status at a glance

| Operation | CLI | Status | Notes |
|-----------|-----|--------|-------|
| Send | `vault share <item> --with <email>` | ✅ working, live cross-account | recipient's web vault decrypted it, name+body intact |
| List offers | `vault shares offers` | ✅ working | decrypts each pending offer from the `PNDG` blob chunk |
| Accept | `vault shares accept <offer>` | ✅ working, live cross-account | three-call sequence — §5; name/body/group/username all correct, offer cleared |
| Reject | `vault shares reject <offer>` | ✅ implemented | `showacceptshare.php rejectshare=1` |

lpx logs in as `method=web` (overridable via `LPX_LOGIN_METHOD`, see
[configuration.md](configuration.md)) so `getaccts.php` includes individually
shared items and pending offers — a `method=cli` session omits them, same as the
old `lpass`.

---

## 2. Session, keys, and field encryption

Two symmetric contexts and one asymmetric one are in play:

- **Vault key** (`session.EncryptionKey`) — PBKDF2 from the master password.
  Encrypts your own items. AES-256-CBC in the `!base64(iv)|base64(ct)` form that
  `encryptAESCBC`/`decryptItem` produce.
- **Per-share sharing key** — a fresh random 32 bytes generated per share.
  Encrypts the shared item's fields in transit. It is itself **RSA-OAEP-SHA1**
  wrapped with the recipient's public key.
- **Account RSA keypair** (`session.OptPrivateKey`) — every account has one; the
  public half is uploaded so others can wrap sharing keys for you. lpx recovers
  the private key including the v2 `!`-prefixed format (see `decryptPrivateKey`
  in `encoding.go`).

RSA-OAEP-SHA1 is the only sharing-specific crypto primitive
(`crypto/sha1`, mandated for interop — matches `lastpass-cli cipher.c`
`RSA_PKCS1_OAEP_PADDING`). Unit-tested in `TestSharingKeyRSARoundTrip`.

**Sentinel URLs.** LastPass classifies an item as a Secure Note by its stored
`url` being exactly `http://sn` (and a folder placeholder by `http://group`).
These sentinels are stored **plaintext-hex**, never encrypted; every real URL is
AES-encrypted like any other field. This rule holds on upsert, in the `PNDG`
chunk, and in shares.

---

## 3. Endpoint reference

Every sharing-related endpoint touched, with observed request/response shape.
All are form-encoded POSTs (unless noted) carrying `token=<session token>`,
`method`, `lpversion` on top of the fields listed.

### `showshare.php` — send a share
Two commands, both used by `ShareItem`. Detailed in §4.
- `cmd=getclientdata` → recipient's RSA public key + account status.
- `cmd=share` → creates the share (30 params).

### `getaccts.php` — vault blob (incl. pending offers)
GET. With the web include params (`shap=1`,
`includependingsharedfolders=1`, `includelinkedsharedfolders=1`,
`requestsrc=newvault`, `mobile=1`, `b64=1`, …) the blob gains a **`PNDG`**
chunk carrying pending incoming offers (§6). **Rate-limited**: a rapid burst of
commands returns HTTP 429; clears in ~1–2 min.

### `getReceivedShareInfo.php` — incoming offer state (authoritative)
POST `token`, `method`. Returns **JSON**, one entry per incoming share:
```json
{
  "<aid>": {
    "email": "<sharer>",
    "state": "0",                       // "0" pending, "1" accepted
    "sharedate": "2026-07-18 14:55:55",
    "date": "0000-00-00 00:00:00"       // accept time; zero until accepted
  }
}
```
This is the **source of truth for whether an offer is accepted** — the accept
investigation (§5) leaned on it entirely. Note it is *metadata only*; the
encrypted fields ride the `PNDG` chunk (§6), not here.

### `getSentShareInfo.php` — outgoing share state
POST `token`, `method`. Returns **JSON**, one array per shared-out item:
```json
{
  "<aid>": [
    {
      "uid": "<recipient user id>", "give": "0",
      "email": "<recipient>", "state": "0",
      "sharedate": "...", "date": "0000-00-00 00:00:00",
      "companyUserName": "<display name>"
    }
  ]
}
```

### `show_website.php` — the account upsert / delete
The ordinary add/edit/delete endpoint (`EndpointShowWebsite`). Used by lpx for
`add`, `edit`, `rm`, **and** steps 1+3 of accept. Key facts:
- Upsert with `aid=0` creates a new personal item; the server mints and returns
  its aid: `<xmlresponse><result aid="..." msg="accountadded"/></xmlresponse>`.
- Field names are the **plain** names: `name`, `grouping`, `username`,
  `password`, `extra`, `url` (all own-key AES; sentinel URL plaintext-hex).
- Passing `sharedfromaid=<offer aid>` + `individualshare=1` marks the created
  item as originating from an accepted individual share. It creates a proper,
  **owner-editable** item — but does **not** flip the offer's `state` to
  accepted (verified via `getReceivedShareInfo.php`).
- Delete: `extjs=1&delete=1&aid=<id>` →
  `<result action="delete" ... msg="accountdeleted"/>`.
- Upsert with `aid=<offer aid>` (trying to adopt the shared item in place) is
  **rejected**: `<error response="This shared item can only be edited by its
  owner. To change it, recreate it in your own vault."/>`.

### `showacceptshare.php` — legacy accept / reject
- `cmd=acceptshare&aid=<offer aid>` (token only, **no field data**) → flips the
  offer to `state=1` and drops it from `PNDG`. Response:
  `<xmlresponse><result rc="acceptshareok" aid="<offer aid>" url="<hex>"
  group="" ... count="0"/></xmlresponse>`.
  **Side effect:** it materializes a **read-only** placeholder item at the
  offer's aid — empty name, and for a login item the URL is left encrypted under
  the *sharing* key (which you no longer hold once accepted), so it will not
  decrypt. This placeholder is what step 3 of accept deletes.
- `rejectshare=1&aid=<offer aid>` → declines the offer (`RejectShare`).
- Also handles `autoacceptshares` settings (not used by lpx).
- Historically the accept path also accepted full `name`/`grouping`/`extra`/…
  field data, but on the current server it **stores the name empty** — the
  original reason lpx's first accept implementation dropped the name.

### `lastpass/api.php` — the modern single-call save (web vault only)
The current web extension does all account saves — including accept — here, in
JSON-envelope form. lpx does **not** use it yet; see §7 for the full spec and
why replicating it is deferred.

---

## 4. Sending a share (`ShareItem`)

Two POSTs to `showshare.php`. (A `getSentShareInfo.php` call precedes them in the
web UI just to render the current share list — not needed to create a share.)

### 4.1 `cmd=getclientdata` — recipient public key
```
cmd=getclientdata
shareeusername=<recipient email>
numaids=1
aid0=<account id being shared>
```
Response `<result rc numsharesok numsharesdne emailok0 emailokpubkeyhex0/>`:
`emailokpubkeyhex0` is the recipient's RSA public key, hex-encoded PKIX/DER
(parsed by `parsePubKeyHex`). An empty pubkey ⇒ the recipient has no LastPass
sharing key (no account, or never signed in) — surfaced as a clear error.

### 4.2 `cmd=share` — create the share (30 params)
**Envelope:** `cmd=share`, `sharemessage`, `giveshare=<0|1>` (grant re-share /
admin), `numemails=1`, `numaids=1`, `fromrole=0`, `sharesyncpush=1`,
`shareautopull=1`.

**Per recipient (index 0):** `email0`, `sharekeyenchex0` (the 32-byte sharing
key RSA-OAEP-SHA1-wrapped with the recipient's pubkey, hex — 512 hex chars =
256-byte RSA-2048 block), `sharekeyenchexsig0` (empty).

**Per (recipient, item)** under prefix `email0aid0`, each field AES-encrypted
with the **new sharing key** (not the vault key):
```
email0aid0            = <account id>
email0aid0name        = ENC   email0aid0username = ENC   email0aid0password = ENC
email0aid0extra       = ENC   email0aid0grouping = ENC   email0aid0url      = ENC
email0aid0totp        = ENC   email0aid0attachkey = ENC
email0aid0template            email0aid0simpleNote = <flag>
email0aid0numafid=0  email0aid0numotherafid=0
email0aid0numaccts_notes=0  email0aid0numaccts_usernames=0  email0aid0numaccts_passwords=0
```
(Individual shares wrap the **raw** 32-byte key — verified by unwrapping a
web-created `PNDG` record — unlike `lastpass-cli`'s folder path, which
hex-encodes the key first.)

Multi-recipient / multi-item (`numemails>1`, `numaids>1`) is a possible later
extension; lpx does one item ↔ one recipient.

---

## 5. Accepting a share — the three-call sequence

**This is the subtle part.** No single legacy endpoint both sets the item name
*and* clears the offer on the current server. Established with live
`getReceivedShareInfo.php` state probes:

| Call | Item name | Marks offer accepted | Side effect |
|------|-----------|----------------------|-------------|
| `show_website.php` upsert + `sharedfromaid` + `individualshare=1` | ✅ correct, editable item | ❌ offer stays `state=0` | none |
| `showacceptshare.php cmd=acceptshare` (aid + token) | — (blank) | ✅ `state=1`, drops from `PNDG` | creates a **read-only** placeholder item at the offer aid (blank name; login URL non-decrypting) |

So `AcceptShare` does three POSTs, all verified live:

1. **`show_website.php` upsert** of a new personal item (`aid=0`) with the
   offer's decrypted fields re-encrypted under the **own vault key**, plus
   `sharedfromaid=<offer aid>` and `individualshare=1`. Reuses the same `upsert`
   `add`/`edit` use (via the unexported `Account.shareSourceAID` field) — which
   already sets the name correctly. → the real, owner-editable item.
2. **`showacceptshare.php cmd=acceptshare`** (aid + token, no field data) → flips
   the offer to accepted and clears it from the pending list.
3. **`show_website.php` delete** (`deleteByID`) of the read-only placeholder step
   2 leaves at the offer aid. Deleting it does **not** revert the acceptance
   (confirmed live — the offer stays gone). Best-effort: a failure here only
   strands a name-less, non-decrypting item, which vault reads now skip
   gracefully (§8).

Reading the offer first: `ListPendingShares` pulls the `PNDG` chunk (§6),
RSA-unwraps each offer's sharing key with `OptPrivateKey`, and AES-decrypts the
fields — so lpx has the plaintext name/body/group/username/password/url to
re-encrypt under its own key in step 1.

### 5.1 Approaches ruled out (with evidence)
- **`aid=<offer aid>` on the upsert** (adopt in place): server rejects — "This
  shared item can only be edited by its owner."
- **`saveall=1` on the upsert**: does *not* clear the offer (state stayed `0`).
- **Editing the step-2 placeholder in place** to fix its name: rejected — the
  placeholder is read-only ("edited by its owner").
- **Re-checking the offer after the upsert (eventual consistency)**: no — the
  offer stayed `state=0` with a zero accept date; it was never marked.

### 5.2 Why not just one call?
The web vault *does* do it in one call — to `lastpass/api.php` (§7). We kept the
three-call sequence because it uses only endpoints lpx already speaks, and the
`api.php` envelope could not be reconstructed well enough to work (a bare replay
returned an empty body). §7 records what we know for a future single-call.

---

## 6. Pending offers — the `PNDG` blob chunk

A pending offer's encrypted content is **not** in `getReceivedShareInfo.php`
(metadata only) and **not** in a default `getaccts` fetch. It rides `getaccts.php`
only with the web include params, under a `PNDG` chunk. Each record is a flat
list of length-prefixed items (no-attachment case = **20** items). Confirmed
indices (`parsePNDG`, also cross-checked against the extension's `vF` field enum
which names every slot):

| idx | field | idx | field |
|----:|-------|----:|-------|
| 0 | aid | 8 | grouping |
| 1 | fiid | 9 | username |
| 2 | hex(sharer email) | 10 | password |
| 3 | sharedfromaid | 11 | extra (body) |
| 4 | sharemessage | 12 | shareautoaccept |
| 5 | sharing key (RSA-OAEP-SHA1, **raw** 32 bytes, 512 hex) | 13 | numafids |
| 6 | sharekeyenchexsig | 15 | save_all |
| 7 | name | 19 | url (`http://sn` plaintext for a note) |

lpx RSA-unwraps slot 5 with `OptPrivateKey`, then AES-decrypts the fields with
that sharing key. Round-trip unit-tested (`TestParsePNDGRoundTrip`) and verified
live.

---

## 7. Future simplification — the single-call `lastpass/api.php` accept

The modern web extension (v4.154.2) never calls `showacceptshare.php` at all
(the string appears nowhere in its bundles). It accepts by saving the item as an
ordinary personal record through **one** `lastpass/api.php` POST whose handler
*both* creates the named item *and* marks the offer accepted. If lpx could
replicate it, **step 3 (and arguably step 2) of §5 would disappear.**

What we recovered from the extension source (`background-redux-new.js`,
`227.core-frontend.js`, `739.edit.js`):

- **Request assembly:** `bN(record)` → `uA("lastpass/api.php", authState,
  record)` → the `legacy` closure from `Sw(...)`. The body is
  `formEncode({...record, token, wxsessid, method})`, `Content-Type:
  application/x-www-form-urlencoded`. Response is XML parsed to JS; success is
  `lastpass.result._aid` / `_accts_version`, errors surface under
  `xmlresponse.error._response` or `lastpass._rc != "OK"`.
- **Field names differ from `show_website.php`** — they are the `enc*` set from
  the `lN` (password) / note record builders:
  ```
  aid, encname, encgroup, extra, url, sn (true for notes),
  username, password, fav, pwprotect, template, attachkey,
  sharedfromaid, individualshare (boolean "true"), realm_data,
  save_all, hasbeenshared, timestamps…
  ```
  (`encname`/`encgroup`, **not** `name`/`grouping`; `sn=true` + literal
  `url=http://sn` for notes, **not** hex.)
- **The account field enum** (`GR`) lists `sharedfromaid` at index 6 and
  `individualshare` at index 28 as first-class ACCT fields — i.e. an accepted
  share is just a normal account that remembers where it came from.
- **Auth params** (the piece our replay missed): `token` is the **CSRF** token
  (`user.csrf`) and **`wxsessid`** is the web session id (`user.session`) —
  `f=Sw(p,h,…,g)` with `p=()=>…user.csrf`, `g=()=>…user.session`. lpx's replay
  sent `method=cli` and **no `wxsessid`**, which is the likely reason
  `api.php` returned an empty body.

**Open question for a future attempt:** does an lpx `method=web` login obtain a
`wxsessid`-equivalent (and is `token` here the same session token lpx already
holds, or a distinct CSRF value)? If yes, a single `api.php` POST replaces the
three-call sequence. This needs a live capture of a real web-vault accept
request body — which lives in the extension's service-worker realm and was not
reachable from page-level `fetch`/XHR hooks; the values above were read from
static source, not a live request.

---

## 8. Robustness lessons (surfaced live during accept testing)

Two crashes the accept investigation exposed, both fixed:

- **`pkcs7Unpad` panicked** on a field that decrypts under the wrong key or is
  corrupt (the last byte implied padding larger than the block → negative slice
  bound). It now validates the padding length and returns an error. Regression
  test `TestPKCS7UnpadInvalid`. This is exactly what a half-materialized share
  placeholder (§5, login case) produces.
- **One undecryptable item aborted the entire `vault ls`.**
  `ParseEncryptedAccounts` now **skips it with a warning and continues**, so a
  single bad shared/legacy item can't blind the whole vault — important for
  admins.

General rule this reinforced: decryption of any single field is untrusted input;
never index on decrypted bytes without bounds-checking, and never let one bad
item fail a whole-vault read.

---

## 9. CLI surface

```
lpx vault share  <path-or-id> --with <email> [--read-only] [--can-reshare] [--message TEXT]
lpx vault shares offers                       # list pending incoming share offers
lpx vault shares accept <offer>  [--into GROUP]
lpx vault shares reject <offer>
```
- `share --read-only` → `giveshare=0`; default read-write.
- All mutations honor `--dry-run` and the confirm prompt (`-y` to skip).

---

## 10. Test coverage

- `TestParsePNDGRoundTrip`, `TestParsePNDGWrongKey` — the `PNDG` read path.
- `TestSharingKeyRSARoundTrip`, `TestParsePubKeyHexRoundTrip` — RSA wrap/unwrap.
- `TestAcceptShareUpsertContract` — step 1's wire contract: posts to
  `show_website.php` (never the legacy `showacceptshare.php` for the *item*),
  transmits an AES-encrypted name that round-trips, plus
  `sharedfromaid`/`individualshare` and the hex sentinel URL.
- `TestPKCS7UnpadInvalid` — §8 padding hardening.

Live end-to-end validation (2026-07-18) accepted a note (`Test 180726`) and two
password items (`goodbudget.com`, `... - Copy 2`) cross-account: each landed with
name/body/group/username correct and the offer cleared, no stray items.
