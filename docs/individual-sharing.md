# Individual item sharing — captured protocol + implementation plan

Status: **researched, not implemented.** This documents the wire protocol for
sharing a single vault item with an individual person (the "share offer"
flow), captured live from the LastPass web vault (2026-07-17) so `vault share`
can be built without re-deriving it. The *receiving* side already works — lpx
reads accepted share offers once it logs in as `method=web` (see
[configuration.md](configuration.md), `LPX_LOGIN_METHOD`).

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

## What lpx already has vs. needs

Already present in `internal/lastpass`:
- AES-256-CBC field encryption (`encryptAESCBC`) — reuse verbatim for the
  `email0aid0*` fields, keyed by the fresh sharing key.
- The session token, `method`, and form-POST plumbing (`postForm`).
- Item lookup by path/id (to resolve `aid` and read the plaintext fields to
  re-encrypt).

Needs to be added:
1. **`getclientdata` request + response parse** to obtain the recipient's RSA
   public key (and detect "recipient has no key yet").
2. **RSA public-key encryption of the sharing key.** Go's `crypto/rsa` covers
   it; confirm the padding scheme against lastpass-cli `cipher.c`
   (`cipher_rsa_encrypt` — LastPass uses **RSA-OAEP SHA-1**) so `sharekeyenchex`
   matches what the server expects. This is the one primitive not yet in the
   tree.
3. **Fresh 32-byte sharing-key generation** (`crypto/rand`).
4. **`cmd=share` request builder** assembling the 30 params above.

## Proposed CLI surface

```
lpx vault share <path-or-id> --with <email> [--read-only] [--can-reshare] [--message TEXT]
```
- `--read-only` → `giveshare=0` and read-only role; default read-write.
- `--dry-run` prints what would be sent (recipient, permission, field count) —
  consistent with the other mutations.
- Multi-recipient / multi-item (`numemails>1`, `numaids>1`) is a natural later
  extension; v1 can do one item → one recipient.

## Scope note

This is a **new feature beyond the original v1 plan** (plan §12 listed sharing
as out of scope). The receiving side shipped for free via `method=web`; the
sending side is the ~1 primitive + 2 endpoints above. Decide whether it blocks
the first release or lands as a fast-follow. The one real risk is the RSA
padding detail — everything else is confirmed against the live capture.
