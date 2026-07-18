# reference/

Local-only research material used to reverse-engineer LastPass wire protocols
that the (undocumented) API does not describe. **Nothing under
`lastpass-extension/` is committed** — it is gitignored (see `.gitignore`), and
must stay that way.

## Why the bundles are not committed

`lastpass-extension/` holds decompiled JavaScript from the official LastPass
Chrome extension ("LastPass: Free Password Manager", author LastPass/GoTo). That
code is **proprietary and all-rights-reserved**. The `*.LICENSE.txt` files that
ship inside the extension only cover the third-party OSS libraries webpacked into
it — not LastPass's own source. Committing verbatim copies to a Git repo would be
redistribution of proprietary code without a license.

What we *do* keep and share is the **protocol knowledge** — endpoint names, field
names, request/response shapes, observed server behavior — described
independently in our own words. That lives in
[`docs/individual-sharing.md`](../docs/individual-sharing.md) and is the same
interoperability basis the original `lastpass-cli` was built on. (Note LastPass's
Terms of Service separately restrict reverse-engineering as a *contract* matter,
distinct from copyright — a reason to keep this analysis internal and low-key.)

## What was examined

Extension **v4.154.2** (Chrome id `hdokiejnpimakedhajhdlcegeplioahd`), bundles:

| File | Role in the analysis |
|------|----------------------|
| `background-redux-new.js` | service-worker core: vault blob parsing (`PNDG`), the `lastpass/api.php` save path (`bN`/`uA`/`legacy`), the account/PNDG field enums |
| `227.core-frontend.js` | vault UI reducers/actions, share-record shapes, `sharedfromaid` save builders |
| `739.edit.js` | edit/save dialog — duplicate save-payload builder |
| `610.610.chunk.js` | UI action constants (`ACTION_ACCEPT: "acceptShare"`, event enums) |
| `manifest.json` | version/author metadata |

Findings from these are written up in `docs/individual-sharing.md` — especially
§7 (the single-call `lastpass/api.php` accept, a potential future
simplification).

## How to regenerate locally

The bundles come straight from an installed LastPass extension. On macOS:

```sh
LP=~/"Library/Application Support/Google/Chrome/Default/Extensions/hdokiejnpimakedhajhdlcegeplioahd"
VER=$(ls "$LP")   # e.g. 4.154.2_0
mkdir -p reference/lastpass-extension
cp "$LP/$VER"/background-redux-new.js \
   "$LP/$VER"/static/js/227.core-frontend.js \
   "$LP/$VER"/static/js/610.610.chunk.js \
   "$LP/$VER"/static/js/739.edit.js \
   "$LP/$VER"/manifest.json \
   reference/lastpass-extension/
```

The bundles are minified; grep by symbol/offset (Python one-liners work well for
byte-offset context windows) rather than trying to beautify 9 MB of JS. Search
terms that anchor the sharing code: `sharedfromaid`, `individualshare`,
`pendingReceivedShares`, `PNDG`/`vF`, `showacceptshare`, `lastpass/api.php`,
`legacyXML`, `wxsessid`.
