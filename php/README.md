# TOKENLOCK for PHP

**Zero-trust access for the token era.** Lock a section of a PHP site behind a Bitcoin wallet sign-in. Your content stays on your server.

Visitors sign a one-time message with TOKENLOCK Authenticator, XCP Wallet, Unisat, Xverse, Leather and Horizon Wallet. Any Bitcoin wallet that signs BIP-322 messages works too. Nothing is paid or sent, and the private key never leaves the wallet or the app. They get a short-lived pass. Your page checks that pass with your secret key before anything is shown. You can revoke a pass, or sign a wallet out everywhere, from the [dashboard](https://tokenlock.ai/dashboard). For a Token only site that needs that revoke to take effect on the very next request, set `'cache' => false`.

You choose the access rule in the [TOKENLOCK dashboard](https://tokenlock.ai/dashboard), not in this code:

- **Approved Wallets** — choose which Bitcoin wallets can sign in. Wallet approval is enough.
- **Approved Wallets + TOKEN** — require an Approved Wallet to also hold a Token you accept for that wallet.
- **Token only** — let anyone whose wallet holds an accepted Token sign in. There's no wallet list to maintain.

## Do your own check

Every access mode can run the sign-in and the Token check on your own server. You pick the balance servers: the TOKENLOCK preset, public servers, or your own node. Passes and failures land in your own sign-in log. The hosted check stays available if you'd rather not run it yourself.

How to turn it on: [Token checks on your own server](../docs/token-check-setup.md) and [the sign-in log setup guide](../docs/signin-log-setup.md).
From 0.6.11 the list of Approved Wallets can live on your server too: [Approved Wallets on your own server](#approved-wallets-on-your-own-server-0611).
From 0.6.12 passes end when the access rules change, and the list can be signed by its owner: [0.6.12](#passes-follow-the-access-rules-owner-signed-lists-0612).
From 0.6.13 the sign-in popup offers TOKENLOCK Authenticator first: [TOKENLOCK Authenticator](#tokenlock-authenticator-in-the-sign-in-popup-0613).

This drop-in works on PHP 7.4 or newer (shared hosting and cPanel are fine). It needs no Composer packages. It uses `curl` when it is available, and falls back to `file_get_contents` if it is not. [Try access demo](https://tokenlock.ai/). Questions: [hello@tokenlock.ai](mailto:hello@tokenlock.ai).

## TOKENLOCK Authenticator in the sign-in popup (0.6.13)

The sign-in popup lists TOKENLOCK Authenticator first, then XCP Wallet, Unisat, Xverse, Leather and Horizon Wallet. On a
computer a click shows a QR code and a match code; the visitor scans it with TOKENLOCK Authenticator and signs with the
app's signing key. On an iPhone the tap opens the app. Your server checks the signature, the Approved Wallets, the
Token balances and its own single-use nonce exactly as for a wallet, then sets the same pass cookie as `verify.php`.
Hosted Token only (no `'self_verify'`) uses TOKENLOCK's own QR sign-in with your `pk_` key.

It is on by default. Settings in `config.php` (see `config.sample.php`):

| Setting | Values | Default |
|---|---|---|
| `'qr_relay'` | `'hosted'`: only the QR hand-off goes through tokenlock.ai; every check stays on your server. `false`: no TOKENLOCK Authenticator button. `'https://relay.example.com'`: your own relay (experimental, below). | `'hosted'` |
| `'qr_store'` | `'file'`, `'sqlite'` (needs `pdo_sqlite`) or `'redis'` (set `'qr_redis'` to a connected phpredis or Predis client) | `'file'` |
| `'qr_dir'` | an absolute folder outside every web root, for the file and sqlite stores | `<tokenlock-data>/qr` |

A wrong value is a configuration error: 500 `bad_config` with the reason in the error log, and no button. It is never
quietly replaced by a default. Hosted Token only uses just `'qr_relay' => false` from these (the values are still
checked).

**What leaves your server.** The QR hand-off sends your site's address, the one-time sign-in message and the visitor's
signature to tokenlock.ai. Nothing else. Set `'qr_relay' => false` to turn the button off.

**Limits.** A sign-in lasts 10 minutes and is used once; tokenlock.ai deletes the hand-off 2 minutes after that (12 minutes at most). The app is iPhone only; elsewhere the popup shows the QR code.
`qr.php` uses `curl` for the relay call.

**Own relay (experimental).** With `'qr_relay' => 'https://your-site.example'` your server answers the app's two routes
itself. Add to the `.htaccess` in your web root (the drop-in in `/tokenlock/`):

```
RewriteEngine On
RewriteRule ^api/v1/gate/qr-session/([A-Za-z0-9_-]{16,64})$ tokenlock/qr.php?op=session&id=$1 [L]
RewriteRule ^api/v1/gate/qr-session/([A-Za-z0-9_-]{16,64})/signin$ tokenlock/qr.php?op=signin&id=$1 [L]
RewriteRule ^q/([A-Za-z0-9_-]{16,64})$ tokenlock/qr.php?op=q&id=$1 [L]
```

Needs a TOKENLOCK Authenticator build that allows your host; today's app only opens tokenlock.ai.

## Passes follow the access rules; owner-signed lists (0.6.12)

**Passes end when the access rules change.** Every pass this server issues (Approved Wallets, Approved Wallets + TOKEN,
and Token only with `'token_check'` source `'self'`, with the list on this server or the signed list from tokenlock.ai)
carries a fingerprint of the rules in force when it was issued: the mode, the required Token(s) and the Approved Wallets
with each one's status. Every protected page works it out again; when it differs, the pass is refused with
`pass_policy_changed` ("This site's access rules changed since you signed in. Sign in again.") and the visitor signs in
again. Changing the Token, adding, removing or revoking an Approved Wallet, or switching the mode signs everyone out
once. The same Token written in another case or order, or the same list in another order, changes nothing. **Passes from
0.6.11 or older carry no fingerprint and are refused once you upload 0.6.12: visitors sign in once more.**

Hosted Token only (no `'token_check'` source `'self'`) is not covered: its passes are issued and checked by
tokenlock.ai, and this server cannot tell when one was issued, or under which Token, without trusting unsigned data.
After changing the Token of a hosted Token only site, revoke its passes on the hosted API (with `'cache' => false` the
very next request sees it; see [Revocation window](#revocation-window)), or wait for them to expire, or check the Token
on this server instead (`'token_check' => array('source' => 'self', ...)`), where the fingerprint applies.

**Owner-signed lists.** With `'require_signed' => true`, the list of Approved Wallets is used only when an owner address
signed it, so someone who can only change the list file cannot add a wallet:

```php
'approved_wallets_local' => array(
    'mode' => 'wallets',
    'require_signed' => true,
    'owner_addresses' => array('bc1q…'),   // 1 to 10 addresses that may sign the list
    // the list file and 'addresses' as before; the signature file, by default:
    // <tokenlock-data>/approved-wallets.<this copy>.sig (else approved-wallets.sig), or 'signature_file' => '/path'
),
```

1. Print the text to sign, on any computer with PHP (offline: no network, no `config.php`, no keys):
   `php php/tools/approved-wallets-text.php --site=https://example.com --mode=wallets --serial=1 --file=approved-wallets.txt`
   (Approved Wallets + TOKEN: `--mode=wallets_token --tokens=TOKENLOCK`). It looks like this:

   ```
   TOKENLOCK approved-wallets v1
   serial: 1
   site: https://example.com
   network: mainnet
   mode: Approved Wallets
   tokens: none
   wallets: 2
   1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2
   bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq
   ```

   The site is your `public_origin`; the Approved Wallets are normalized and sorted; there is no newline after the
   last address (`--out=file` writes the exact bytes). The npm SDK's `approvedWalletsText()` gives the same bytes.
2. Sign that text with an owner address in your wallet ("Sign message"; BIP-322 or legacy signatures both work).
3. Put this in the signature file next to the list (same rules as the list file: outside the web root, not a symlink,
   not writable by group or others):

   ```
   serial: 1
   signature: <the signature your wallet shows>
   ```

- **Serial.** Raise it each time you sign a new list. The highest serial accepted is kept in the private data folder
  (`approved-wallets.<this copy>.serial`) with the SHA-256 of the text signed with it (line 1 the serial, line 2 the
  hash). An older signed list with a lower serial is refused (`approved_wallets_rollback`), so it cannot be put back.
  The same serial is accepted again only with the same list; the same serial with other content is refused too
  (`approved_wallets_rollback`): raise the serial whenever the list changes. The file is replaced in one step (a temp
  file and a rename, under a lock file beside it), so a crash never leaves it half written; an empty or unreadable
  serial file refuses the list (`approved_wallets_invalid`) rather than starting again at 0.
- **Keep the data folder safe.** Rollback protection lives only in that serial file. If the data folder is wiped,
  moved or restored from an older backup, an older signed list would be accepted again. After a restore or a move,
  raise the serial above any you have signed before and sign the list again.
- **Refusals** (sign-in refused, protected pages 503, the code in the server error log and the sign-in log's
  `policy_error` line): no signature file (`approved_wallets_unsigned`); a signature that does not match this list,
  site, mode, Token(s) and serial from an owner address (`approved_wallets_bad_signature`); a lower serial
  (`approved_wallets_rollback`); a missing or bad `'owner_addresses'`, no `public_origin`, or no private data folder to
  keep the serial in (`approved_wallets_invalid`).
- **Without `'require_signed' => true`** the list is a plain list, as in 0.6.11: a signature file is not read, and
  `'owner_addresses'` or `'signature_file'` alone is a settings error (so nobody assumes a signature is checked when it
  is not).
- Each check verifies one wallet signature (a few milliseconds with GMP), on every request, like the list itself.

## Approved Wallets on your own server (0.6.11)

Token only with "Do your own check" was already independent of tokenlock.ai. From 0.6.11, Approved Wallets and
Approved Wallets + TOKEN can be too: the list of Approved Wallets lives in your `config.php` or in a file on your server,
and the sign-in, the pass and every page check run here. Nothing is fetched from tokenlock.ai, and no secret key is
needed. Passes and failures of all three local modes are in your local sign-in log.

```php
'public_origin' => 'https://example.com',
'approved_wallets_local' => array(
    'mode' => 'wallets',            // Approved Wallets ('wallets_token' = Approved Wallets + TOKEN)
    'addresses' => array(
        'bc1q…',                    // one Approved Wallet per entry
        '1…',
    ),
),
```

- **The list.** In `'addresses'`, in a file, or both (read as one list: the same address in both places is an error).
  The file has one Bitcoin address a line; blank lines and lines starting with `#` are ignored, and `bc1q… # Alice`
  works. The copy reads `<tokenlock-data>/approved-wallets.<this copy>.txt` (the same copy name as its token-check
  settings file), else `<tokenlock-data>/approved-wallets.txt`, or the path in `'file' => '/home/you/…'`. The file must be
  outside the web root, not a symlink, not writable by group or others (`chmod 600` or `644`), and at most 256 KiB.
  The list is read again on every request: remove an Approved Wallet and its pass stops working on the next page view.
- **Addresses.** `bc1q…`, `bc1p…` (Taproot), `1…` and `3…`; with `'network' => 'testnet'`, `tb1…`, `bcrt1…`, `m…`,
  `n…` and `2…`. A `bc1…` address may be written all lower or all upper case, never mixed.
- **Approved Wallets + TOKEN.** Set `'mode' => 'wallets_token'` and a `'token_check'` block with `'source' => 'self'`
  that names the Token in `'assets'`: the Token balance comes from the balance servers you choose there. If you pick the
  `'tokenlock'` preset, that balance check is the only request to tokenlock.ai. Without `'token_check'` source `'self'`,
  sign-in is refused (500 `bad_config`). If you also set the block's `'assets'`, it must name the same Tokens as
  `'token_check'` (in any order), else sign-in is refused (500 `bad_config`).
- **Fails closed.** An empty list, a missing file with no `'addresses'`, a line that is not a Bitcoin address of your
  network, a duplicate, an unsafe or unreadable file, or an unknown option refuses every sign-in and answers 503 on
  protected pages. It never lets everyone in. The server error log names the entry or line number to fix (never the
  list). With a `'self_verify'` block as well, sign-in is refused with 500: keep one of the two. A block that is
  present but empty (`'approved_wallets_local' => array()`) is refused with 500 too: it never falls back to the old mode.
  From 0.6.12 so is a list in place of the options (`array('bc1q…')`) or a block with none of the settings below
  (`approved_wallets_bad_shape`). Leave the setting out (or set it to `null`) to keep the old mode.
- **Pages.** Each Approved Wallet in a plain list may open every page this copy protects. For rules per page, keep the
  signed list from the TOKENLOCK dashboard (`'self_verify'`).
- **Pass key.** `'token_check' => 'pass_secret'` (or `'pass_secret_env'`) when set, else the key this server makes for
  itself in the private data folder, as for Token only.
- **Sign-in log.** Every challenge and sign-in, pass or fail, is in the local log (`via` self-verify) with
  `policy_source` `local`; the CSV export has a `policy_source` column at the end.
- **Owner-signed lists** (0.6.12): `'require_signed' => true` with `'owner_addresses'`; see
  [owner-signed lists](#passes-follow-the-access-rules-owner-signed-lists-0612).

## Settings for sign-in on your own server (0.6.10)

These apply when your server runs the sign-in itself: Approved Wallets, Approved Wallets + TOKEN, and Token only with
`'token_check' => array('source' => 'self', ...)`. Hosted Token only sign-in does not need them.

**`public_origin` (required).** Your site's address: scheme and host only, such as `'public_origin' => 'https://example.com'`
(a port is allowed; a path is not). It goes into the message the wallet signs and into every pass, and the browser's
`Origin` is checked against it. Without it, `challenge.php` and `verify.php` answer 500 `bad_config` with "Set
'public_origin' (for example https://example.com) in config.php.", and protected pages answer 500. The drop-in never
takes your site's address from the request's `Host` header. A value with a path is a configuration error in every mode,
hosted included.

**`allowed_hosts` (optional).** For a site that answers on more than one host name (for example with and without `www`):
leave `public_origin` empty and list the exact host names (with `:port` if you use one), such as
`'allowed_hosts' => array('example.com', 'www.example.com')`. A request whose `Host` is not listed is refused with the
same 500 `bad_config`.

**`trusted_proxies` (behind Cloudflare or any other proxy or CDN).** `challenge.php` allows 30 requests per visitor IP
every 10 minutes (429 `rate_limited` after that). If your site sits behind Cloudflare, a load balancer or another proxy,
list the proxy's addresses, or every visitor arrives from the proxy's address and they all share one limit (and one IP in
the sign-in log): `'signin_log' => array('trusted_proxies' => array('173.245.48.0/20', ...))` with your proxy's ranges
(Cloudflare publishes its list at cloudflare.com/ips). `'early' => array('trusted_proxies' => ...)` is used when
`signin_log` has none. `CF-Connecting-IP` and `X-Forwarded-For` are read only from a listed proxy, so nobody else can
pick their own IP.

**`cookie_path` (when protected pages are outside the drop-in's folder).** The pass cookie's default `Path` is the folder
that holds the copy, its sign-in page and its after-sign-in page (`/` for `/tokenlock` with `/holders/`). If you protect
pages elsewhere, for example a copy at `/wallets/tokenlock` locking pages under `/members/`, set
`'cookie_path' => '/'` (or a folder above all of them), or the browser will not send the pass to those pages.

## Upgrading to 0.6.13 (current)

Current release: **0.6.13** (PHP drop-in 0.6.13; npm SDK 0.6.13). Upload the whole `tokenlock/` folder from this release,
keeping your own `config.php`.

- **TOKENLOCK Authenticator** is the first button in the sign-in popup (on by default; `'qr_relay' => false` turns it
  off). See [TOKENLOCK Authenticator in the sign-in popup](#tokenlock-authenticator-in-the-sign-in-popup-0613).
- New files: `qr.php`, `qr-lib.php` (blocked from the web by `.htaccess`) and `qrcode.js`. `signin.js` and
  `signin-ui.php` must come from the same release.
- Files: `qr.php`, `qr-lib.php`, `qrcode.js`, `signin.js`, `signin-ui.php`, `tokenlock.php`, `.htaccess`,
  `config.sample.php`, and the version banners (`signin.js?v=0.6.13`). No change to the message signed, the signature
  checks, the pass or its limits.

## Upgrading to 0.6.12

Release: **0.6.12** (PHP drop-in 0.6.12; npm SDK 0.6.12). Upload the `tokenlock/` files listed below, keeping
your own `config.php`.

- **Everyone signs in once more.** Passes now carry a fingerprint of the access rules and passes from 0.6.11 have none,
  so they are refused (`pass_policy_changed`) after the upload. From then on a pass ends when you change the Token, the
  Approved Wallets or the mode. Hosted Token only is not covered (see
  [Passes follow the access rules](#passes-follow-the-access-rules-owner-signed-lists-0612)).
- **`'approved_wallets_local'` must be an array of options.** A list of addresses in its place, or a block with no
  known setting, now refuses sign-in with 500 `bad_config` (`approved_wallets_bad_shape` in the error log) instead of
  being treated as off. Left out or `null` is still off.
- **Owner-signed lists** (optional): `'require_signed' => true` with `'owner_addresses'`, a signature file and
  `php/tools/approved-wallets-text.php` (keep the tools folder off your web server; it is not part of `tokenlock/`).
- Files: `approved-wallets.php`, `signin-ui.php`, `self-verify.php`, `token-check.php`, `tokenlock.php`, `signin.php`,
  `challenge.php`, `verify.php`, `signin.js`, `config.sample.php`, and the version banners (`signin.js?v=0.6.12`).

## Upgrading to 0.6.11

Release: **0.6.11** (PHP drop-in 0.6.11; npm SDK 0.6.11). Upload the `tokenlock/` files listed below, keeping
your own `config.php`.

- **No behavior change for existing installs.** Without `'approved_wallets_local'`, every mode works exactly as in
  0.6.10: the signed list from tokenlock.ai stays the source for `'self_verify'` sites, and hosted Token only is unchanged.
- **Approved Wallets on your own server** (optional): see
  [Approved Wallets on your own server](#approved-wallets-on-your-own-server-0611). To move a `'self_verify'` site onto
  its own list, write its Approved Wallets into `'approved_wallets_local'` (or the list file), then remove the
  `'self_verify'` block. Visitors signed in before the switch sign in again once. Switching is opt-in because it changes
  which list decides access.
- Files: `approved-wallets.php` (new, blocked by `.htaccess`), `signin-ui.php`, `signin.php`, `tokenlock.php`,
  `signin-log.php`, `.htaccess`, `config.sample.php`, and the version banners (`signin.js?v=0.6.11`).

## Upgrading to 0.6.10

Current release: **0.6.10** (PHP drop-in 0.6.10; npm SDK 0.6.10). Upload the `tokenlock/` files listed below, keeping your own
`config.php`. Without a new `token_check` block nothing changes.

- **Token checks on your own server** (optional): `'token_check' => array('source' => 'self', ...)` lets a Token only
  site run the whole sign-in on its own server (local challenge, local signature check, Token balance read from balance
  servers you choose, local pass). Every pass and every refusal, including "This address does not hold TOKENLOCK.", is
  in your local sign-in log. The same block moves the Token check of Approved Wallets + TOKEN onto your balance servers.
  See [Token checks on your own server](#token-checks-on-your-own-server-069).
- Files: `token-check.php` (new, blocked by `.htaccess`), `tokenlock.php`, `signin-ui.php`, `signin.php`, `signin.js`
  (`?v=0.6.10`), `challenge.php`, `verify.php`, `log-viewer.php`, `signin-log.php`, `.htaccess`.

## Token checks on your own server (0.6.9)

Quickest setup, no `config.php` change: put `{"source":"self","assets":["TOKENLOCK"],"servers":["tokenlock","xcp.io"]}`
in `<parent of the web root>/tokenlock-data/token-check.tokenlock.json` (`chmod 600`; `tokenlock` = the drop-in's folder
under the web root, `/wallets/tokenlock` = `wallets-tokenlock`). The pass key is made on first sign-in. Details:
[docs/token-check-setup.md](../docs/token-check-setup.md).

```php
'token_check' => array(
    'source' => 'self',
    'assets' => array('TOKENLOCK'),
    'pass_secret_env' => 'TOKENLOCK_PASS_SECRET', // or 'pass_secret' => '32+ random characters'
    'servers' => array(                           // default: 'tokenlock'
        array('type' => 'counterparty-v2', 'url' => 'https://node.example.com:4000',
              'auth' => array('header' => 'Authorization', 'env' => 'CP_NODE_AUTH')),
        'xcp.io',
    ),
    // 'strategy' => 'agree', 'agree' => 2,       // N servers must answer and agree
    // 'min' => '1',                              // smallest qualifying amount (default: any amount above 0)
    // 'timeout_ms' => 3000, 'cache_seconds' => 60,
),
```

Presets: `tokenlock` (TOKENLOCK's holdings lookup, the default), `counterparty` (api.counterparty.io), `xcp.io`
(api.xcp.io), `tokenscan`. Server types: `counterparty-v2`, `counterparty-v1` (legacy JSON-RPC, off by default on
Counterparty Core 11.3.0+), `template` (any JSON URL with `{address}`/`{asset}` and `quantity_path`), `tokenlock`,
`tokenscan`. Any timeout, error, redirect or unreadable answer counts as no answer; when not enough servers answer,
sign-in is refused (`balance_unavailable`). Log codes: `no_token`, `not_approved`, `balance_unavailable`. The full guide,
with every option: `docs/token-check-setup.md`.

## Upgrading to 0.6.8

Release: **0.6.8** (PHP drop-in 0.6.8; it ships in 0.6.9 with no further change needed). Upload the whole `tokenlock/` folder, keeping
your own `config.php` (no change to it is needed). The page now loads `signin.js?v=0.6.8`.

- **Local sign-in log** on your server, on by default when a folder above the web root is writable. See
  [Local sign-in log](#local-sign-in-log-068). New files: `signin-log.php`, `log-viewer.php` (both blocked by
  `.htaccess`) and the owner-only viewer `log.php`. `.htaccess` lists the two new library files.
- No access decision changes.

## Local sign-in log (0.6.8)

The drop-in keeps a log of sign-in activity **on your own server**. TOKENLOCK never receives it. It is on by default
and needs no setting when your host has a folder above the web root that PHP can write to. Step-by-step setup for site
owners (PHP and npm): [docs/signin-log-setup.md](../docs/signin-log-setup.md).

**Where it goes.** `<parent of DOCUMENT_ROOT>/tokenlock-data/signin-log/signins-YYYY-MM.jsonl` (for example
`/home/you/tokenlock-data/signin-log/` when the site is `/home/you/public_html`). The folder is created `0700` and the
files `0600`. If the resolved folder is inside the web root (DOCUMENT_ROOT), or is not writable, nothing is logged and one
notice goes to the server error log. Logging never changes a sign-in answer: it is best effort, every failure is caught,
and the gate still fails closed exactly as before.

**Two copies on one site (0.6.10).** Each copy of the drop-in now has its own pass cookie by default:
`tokenlock_pass_<8 hex>` (from the copy's folder), on the folder it protects (the common folder of the copy's parent,
`sign_in_page` and `after_sign_in`; `/` when unknown). So `/a/tokenlock` and `/b/tokenlock` no longer sign each other out.
A visitor's 0.6.9 `tokenlock_pass` cookie keeps working once, but only if it is this copy's pass; it is then re-issued
under the new name. Set `cookie_name` / `cookie_path` to keep fixed values. Protected pages outside those folders
need `cookie_path` set explicitly (see [Settings for sign-in on your own server](#settings-for-sign-in-on-your-own-server-0610)).

**Addon domains and subdomains (0.6.10).** On cPanel-style hosting an addon domain or subdomain is often served from a
folder inside the main site's web root, such as `/home/you/public_html/addon.example`. The folder above it is then the
main site's web root, so a `tokenlock-data` folder there could be downloaded from the main site. The drop-in therefore
does not use the default folder when the folder above your web root is named `public_html`, `www`, `htdocs`, `html` or
`httpdocs`, or holds `index.php`, `index.html` or `.htaccess`. The sign-in log is then off, and Token only sign-in on
your own server is refused until you name a folder outside every web root in `config.php`:
`'data_dir' => '/home/you/tokenlock-data'` (and `'signin_log' => array('dir' => ...)` if the log goes elsewhere).
Every data folder also gets a deny-all `.htaccess` and an empty `index.html`.

**What a line holds (schema 1).** One JSON object a line, UTC times to the second:
`schema`, `t`, `event`, `result` (`pass`/`fail`), `code` (the drop-in's own reason codes, such as `ok`,
`not_registered`, `not_holder`, `bad_signature`, `expired`, `unknown_challenge` for a reused or unknown challenge,
`lookup_failed`), `mode` (Approved Wallets, Approved Wallets + TOKEN, Token only), `via` (`self-verify`, `hosted`,
`local`), `address` (full), `address_type` (`p2wpkh`, `p2tr`, `p2pkh`, `p2sh`), `sig_type` (`bip322`, `legacy`),
`site`, `method`, `path` (no query string), `rid` (request id), `ip` (the client IP), `ip_hash` (16 hex of an
HMAC-SHA256 with a key kept in the log folder, `.ip-key`; it is not the same value as the hosted dashboard's hash),
`ip_source`, `forwarded` (any X-Forwarded-For / CF-Connecting-IP text, kept apart and never trusted unless the request
came from a trusted proxy), `ua` (up to 512 characters), `lang`, `referer`, `policy` (`v`, `seq`, `state_version` of the
signed list that decided), `tokens_required`, `tokens_held`, `holder_check`, `nonce`, `nonce_issued`, `nonce_expires`,
`sign_ms` (time from challenge to signature), `pass_id` (16 hex of the pass's SHA-256, on a pass; never the pass
itself), `pass_expires`, `extra`, and `prev`.

**Events.** `signin` (every verify.php request, and the pass this server receives after a hosted sign-in), `challenge`,
`signout`, `pass_rejected` (a presented pass that was expired, forged, no longer listed or not allowed on that page),
`pass_check` (a pass check that could not run), `policy_error` (the signed list could not be loaded or used),
`bad_origin`, `early_deny` (early.php blocks, such as `deny_ips`), `viewer_open`, `viewer_csv`, `viewer_denied` and
`log_full`. The drop-in has no rate limiter of its own, so there is no lockout event.

**Hosted sign-ins (Token only).** The wallet signs with tokenlock.ai directly, so a failed hosted signature never reaches
your server; those are in the dashboard's attempt log. The pass your server receives afterwards is logged
(`via: hosted`). Turn that off with `'hosted' => false`.

**Tamper evidence.** Each line's `prev` is the SHA-256 of the line before it in the same file (the first line's `prev`
is the SHA-256 of `tokenlock-signin-log:1:<file name>`). An edited or removed line breaks the chain from that point;
lines cut off the end of a file are not detectable from the file alone, so copy the files elsewhere if you need that.

**Retention and size.** Whole monthly files are removed once every day in them is older than `retention_days` (default
90). Each monthly file stops at `max_bytes` (default 20 MiB) with one `log_full` line.

**Viewer.** `tokenlock/log.php` shows the newest entries (up to 500; the CSV has all of them), a pass/fail filter, the
chain status of each file and a CSV download. Wallets and browsers are shortened on the page (the full value is in the
`title` attribute); the CSV still has every field in full. It is closed (503) until at least one admin wallet is set,
either one address a line in `admins.txt` in the log folder, or `'admins'` below. Then it needs this drop-in's own
sign-in, and the signed-in wallet must be on the admin list (403 otherwise). GET only, `no-store`, `noindex`, all output
escaped, and CSV cells that start with `=`, `+`, `-`, `@`, a tab or a carriage return get a leading apostrophe.

**Settings (all optional, in config.php).**

```php
'signin_log' => false,                      // off
'signin_log' => '/home/you/tokenlock-data/signin-log',   // another folder outside the web root
'signin_log' => array(
    'dir' => '/home/you/tokenlock-data/signin-log',
    'ip' => 'hash',              // 'hash' (hash only, default since 0.6.10) or 'raw' (IP + hash, opt in)
    'retention_days' => 90,      // 1-3650
    'max_bytes' => 20971520,     // per monthly file
    'trusted_proxies' => array(),// defaults to early's trusted_proxies
    'hosted' => true,            // log the pass received after a hosted sign-in
    'admins' => array('bc1q…'),  // replaces admins.txt
),
```

Or `TOKENLOCK_SIGNIN_LOG=off` (or a folder path) in the environment. A wrong value turns logging off with a notice in
the error log; it is never a configuration error, so it cannot stop sign-in.

**Privacy.** This log stores wallet addresses, IP addresses, browser strings and the pages people visited, on your
server. You are responsible for it: tell your visitors in your own privacy notice, keep it only as long as you need, and
IP addresses are kept only as a keyed hash unless you set `'ip' => 'raw'` (0.6.10).

## Upgrading to 0.6.7

Release: **0.6.7** (PHP drop-in 0.6.7; npm SDK 0.6.6, unchanged). Upload the whole `tokenlock/` folder, keeping your own `config.php`. The page now loads `signin.js?v=0.6.7`.

- Approved Wallets + TOKEN sign-in card heading: "Approved Wallets + TOKEN" (was "Approved Wallets only").
- Token only footnote: "held a Token on Bitcoin" (was lowercase "token").
- The signed challenge line `Requires: an approved wallet` is unchanged.

## Upgrading to 0.6.6

Current release at 0.6.6: **0.6.6** (PHP drop-in 0.6.6; npm SDK 0.6.6). Upload the whole `tokenlock/` folder, keeping your
`config.php`. No access decision changes.

- **When sign-in cannot start,** the page shows a neutral "Sign-in unavailable" card and names the cause instead of the
  Approved Wallets card and "Try again in a minute": the site's access policy could not be loaded from TOKENLOCK (check
  the site's mode in the dashboard: Approved Wallets, Approved Wallets + TOKEN or Token only), is out of date, could not
  be read, an update was refused, the policy cache folder is not writable, the PHP GMP extension is off, or the settings
  are invalid. `challenge.php` and `verify.php` answer the same text in `error`. Nothing is signed and there is no
  wallet button, as before.
- The page now loads `signin.js?v=0.6.6`.

## Upgrading to 0.6.5

Release: **0.6.5** (PHP drop-in 0.6.5; npm SDK 0.6.5, unchanged). Wording only; upload the whole `tokenlock/`
folder, keeping your `config.php`. No access decision changes.

- **Token only sign-in page:** the lead reads "Sign in with your Token to continue. Nothing is paid or sent."
- **Granted page:** the line under the heading reads "This page is only shown to wallets holding the Token." (Token
  only), "This page is only shown to Approved Wallets." (Approved Wallets) or "This page is only shown to Approved
  Wallets holding the Token." (Approved Wallets + TOKEN).
- The page now loads `signin.js?v=0.6.5`, so browsers and caches fetch the new file.

## Upgrading to 0.6.4

Release: **0.6.4** (PHP drop-in 0.6.4; npm SDK 0.6.5). Wording only; upload the whole `tokenlock/`
folder, keeping your `config.php`.

- **Approved Wallets sign-in message:** a self-verify challenge that asks for no Token (Approved Wallets) now starts with
  `Sign in with your wallet`. Token modes (Token only, Approved Wallets + TOKEN) still start with
  `Sign in with your Token`. The other lines and their order are unchanged. Challenges issued by 0.6.3 and still open
  when you upload (at most their lifetime, 10 minutes by default) fail to verify; the visitor signs in again.
- **Not an Approved Wallet:** the refusal reads "This wallet is not an Approved Wallet for this site."
- **Wallet list:** the first wallet button reads "XCP Wallet" (was "Bitcoin wallet").

## Upgrading to 0.6.3

SDK and PHP drop-in 0.6.3. Upload the whole `tokenlock/` folder, keeping your `config.php`.

- **`'sign_in_page'` must be one literal path**, such as the default `'/tokenlock/signin.php'` or `'/signin'`: no
  wildcards, `:params`, query, fragment, host, percent-escapes or trailing slash (`bad_config` otherwise). The early
  block's built-in exclusion is now the TOKENLOCK folder and that exact page. In 0.6.2 it was the sign-in page's folder,
  so a page at the site root (`'/signin'`) excluded `/*` and the early block let every path through.
- **Token only answers are cached on disk only as long as the API says** (`cache_max_s`, never past the pass expiry,
  never more than 60 s). An answer without a usable `cache_max_s` is not cached; 0.6.2 kept it for 60 s. Approved Wallets
  answers are never cached. For a Token only site that needs a revoked pass to stop working on the very next request,
  set `'cache' => false` in `config.php` from the start.

## Upgrading to 0.6.2

SDK and PHP drop-in 0.6.2. Fixes the 0.6.1 sign-in page: `tokenlock/signin.js` did not parse,
so **Sign in** did nothing. Upload `tokenlock/signin.js`, `tokenlock/signin-ui.php` and `tokenlock/tokenlock.php` (or the
whole `tokenlock/` folder, keeping your `config.php`). The page now loads `signin.js?v=0.6.2`, so browsers and caches fetch
the fixed file. Nothing else changes: same copy, same modes, same checks.

## Upgrading to 0.6.1

0.6.1 (SDK and PHP drop-in 0.6.1): the drop-in has its own sign-in UI for every access mode: the card,
the wallet modal and the granted page, in the same style as before. `signin.php` no longer loads `gate.js` from another
site: the modal is `tokenlock/signin.js`. Token only sites need no change (same `site_key` + `secret_key`, the same hosted
Token check, the same copy). Approved Wallets and Approved Wallets + TOKEN sites can now sign in on their own server: add
a `'self_verify'` block to `config.php`. Upload every file in `tokenlock/` and `holders/index.php` (keep your
`config.php`). See [Sign-in UI for every access mode](#sign-in-ui-for-every-access-mode-061) below.

## Upgrading to 0.6.0

0.6.0 (SDK and PHP drop-in 0.6.0): self-verify works in all three access modes: Token only,
Approved Wallets + TOKEN and Approved Wallets. In Approved Wallets no Token is checked: `tokenlock/self-verify.php` checks
the wallet signature and the signed list of Approved Wallets from the TOKENLOCK API (Enterprise or a pilot), and every
other check still runs. New: `tokenlock_sv_create_challenge(array('approved_wallets' => true, …))`, and `'holdings'` is
optional in `tokenlock_sv_verify_sign_in()` when the signed list is for Approved Wallets. PHP 0.5.5 and earlier (and SDK
0.5.4) refuse that list with `policy_invalid`, so upgrade before you switch a self-verify site to Approved Wallets. The
hosted sign-in (`signin.php`, `tokenlock_require_pass()`) is unchanged. See [Approved Wallets](#approved-wallets-060) below.

## Upgrading to 0.5.5

0.5.5 (TOKENLOCK SDK `@tokenlock/sdk` stayed 0.5.4). `tokenlock_sv_tokenscan_provider()` now reads
balances with the hosted rules: unconfirmed rows are skipped, quantities are read exactly (no rounding), a malformed
quantity, a missing `data` list or an incomplete balance list (more rows promised than read, or more than 2,000 rows) is a
lookup failure instead of "held" or "not held", and several rows of one Token add up. No API change.

## Upgrading to 0.5.4

0.5.4 matched TOKENLOCK SDK `@tokenlock/sdk` 0.5.4. Self-verify accepts the same wallet signatures
as the hosted check: Freewallet's CRLF signatures, BIP-322 "full" signatures, wrapped base64 and hex. BIP-137 headers
outside 27-42, high-S or non-SIGHASH_ALL BIP-322 witnesses, and padded or upper-case addresses are rejected; the sign-in
result then carries `signature_format` and a reason naming the problem (`tokenlock_signature_format_problem()`). Run `php test/wallet-sig-vectors.php` (needs GMP) to check.
No API change.

## Upgrading to 0.5.3

0.5.3 matched TOKENLOCK SDK `@tokenlock/sdk` 0.5.3. Same authorization, path matching and
fail-closed checks as 0.5.1. The default `'api_base'` remains https://tokenlock.ai. Docs: https://tokenlock.ai/developers.
`tokenlock_sv_tokenlock_provider()` is an alias of `tokenlock_sv_proveitonchain_provider()` (the original name still works).
The Node package name in comments is `@tokenlock/sdk`. No other API change.

## Upgrading to 0.5.1 (default api_base is now tokenlock.ai)

The default `'api_base'` is now https://tokenlock.ai, and `signin.php` loads `gate.js` from there. Nothing else changes:
authorization and fail-closed checks are the same as 0.5.0. Set `'api_base'` (or `TOKENLOCK_API`) to keep another
origin. A 0.5.0 drop-in that still uses the previous default origin keeps working: that host serves the same routes.

## Upgrading to 0.5.0 (security release, behavior changes)

0.5.0 was the security release (prepared as 0.4.5, never published as 0.4.5, plus later review fixes).
It denies sign-ins that 0.4.4 accepted: with `any_name`, numeric assets, subassets and a balance of a name the wallet
does not own are refused (`bad_name` / `not_holder`); a `site` option that is not an `http(s)` origin is `bad_site`, a pass
for another site `wrong_site`. See the CHANGELOG in the npm package (`@tokenlock/sdk`) or the [repository](https://github.com/pappyg45/tokenlock). **Upgrade from 0.4.4.** In 0.4.4,
`tokenlock_sv_evaluate()` / `tokenlock_sv_verify_local_pass()` read a registered key with no `permissions`, `null`
permissions, an empty permissions array, or missing / `null` `routes` or `methods` as `array('*')`, so every route and
method was allowed. Now `routes` and `methods` must each be an explicit list of strings, otherwise that key is refused
with `policy_invalid` for any request with a resource. `array()` grants nothing; only an explicit `'*'` is a wildcard.
`environments` is required too (missing or `null` is `policy_invalid`; `array('*')` = any; `array()` = any, deprecated).
A key restricted to environments denies a check that names no environment: set `'environment'` in `config.php` (or
`TOKENLOCK_ENVIRONMENT`). A route with a trailing slash (`'/api/'`) is exact; write `'/api/*'` for a prefix. Identity-only
checks are unchanged. The one rule for every integration: `AUTHORIZATION-CONTRACT.md` in the npm package (`@tokenlock/sdk`) or the [repository](https://github.com/pappyg45/tokenlock).

## Upgrading to 0.4.4 (security correction)

0.4.4 was a security correction with no new features (superseded by 0.5.0). **Upgrade from 0.4.3.** An external review and
a widened audit (every function in the package fuzzed) found validation that only ran on some paths. In self-verify:

- `tokenlock_sv_evaluate()` validates the authorization request before any mode branch: `$resource` is
  `array('path' => …, 'method' => …)` or `array('identity_only' => true)`; `null` or a malformed array is `bad_resource`
  (0.4.3 treated `null` as identity, and a token-mode policy allowed a valid resource). A token-mode policy with a
  resource is `policy_required`. `$held` must be a list of asset names (`bad_input`; `null` no longer skips the
  holdings check).
- **Policy validity window enforced everywhere:** a policy past its `expires_at` is `policy_expired` and one issued more
  than 5 minutes in the future is `policy_invalid`, whether it comes from `tokenlock_sv_local_policy()`, a custom
  callable, a signed bundle or is passed straight to `tokenlock_sv_evaluate()`. 0.4.3 let an explicitly expired local
  policy authorize. A local policy that leaves out `expires_at` does not expire.
- `tokenlock_sv_verify_local_pass()` needs a `pass_secret` of at least 32 characters (`bad_secret`): 0.4.3 used `''`
  when it was missing, which verifies passes anyone can forge. It also never answers `valid => true` before the pass is
  checked (0.4.3 answered `valid => true, code => bad_path` for any token, even garbage, when the path was malformed).

Advisory: https://tokenlock.ai/security/advisories/2026-11-18#correction-044

## Upgrading to 0.4.3 (security correction, breaking: explicit identity_only)

0.4.3 was a security correction with no new features (superseded by 0.4.4). **Upgrade from 0.4.2.** In 0.4.2 a mistyped,
unknown, empty, `null` or non-string resource key (e.g. `array('pth' => '/admin')`, `array('path' => '')`) was dropped
and `tokenlock_verify_pass()` / `tokenlock_sv_verify_local_pass()` did an identity-only check instead. Since 0.4.3:

- One strict schema for `tokenlock_verify_pass()`, `tokenlock_require()` / `tokenlock_protect()` / the early block
  (resource built from the request) and self-verify (`tokenlock_sv_evaluate()`, `tokenlock_sv_verify_local_pass()`).
  Allowed keys: `path`, `method`, `environment`, `identity_only`.
- Unknown keys, a path without a method (or the reverse), non-string, empty, whitespace-only, padded or `null` values,
  a method that is not 1–10 letters, an environment that is not 1–30 of `A-Z a-z 0-9 _ . -`: `TokenlockException`
  `bad_resource` (HTTP 400) from `tokenlock_verify_pass()`; `bad_resource` from self-verify. Never truncated, never
  identity-only. Relative or non-canonical paths answer `bad_path`. Unknown `$opts` keys are `bad_config`.
- **Breaking:** identity-only is explicit: `tokenlock_verify_pass($pass, array('identity_only' => true))`,
  `tokenlock_sv_verify_local_pass($pass, array('pass_secret' => …, 'identity_only' => true))`. A call with no resource
  is `bad_resource`. The hosted API applies the same schema.
- `'environment'` in config must match the same format (`''` = none); invalid is `bad_config`.
- Path patterns in `tokenlock_protect()` and the early block (`protect`, `public`, `exclude_paths`) must start with `/`
  (or be `*`). `'members/*'` matched nothing and silently left pages unprotected; it is now `bad_config` (500 / 503).

Advisory: https://tokenlock.ai/security/advisories/2026-11-18#correction-043

## Upgrading to 0.4.2 (security hardening, breaking: removed options)

0.4.2 was a security-hardening release with no new features (superseded by 0.4.3).

- **Removed:** `'fail_open'` and `'check_resource'` (any value, and `TOKENLOCK_FAIL_OPEN` / `TOKENLOCK_CHECK_RESOURCE`)
  and `'strict' => false` (also `TOKENLOCK_STRICT=0` and `array('strict' => false)` per call). Each is a configuration
  error: locked pages answer **500** (JSON `bad_config` in API mode), the reason goes to the PHP error log, nothing from
  the page is sent. An unreachable API always answers 503.
- **Configuration is validated:** unknown options (typos such as `'tokenonly'`), wrong types (`'token_only' => 'maybe'`,
  `'timeout_seconds' => 'fast'`), a missing or malformed `sk_` secret key, a non-http(s) `api_base`, and an unusable
  `'early'` block (unknown keys such as `'protectt'`, wrong types) are configuration errors instead of being ignored.
  An unusable `'early'` block refuses every path except the TOKENLOCK folder and a valid `exclude_paths` list (it can
  no longer tell what is protected); the kill switch (`tokenlock/early.off` or `TOKENLOCK_EARLY=off`) still works.
- **Answers are checked strictly, identity checks included:** larger than 64 KiB, not a JSON object, wrong types,
  missing fields, a non-ISO `expires_at` (0.4.1 read `'tomorrow'` as a date), or contradictions (`valid => true` with a
  `code`, `error` or `identity_valid => false`; `allowed` disagreeing with `access.allowed`; two echoes naming different
  resources) all deny.
- **Self-verify:** malformed policies are `policy_invalid`; dates must be ISO 8601; holdings answers need a boolean `held`.
- `tokenlock_strict()` now only checks the configuration and returns true. A missing secret key throws `bad_config`
  (0.4.1: `no_secret_key`).

To upgrade: replace the files in `tokenlock/` (keep your `config.php`) and remove `'fail_open'`, `'check_resource'` and
`'strict' => false` from it if present.

## Upgrading to 0.4.0 (breaking: explicit route authorization)

0.4.0 fixes [security advisory 2026-11-18](https://tokenlock.ai/security/advisories/2026-11-18): no page path,
method or environment is authorized unless a policy explicitly permits it. Identity and token checks are unchanged.

- `tokenlock_verify_pass($pass, $resource)` on a **token-only** site (registered keys off) now answers
  `valid => false, allowed => false, code => 'policy_required', identity_valid => true` (0.3.0: `valid => true`,
  nothing checked). Without a resource (identity only) it still answers `valid => true`.
- `tokenlock_require()`, `tokenlock_protect()` and the early block: on a token-only site set `'token_only' => true` in
  `config.php` (or `TOKENLOCK_TOKEN_ONLY=1`). The new `config.sample.php` has it on. Without it, locked pages answer
  **403 policy_required** (written once to the PHP error log). With it, if the site later turns on registered keys,
  pages are still checked against the key's routes.
- Self-verify: `tokenlock_sv_verify_local_pass()` with a resource and no policy, or with a token-mode policy, answers
  `policy_required` (0.3.0: `allowed => true`).
- Sites with registered keys: no change.

To upgrade: replace the files in `tokenlock/` (keep your `config.php`), and add `'token_only' => true,` to your
`config.php` if any holder should open every locked page. Since 18 Nov 2026, 9:03 PM PT the hosted API answers
`policy_required` to PHP 0.2.x/0.3.x too, so a token-only site still on those versions denies locked pages until it upgrades.

### Fail-closed guarantee

No locked page, method or environment is authorized unless a policy explicitly permits it. Since 0.4.2 there is no
setting that turns this off. Each of these denies:

| Situation | Answer |
| --- | --- |
| A page path with no applicable route policy (token-only site, no `'token_only'`) | `403 policy_required` |
| PHP/SDK 0.2.x/0.3.x clients sending a page path to the hosted API on a token-only site | `policy_required` (hosted API, every client version) |
| `'token_only' => true` (or `TOKENLOCK_TOKEN_ONLY=1`) on a site that has registered keys | the page path, method and environment are still checked against the key |
| TOKENLOCK API unreachable, timing out or answering 5xx | `503`, nothing from your page is sent |
| Self-verify: policy can't be loaded, is expired or has a bad signature | `policy_unavailable` / `policy_expired` |
| Self-verify: holdings source fails | `lookup_failed` |
| Self-verify: a page path with no policy, or a token-mode policy | `policy_required` |
| Self-verify: a malformed policy | `policy_invalid` |
| An invalid configuration (removed or unknown options, wrong types, missing or malformed secret key) | `500 bad_config` (logged) |
| A malformed, oversized (> 64 KiB), non-JSON or contradictory API answer | denied (503 for an unreadable answer) |

Remaining limits (not configuration switches): on hosted Approved Wallets sites, a pass younger than
2 × `recheck_holdings_s` keeps working during a holdings-source outage unless `require_fresh_holdings` is on (the route
policy is still enforced). `'early' => array('admin_ips' => …)` is an explicit IP allowlist that skips the pass check.
Identity answers on Token only sites are reused from disk for at most the API's `cache_max_s` (never past the pass
expiry, never more than 60 s); an answer without a usable `cache_max_s` is not cached, and `'cache' => false` asks the
API every time. Copies you installed
earlier keep their old behavior until you replace the files.

## What you upload

Unzip this package and put both folders in your site’s web root (`public_html` on A2 Hosting / cPanel):

```
public_html/
  tokenlock/
    tokenlock.php         (the library)
    config.sample.php     (copy this to config.php)
    config.php            (you create this — not in the zip)
    .htaccess             (blocks web access to keys and the cache)
    signin.php            (sign-in page; the card copy follows your access mode)
    signin.js             (0.6.1: the wallet modal, served from your site)
    signin-ui.php         (0.6.1: sign-in UI library; blocked from the web)
    challenge.php         (0.6.1: Approved Wallets sign-in only)
    verify.php            (0.6.1: Approved Wallets sign-in only)
    session.php
    signout.php
    qr.php                (0.6.13: TOKENLOCK Authenticator sign-in)
    qr-lib.php            (0.6.13: its library; blocked from the web)
    qrcode.js             (0.6.13: the QR code drawer, loaded only when needed)
    self-verify.php, btcsig.php (self-verify library; blocked)
    page.css
    cache/                (optional local cache; already blocked)
  holders/
    index.php             (example locked page)
    content.php           (optional, you create it: content or a video shown after sign-in)
```

The example locked page is `/holders/`. Your public homepage is not changed.

## 1. Get your keys

1. Sign in at **https://tokenlock.ai/dashboard** with your wallet.
2. Add a site. For pepeproject.com, use both addresses:
   - `https://pepeproject.com`
   - `https://www.pepeproject.com`
3. Choose the access rule (Approved Wallets, Approved Wallets + TOKEN, or Token only). If the rule needs a Token, pick the Tokens that unlock the site (any one is enough).
4. Copy the two keys:
   - `pk_…` publishable site key, safe in the browser
   - `sk_…` secret key, server only, shown once

If you also want to test on your computer, add `http://localhost:8080` as another site address (or add it later). You can change addresses, the access rule and Tokens anytime in the dashboard.

## 2. Upload with cPanel File Manager

1. Log in to cPanel for the site (A2 Hosting) and open **File Manager**.
2. Open `public_html` (or the document root for pepeproject.com, if it is different).
3. Upload `pepeproject-tokenlock.zip` and extract it there, **or** upload the `tokenlock` and `holders` folders so they sit directly under `public_html`.
   - You should have `public_html/tokenlock/signin.php` and `public_html/holders/index.php`.
   - Do not nest them as `public_html/pepeproject-tokenlock/tokenlock/`.
4. Inside `public_html/tokenlock/`, copy `config.sample.php` and name the copy `config.php`:
   - Select `config.sample.php` → **Copy** → name it `config.php` in the same folder.
5. Open `config.php` and paste your keys:

```php
'site_key'   => 'pk_…',
'secret_key' => 'sk_…',
```

6. Save. Never put the secret key in a chat message, a public page, or a public repository.

Optional: set `'cache_dir' => __DIR__ . '/cache'` so verification results are stored in `tokenlock/cache/` (already blocked by `.htaccess`) instead of the server temp directory.

## 3. Check that it works

1. Visit `https://pepeproject.com/holders/` (or `https://www.pepeproject.com/holders/`). You should be sent to the sign-in page.
2. Click **Sign in with your Token**, sign the message in your wallet, and you should land on the holders page with your address.
3. Click **Sign out**. You should leave the holders page.
4. Confirm your keys are not on the web: open `https://pepeproject.com/tokenlock/config.php`. You should get a 403 or a blank page, not your keys.

If sign-in says “Wrong site,” add the exact address you are visiting (including `www` or not) as a site origin in the dashboard.

## 4. Lock any other page

Add this at the **very top** of the page, before any HTML or whitespace:

```php
<?php
require_once $_SERVER['DOCUMENT_ROOT'] . '/tokenlock/tokenlock.php';
tokenlock_require();
$visitor = tokenlock_pass(); // address, assets_held, expires_at
?>
```

If the file already starts with `<?php`, just add the `require_once` and `tokenlock_require();` before anything is printed.

Sign out: link to `/tokenlock/signout.php`.

**Front controller (one `index.php` for every URL, e.g. Laravel/Slim/WordPress-style routing):** lock by path instead of per file:

```php
require_once __DIR__ . '/tokenlock/tokenlock.php';
tokenlock_protect(array('/admin/*', '/members/*'), array('/members/welcome'));
```

Paths are matched in canonical form, case-insensitively (see Security below), so `/ADMIN`, `//admin` and `/%61dmin` are locked too.

## How it stays safe

- The secret key never leaves your server. Passes are checked with it, so a pass made for another site is refused.
- The pass cookie is HttpOnly, Secure and SameSite=Lax, and ends when the pass ends. `session.php` refuses requests from other sites.
- Good checks are cached on disk (see "Revocation window") and never past the pass’s expiry.
- If the TOKENLOCK API cannot be reached, the page shows a friendly “try again” message and does **not** let the visitor in.
- `.htaccess` blocks web access to `config.php` and the cache. (Your PHP pages can still include them.)
- A pass proves the visitor controlled the wallet at sign-in. If your rule requires a Token, holdings are also checked. It does not prove who they are.

## Requirements

- PHP 7.4 or newer (7.4.33 on A2 / LiteSpeed is fine)
- `curl` recommended; otherwise `allow_url_fopen` must be on (TOKENLOCK Authenticator, 0.6.13, needs `curl`)
- `'qr_store' => 'sqlite'` only: `pdo_sqlite`
- HTTPS on the live site (the cookie is marked Secure)
- Self-verify only: the GMP extension (`php-gmp`; on cPanel, "Select PHP Version" → Extensions → gmp)

## Local test

```bash
# In config.php, or as environment variables:
# TOKENLOCK_SITE_KEY=pk_… TOKENLOCK_SECRET_KEY=sk_…
php -S localhost:8080 -t .
# Add http://localhost:8080 as a site address in the dashboard, then open
# http://localhost:8080/holders/
```

MIT

## Enterprise access controls

For sites with **Approved Wallets** or **Approved Wallets + TOKEN** (Business, Enterprise, or a pilot), `tokenlock_require()` sends the page path and method with each check, so the wallet's routes, methods, environment and expiry are enforced and a revoke takes effect on the next request (Approved Wallets answers are never cached). A signed-in wallet that isn't allowed on a page gets a 403 "Not allowed here" page instead of a sign-in redirect. **Token only** sites have no per-page rules: since 0.4.0 they need `'token_only' => true` (see Upgrading to 0.4.0), and `tokenlock_verify_pass()` with a path on a Token only site answers `policy_required`.

```php
// config.php (optional)
'environment' => 'production',   // checked against the key's environments (path + method are always sent)
// or call it yourself:
$info = tokenlock_verify_pass($pass, array('path' => '/api/partner/prices', 'method' => 'GET'));
```

## Security model

- **Sessions are bearer passes.** The wallet signature happens once, at sign-in, and gets a pass (a signed, expiring token in an HttpOnly cookie). Later requests present the pass; they are not signed one by one. A stolen pass works until it expires or the key is revoked. Per-request signing for agent APIs is on the roadmap.
- **Path rules v1.1** (same as the Node SDK and the API): query dropped, percent-decoded once, `//` collapsed, trailing `/` dropped, matched case-insensitively. Rejected with `400 bad_path`: backslashes, control bytes, encoded `/` `\` NUL `%` `.` or `;` (`%2f`, `%5c`, `%00`, `%25`, `%2e`, `%3b`), invalid encoding, any `;` and any `.` or `..` segment. Ambiguous forms are refused, not resolved: `/admin/..` would be `/` to a resolver but most PHP routers serve it as `/admin`. The path sent to the API, the cache key and the answer check use the canonical path lowercased (`tokenlock_resource_path()`). `tokenlock_canonical_path()`, `tokenlock_path_matches()`. Test vectors: `test/fixtures/path-vectors.json`.
- **Authorization paths are case-insensitive:** `/Admin`, `/ADMIN` and `/admin` are one authorization identity, even if your app routes them to different pages. A rule for `/admin/*` also covers `/ADMIN/x`, and a public carve-out for `/join` also opens `/JOIN`. Don't rely on case to separate protected and public routes.
- **Proxies:** TOKENLOCK must see the same path your router uses. If nginx, Apache or a CDN rewrites the path, make it pass the path through unchanged (or normalize it the same way before PHP). Don't decode `%2f` or resolve `..` after the check. Protect whole prefixes (`/admin/*`).
- **Sign-in `next`:** only same-site paths. `//evil.com`, `/\evil.com`, `javascript:`, encoded or control-character variants fall back to `after_sign_in` (`tokenlock_safe_next()`, and the same check in the sign-in page's script).
- **What our tests don't show:** the tests (unit, PHP built-in server, and the SDK's app-level integration matrix) run against a local copy of the API. They don't establish the security of the hosted service or isolation between tenants; an independent security review is on the roadmap.
- **Strict mode** (always on since 0.4.2): an answer counts only if complete, unambiguous and `allowed === true` for exactly this page's path, method and environment (echoed by the API). `'strict' => false`, `'fail_open'` and `'check_resource'` were removed and are configuration errors (`TokenlockException`, `bad_config`; locked pages answer 500). When the API can't answer, locked pages are denied (503).
- **API mode:** `Accept: application/json`, or a path under `'api_paths' => array('/api')`, gets JSON for every denial: 401 (no/invalid/expired pass), 403 (signed in but not allowed), 400 (bad path), 503 (unavailable). Body `{ error, code, reason, correlation_id }`.
- **Cache:** `'cache' => false` asks the API on every request, for `tokenlock_require()`, the early block and every other check (set it from the start, on every server, when a revoked pass must stop working on the very next request). With the cache on, a Token only answer is reused for at most the API's `cache_max_s`, and an answer without one is not cached. `tokenlock_clear_cache($pass)` removes every cached answer for that pass (all pages).

### Revocation window

| Setup | How long a revoked key can still get in |
| --- | --- |
| 0.2.1 or later (strict), Approved Wallets | 0: never cached |
| 0.2.0 | up to 5 s (`cache_max_s`) |
| Token only sites | Holdings checked at sign-in; a pass stays good until it expires or the site revokes it on the hosted API. A good answer is reused for at most the API's `cache_max_s` (the hosted API sends at most 5 s once a site has revoked a pass); an answer without one is not cached. `'cache' => false`: the very next request asks the API |

## Early block (0.3.0, preview)

`tokenlock/early.php` checks the pass **before your app boots**. WordPress, Laravel and your own code never run for
visitors it turns away. Install it one of two ways:

```ini
; php.ini or .user.ini (cPanel: MultiPHP INI Editor)
auto_prepend_file = "/home/you/public_html/tokenlock/early.php"
```

```php
<?php require __DIR__ . '/tokenlock/early.php'; // first line of index.php
```

Settings go in `config.php`:

```php
'early' => array(
    'protect'         => array('/members/*', '/api/*'),          // need a pass (nothing else is touched)
    'public'          => array('/members/join'),                 // carve-outs inside protect
    'exclude_paths'   => array('/wp-admin/*', '/wp-login.php'),  // never blocked here
    'admin_ips'       => array('203.0.113.7', '2001:db8::/48'),  // always let through
    'deny_ips'        => array('198.51.100.0/24'),               // always 403
    'trusted_proxies' => array(),                                // X-Forwarded-For is read only from these
),
```

- **Order:** CLI → kill switch → bad path (400, protected paths only) → the TOKENLOCK folder and `exclude_paths` → `admin_ips` → `deny_ips` → `public` → `protect`.
- **You can't lock yourself out.** The sign-in, session and sign-out pages are always reachable (0.6.3: the built-in
  exclusion is the TOKENLOCK folder, `/tokenlock/*`, and the exact `'sign_in_page'`; nothing wider), and `exclude_paths`
  and `admin_ips` win over every other rule. To turn the early block off without editing code, upload an empty file named
  `tokenlock/early.off` (for example over FTP), or set `TOKENLOCK_EARLY=off`.
- **Outages and mistakes** always fail closed: an outage answers 503 on protected paths. A broken configuration (missing
  or malformed keys, removed or unknown options) answers 500 on protected paths; the rest of the site keeps working.
  An unusable `'early'` block itself refuses every path except the TOKENLOCK folder and a valid `exclude_paths`
  list until you fix it or use the kill switch (0.4.2).
- **What gets blocked:** paths are matched in canonical form, as in `tokenlock_require()`, so `/MEMBERS`, `//members` and
  `/x/../members` are all protected. A malformed or ambiguous path (`%2f`, `;`, `.` or `..` segments, …) gets 400 before your app runs if any reading of it could reach a protected path (so `/members/..` and `/x/%2e%2e/members` are refused). Malformed paths that can't reach a protected path are left to your app, so the early block never breaks the rest of your site.

## Sign-in UI for every access mode (0.6.1)

`tokenlock/signin.php` shows the same card in every mode, opens the wallet modal from `tokenlock/signin.js` (XCP Wallet,
then Unisat, Xverse, Leather and Horizon Wallet; a wallet that is not installed is shown as
"not detected"), submits as soon as the wallet returns a signature, and offers "Paste a signature instead" for any wallet
with "Sign message" (Sparrow, Electrum, Bitcoin Core). The mode is decided on the server, never by the browser:

| Mode | When | Sign-in |
|---|---|---|
| Token only | no `'self_verify'` block (default), or the signed policy is in token mode | the hosted Token check (`/api/v1/gate/challenge` and `/api/v1/gate/signin` on `api_base`), then `session.php` checks the pass with your secret key; `tokenlock_require()` as before |
| Approved Wallets | signed policy v 2 (`registered_keys`, `token_required: false`) | on your server: `challenge.php`, `verify.php` (self-verify, the list decides) |
| Approved Wallets + TOKEN | signed policy v 1 in `registered_keys` | on your server: a Token challenge for the policy's Token; the wallet must be on the list **and** hold the Token |

Everything fails closed: when the signed policy is missing, expired or invalid, when PHP has no GMP extension, or when a
check cannot be done, the sign-in page shows no button (503), `challenge.php` and `verify.php` answer 503, no cookie is
set and no granted content is shown. `verify.php` sets the pass cookie only when the result is valid and has a pass.

To use Approved Wallets sign-in on your server, add to `config.php` (needs the GMP extension and the signed access list from
the TOKENLOCK API, Enterprise or a pilot):

```php
'self_verify' => array(
    'site_id' => 'site_…',
    'public_keys' => array('kid_…' => '…64 hex characters…'),  // the policy signing key(s) to trust (pinned)
    'pass_secret' => '…a long random string, 32+ characters, used only by this site…',
    // 'holdings' => 'tokenlock',  // Approved Wallets + TOKEN: 'tokenlock' (default) or 'tokenscan'
    // 'pass_ttl_seconds' => 900,
),
```

Unknown keys in that block are refused like every other option. The pass is a local pass (it starts with `tl3.`), signed
with `pass_secret`; the hosted `tokenlock_require()` does not accept it. To lock another page in any mode, use:

```php
<?php
require_once $_SERVER['DOCUMENT_ROOT'] . '/tokenlock/signin-ui.php';
$visitor = tokenlock_ui_require(); // Token only: tokenlock_require(); Approved Wallets: the local pass for this path
```

### Granted page: content or a video

`holders/index.php` shows the check mark, "You’re in", the lead for your mode, "Signed in as" and the address, "Access:
Approved Wallet" in the Approved Wallets modes, "Held: …" when a Token was held, and "Sign out". To show your own
content after the lead, create `holders/content.php`; it is included only after the access check, between the lead and
"Signed in as". Without it the page shows only the lines above. A `<video>` (or `<iframe>`) there gets a rounded frame with an orange
border and the card widens to 720px.

Serve a gated video through PHP, never as a public file: keep the file **outside the web root**, and check the **same**
pass as the page. Every refusal must be JSON (401 signed out, 403 not allowed, 503 unavailable), never a redirect, so a
video player cannot follow it to the sign-in page:

```php
<?php // holders/video.php (example; the file path is yours)
require_once dirname(__DIR__) . '/tokenlock/signin-ui.php';
tokenlock_ui_require_json();                      // JSON 401/403/503 unless the same pass is valid for this path
$file = dirname($_SERVER['DOCUMENT_ROOT']) . '/private-media/intro.mp4'; // outside the web root
if (!is_file($file)) { http_response_code(404); exit; }
header('Content-Type: video/mp4');
header('Content-Length: ' . filesize($file));
header('Cache-Control: private, no-store');
header('X-Content-Type-Options: nosniff');
readfile($file);
```

and in `holders/content.php`: `<video controls playsinline preload="metadata" src="/holders/video.php"></video>`.
(For seeking in long videos, add HTTP range support or let your web server send the file after the same check.)
In the Approved Wallets modes, the key's routes must include the video path (for example `/holders/*`).

## Self-verify

For Enterprise or pilot sites. `tokenlock/self-verify.php` runs the whole sign-in on your own server. It needs the **GMP** extension. You issue the
challenge, keep the nonce, verify the wallet signature locally (BIP-322 and legacy: XCP Wallet, Horizon, Unisat, Xverse,
Leather) and read holdings from a source you choose. There is no call to our API for the check itself. The formats are the same as the Node SDK. Guide:
https://tokenlock.ai/docs/self-verify

```php
require __DIR__ . '/tokenlock/self-verify.php';
$store = tokenlock_sv_file_store('/var/lib/tokenlock-nonces');            // outside the web root
$holdings = tokenlock_sv_require_agreement(array(tokenlock_sv_tokenscan_provider(), tokenlock_sv_tokenlock_provider())); // or tokenlock_sv_proveitonchain_provider(), same function
$c = tokenlock_sv_create_challenge(array('site' => 'https://shop.example', 'assets' => array('CLUBTOKEN'), 'store' => $store));
// … the wallet signs $c['message'] …
$r = tokenlock_sv_verify_sign_in($_POST, array('store' => $store, 'holdings' => $holdings, 'pass_secret' => getenv('MY_PASS_SECRET')));
$v = tokenlock_sv_verify_local_pass($_COOKIE['tl_pass'] ?? '', array('pass_secret' => getenv('MY_PASS_SECRET'), 'identity_only' => true));
```

To check Approved Wallets offline, use `tokenlock_sv_signed_policy(array('site_id' => …, 'secret_key' => …, 'public_keys' => array($kid => $key), 'cache_dir' => …))`.
It caches the BIP-340-signed bundle on disk, refreshes it every 60 s, and rejects rollbacks. If refreshes fail, it keeps
using the cached bundle until that bundle expires, then fails closed. You can also use `tokenlock_sv_local_policy(...)`.
The cache directory must be writable: updates are locked and the newest bundle wins (0.5.0), and without a writable
cache there is no fallback to an older bundle during an outage (`policy_unavailable`).

A resource always needs an Approved Wallets policy: with no policy, or a token-mode policy, `tokenlock_sv_verify_local_pass()` answers `policy_required` (0.4.0; `identity_valid` says whether the pass itself is good).

### Approved Wallets (0.6.0)

In Approved Wallets the signed list decides who gets in: no Token is checked, so you don't configure `'holdings'`. The
wallet signature, the wallet's status and expiry, its organization and, for a resource, its routes, methods and
environments are still checked. The signed list comes from the TOKENLOCK API (Enterprise or a pilot) and needs PHP
drop-in 0.6.0 or later.

```php
require __DIR__ . '/tokenlock/self-verify.php';
$store = tokenlock_sv_file_store('/var/lib/tokenlock-nonces');
$policy = tokenlock_sv_signed_policy(array('site_id' => getenv('TOKENLOCK_SITE_ID'), 'secret_key' => getenv('TOKENLOCK_SECRET_KEY'),
    'public_keys' => array(getenv('TOKENLOCK_POLICY_KID') => getenv('TOKENLOCK_POLICY_PUBLIC_KEY')), 'cache_dir' => '/var/lib/tokenlock-cache'));
$c = tokenlock_sv_create_challenge(array('site' => 'https://app.example', 'approved_wallets' => true, 'store' => $store));
// $c['message'] reads "Requires: an approved wallet"; the wallet signs it
$r = tokenlock_sv_verify_sign_in($_POST, array('store' => $store, 'pass_secret' => getenv('MY_PASS_SECRET'), 'policy' => $policy)); // no 'holdings'
$v = tokenlock_sv_verify_local_pass($_COOKIE['tl_pass'] ?? '', array('pass_secret' => getenv('MY_PASS_SECRET'), 'policy' => $policy,
    'resource' => array('path' => '/api/reports/q3', 'method' => 'GET', 'environment' => 'production')));
```

- **How fast a change reaches you.** The list is refreshed every 60 seconds by default. If refreshes fail, the last signed
  list keeps working until it expires: 5 minutes by default in Approved Wallets, 10 minutes in the other modes. After that
  every sign-in and pass check is refused until a refresh works. A removed or revoked wallet's pass stops working at the
  next successful refresh.
- **Old versions refuse the new list** (`policy_invalid`): PHP 0.5.5 and earlier deny everyone instead of asking for a Token.
- **A list that drops the Token requirement must be newer.** After a list that requires a Token, an Approved Wallets list
  is accepted only with a higher `state_version`; otherwise the refresh fails with `policy_relaxation` and the cached
  bundle is not used as a fallback. The cache file keeps the list's version for this check. A fresh install with an
  empty cache has nothing to compare with, so its first list is accepted on its signature.
- `'approved_wallets' => true` takes no `'assets'` or `'any_name'` (`bad_options`). A challenge for Approved Wallets with
  no `'policy'` answers `policy_required`; under a list that requires a Token it answers `not_holder`. A Token sign-in
  with no `'holdings'` answers `lookup_failed`. A policy over 2 MiB, or a fetched answer over 2 MiB + 64 KiB, is
  `policy_invalid`.
- TOKENLOCK does not log self-verify decisions. Since 0.6.8 the PHP drop-in keeps a local sign-in log on your server,
  which TOKENLOCK never sees (see [Local sign-in log](#local-sign-in-log-068)); with the library functions alone, keep
  your own log of the sign-in and pass-check results.

Tests: `php test/self-verify-approved-wallets-060.php` (needs GMP).

Shared authorization matrix (same cases as the Node SDK and the hosted API): `php test/authz-matrix.php`.

Tests: `php test/self-verify.php` covers signatures (the 396 shared vectors), the policy bundle, access rules, replay,
providers, the policy cache, and passes moving between Node and PHP. `node test/early.mjs` tests the early block over HTTP.
