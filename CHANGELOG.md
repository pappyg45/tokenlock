# Changelog

## 0.6.15 (npm and PHP drop-in): serverless self-verify helpers and admin sign-in for the sign-in log

Versions 0.6.15: `package.json`, `package-lock.json`, `src/core.ts` `VERSION`, `SIGNIN_LOG_VERSION`,
`examples/cloudflare-worker/worker.js`, PHP `TOKENLOCK_PHP`, `signin.js` and the PHP file banners. Message formats,
signature verifiers, passes, the 10-minute nonce and the 24 h pass maximum are unchanged. Every new helper is opt-in,
and existing calls keep their answers. npm: self-verify sites on Vercel, Astro or Next.js update the package.
**PHP: upload the whole `tokenlock/` folder from this release** (only `page.css` and the version banners changed).

- **Origin behind a proxy.** `requestOrigin(request, { site?, allowedHosts?, trustForwarded? })` reads
  `X-Forwarded-Host` + `X-Forwarded-Proto` (first comma-separated value, scheme and host checked) and `Host` before
  `request.url`, so a Vercel/Astro request whose `request.url` is `https://localhost` no longer signs
  `Site: https://localhost`. Real local development still gets `http://localhost:PORT`. `site` pins the origin;
  `allowedHosts` accepts only your own hosts.
- **Pass cookie Path.** `cookiePath()` (core, used by `passCookie` / `clearPassCookie`) and `passCookiePath()` /
  `passCookieHeader()` / `clearPassCookieHeader()` default to `Path=/` and drop trailing slashes (`/wallets/` becomes
  `/wallets`), so a 308 from `/wallets/` to `/wallets` no longer drops the pass cookie. An explicit `Path=/wallets/`
  now becomes `/wallets`.
- **Live access mode.** `liveSelfVerify({ policy: signedPolicy(...), ... })` reads the signed policy on every challenge
  and verify and follows the dashboard mode (Token only, Approved Wallets, Approved Wallets + TOKEN), as the PHP
  drop-in does. `current()` gives `mode_name` for the page copy. `policyAccessMode(policy)` is the same rule as PHP.
- **No caching.** `NO_STORE_HEADERS`, `noStore(response)`, `jsonNoStore(body)`, `ASTRO_DYNAMIC`, `NEXT_DYNAMIC`; the
  Next.js example route sets `export const dynamic = 'force-dynamic'`. New example `examples/serverless-self-verify/`
  (Astro and Next.js routes, all dynamic and no-store).
- **Granted page.** `page.css`: `video`, `img`, `iframe`, `audio` and other media stay inside the card
  (`max-width: 100%; width: 100%; height: auto`); dark card option (`body.tl-dark` or `class="card dark"`) in the
  dark and orange of the sign-in popup.
- **Sign-in log on diskless hosts.** `objectStoreLog(store)` keeps the log in an async object store (Vercel Blob and
  similar: `get` + `put`), next to `kvLog` (Vercel KV / Upstash) and `fileLog`. The npm admin viewer has a
  **Sign out** button (`signOutPath`).
- **Admin sign-in for the log viewer.** `adminLogSignIn({ site, passSecret, admins, store? })` signs admins in with a
  one-time message checked against the admin wallet list only, never the site's access policy. Its admin pass
  (`tla1.`, own cookie `tokenlock_admin`) is never a site pass. `signinLogViewer({ ..., adminSignIn: { identify,
  page } })` accepts that admin cookie and sends signed-out visitors to the admin sign-in page, so switching the site
  between Token only and Approved Wallets, or having no Approved Wallets policy, can never lock an admin out.
- Tests: `test/sdk-0615-serverless.test.mjs`.

## 0.6.14 (npm and PHP drop-in): the phone shows what the site decided

Versions 0.6.14: `package.json`, `package-lock.json`, `src/core.ts` `VERSION`, `SIGNIN_LOG_VERSION`,
`examples/cloudflare-worker/worker.js`, PHP `TOKENLOCK_PHP`, `signin.js` and the PHP file banners. Message formats,
signature verifiers, passes, the 10-minute nonce and the 24 h pass maximum are unchanged. **PHP: upload the whole
`tokenlock/` folder from this release.** npm: self-verify sites that use `@tokenlock/sdk/qr` update the package.

- **Fix: the app said "Access granted" for a key the site refused.** With the hosted hand-off, TOKENLOCK's relay answers
  the phone "accepted" for any good signature, because only your server knows your list. Your server now tells the relay
  what it decided (`POST /api/v1/gate/qr-session/<id>/verdict`: `granted`, or `denied` with a refusal code; no address,
  signature or pass) and the app reads it (`GET .../verdict`). The app shows "Access granted", "Access denied" plus the
  reason, or, when it hears nothing, "Signed" and "Check the site". The report is best effort: if it fails, nothing else
  changes. It needs the TOKENLOCK app build that reads the verdict (iOS build 16) and the relay route; with an older app or
  relay, sign-in works exactly as before. This applies to `qr.php` / `qr-lib.php` and to `@tokenlock/sdk/qr`.
- **The sign-in panel carries its link for the TOKENLOCK Chrome extension.** The QR panel in `signin.js` now has
  `data-tokenlock-signin="https://tokenlock.ai/q/<id>"` while a sign-in is open (removed when it ends), so the extension
  (0.4.1 or later) can find it when the visitor opens the extension on your page.

## 0.6.13 (npm and PHP drop-in): TOKENLOCK Authenticator in every sign-in popup

Versions 0.6.13: `package.json`, `package-lock.json`, `src/core.ts` `VERSION`, `SIGNIN_LOG_VERSION`,
`examples/cloudflare-worker/worker.js`, PHP `TOKENLOCK_PHP`, `signin.js` and the banners of the PHP files the release
tests pin. Message formats, signature verifiers (`btcsig.ts`, `btcsig.php`), passes, the 10-minute nonce and the 24 h
pass maximum are unchanged.

**Upgrade note. PHP: upload the whole `tokenlock/` folder from one release** (new files `qr.php`, `qr-lib.php`,
`qrcode.js`; `signin.js` and `signin-ui.php` must come from the same release, as the README already says). **npm:
nothing to do for hosted sites** (they get TOKENLOCK Authenticator from `gate.js`); self-verify sites add
`@tokenlock/sdk/qr` if they want the button.

- **Where it appears.** TOKENLOCK Authenticator is the first button in the hosted `gate.js` popups (used by
  `<SignInWithBitcoin />`, the Next.js and Express examples and the Cloudflare Worker), in the PHP drop-in popup
  (`signin.js`, every access mode), and on Node self-verify pages through `@tokenlock/sdk/qr`. The order is TOKENLOCK
  Authenticator, XCP Wallet, Unisat, Xverse, Leather, Horizon Wallet, then "Paste a signature instead". The existing
  popup copy, layout and wallet path are unchanged; with the Authenticator off the popup is the 0.6.12 one.
- **Phone and computer.** On an iPhone or iPad the tap opens the app with the universal link
  (`https://tokenlock.ai/q/<id>`), with an "Open TOKENLOCK Authenticator" link (`tokenlock://q/<id>?host=…`) after
  1.5 s. Elsewhere the popup shows a QR code of the same link and a match code that the app shows too. The browser polls
  every 1.5 s (3 s while hidden), then claims the pass once and ends the way a wallet sign-in ends. The app signs the
  same 8-line message with its signing key.
- **`qrRelay` (npm) / `'qr_relay'` (PHP).** `'hosted'` (default): only the hand-off goes through TOKENLOCK's
  hosted mailbox. Your server posts its challenge, reads the signature back and checks everything itself (signature,
  Approved Wallets, Token balances, its own single-use nonce); the mailbox never decides. What leaves your server: the
  site's address, the one-time sign-in message and the visitor's signature, deleted 2 minutes after the 10-minute
  sign-in ends. `false`: no button
  (every route answers 404 `qr_off`). An https origin: your own relay answering the app's two routes (experimental;
  today's app only opens tokenlock.ai). Hosted Token only (PHP `token` mode, `gate.js`) uses TOKENLOCK's own QR
  sessions with the site key and is not affected by `qrRelay` except `false`.
- **New npm subpath `@tokenlock/sdk/qr`** (`exports` `./qr`, ESM and CJS, zero dependencies): `qrSessions({ verifier,
  site, siteName, store, qrRelay, hostedRelay, fetch, timeoutMs })` with `handle()` (web-standard), `express()`,
  `appRoutes()` / `appExpress()` (own relay); stores `memoryQrStore()`, `fileQrStore(dir)` (0700 / 0600, atomic) and
  `redisQrStore(client)` (compare-and-set in one script). Bad options throw `bad_config` at construction. Browser
  routes are same-origin only; 90 creates per IP per 10 minutes, a bucket of their own (429 with `Retry-After`). Poll keys are 24 random bytes,
  kept only as SHA-256. An any-name site answers 400 `qr_not_supported`. Example: `examples/self-verify-qr/`.
- **New PHP files.** `qr.php` (`?op=create`, `?op=status&id=…` with `X-Poll-Key`, `?op=claim&id=…`; the own-relay
  routes `session`, `signin` and `q`), `qr-lib.php` (blocked by `.htaccess`) and `qrcode.js` (qrcode-generator 1.4.4,
  MIT, as a classic script, ASCII, loaded only when a computer needs a QR code). Stores: `'qr_store' => 'file'`
  (default, `<tokenlock-data>/qr`), `'sqlite'` or `'redis'`. A claim sets the same pass cookie as `verify.php`. Wrong
  `qr_*` values are 500 `bad_config` and no button, never a silent default. `signin-ui.php`: the challenge and verify
  handlers are split into callable functions with the same outputs, and the script tag gets `data-qr` and
  `data-qr-url`.
- **Review follow-ups.** Any refusal code other than the three the app words reads "Sign-in refused. Try again."
  (`captcha_required`, PHP `refused`, ...). The popup refuses a session whose link host is not the `host=` of its app
  link. On an iPhone the session made ahead of the tap is kept for the page and reused when the popup opens again; none
  is made if the popup closes before its buttons appear. QR creates have their own limit (90 per IP per 10 minutes,
  separate from `challenge.php`'s 30). The own relay allows 10 sign-in attempts per session (then 429).
- **Refusals in the popup.** "This key isn't approved for this site.", "This key doesn't hold the Token this site
  needs.", "Can't check Tokens right now. Try again in a moment.", "This sign-in expired. Start again.", "Too many
  tries. Wait N seconds and try again." and "Could not start the sign-in. Try again in a moment.", each with Start again.
- **Tests.** `test/sdk-0613-qr.test.mjs` (Node: options, end to end against a local mock mailbox and a mock app with
  throwaway keys, BIP-322 and legacy, a mailbox that lies, parallel polls, the three stores, same origin),
  `test/sdk-0613-signin-static.test.mjs` (popup copy, colours, additions only), `php/test/sdk-0613-qr.php` (PHP:
  file, sqlite and redis stores, cookie only on a valid claim, settings), `php/test/sdk-0613-signin-js-dom.mjs` (jsdom)
  and `php/test/sdk-0613-signin-chrome.mjs` (headless Chrome, with screenshots). No test reaches a real host.

## 0.6.12 (npm and PHP drop-in): passes follow the access rules; owner-signed lists

Versions 0.6.12: `package.json`, `package-lock.json`, `src/core.ts` `VERSION`, `SIGNIN_LOG_VERSION`,
`examples/cloudflare-worker/worker.js`, PHP `TOKENLOCK_PHP`, `signin.js` and the banners of the changed PHP files.
Signature verifiers (`btcsig.ts`, `btcsig.php`) are unchanged. Nonce lifetime (10 minutes) and the 24 h pass maximum
are unchanged.

**Upgrade note: every local pass issued by 0.6.11 or older is refused after the upgrade (`pass_policy_changed`), so
visitors of Approved Wallets, Approved Wallets + TOKEN and Token only (`'token_check'` source `'self'`) sites sign in
once more.** Hosted Token only passes are unaffected.

- **Passes follow the access rules (PHP and npm).** Local passes (`tl3`) carry a new field `f`: the first 32 hex
  characters of SHA-256 over a text naming the mode, the required Token(s) (normalized, sorted, as a set) and the
  Approved Wallets (normalized addresses, sorted, each with its status). It is set at sign-in for all three modes, with
  the list on this server (`approved_wallets_local` / `localApprovedWallets`) or the signed list (`self_verify` /
  `signedPolicy`), and Token only with the Token check on this server. Every protected request works it out again from
  the rules in force; a pass whose `f` differs or is missing is refused with `pass_policy_changed` ("This site's access
  rules changed since you signed in. Sign in again."). A more specific refusal (expired, wrong site, revoked key, not
  registered, no Token held) keeps its code. A tampered `f` breaks the pass HMAC (`bad_pass`). The pass re-issued after
  a Token re-check keeps its original `f`. The same Token in another case or order, or the same list in another order,
  gives the same fingerprint. npm exports `passFingerprint` and `passFingerprintText`; `verifyLocalPass` takes an
  optional `fingerprint` (PHP: `'fingerprint'`) for callers that know the rules better than the policy alone (Token
  only). Shared vectors: `test/fixtures/pass-fingerprint.json`.
- **Hosted Token only is not covered.** Its `pp1` passes are issued and checked by tokenlock.ai, and the SDK cannot tell
  when one was issued, or under which Token, without trusting unsigned data (`revoked_before` applies to local passes
  only). After changing the Token of a hosted Token only site, revoke its passes on the hosted API (with `'cache' =>
  false` the next request sees it), let them expire, or move the Token check onto your server
  (`'token_check'` source `'self'` / `tokenSelfVerify`), where the fingerprint applies. Nothing changed on tokenlock.ai.
- **`'approved_wallets_local'` must be an array of options (PHP).** A non-empty list in its place (for example
  `array('bc1q…')`) or a block with no recognized setting is 500 `bad_config` on the challenge, verify, protected pages
  and the sign-in page (no sign-in button), with `approved_wallets_bad_shape` in the error log and the `policy_error`
  log line. It never falls back to the old mode. Left out or `null` is off; `array()` and `''` stay
  `approved_wallets_empty_block`. `tokenlock_configure()` gives the same answers as `config.php`. The unused
  `tokenlock_aw_enabled()` is removed. npm: `localApprovedWallets()` given an array, a string, a number or an object with
  only unknown keys throws `approved_wallets_invalid` at setup (tests added).
- **Owner-signed lists (PHP and npm).** `'require_signed' => true` with `'owner_addresses'` (PHP; optional
  `'signature_file'`) or `requireSigned: true` with `ownerAddresses`, `signatureFile`, `serialFile` and `site` (npm)
  accept the list only when an owner address signed it with a wallet message signature (BIP-322 or legacy, checked by
  `tokenlock_verify_message_signature` / `verifyMessageSignature`). The signed text is `TOKENLOCK approved-wallets v1`,
  then `serial`, `site`, `network`, `mode`, `tokens` and `wallets` lines, then one normalized address a line, sorted;
  PHP (`tokenlock_aw_signed_text`) and npm (`approvedWalletsText`) write the same bytes (shared vectors with BIP-322
  P2WPKH, BIP-322 P2TR and legacy signatures: `test/fixtures/approved-wallets-signed.json`). The signature file holds
  `serial: N` and `signature: …`, with the same file rules as the list. The highest accepted serial is kept in the
  private data folder (`approved-wallets.<this copy>.serial`, 0600; npm: `serialFile`): a lower serial is
  `approved_wallets_rollback`, the same serial is accepted (with the same signed text: see the serial file below), a higher one is stored; a refused signature never moves it.
  Codes: `approved_wallets_unsigned` (no signature file), `approved_wallets_bad_signature` (the signature does not match
  this list, site, mode, Token(s) and serial from an owner address), `approved_wallets_rollback`, and
  `approved_wallets_invalid` (bad owner addresses, no site, the serial cannot be kept). Without `require_signed` the
  signature file is not read; owner-signing settings without it are `approved_wallets_invalid`. Offline helper:
  `php/tools/approved-wallets-text.php` (outside the drop-in folder; no network, no config, no keys). Generators:
  `scripts/gen-approved-wallets-vectors.mjs`, `scripts/gen-pass-fingerprint-vectors.mjs` (throwaway keys).
- **Token only passes need the Token only check (npm).** A pass from `tokenSelfVerify` in Token only mode carries the
  fingerprint of the site's Token(s), so plain `verifyLocalPass(pass, { passSecret, identityOnly: true, site })` (no
  policy, no `fingerprint`) refuses it with `pass_policy_changed`, and stays fail closed. Check it with `checkPass()` /
  `tokenRecheck()`, or pass `fingerprint: passFingerprint(null, { mode: 'token', tokens: [...] })`.
  `selfVerifyIdentity()` (the log viewer's `identify`) takes the same optional `fingerprint`, so a Token only site's
  admin can open the viewer.
- **Serial file: serial and hash, written in one step (PHP and npm).** The serial file holds two lines: the highest
  accepted serial and the SHA-256 (hex) of the signed text (`tokenlock_aw_signed_text()` / `approvedWalletsText()`)
  accepted with it. The same serial with other content is now refused (`approved_wallets_rollback`, "the content
  changed"); the same serial and text is accepted; a higher serial is stored with its hash. A serial file written by
  0.6.12 before this change (serial only) accepts its serial once and then keeps the hash. A missing file is first use;
  a file that exists but is empty or unreadable refuses the list (`approved_wallets_invalid`) instead of counting as
  serial 0. The new content goes to a temp file in the same folder (0600) and is renamed over the serial file, so a
  crash, a kill or a full disk leaves the old file whole. PHP locks a separate lock file (`<serial file>.lock`, 0600,
  checked to be the regular file at that path): reads take a shared lock, and only a write takes an exclusive lock and
  reads the file again; parallel checks end at the highest serial. npm queues writes within one process (Node has no
  file lock). The list and signature are still read and the signature verified on every check; nothing is cached.
- **Rollback protection lives in the serial file.** If the private data folder (or `serialFile`) is wiped, moved or
  restored from an older backup, an older validly signed list would be accepted again. Keep it safe, and after a
  restore raise the serial before signing again (php/README.md, README.md).
- **Pass fingerprint format (npm).** A pass whose `f` is not 32 lower-case hex characters is refused with
  `pass_policy_changed` before the constant-time compare, so a pass check never throws (as PHP's `hash_equals`).
- **Empty port refused in PHP.** `tokenlock_aw_signed_text()` refuses a site with an empty port
  (`https://shop.example:`), as npm already did, so a list signed with the PHP helper is never refused by npm for it.
  `:443` / `:80` are still dropped and other ports kept.
- **Every npm test file runs in `npm test`.** Nine files were missing from the script (release-069-r38,
  sdk-copyfix-067, sdk-r31g-php065, sdk-r31h-recase, sdk-r31i, signin-log-068, token-check-r37, token-signin-log-r38,
  undo-0610) and are added. Two of them needed 0.6.12 retargets: sdk-r31i reads reason strings with escaped quotes, and
  token-check-r37 checks the Token only pass with its fingerprint (and that plain `verifyLocalPass` refuses it).
- **Tests.** `php/test/sdk-0612.php` and `test/sdk-0612.test.mjs`. Existing tests that mint passes by hand now add the
  matching `f` (each marked "0.6.12 retarget"); a Token switch now answers `pass_policy_changed` where it answered
  `bad_pass`. The 0.6.11 end-to-end helpers moved to `php/test/lib/aw-0611.php`.

## 0.6.11 (npm and PHP drop-in): Approved Wallets on your own server

Versions 0.6.11: `package.json`, `package-lock.json`, `src/core.ts` `VERSION`, `SIGNIN_LOG_VERSION`,
`examples/cloudflare-worker/worker.js`, PHP `TOKENLOCK_PHP`, `signin.js` and the banners of the changed PHP files.
Signature verifiers (`btcsig.ts`, `btcsig.php`) are unchanged.

**No behavior change for existing installs.** Without the new settings, every mode works exactly as in 0.6.10: the
signed list from tokenlock.ai stays the source for `'self_verify'` sites, and hosted Token only is unchanged.

- **Approved Wallets on your own server (PHP).** `'approved_wallets_local'` in `config.php` (new, opt-in): Approved
  Wallets and Approved Wallets + TOKEN take their list from `config.php` and/or a plain file in the private data folder
  (`approved-wallets.<this copy>.txt` or `approved-wallets.txt`, or a path you name), so a self-hosted copy signs in with
  no call to tokenlock.ai and no secret key. The list becomes the same policy shape as the signed list (each Approved
  Wallet may open every page this copy protects; stable key ids; in Approved Wallets + TOKEN each key names the Token),
  so every existing check runs unchanged. The Token balance of Approved Wallets + TOKEN comes from `'token_check'` source
  `'self'`, which this mode requires. New library `approved-wallets.php` (blocked by `.htaccess`).
- **Fails closed.** An empty list (`approved_wallets_empty`), a missing file with no `'addresses'`, a line that is not a
  Bitcoin address of the site's network, mixed-case bech32, a duplicate, a symlinked, web-root, group- or other-writable
  or oversized file, or an unknown option (`approved_wallets_invalid`) refuses every sign-in; protected pages answer 503.
  The error log names the entry or line number, never the list. With a `'self_verify'` block as well:
  `bad_config` (500; the log names `approved_wallets_conflict`), and the signed list is not fetched. A block that is
  present but empty (`'approved_wallets_local' => array()`) is also 500 `bad_config` (`approved_wallets_empty_block`) and
  never falls back to the old mode; the setting left out (default `null`) changes nothing. In Approved Wallets + TOKEN,
  `'token_check' => 'assets'` and the block's `'assets'` must name the same Tokens when both are set (compared as
  normalized names, in any order), else 500 `bad_config` (`approved_wallets_assets_conflict`). `'require_signed' => true` is reserved for owner-signed lists (a later version) and
  refuses every list until then (`approved_wallets_unsigned`).
- **npm.** `localApprovedWallets()` in `@tokenlock/sdk/self-verify` (new): the same list as a policy source, with the
  same parsing, normalization, key ids and refusals as the PHP drop-in (shared test vectors). Mode `'wallets_token'`
  needs `assets` (missing or empty throws `approved_wallets_invalid` at setup), so page checks are always tied to a Token. `tokenSelfVerify` gets mode
  `'wallets'` (Approved Wallets: no Token, no balance read). `PolicySource` may carry `source` (`'local'` or
  `'tokenlock'`); `signedPolicy()` stays available.
- **Sign-in log.** Challenges, sign-ins and policy errors of a site with a list carry `extra.policy_source` (`local` or
  `tokenlock`); the CSV export (PHP and npm) has a `policy_source` column at the end. Existing columns are unchanged.
- **Tests.** `php/test/approved-wallets-local-0611.php` and `test/approved-wallets-local-0611.test.mjs` (shared vectors
  in `php/test/fixtures/local-approved-wallets.json`): local sign-in, protected pages, list edits, every fail-closed case,
  and no request to tokenlock.ai (PHP: real endpoints under `php -S` with curl and sockets disabled and every outbound
  request recorded; npm: every fetch recorded). `fuzz-exports` classifies `localApprovedWallets` with a decision harness.
  The PHP test copies the drop-in with one `glob()` per file type: brace patterns are missing on some PHP builds (musl/Alpine).

## 0.6.10 (2026-12-09, npm and PHP drop-in): Security hardening

Versions 0.6.10: `package.json`, `package-lock.json`, `src/core.ts` `VERSION`, `SIGNIN_LOG_VERSION`,
`examples/cloudflare-worker/worker.js`, PHP `TOKENLOCK_PHP`, `signin.js` and the banners of the changed PHP files.
Signature verifiers (`btcsig.ts`, `btcsig.php`) are unchanged. Challenges stay at 10 minutes and passes at
24 h at most.

**Upgrade notes (PHP).** Set `'public_origin'` in `config.php` before upgrading if you use sign-in on your own server
(Approved Wallets, Approved Wallets + TOKEN, or `token_check` source `self`): without it, sign-in is refused with
500 `bad_config`. On an addon domain or subdomain whose folder sits inside another site's web root, also set
`'data_dir'`. Sign-in logs now keep hashed IPs only unless you set `'ip' => 'raw'`.
`'public_origin'` with a path (such as `https://example.com/shop`) is now a configuration error in every mode, hosted
Token only included: set the origin only. Protected pages outside the drop-in copy's folder need `'cookie_path'` set
explicitly (for example `'/'`), because the default cookie Path is now that folder. Behind Cloudflare or another proxy,
set `'trusted_proxies'` (in `signin_log` or `early`), or all visitors share one challenge rate limit. See php/README.md
"Settings for sign-in on your own server".

- **Data folder (PHP).** The default `<parent of DOCUMENT_ROOT>/tokenlock-data` is not used when that parent looks
  like a web root (`public_html`, `www`, `htdocs`, `html`, `httpdocs`, or it holds `index.php`, `index.html` or
  `.htaccess`). Then the sign-in log is off, and the automatic pass key is not made, so sign-in fails closed. New
  `'data_dir'`. Every data folder gets a deny-all `.htaccess` and an empty `index.html`.
- **Origin (PHP).** Local sign-in takes its site from `'public_origin'`, or from the Host only when it is listed
  in the new `'allowed_hosts'`, never from the bare Host header. Otherwise 500 `bad_config`: "Set 'public_origin'
  (for example https://example.com) in config.php." `config.sample.php` makes `public_origin` a required line.
- **Token only passes (PHP + npm).** A local Token only pass must name a Token the site names now and live at
  most 24 h. Its holder is re-checked every `recheck_holdings_seconds` / `recheckHoldingsSeconds` (default 300; 0 = off;
  60-3600). No longer held: refused and the cookie cleared. No balance server answers: 503, the cookie kept. npm:
  `tokenRecheck(pass, cfg)` and `tokenSelfVerify(...).checkPass(pass)`.
- **Files and abuse (PHP).** Old nonce and balance-cache files are cleaned up on about 1 in 50 writes.
  `challenge.php` allows 30 requests per IP per 10 minutes (429 `rate_limited`, `Retry-After`). With no `cache_dir`,
  nonces and caches live in `<tokenlock-data>/nonces` instead of the shared temp folder.
- **Networks (PHP + npm).** Sign-in accepts mainnet addresses only, unless `'network' => 'testnet'`
  (`network: 'testnet'`), as the hosted sign-in does. Others answer `bad_address`.
- **Cookies (PHP).** Each copy of the drop-in has its own default cookie (`tokenlock_pass_<8 hex>`) on the folder
  it protects, so two copies on one site no longer sign each other out. A 0.6.9 `tokenlock_pass` cookie works once
  (only when it is this copy's pass) and is renamed. npm: docs only.
- **Sign-in log IPs (PHP + npm).** Sign-in logs default to `ip: 'hash'`; `'raw'` is opt-in.
- **Install key (PHP).** The install key adds 6 hex of the copy's path, so `/wallets/tokenlock` and `/wallets-tokenlock` no
  longer share a pass key. A 0.6.9 key file is renamed once.
- **Revocation (PHP + npm).** `'revoked_before'` / `revokedBefore`: local passes issued before that time are refused
  (`pass_revoked`).
- **Docs.** Legacy BIP-137 header flags are not enforced, the same in all three verifiers.
- **Balance-server presets (npm).** Each entry of `PRESETS` is frozen too, so changing an entry no longer changes the server a preset name resolves to.

## 0.6.9 (npm and PHP drop-in): Token checks and a sign-in log on your own server

- npm `@tokenlock/sdk` 0.6.9 and PHP drop-in 0.6.9 (`TOKENLOCK_PHP`, `signin.js?v=0.6.9`). npm 0.6.7 and 0.6.8 were
  never published to npm; their changes (the 0.6.8 sign-in log below, and the PHP-only 0.6.7 copy) ship in 0.6.9.
  Without the new options nothing changes: the default is still the hosted check.
- Versions 0.6.9: `package.json`, `package-lock.json`, `src/core.ts` `VERSION`, `SIGNIN_LOG_VERSION`,
  `examples/cloudflare-worker/worker.js`, PHP `TOKENLOCK_PHP`, `signin.js` (`?v=0.6.9`) and the banners of the changed
  PHP files.

### Token checks on your own server (Token only and Approved Wallets + TOKEN)

- Settings without editing `config.php`: `<tokenlock-data>/token-check.<install>.json` (one copy) or `token-check.json`
  (all copies), outside the web root, `0600`; `config.php` wins. Refused/invalid files and PHP without GMP or curl keep
  the hosted sign-in (`token_check_file_refused`, `token_check_file_invalid`, `self_verify_unavailable` in the error log).
- No pass secret needed: the server makes `<tokenlock-data>/.pass-key-<install>` (32 random bytes, `0600`) on first use
  and refuses sign-in if it cannot.
- New optional `token_check` block (PHP) / `tokenCheck` option (npm): `'source' => 'self'` runs Token only sign-in on the
  site's own server (local challenge, local signature check, balance read from the owner's balance servers, local pass)
  and moves the Token check of Approved Wallets + TOKEN onto the same servers. Default unchanged without the block.
- Balance servers: presets `tokenlock` (default), `counterparty`, `xcp.io`, `tokenscan`; types `counterparty-v2`,
  `counterparty-v1`, `template`, `tokenlock`, `tokenscan`; ordered `fallback` or `agree` N; per-server timeout; auth
  header from an env var (never logged); HTTPS only, no redirects, 1 MiB cap; positive-only cache (default 60 s).
- Fail closed: any server error is "no answer"; too few answers or disagreement → `balance_unavailable`.
- With `token_check` on, refusals are `no_token`, `not_approved`, `balance_unavailable` (JSON and log); log rows add
  `extra.balance_servers` (host only), `balance_failed`, `balance_result`. Sites without the block keep the 0.6.8 codes.
- PHP: new `tokenlock/token-check.php` (blocked by `.htaccess`); mode `token_self` (logged as "Token only", via
  self-verify); `secret_key` not required for a `token_check` self site with no `self_verify` block. `signin.js` 0.6.9.
- npm: `src/self-verify/token-check.ts` (fetch only, also the new entry `@tokenlock/sdk/token-check`),
  `src/self-verify/token-signin.ts` (`tokenSelfVerify` with `onSignin` events in the PHP log field names).
- npm: `tokenSelfVerify({ ..., signinLog: log })` writes every attempt into a sign-in log from `createSigninLog()`
  (the same `fileLog` / `kvLog` / `webhookLog` sinks and schema 1 records as the other self-verify events). Pass the
  request to `challenge(req)` / `verify(body, req)` for the visitor's IP and browser; `onSignin(event, request)` now also
  gets the request; `toSigninLogEvent(event)` converts an event yourself. Bounded and never changes the answer.
- Docs: `docs/token-check-setup.md` (every balance server option), and a "Token only sites: log failed sign-ins too"
  section in `docs/signin-log-setup.md` (the settings file and the automatic pass key). README and `php/README.md` lead
  with a "Do your own check" section: every access mode can run the sign-in and the Token check on your own server;
  the hosted check stays available.

### Sign-in log for self-verify (npm; matches the PHP drop-in log)

- **New entry `@tokenlock/sdk/signin-log`** (no `node:` imports: Node, Vercel Node and Edge, Cloudflare Workers):
  `createSigninLog({ sink, ip, retentionDays, maxBytes, trustedProxies, proxy, hosted, admins, site, timeoutMs, ipKey })`,
  sinks `kvLog(store)` (Vercel KV / Upstash / Redis-like `get`/`set`/`rpush`/`lrange`/`del`/`expire`; one list per month,
  a short lock so concurrent writers keep one chain) with `memoryKvStore()` for tests, and `webhookLog({ url, secret })`
  (HTTPS only, HMAC-SHA256 signature over `<timestamp>.<body>`, no redirects followed, bounded by `timeoutMs`;
  `verifyWebhookSignature()` for the receiver). Admin-only `signinLogViewer({ log, identify })` for Next.js (`GET`) and
  Express (`.express`), `hostedIdentity()`, CSV helpers (`toCsv`, `csvCell`, `CSV_COLUMNS`), `verifyChain`.
- **New entry `@tokenlock/sdk/signin-log/node`** (Node only): `fileLog({ dir })` (0700 folder, 0600 files, appends
  serialised in-process and with a short lock file, retention pruning, `.ip-key`, `admins.txt`) and
  `selfVerifyIdentity({ passSecret, policy, site })`. It re-exports everything in `@tokenlock/sdk/signin-log`.
- **Same records as the PHP drop-in 0.6.8:** schema 1, the same fields in the same order, monthly
  `signins-YYYY-MM.jsonl`, `prev` SHA-256 chain with the same first-line value, the IP and a local keyed hash by default
  (`ip: 'hash'` keeps the hash only), the same CSV columns and formula escaping, the same viewer look and headers
  (no-store, noindex, CSP, GET/HEAD only; 503 with no admins, 401 without a pass, 403 for a wallet not on the list). A
  file written by `fileLog()` passes the PHP drop-in's chain check.
- **Self-verify:** `createChallenge`, `verifySignIn` and `verifyLocalPass` take optional `signinLog` and `request`
  (`challenge`, `signin` pass/fail with its code, and `pass_rejected` for a refused local pass; an allowed pass is not
  logged). **Next.js / Express:** new option `signinLog` (pass exchange after a hosted sign-in as `via: 'hosted'`,
  `signout`, `pass_rejected` on protected paths); `tokenlockRoutes()` takes it too.
- Logging never changes an answer, never throws and is bounded in time (default 1500 ms per record). A bad option or a
  sink that fails turns into one console warning (no addresses, IPs or passes in it); a `signinLog` that is not a logger
  is ignored with a warning, not a configuration error.
- Still zero runtime dependencies (`@noble/hashes` is bundled into the sign-in log entries, as in `self-verify`).
- Docs: `docs/signin-log-setup.md` (setup guide for site owners, PHP and npm), README, `php/README.md`, example READMEs.

### Tests

- `php php/test/token-check-069.php`, `node --test test/token-check-r37.test.mjs`, `node --test test/signin-log-068.test.mjs`,
  `node --test test/token-signin-log-r38.test.mjs`. Version pins moved to 0.6.9 (each marked `r38 retarget (0.6.9)`)
  in `default-origin-051`, `sdk-063-review-fixes`, `sdk-064-copy`, `sdk-copyfix-067`, `sdk-r31i` and the PHP pins.

## PHP drop-in 0.6.8 (local sign-in log on your server)

- The PHP part of 0.6.8 (uploaded to the test site only, never tagged; it ships in 0.6.9 above together with the npm sign-in log).
- **Local sign-in log** (`tokenlock/signin-log.php`): one JSON line per event (schema 1) in
  `<parent of DOCUMENT_ROOT>/tokenlock-data/signin-log/signins-YYYY-MM.jsonl`, on by default with no setting; refused
  (one error_log notice) inside the web root or when not writable. Folder 0700, files 0600, flock appends, SHA-256 chain
  (`prev`) per file, 90-day retention (`retention_days`), per-file cap (`max_bytes`). Records the client IP and a local
  keyed hash (`'ip' => 'hash'` keeps the hash only); forwarding headers are trusted only from `trusted_proxies`.
- Events: `signin` (verify.php; the pass received after a hosted sign-in), `challenge`, `signout`, `pass_rejected`,
  `pass_check`, `policy_error`, `bad_origin`, `early_deny`, viewer events, `log_full`.
- **Viewer** `tokenlock/log.php` (+ `log-viewer.php`): admin wallets only (`admins.txt` in the log folder or
  `'signin_log' => array('admins' => …)`), closed until one is set; GET only, no-store, noindex, escaped output, CSV with
  formula cells neutralised.
- **Viewer UI:** stacked layout with self-contained inline CSS (it no longer loads `page.css`, whose flex `main` put the
  heading, filters and table in one row). Filter pills, a Download CSV button, short wallet (first 8 + last 6) and
  browser labels (full value in `title`), pass/fail badges, sticky full-width table that scrolls sideways on a narrow
  screen. CSP `style-src` is `'unsafe-inline'` because styles are inline; no external assets. Security rules are
  unchanged.
- New config key `signin_log` (optional). A bad value only turns logging off; it is never a configuration error.
- Logging is best effort and never changes an answer or a decision (warnings are swallowed while it runs).
- `.htaccess` blocks `signin-log.php` and `log-viewer.php`. Versions 0.6.8: `TOKENLOCK_PHP`, `signin.js` (`?v=0.6.8`),
  PHP banners.
- Test: `php php/test/signin-log-068.php`. Older tests that pin 0.6.7 (`sdk-copyfix-067.php` C3, `dropin-ui-061.php` U2)
  need their version pin moved to 0.6.8.

## PHP drop-in 0.6.7 (copy: Approved Wallets + TOKEN heading; Token only footnote)

- PHP drop-in only. No JavaScript or TypeScript under `src/` changed, so npm `@tokenlock/sdk` stays 0.6.6 and is not
  republished for this.
- **Approved Wallets + TOKEN sign-in card:** the heading is "Approved Wallets + TOKEN" (was "Approved Wallets only", the
  Approved Wallets heading). The lead is unchanged: "Only Approved Wallets that also hold the Token get in".
- **Token only footnote:** "A pass proves you held a Token on Bitcoin when you signed in. It does not prove who you are."
  (was lowercase "token").
- The signed challenge line `Requires: an approved wallet` is unchanged.
- Versions 0.6.7: `TOKENLOCK_PHP`, `signin.js` (`?v=0.6.7`) and the PHP file banners.

## 0.6.6 (npm: self-verify reasons in Approved Wallets wording; docs recased)

- **Self-verify reasons, the same text in Node and PHP:** `not_registered` reads "This wallet is not an Approved Wallet
  for this site." (Node used older wording; PHP already said this), and an Approved Wallets sign-in with no access
  policy configured (`policy_required`) reads "This sign-in is for Approved Wallets, and no access policy is configured
  to list them." Codes are unchanged. The signed challenge line `Requires: an approved wallet` is unchanged (signed
  protocol text, the same in Node and PHP).
- **Docs:** the README, `docs/self-verify-spec.md` and the self-verify example say "Approved Wallets" for the mode;
  the README's current-release line names PHP drop-in 0.6.6.
- **tokenlock.ai (hosted, not in this package):** choosing Token only in the dashboard now always leaves an access
  policy that can be signed. Before, switching from Approved Wallets to Token only could leave `token_required: false`
  with Approved Wallets off; the policy endpoint refuses to sign that pair (503 `access_unavailable`), so a self-verify
  page could not sign anyone in.
- Versions 0.6.6: `package.json`, the lock file, `VERSION` in `src/core.ts`, the worker example.

## PHP drop-in 0.6.6 (sign-in errors that name the cause)

- **Sign-in page when the access policy cannot be used:** a neutral card ("Sign-in unavailable", "This page cannot start
  a sign-in right now.") instead of the Approved Wallets card, with no wallet button, and a line that names the cause:
  the policy could not be loaded from TOKENLOCK (check the site's mode in the dashboard), is out of date, could not be
  read, an update was refused, the policy cache is not writable, GMP is off, or the settings are invalid. Still fails
  closed: 503 with `Retry-After` (500 for invalid settings, now on the page too, as the JSON endpoints already did).
- **challenge.php and verify.php:** the JSON `error` is the same text as the page; `code` is unchanged except that a
  refused policy update keeps its own code (`policy_downgrade`, `policy_relaxation`, `policy_rollback`,
  `policy_cache_failed`) instead of `policy_unavailable`. Approved Wallets + TOKEN with no Token configured, a
  misconfigured self_verify block and a nonce store that cannot be written now say so.
- **signin.js:** an invalid `api_base` and an unknown page mode name the cause.
- The self-verify reasons above (`not_registered`, `policy_required`) match Node.
- Versions 0.6.6: `TOKENLOCK_PHP`, `signin.js` (`?v=0.6.6`) and the PHP file banners.
- **Tests:** `test/sdk-r31i.test.mjs`, `php/test/sdk-r31i-signin-errors.php`; the 0.6.3 → 0.6.4 docs commits get their
  own undo pack (`test/lib/sdk064docs-undo.mjs`), so the 0.6.3 pack checks again; version and wording pins updated (old
  lines kept as comments); undo pack `test/lib/r31i-undo.mjs` + `r31i-hunks.json` (back to fb87a7c).

## PHP drop-in 0.6.5 (wording: Token only sign-in page and granted pages; npm SDK stays 0.6.5)

- PHP drop-in only. No JavaScript or TypeScript under `src/` changed, so npm `@tokenlock/sdk` stays 0.6.5 and is not
  republished for this.
- **Token only sign-in page:** the lead reads "Sign in with your Token to continue. Nothing is paid or sent."
- **Granted page lines:** "This page is only shown to wallets holding the Token." (Token only), "This page is only shown
  to Approved Wallets." (Approved Wallets), "This page is only shown to Approved Wallets holding the Token." (Approved
  Wallets + TOKEN).
- `tokenlock.php` banner: "Your content stays on your server."
- **Casing:** every visible "approved wallet(s)" in the drop-in reads "Approved Wallet(s)": the Approved Wallets mode
  headings, leads, notes and wallet-modal text (`signin-ui.php`, `signin.js`) and "Access: Approved Wallet" on the
  granted page. The signed challenge line `Requires: an approved wallet` is unchanged (signed text, same as Node).
- Versions 0.6.5: `TOKENLOCK_PHP`, `signin.js` (`TokenlockSignIn.version`, so `signin.js?v=0.6.5`) and the PHP file banners.
- **Tests:** `test/sdk-r31g-php065.test.mjs`, `php/test/sdk-r31g-php065.php`; version and wording pins updated (old lines
  kept as comments); undo pack `test/lib/r31g-undo.mjs` + `r31g-hunks.json` (back to cada27a9), peeled first by the 0.6.4 pack.

## 0.6.5 (wording: Approved Wallets sign-in message, XCP Wallet button; npm SDK 0.6.5, PHP drop-in 0.6.4)

- npm `@tokenlock/sdk` 0.6.4 was a docs-only release, so this change is npm 0.6.5. The PHP drop-in goes from 0.6.3 to 0.6.4.
- **Approved Wallets self-verify message:** a challenge with no assets and no "any name" starts with
  `Sign in with your wallet` (Node `buildMessage` and PHP `tokenlock_sv_build_message`, byte-identical). Token modes
  keep `Sign in with your Token`. Line order unchanged. The hosted Approved Wallets challenge uses the same first line.
- **PHP drop-in copy:** `not_registered` reads "This wallet is not an Approved Wallet for this site."; the XCP Wallet
  button in `signin.js` reads "XCP Wallet" (was "Bitcoin wallet").
- **Tests:** `test/sdk-064-copy.test.mjs`, `php/test/sdk-064-copy.php`; version and wording pins updated (old lines kept as
  comments); undo pack `test/lib/sdk064-undo.mjs` + `sdk064-hunks.json` (back to 0.6.3), and the 0.6.3 pack peels it first.
- Versions: npm `package.json`, `package-lock.json` (top-level), `src/core.ts` `VERSION` and the worker example are 0.6.5.
  `TOKENLOCK_PHP`, `signin.js` (`TokenlockSignIn.version`) and the PHP banners are 0.6.4.

## 0.6.4 (docs only: README aligned with tokenlock.ai)

- Docs-only release. The SDK and PHP READMEs now match the product copy on tokenlock.ai: the three access modes are
  named Approved Wallets, Approved Wallets + TOKEN and Token only; "We do the Token check" and the stale 0.3.0 note are
  gone. No code changes. Runtime behavior is unchanged from 0.6.3.
- The PHP drop-in remains 0.6.3. This release does not change the PHP sources or ship a new PHP zip.
- Versions 0.6.4: `package.json`, `package-lock.json` (top-level), `src/core.ts` `VERSION`, the Cloudflare Worker
  example `VERSION`. `TOKENLOCK_PHP`, `signin.js` (`TokenlockSignIn.version`) and the PHP file banners stay 0.6.3.

## 0.6.3 (safer matchers, a literal sign-in page, no cache without a hint; SDK and PHP drop-in 0.6.3)

- **Refused: a `RegExp` matcher with the `g` or `y` flag.** `protect`, `publicPaths`, `apiPaths` and `createMatcher()`
  throw `bad_config` for a global or sticky expression. Such an expression keeps `lastIndex` between tests, so a
  protected path could go unmatched on a later request and be let through unchecked. Other flags are fine. Accepted
  expressions are copied and `lastIndex` is reset before each test.
- **`signInPage` (PHP: `'sign_in_page'`) must be one literal path.** It must start with `/` and have no wildcards,
  `:params`, query, fragment, host, percent-escapes or trailing slash; anything else is `bad_config` at startup. The
  middleware leaves only that exact page open (canonical form, same case rule as `protect`), checked by comparison, not
  as a pattern. 0.6.2 compiled it as a pattern before checking `protect`, so `'/members/:path*'` or `'*'` could open a
  protected section.
- **PHP early block:** the built-in exclusion is the TOKENLOCK folder and the exact sign-in page. 0.6.2 used the sign-in
  page's folder plus `/*`, so `'sign_in_page' => '/signin'` excluded `/*` and the early block let every path through.
- **Token only verification cache (Node and PHP):** a good Token only answer is reused for at most the API's
  `cache_max_s` (never past the pass expiry, never more than 60 s). An answer without a usable `cache_max_s` (missing,
  not a finite number, or not above 0) is not cached; 0.6.2 kept it for 60 s. Approved Wallets answers are never cached,
  as before. `cache: false` / `'cache' => false` is the documented way to ask the API on every request.
- **New tests:** `test/sdk-063-review-fixes.test.mjs` and `php/test/sdk-063-review-fixes.php`. Existing cache and
  version assertions were updated to the new rules (each keeps the old line as a comment).
- Versions 0.6.3: `package.json`, `package-lock.json` (top-level), `src/core.ts` `VERSION`, `TOKENLOCK_PHP`, the
  Cloudflare Worker example `VERSION`, `signin.js` (`TokenlockSignIn.version`, and `signin.js?v=` through
  `TOKENLOCK_PHP`), the PHP file banners.

## 0.6.2 (PHP drop-in sign-in fix; SDK and PHP drop-in 0.6.2)

- **Fix: `php/tokenlock/signin.js` did not parse in 0.6.1**, so the Sign in button did nothing. In `safePath()` the
  character class held raw U+2028 and U+2029 line separators, which a regular expression literal cannot contain. They
  are now written as the escapes `\u2028\u2029`: the same characters are rejected, and `safePath()` still matches
  `tokenlock_safe_next()`. The script's other non-ASCII characters are now escapes too (the text shown is unchanged).
- **Cache-bust:** the sign-in page loads `/tokenlock/signin.js?v=` plus `TOKENLOCK_PHP`, so a browser or CDN never keeps the
  broken 0.6.1 file after the upgrade.
- **New tests:**
  - `test/shipped-js-ascii.test.mjs` refuses raw U+2028 / U+2029 or any other raw non-ASCII in shipped JavaScript: the
    PHP drop-in's scripts, `examples/`, and `dist/` once built.
  - `php/test/js-parse-062.mjs` runs `node --check` on every browser script in the PHP drop-in.
  - `php/test/signin-js-dom-062.mjs` loads `signin.js` in jsdom and checks that the button binds and a click opens the
    modal (devDependency `jsdom`).
  - `php/test/dropin-ui-061.mjs` H2 now parses the served `signin.js` instead of only matching text.
- The examples' few non-ASCII characters (comments and one message) are now ASCII or escapes.
- Versions 0.6.2: `package.json`, `package-lock.json` (top-level), `src/core.ts` `VERSION`, `TOKENLOCK_PHP`, the
  Cloudflare Worker example `VERSION`, `signin.js` (`TokenlockSignIn.version`).

## 0.6.1 (PHP drop-in sign-in UI for every access mode; SDK and PHP drop-in 0.6.1)

- **The PHP drop-in ships its own sign-in UI.** `tokenlock/signin.js` (global `TokenlockSignIn`) is the wallet modal of
  the hosted sign-in: dark modal with a close button, a two-column wallet grid (XCP Wallet, shown as "Bitcoin wallet",
  with the `xcp-wallet#discover` wait, then Unisat, Xverse, Leather and Horizon Wallet; "not detected" when absent),
  one-click sign, automatic submit after the signature, and "Paste a signature instead" (opened, with a note, when no
  wallet extension is found). `signin.php` no longer loads `gate.js` from another site.
- **Copy per access mode, decided on the server.** Token only (default, or a signed policy in token mode) keeps the
  0.6.0 wording and the hosted Token check: `/api/v1/gate/challenge` and `/api/v1/gate/signin` on `api_base`, then the pass
  goes to `session.php` as before. Approved wallets (signed policy v 2) and Approved wallets + TOKEN (signed policy v 1 in
  `registered_keys`) sign in on your server through the new `challenge.php` and `verify.php` (0.6.0 self-verify; the
  pass cookie is set only when the result is valid and has a pass). The browser never chooses the mode.
- **New `'self_verify'` config block** (`site_id`, `public_keys`, `pass_secret`, optional `holdings`, `assets`,
  `pass_ttl_seconds`, `refresh_seconds`, `ttl_seconds`), validated like every other option (unknown keys refused). Empty
  (the default) means Token only, exactly as in 0.6.0.
- **Fail closed:** with the signed policy missing, expired or invalid, or without GMP, the sign-in page has no button
  (503), `challenge.php` and `verify.php` answer 503 and nothing is granted.
- **Granted page:** `holders/index.php` follows the mode (lead, "Access: Approved wallet", "Held: …") and has an
  optional slot for your content or a video (`holders/content.php`, included only after the access check). New
  `tokenlock_ui_require()` locks a page in any mode; `tokenlock_ui_require_json()` is for a gated media passthrough (JSON
  401/403/503, never a redirect). See php/README.md.
- `tokenlock/.htaccess` also blocks `signin-ui.php`. Self-verify checks (`self-verify.php`) and the Node SDK's
  self-verify are unchanged from 0.6.0.
- Versions 0.6.1: `package.json`, `package-lock.json` (top-level), `src/core.ts` `VERSION`, `TOKENLOCK_PHP`, the
  Cloudflare Worker example `VERSION`.

## 0.6.0 (self-verify for Approved wallets; SDK and PHP drop-in 0.6.0)

- **Approved wallets in self-verify.** The signed policy from the TOKENLOCK API now has a second version for sites in
  Approved wallets: policy `v: 2` with `mode: "registered_keys"` and `token_required: false`. With a v2 policy the
  held-Token step is skipped and nothing else: request shape, `held` (still a list of asset names), the policy's validity
  window, the wallet's listing, status and expiry, its organization and, for a resource, its explicit routes, methods and
  environments are all checked as before. Per-wallet `assets` and the policy's `revoked_assets` have no effect in that
  mode. `evaluate()` has no option that skips the Token step; only a valid v2 policy does. Token only and Approved
  wallets + TOKEN (policy `v: 1`) are unchanged.
- **Validation.** A policy must be `v: 1` or `v: 2`. A v2 policy needs `mode: "registered_keys"` and `token_required`
  exactly `false`; a v1 policy must not carry `token_required` at all. `change_seq`, when present, must be a whole
  number ≥ 0; it is informational and never used for a decision. Anything else is `policy_invalid`.
- **`createChallenge({ approvedWallets: true })`** (PHP `'approved_wallets' => true`) creates a challenge that names no
  assets; its message reads `Requires: an approved wallet` (title and `Via: self-verify` unchanged), and the record and
  result carry `approved_wallets: true`. Only the boolean `true` is accepted, and it cannot be combined with `assets` or
  `anyName` (new code `bad_options`, 400). Without the option nothing changes (`asset_required` as before, no new field).
- **`verifySignIn`: `holdings` is optional.** With a v2 policy the holdings provider is never called, the visitor's
  `name` is ignored and the pass is issued with no assets (`h: []`) and the wallet's key id, with the same lifetime caps.
  An Approved wallets challenge with no policy configured answers `policy_required`; under a policy that requires a Token
  it answers `not_holder`. A Token sign-in with no `holdings` configured answers `lookup_failed`.
- **`verifyLocalPass`** is unchanged: a pass issued in Approved wallets is denied (`not_holder`) once the site requires a
  Token again, a Token pass is allowed under a v2 policy only while its wallet is active, and a pass stays bound to its
  key id.
- **Refresh safety.** A v2 policy that replaces a policy requiring a Token is accepted only with a strictly higher
  `state_version` (missing counts as -1); otherwise the refresh is refused with `policy_relaxation` (502) and the stricter
  policy stays in force. Going from v2 back to v1 is accepted. Rollback by `seq` is refused as before. The first load in
  a new process has nothing to compare with and is accepted on its signature. PHP: the policy cache record now keeps `v`
  (a record without it counts as v1), and a refused relaxation never falls back to the cached bundle.
- **Size limit.** A policy whose decoded payload is over 2 MiB (2,097,152 bytes) is `policy_invalid` ("Policy bundle is
  too large."), checked before the signature. PHP also refuses a fetched response body over 2 MiB + 64 KiB before
  decoding it.
- **Old versions refuse v2.** SDK 0.5.4, PHP drop-in 0.5.5 and earlier answer `policy_invalid` for a v2 policy and allow
  nothing. Upgrade before switching a self-verify site to Approved wallets.
- New export `MAX_POLICY_BYTES` (PHP `TOKENLOCK_SV_MAX_POLICY_BYTES`); new reason text for `policy_relaxation`.
- Authorization contract 1.3.0 (`AUTHORIZATION-CONTRACT.md`, `docs/authorization-vectors-v1.json`): 194 vectors, adding
  21 for Approved wallets. The vector runners build the v2 policy for vectors marked `token_required: false`.
- TOKENLOCK does not log self-verify decisions; keep your own log of sign-in and pass-check results if you need one.
- The Express and Next.js starters depend on `@tokenlock/sdk` `^0.6.0`, and the Cloudflare worker example reports 0.6.0.
- The PHP drop-in is **0.6.0** (`TOKENLOCK_PHP`) with the same changes, and includes the 0.5.5 TokenScan quantity
  handling. It is not in the npm tarball.

## 0.5.4 (wallet signature compatibility; PHP drop-in 0.5.4)

- **Freewallet**: signatures over the CRLF (`\r\n`) form of an LF challenge now verify in self-verify, as they already do on
  the hosted check. Every verifier tries the exact message first, then only its LF↔CRLF equivalent; nothing else is
  normalized, so a trailing space or newline still fails.
- **BIP-322 full**: a signature that is the whole serialized `to_sign` transaction is accepted when it is exactly the
  BIP-322 template for the address and message (`bc1q…`, `3…`, `bc1p…`); its witness is checked like a simple signature.
  Other transactions, a different prevout and script-path Taproot spends are rejected.
- **Signature encodings**: ASCII whitespace inside the signature (wrapped base64) is ignored; hex (optional `0x`) is accepted
  as a fallback after base64. Unicode spaces are no longer stripped (Node and PHP now behave the same).
- **Stricter**, the same in every verifier:
  - BIP-137 headers outside 27-42 are rejected;
  - BIP-322 ECDSA witnesses must be strict DER, low-S, with hash type 0x01;
  - a 65-byte Taproot signature must end in 0x01;
  - the address is used exactly as given: no trimming, lower-case bech32, at most 100 characters;
  - signatures over 4096 characters are refused without decoding.
- **Named format errors**: when a signature is refused for its format, `verifySignIn` answers `bad_signature` with
  `signature_format` (for example `base64_variant`) and a reason starting "Unsupported signature format:". New exports
  `signatureFormatProblem` and `FORMAT_PROBLEMS` (PHP: `tokenlock_signature_format_problem`, `tokenlock_format_problems`).
  The `code` is unchanged, so existing handling keeps working.
- Shared vectors: `test/fixtures/wallet-sig-vectors.json` (generator `scripts/gen-wallet-sig-vectors.mjs`), used by this SDK,
  the PHP drop-in and the hosted TOKENLOCK check, including the real Freewallet signature and reserved slots for real
  Electrum and Sparrow signatures. Spec: `docs/self-verify-spec.md` §2.
- The PHP drop-in is **0.5.4** (`TOKENLOCK_PHP`) with the same changes. It is not in the npm tarball; the zip at
  https://tokenlock.ai/tokenlock/tokenlock-php.zip is updated in a separate release.
- Publishing 0.5.4 also refreshes the npm page's repository link to https://github.com/pappyg45/tokenlock (already in
  `package.json`; npm only updates it on publish).
- API additions only: `signatureFormatProblem`, `FORMAT_PROBLEMS` and the optional `signature_format` field on sign-in results.

## PHP 0.5.3 (TOKENLOCK-named drop-in, matches SDK 0.5.3)

- The PHP drop-in is now **0.5.3** (`TOKENLOCK_PHP`). Same behavior as 0.5.1: default `'api_base'` and `gate.js` are
  https://tokenlock.ai; authorization, path matching and fail-closed checks are unchanged. Docs:
  https://tokenlock.ai/developers. Repository: https://github.com/pappyg45/tokenlock.
- `tokenlock_sv_tokenlock_provider()` is an alias of `tokenlock_sv_proveitonchain_provider()` (original name kept so
  existing call sites keep working). The Node package name in comments is `@tokenlock/sdk`.
- Not shipped in the npm tarball (`@tokenlock/sdk` 0.5.3 is unchanged). Download: https://tokenlock.ai/tokenlock/tokenlock-php.zip.

## 0.5.3 (new package name: @tokenlock/sdk)

- The SDK is now published as **`@tokenlock/sdk`**: `npm install @tokenlock/sdk`. Imports become `@tokenlock/sdk`,
  `@tokenlock/sdk/next`, `@tokenlock/sdk/express`, `@tokenlock/sdk/react` and `@tokenlock/sdk/self-verify`.
- No API change. The code, exports map, subpaths, defaults and fail-closed checks are the same as 0.5.2; only the
  package name, `VERSION` (0.5.3), the Cloudflare Worker example header, docs and examples change. Package `homepage`
  is https://tokenlock.ai.
- `@proveitonchain/tokenlock` is deprecated and gets no new releases. Installed copies (0.5.2 and earlier) keep working.
  Switch with `npm uninstall @proveitonchain/tokenlock && npm install @tokenlock/sdk` and update the import paths.
- The PHP drop-in was 0.5.1 in this npm release (not shipped in the tarball; only a comment naming the Node package changed). It was later released as PHP 0.5.3 (see the PHP 0.5.3 entry above).

## 0.5.2 (TOKENLOCK MCP and developer docs on tokenlock.ai)

- The TOKENLOCK-only MCP server is https://tokenlock.ai/mcp (Streamable HTTP, no API key). The four tools are
  `tokenlock_info`, `check_token_access`, `start_token_signin` and `finish_token_signin`. Setup and a Cursor example:
  https://tokenlock.ai/developers#mcp.
- README and package `homepage` point at https://tokenlock.ai/developers. Older changelog advisory links now use the
  same host (https://tokenlock.ai/security/advisories/2026-11-18).
- Not an authorization-behavior change: defaults, route matching, policies and fail-closed checks are the same as 0.5.1.
  The default API origin remains https://tokenlock.ai. The Cloudflare Worker example reports 0.5.2 (header only;
  behavior unchanged). The PHP drop-in stays at 0.5.1 (not shipped in the npm tarball; unchanged).


## 0.5.1 (default origin: tokenlock.ai)

- The default hosted API origin (`DEFAULT_API`, the React `apiBase`, self-verify `api`, the PHP drop-in's `api_base`,
  the Cloudflare Worker's `TOKENLOCK_API` fallback), the `gate.js` URL, and the dashboard, docs and advisory links are
  now https://tokenlock.ai.
- `TOKENLOCK_API` / `apiBase` / `api` / `api_base` still override the origin.
- Not an authorization-behavior change: route matching, policies and fail-closed checks are the same as 0.5.0.
- 0.5.0 clients that still use the previous default origin keep working: that host still serves the same
  `/api/v1/gate/*` and `/api/v1/tokenlock/*` routes.
- PHP drop-in 0.5.1 (`TOKENLOCK_PHP`), Cloudflare Worker template 0.5.1.

## 0.5.0 (security release; behavior changes)

> **Behavior change: read this before upgrading.** 0.5.0 is the security release prepared as 0.4.5 (0.4.5 was never
> published) plus fixes from later reviews (RC6, RC7). It is a minor version because it **denies inputs that 0.4.4
> accepted** and adds options. If you use **`anyName` / `any_name`** ("any name on Bitcoin"): numeric assets (`A…`, free
> to issue), subassets (`NAME.sub`) and a balance of a name the wallet does not own are now **rejected** (`bad_name` /
> `not_holder`); only a registered name (4–12 letters A–Z, not starting with A) that the wallet owns counts. More inputs
> are denied: `bad_name` (malformed names), `wrong_site` (a pass issued for another site, with the new `site` option),
> `bad_site` (a `site` option or challenge site that is not an `http(s)` origin, now the same in Node and PHP). Hosted:
> an entitlement revocation on a token-mode site now denies sign-in and verify (`entitlement_revoked`), as self-verify
> already did (contract 1.2.0). Dependencies on `^0.4.x` do not pick up 0.5.0: change them to `^0.5.0`.

Released as 0.5.0 instead of 0.4.5 (20 Nov 2026). The rest of this entry is the 0.4.5 security patch as reviewed:
no new features in it. Fixes one fail-open and one broken example reported by an external reviewer (19 Nov 2026). Regression
tests were written first and failed against npm 0.4.4 (`test/correction-045.test.mjs`: 5 of 9 failed;
`php/test/correction-045.php`: 19 of 33 failed; hosted `tests/tokenlock-correction-045.test.mjs`: 25 of 32 failed).

- **Missing permissions no longer grant every route** (external review). In 0.4.4 a registered key with no
  `permissions`, `permissions: null`, `permissions: {}` or `{ routes: null, methods: null }` (or just one of `routes` /
  `methods` missing or `null`) was read as `routes: ['*']`, `methods: ['*']`, so self-verify `evaluate()` /
  `verifyLocalPass()` (Node and PHP) and the hosted access check allowed, for example, `DELETE /private/admin`. Now a
  key's `routes` and `methods` must each be an explicit list of strings; otherwise any request with a resource is refused
  with `policy_invalid` for that key (other keys in the policy are unaffected). `[]` grants nothing, and `'*'` is a
  wildcard only when it is written explicitly. Identity-only checks do not read route permissions and are unchanged.
  (`environments`: see contract v1 below.) The Cloudflare worker does not interpret permissions (it enforces the hosted
  answer); only its version changes.
- **Enterprise example** (`examples/self-verify-enterprise.mjs`): `checkPass(pass, { path, method })` answered
  `bad_resource` because it always sent `environment: undefined`. It now sends `environment` only when one is given.
- Starter projects depend on `^0.5.0`.

### RC7 corrections (reviews of RC6)

- **`site` must be an `http(s)` origin in Node too** (auditor). Node's `createChallenge({ site })` and
  `verifyLocalPass({ site })` took the origin of any URL, so `ftp://`, `ws://`, `file:` or `javascript:` sites were accepted
  (a later mismatch answered `wrong_site`); PHP already refused them. Both now answer `bad_site`. Every case was denied
  before; this aligns the codes (12-input comparison: 0 differences).
- **Hosted: entitlement revocations on token-mode sites are enforced** (review finding Q1). The hosted
  service answered `200` to the revocation and then ignored it on verify and sign-in for token-mode sites, while signed
  self-verify policies carried it. Now hosted verify and gate sign-in deny a wallet whose every held token is revoked
  (`entitlement_revoked`); a path/method request on a token-mode site is still `policy_required`. Authorization contract
  1.2.0, vectors T01–T08.

### RC8 corrections (review of RC7)

- **Hosted: Redis-down 503 scoped to sites with access state.** In
  RC7, every token-mode site answered `503` on verify and sign-in while the access store (Redis) could not be read. Now a
  site gets a permanent flag on its site record the first time it has any access state (keys, revocations, settings,
  requests or durable backups; the flag is written before that state and is never removed). A flagged site still fails
  closed (`503`) during an outage; a site that never had access state is answered on its token rules alone, as before
  RC7. With the store up, every token-mode site's revocations are read and enforced, flagged or not. The SDK code,
  self-verify and the authorization contract are unchanged.
- Thanks to the external reviewer and the auditor for their reviews of this release.

### RC6 corrections (reviews of RC5)

- **"Any name on Bitcoin" means a registered name the wallet owns** (S1). Self-verify (Node and PHP) accepted
  any asset name with any positive balance, including numeric `A…` assets that anyone can issue for the network fee.
  Now, as on hosted sign-in, the name must be 4–12 letters A–Z, not starting with A, and the holdings provider must
  report ownership (`how: 'owner'`). Anything else answers `bad_name`; a balance of a name the wallet does not own answers
  `not_holder`. Assets the site lists still count with any positive balance. `staticProvider(map, owners)` /
  `tokenlock_sv_static_provider($map, $owners)` take an optional second argument for owned names.
- **`verifyLocalPass({ site })` / `tokenlock_sv_verify_local_pass(array('site' => …))`**: optional. A pass issued for
  another site (possible only when two sites share a `passSecret`) answers `wrong_site` and is never valid. Use one
  `passSecret` per site.
- **PHP policy cache** (`tokenlock_sv_signed_policy`): updates are serialized with a file lock and the bundle with the
  higher `seq` wins, so overlapping refreshes can no longer leave an older bundle on disk; a failed cache write removes
  the old record (or fails closed with `policy_cache_failed`), and the cached bundle is used as an outage fallback only
  while the cache directory is writable. In RC5 a revoked key could be allowed again from the older bundle.

### Identity selector (0.4.5 RC4)

- **`evaluate()` no longer reads `{ resource: { identityOnly: true } }` as an identity-only check** (external review of
  RC3). Node self-verify `evaluate()` took that malformed request as identity-only, so an active key with empty
  `routes`, `methods` and `environments` was allowed (token-mode and registered-key policies). It is now `bad_resource`.
  Identity-only is selected only by the top-level `identityOnly: true` with no `resource` (contract §2 step 1, now stated
  explicitly). `verifyLocalPass()`, the PHP drop-in, the Cloudflare worker and the hosted API already refused it.
  Contract vectors: new group I (54 vectors).

### Authorization contract 1.1 (added in 0.4.5 RC3)

Release candidate 3 closes two gaps found while reviewing RC2, before 0.4.5 is published. Contract:
[AUTHORIZATION-CONTRACT.md](AUTHORIZATION-CONTRACT.md) 1.1.0; upgrade checklist: [UPGRADE-0.4.5.md](UPGRADE-0.4.5.md).

- **Reactivating a key requires explicit grants (hosted).** Approving a revoked key now requires `routes`, `methods`,
  `environments` and `expires_at` (ISO date or `null`) in the request (`400 permissions_required` / `expiry_required`).
  RC2 reactivated it with its previous grants and expiry. The previous grants stay visible in the dashboard, for
  reference only; every input starts empty. No other path turns a revoked key active.
- **A successful change survives recovery (hosted).** A change answers `200` only when the journal, the snapshot and a
  separate revocation ledger all hold it;
  otherwise `503 not_durable` (the change is in effect now; repeat it until it answers `200`). When the live store is
  restored and the latest state cannot be established, every key that is not revoked is held (`pending_approval`) until
  an administrator re-approves it with explicit grants. A revoked key stays revoked through every recovery path.
- **An older backup cannot bring back revoked access (hosted).** The revocation ledger is kept apart from the backups;
  a restore that finds a key changed after the restored copy revokes it again (or holds it), and a lost site-wide
  change holds every key. A missing or unreadable ledger holds every key.
- **Concurrent changes cannot undo a revocation or a narrowing (hosted).** Changes for a site are serialized and
  version-checked (`409 site_busy` / `key_changed` / `state_changed`; nothing changed, retry). An admin change on a
  lost live store restores first instead of starting an empty state.
- **Unknown permission fields deny (Node, PHP, hosted).** `permissions` may contain only `routes`, `methods` and
  `environments`; any other field makes the key invalid (it was ignored, keeping the other grants). The hosted API also
  refuses a malformed `expires_at` (`400 bad_expiry`) or `assets` (`400 bad_assets`; it was dropped, removing the
  restriction).
- **`environments: []` grants no environment** (Node, PHP, hosted). It was the deprecated "any environment" form; write
  `['*']` for any environment. The hosted API has not created `[]` since RC2.

Tests were written first and failed against the frozen RC2 artifacts: contract vectors E07/E08 (Node, PHP and hosted) and
2,458 property violations in Node and PHP; hosted lifecycle tests (`tests/tokenlock-correction-045-rc3.test.mjs`) 28 of
34; hosted lifecycle properties (`tests/tokenlock-lifecycle-properties.test.mjs`) 242 violations. Further tests for the
durability, recovery, concurrency and field requirements were added first as well: unknown-field vectors F01-F04 (Node,
PHP and hosted allowed them), durability / termination / concurrency tests
(`tests/tokenlock-correction-045-rc3-durability.test.mjs`, 22 of 29 failing on RC2) and randomized recovery over six
recorded seeds (`tests/tokenlock-recovery-random.test.mjs`). Contract vectors: 111.

### Authorization contract v1 (added in 0.4.5 RC2)

The remaining implicit authorization defaults are removed, and one written rule now covers every integration:
[AUTHORIZATION-CONTRACT.md](AUTHORIZATION-CONTRACT.md) (normative, version 1.0.0). It comes with 89 shared test vectors
(`docs/authorization-vectors-v1.json`, run by Node, PHP, the Cloudflare worker and the hosted API) and seeded property
tests: removing, corrupting or narrowing authorization data never allows more. 1,952,768 evaluations per platform, same
input and decision digests in Node and PHP.

Tests were written first and failed against the frozen RC1 artifacts:
- Contract vectors: 5 of 89 failed in Node, PHP and hosted alike (G10, M06, M09, E02, E11).
- Property violations: 2,350 in Node and PHP, 6,324 hosted.
- Hosted RC2 regressions (`tests/tokenlock-correction-045-rc2.test.mjs`): 35 of 58 failed.

Changes:
- **`environments` is required** like `routes` and `methods`. Missing or `null` is `policy_invalid` (RC1 read it as any
  environment). `['*']` is any environment.
- **A restricted key denies a request with no environment** (`environment_not_allowed`). RC1 skipped the check when
  the request named none, so a key limited to `staging` worked anywhere the environment was left out.
- **A trailing slash is an exact route.** `'/api/'` matches only `/api`; RC1 read it as `/api/*`.
- **Hosted API:**
  - Resource checks need the site's secret key (`secret_key_required`). RC1 answered them for anyone with a pass, and
    took the environment from the caller.
  - Stored `expires_at` must be ISO 8601. A corrupted `99999` or `'2999'` no longer revives an expired key.
  - The admin API no longer fills in wildcards on create, update, rotate or request approval (`permissions_required` /
    `bad_permissions`).
  - Rotation requires an active key.
  - A request approval never revives a revoked key.
  - The signed policy carries stored values as-is.
  - The dashboard no longer prefills `*` and asks for grants when approving a request.

**MIGRATION.** Stored data is never rewritten. A read-only review of production found 15 keys, with no wildcard, no
`[]`, no missing field and no trailing-slash route. Check your own setup:
- **A key restricted to environments:** make sure every check names the environment. Set it in the guard
  (`environment`), the PHP drop-in (`'environment'` / `TOKENLOCK_ENVIRONMENT`) or the worker (`TOKENLOCK_ENVIRONMENT`).
- **`environments: []`:** grants no environment since RC3. Write `['*']` or a list of environments.
- **A hand-written policy key without `environments`:** add it.
- **A route written as `'/x/'` that was meant as a prefix:** write `'/x/*'`.
- **Code calling the hosted verify endpoint directly with path or method:** send `Authorization: Bearer sk_…` from your
  server.

## 0.4.4 (security correction)

No new features. Corrects validation gaps reported by an external reviewer and found by a widened audit that enumerates
every exported function (Node SDK, PHP drop-in, Cloudflare worker, hosted API) and fuzzes each one. 0.4.3 is deprecated
on npm. Regression tests were written first and failed against npm 0.4.3 (`test/correction-044.test.mjs`: 11 of 13
failed; `php/test/correction-044.php`: 31 of 45 failed; `test/fuzz-exports.test.mjs`: 332 findings; all pass on 0.4.4).
Advisory: https://tokenlock.ai/security/advisories/2026-11-18#correction-044

- **Self-verify `evaluate()` validates before any mode branch** (external review). 0.4.3 returned `allowed: true` from
  the token-mode branch before looking at the resource (a normal resource, `{ pth: '/private' }` or an array path).
  Now: the request is checked first (exactly one of a valid `resource` or `identityOnly: true`; unknown options,
  `null` or a missing resource are `bad_resource`), then `held` (must be a list of strings, else `bad_input`; `null` no
  longer skips the holdings check), then the policy, then the mode: a token-mode policy with a resource is
  `policy_required`.
- **Policy validity window enforced everywhere** (external review). An explicitly expired `localPolicy()` still
  authorized in 0.4.3 (only the signed-bundle path checked expiry). `validatePolicy()` now refuses `expires_at <= now`
  (`policy_expired`) and an `issued_at` more than 5 minutes ahead (`policy_invalid`, previously signed bundles only), and
  it runs on every use: `localPolicy().get()`, custom sources, `evaluate()`, `verifyLocalPass()`, `verifySignIn()`.
- **`verifyLocalPass()` checks `passSecret`** (widened audit): a missing, empty or short secret is `bad_secret`. 0.4.3
  verified passes forged with an empty HMAC key when `passSecret` was `''` (for example an unset environment variable).
- **`verifyLocalPass()` never answers `valid: true` before the pass is verified** (widened audit): a malformed path is
  checked first, and 0.4.3 answered `{ valid: true, allowed: false, code: 'bad_path' }` for any token, even garbage.
- **Cloudflare worker:** `strictCheck(answer, resource)` validates `resource` (a misspelled `{ pth }` matched an answer
  naming no path); `verify()` accepts only plain objects with own fields (inherited fields skipped the type checks).
- **`validateResource()`** reads own fields only.
- **Starters** (`examples/express`, `examples/next-app`): depend on `^0.4.4` (they said `^0.1.0`, which excludes 0.4.x),
  set `tokenOnly: true` (holder sites), and the Next members page calls `getPass(undefined, { identityOnly: true })`.
- **Docs:** `authorize()` without a resource is `bad_resource` with status 400 (the README said `resource_required`,
  status 0); PHP current version; identity-only guidance names `identityOnly: true`; the `policy_required` reason says
  to pass `{ identityOnly: true }` instead of "drop `resource`".

## 0.4.3 (security correction, breaking: explicit identity-only)

No new features. Corrects a fail-open found by the 0.4.2 production regression run: in 0.4.2 an unknown, mistyped,
empty, `null` or non-string resource field (for example `{ pth: '/admin' }` or `{ path: '' }`) was dropped and the call
became an identity-only check, which can answer `valid: true` for a protected resource. 0.4.2 is deprecated on npm.
Regression tests were written first and failed against 0.4.2 (`test/correction-043.test.mjs`: 6 of 8 failed on 0.4.2;
all pass on 0.4.3). Advisory: https://tokenlock.ai/security/advisories/2026-11-18#correction-043

- **One strict schema** (`validateResource`) for every authorization entry point: `verifyPass`, `getPass`, `authorize`,
  `TokenlockClient.verifyPass`, the Next.js helpers, the Express/Next middleware, the Cloudflare worker and
  `verifyLocalPass`/`evaluate`. Allowed fields: `path`, `method`, `environment`, `identityOnly`.
- **Refused (`TokenlockError` `code: 'bad_resource'`, before any network call):** unknown fields or options, a request
  that is not a plain object, a path without a method or a method without a path, values that are not strings, empty,
  whitespace-only or padded, `null`/`undefined` values, a method that is not 1–10 letters, an environment that is not
  1–30 of `A-Z a-z 0-9 _ . -`. Values are never truncated. A relative path or one that fails the canonical path rules
  answers `{ valid: false, code: 'bad_path' }`. A query string or fragment is dropped (path rules v1.1, unchanged).
- **Breaking: identity-only is explicit.** `verifyPass(pass, { secretKey, identityOnly: true })`,
  `getPass(req, { identityOnly: true })`, `client.verifyPass(pass, { identityOnly: true })`,
  `verifyLocalPass(pass, { passSecret, identityOnly: true })`. Calling these with no resource now throws
  `bad_resource` (self-verify answers `bad_resource`) instead of silently doing an identity check. `identityOnly` must
  be exactly `true` and alone. `authorize()` always needs `{ path, method }`. On the wire an identity check sends
  `identity_only: true`.
- **Middleware / worker:** the resource is built from the request; an unset environment is omitted (never sent as
  `null` or `''`); an invalid `environment` option or `TOKENLOCK_ENVIRONMENT` is `bad_config`. A request whose method
  is not a plain HTTP method name is denied.
- **Interface audit fixes (path patterns):** an Express/Next `protect`, `publicPaths` or `apiPaths` string without a
  leading `/` (e.g. `'api/*'`) matched nothing and silently left those paths unprotected; it is now `bad_config` at
  startup. In the Cloudflare worker, a `TOKENLOCK_PROTECT` / `TOKENLOCK_API_PATHS` entry that is not a plain path prefix
  (`/api/*`, `/api/:path*`, `api`) is `bad_config` and every request is refused (500) until fixed.
- **Docs:** 0.4.2 said "unknown options are refused"; that held for the middleware only. Since 0.4.3 it holds for every
  authorization call.

## 0.4.2 (security hardening, breaking: removed options)

No new features. Removes every configuration that could weaken fail-closed behavior and adds denial checks for
invalid configuration, stale or malformed policies, malformed backend answers and conflicting decisions. Regression
tests were written first and failed against 0.4.1 (`test/hardening-042.test.mjs`: 26 of 30 failed on 0.4.1, 30 of 30
pass on 0.4.2).

- **Breaking, removed:** `failOpen` and `checkResource` (any value) and `strict: false` (loose mode) are configuration
  errors (`TokenlockError`, `code: 'bad_config'`) on `TokenlockClient`, `verifyPass`, `getPass`, `authorize` and the
  Express/Next middleware. The `x-tokenlock: fail-open` header is gone. The path, method and environment are always sent.
- **Configuration validation:** the middleware refuses unknown options (typos), wrong types (`tokenOnly: 'false'` was
  truthy in 0.4.1), a missing or malformed secret key, an empty `protect` and a missing `signInPage`. The client checks
  `timeoutMs`, `cache`, `apiBase`, `fetch` and the secret key format.
- **Answers:** capped at 64 KiB; a 2xx answer that is not a JSON object is `bad_answer` (502 → protected requests get
  503). Identity checks are strict too. New denials: `valid: true` with a `code`, `error` or `identity_valid` other than
  true; `allowed` present and not `true`; `access.reason` other than `ok`; non-ISO `expires_at`; `assets_held` not a list;
  any resource echo that is not an object or names another resource (both echoes are checked); an identity answer that
  names a resource. Registered-key answers are never cached.
- **Self-verify:** `validatePolicy` (signed bundles and `localPolicy`): integer `seq` ≥ 0, ISO `issued_at`/`expires_at`,
  `issued_at` at most 5 min in the future, `mode` `token`|`registered_keys`, list-typed `orgs`/`revoked_assets`/`keys`
  and permissions, known key status, parseable key expiry. Malformed → `policy_invalid`. `evaluate` denies malformed
  input; an unparseable key expiry is `key_expired`. The hosted holdings provider requires a boolean `held`;
  `requireAgreement` refuses non-boolean answers.
- **Cloudflare worker example:** `TOKENLOCK_FAIL_OPEN`, `TOKENLOCK_CHECK_RESOURCE`, `TOKENLOCK_STRICT` (any value), a
  missing or non-`sk_` secret, invalid `TOKENLOCK_TOKEN_ONLY`/`TOKENLOCK_TIMEOUT_MS`/`TOKENLOCK_API` → `500 bad_config`
  on protected paths and the session endpoint. Fail-closed fetch timeout (`TOKENLOCK_TIMEOUT_MS`, default 8000) → `503`.
  Same answer checks as the SDK. Client header `cf-worker/0.4.2`.
- **Hosted API (deployed with this release):** a storage error reading a site's settings is `503` and is not cached
  (0.4.1 cached it as "no site", which with the Redis access state also missing produced a token-only answer for a
  registered-keys site); access decisions use the site document just loaded for the secret key; malformed access state
  or key records deny; the `TOKENLOCK_LEGACY_RESOURCE_COMPAT` emergency switch was removed.
- PHP drop-in 0.4.2 ships the same changes.

## 0.4.1 (documentation only)

No code changes from 0.4.0: same authorization logic, same tests. Only the version string (`VERSION`, client header
`js/0.4.1`) and the documents changed. 0.4.1 is the stable security baseline.

- README: the hosted API answers `policy_required` to every client version, SDK and PHP 0.2.x/0.3.x included (since
  18 Nov 2026, 9:03 PM PT). The 0.4.0 package still said legacy clients got the old answer.
- README: new "Fail-closed guarantee" section listing what denies by default (no policy, legacy clients, `tokenOnly`
  on a registered-keys site, API unreachable / 5xx / timeout, policy or holdings lookup failures) and the explicit
  opt-outs that weaken it (`failOpen: true`, `checkResource: false`, the hosted holdings re-check grace window).
- PHP drop-in 0.4.1 ships the same way: documentation and version string only.

## 0.4.0 (security, breaking: explicit route authorization)

Fixes [security advisory 2026-11-18](https://tokenlock.ai/security/advisories/2026-11-18). No route, method or
environment is authorized unless a policy explicitly permits it, in the hosted client, the middleware, self-verify and
the Cloudflare worker example. Identity-only checks are unchanged. See "Upgrading to 0.4.0" in the README.

- **Hosted verification:** a resource on a token-only site (no registered keys, so no route policy) now answers
  `{ valid: false, allowed: false, code: 'policy_required', identity_valid: true }`. 0.3.x accepted the API's
  `allowed: true` answer, so `verifyPass(pass, { path })`, `getPass(req, { path })` and `authorize(...)` reported a route
  as authorized when nothing had checked it. The SDK enforces this itself (strict and loose), and the hosted API now
  answers the same way to 0.4.0 clients and direct calls.
- **Middleware (Next, Express):** new `tokenOnly` option. **Breaking:** without it, a token-only site answers
  `403 policy_required` on protected paths (logged once). With `tokenOnly: true` the middleware checks identity and
  token; if the site has registered keys it still checks the route.
- **Self-verify:** a token-mode policy with a `resource` answers `policy_required` (0.3.3 and earlier: `allowed: true`).
  Results carry `identity_valid`.
- **Cloudflare worker example:** same rules; `TOKENLOCK_TOKEN_ONLY = "1"` for token-only sites. Client header `cf-worker/0.4.0`.
- Strict checks no longer report `code: 'ok'` on an answer with `allowed: false` (now `not_allowed`).
- Tests: shared authorization matrix `test/fixtures/authz-matrix.json` (11 cases), run by Node self-verify,
  PHP self-verify, and the hosted API through the raw API, this SDK's client and the PHP client.

## 0.3.3 (fixes from external review)

- **Self-verify: a `resource` now requires a `policy`.** `verifyLocalPass(pass, { passSecret, resource })` with no `policy` returned `allowed: true` in 0.3.2, which could be read as "route, method and environment were checked". It now returns `{ valid: false, allowed: false, code: 'policy_required' }` (a configuration error, never an allow). Identity-only checks (no `resource`) still work without a policy.
- **`signedPolicy` retry backoff.** After a failed load, the next attempt waits 5 s, doubling up to `refreshSeconds` (options `retryMinSeconds`, `retryMaxSeconds`); calls in between answer at once from the cached bundle or with the last error, and concurrent calls share one in-flight load. Three immediate calls during an initial outage now make one load attempt (0.3.2: three). New `status()` reports `failures`, `last_error` and `next_retry_at`. Fixes the 0.3.0 known limit below.
- Docs: the revocation table is split into key revocation, permission changes and holdings changes. Only admin changes to registered keys are 0 s on hosted strict / `cache: false`; token transfers follow the hosted `recheck_holdings_s` (300 s default) even with `cache: false`, and self-verify passes keep their holdings until they expire.
- Docs: the enterprise self-verify example comment no longer says failed refreshes retry every 60 s.
- Docs: `verifyPass` lists every `TokenlockError` (missing configuration, non-2xx HTTP responses, network errors and timeouts), with a custom-server error-handling example.
- Tests: `test/review3.test.mjs` (9 tests) reproduces each finding against 0.3.2 and covers the fixes.

## 0.3.2 (docs)

- Docs: corrected strict-mode logging wording.

## 0.3.1 (docs and examples)

- Next.js quickstart `config.matcher` is now the broad pattern already used in the shipped example (`/((?!_next/static|_next/image|favicon.ico).*)`). TOKENLOCK's `protect` option decides which application paths are locked. A narrow, case-sensitive Next matcher such as `['/members/:path*']` is no longer shown as a copy-and-paste default.
- README documents hosted decision-log coverage, including authorized `pass_check` rows, cache hits (not hosted-logged), self-verify (not hosted-logged; no `onDecision` hook yet), and logging-failure behavior (access still proceeds; webhook is one POST, 3 s, no retries).
- New complete enterprise self-verify example (`examples/self-verify-enterprise.mjs`) with a pinned policy-signing key, signed policy source, path/method/environment, enforcement of both `valid` and `allowed`, and fail-closed handling for an expired policy bundle and an unavailable holdings provider.
- Revocation timing table now labels the zero-cache strict row as hosted verification and lists self-verify refresh (60 s default) and bundle expiry (600 s default) separately.
- Changelog 0.2.2 wording: "AI-assisted review findings and regression fixes." Trust table: `localPolicy` + your node does not require TOKENLOCK-hosted verification or an external holdings provider; you still depend on your own software and node infrastructure.

## 0.3.0 (preview: self-verify)

- **New entry `@proveitonchain/tokenlock/self-verify`** (spec v1, `docs/self-verify-spec.md`): `createChallenge`, `verifySignIn`, `issuePass` / `verifyLocalPass` (`tl3.` passes keyed by your secret).
- **Local signature check** `verifyMessageSignature`: BIP-322 simple (P2WPKH, P2SH-P2WPKH, P2TR) and legacy BIP-137 / Electrum (P2PKH, P2SH-P2WPKH, P2WPKH, P2TR). It matches the hosted check on 396 shared vectors.
- **Nonce stores**: `memoryNonceStore`, `fileNonceStore` (atomic rename), `redisNonceStore` (SET NX PX + GETDEL). Each nonce works once, even when a sign-in fails.
- **Holdings providers**: `proveitonchainProvider`, `tokenscanProvider`, `httpJsonProvider`, `staticProvider`, `firstAvailable`, `requireAgreement`. All fail closed.
- **Signed policy bundles**: `verifyPolicyBundle` (BIP-340, pinned `kid`, site, expiry, rollback), `signedPolicy` (refresh 60 s, cached until expiry, then fail closed), `localPolicy`, `evaluate` (same rules as the hosted API, path rules v1.1).
- Shared fixtures for Node and PHP: `test/fixtures/sig-vectors.json`, `policy-bundle.json`, `signin-vectors.json`.
- Includes every 0.2.2 security fix (below).
- **PHP early block** (`tokenlock/early.php`): a malformed or ambiguous path gets 400 only if some reading of it could reach a protected path; other malformed URLs are left to your app. Protected paths keep the strict 0.2.2 rules.
- Known limit: while the policy endpoint is down, `signedPolicy` retries on every call after the refresh interval, with no backoff.


## 0.2.2 (security: AI-assisted review findings and regression fixes)

- **Path rules v1.1: ambiguous paths are rejected with 400 `bad_path`**, not resolved: any `;` (path parameters), any `.` or `..` segment, and encoded dots or semicolons (`%2e`, `%3b`). In 0.2.1, `/admin/..` was resolved to `/` (unprotected) while Express and PHP routers served it as `/admin`, so a protected prefix could be reached without a pass. Same rules in Express, Next.js, the Cloudflare example, the PHP drop-in and the API.
- **Cache key collision fixed**: the resource sent to the API, the cache key and the answer check all use one form, the canonical path lowercased (`resourcePath()`). The key also includes the secret key and API (site), method, environment and mode. Every cache hit is checked again against the request; a hit that doesn't match is dropped. Loose mode now refuses an answer that echoes a different resource.
- **Open redirects through `?next=` fixed**: `safeNext()` allows only a relative path with a single leading `/`; it refuses `//`, `/\`, any backslash, control characters, schemes and encoded variants (decoded up to three times). The Cloudflare and Express example sign-in pages now check `next` in the browser with the same function; the PHP sign-in page and `tokenlock_safe_next()` use the same rules.
- **Cloudflare example: denials keep their reason** (`route_not_allowed`, `key_revoked`, …) and answer 403, the same as the Node adapters. Only a malformed answer is `incomplete_answer`.
- Tests: shared `next-vectors.json`; equivalence matrix compares denial reasons, not just status; app-level integration matrix (`test/integration/`: Express 4 and 5, Next.js app router + middleware, PHP built-in server, Cloudflare worker in Miniflare).
- Docs: proxy/CDN guidance, and what these client-side tests don't establish (hosted-service security, tenant isolation).

## 0.2.1 (security)

- **Paths are matched in canonical form, case-insensitively** (Express, Next.js, Cloudflare example, PHP and the API). `/ADMIN`, `/admin/`, `//admin`, `/%61dmin`, `/admin;x`, `/./admin` all match `/admin`; encoded slashes/backslashes/NUL/`%25`, raw backslashes and `..` above the root are rejected with 400. New `canonicalPath()`; `createMatcher(…, { caseSensitive })`.
- **Strict mode, on by default**: an answer counts only if complete and `allowed: true` for exactly the requested path, method and environment (echoed by the API). `strict: true` with `failOpen` or `checkResource: false` throws at startup; those options without `strict` turn it off with a warning.
- **No caching of registered-key answers in strict mode** (revocation window 0). New `cache: false` option. `clearCache(pass)` now clears every route cached for that pass.
- **API mode**: `Accept: application/json` or `apiPaths` get JSON `401`/`403`/`400`/`503` with `{ error, code, reason, correlation_id }` for every denial.
- **Next.js**: `getPass()` forwards `{ path, method, environment }`; new `authorize()` (strict, uncached). Example middleware uses a broad matcher.
- **Cloudflare example** sends path, method and environment and checks `allowed` and the echoed resource; fails closed with 503.
- Docs: bearer-pass session model, exact revocation window, path rules.
