# @tokenlock/sdk

**Zero-trust access for the token era.**

Control what your partners and their AI agents can access. Give a vendor access to a private portal, or let its agent read one API endpoint. Your partner signs in with a Bitcoin wallet. You choose which wallets qualify and what each can do. Your content stays on your server.

Visitors sign a one-time message with TOKENLOCK Authenticator, XCP Wallet, Unisat, Xverse, Leather and Horizon Wallet. Any Bitcoin wallet that signs BIP-322 messages works too. Nothing is paid or sent, and the private key never leaves the wallet or the app. They get a short-lived pass. Your middleware checks the pass with your secret key on every request to a locked path. You can revoke a pass, or sign a wallet out everywhere, from the [dashboard](https://tokenlock.ai/dashboard). For a Token only site that needs that revoke to take effect on the very next request, set `cache: false`.

You choose the access rule in the dashboard, not in code:

- **Approved Wallets** — choose which Bitcoin wallets can sign in. Wallet approval is enough.
- **Approved Wallets + TOKEN** — require an Approved Wallet to also hold a Token you accept for that wallet.
- **Token only** — let anyone whose wallet holds an accepted Token sign in. There's no wallet list to maintain.

## Do your own check

Every access mode can run the sign-in and the Token check on your own server. You pick the balance servers: the TOKENLOCK preset, public servers, or your own node. Passes and failures land in your own sign-in log. The hosted check stays available if you'd rather not run it yourself.

How to turn it on: [Token checks on your own server](docs/token-check-setup.md) and [the sign-in log setup guide](docs/signin-log-setup.md).
From 0.6.11 the list of Approved Wallets can live on your server too: [Approved Wallets on your own server](#0611-approved-wallets-on-your-own-server-npm-and-php-drop-in).
From 0.6.12 passes end when the access rules change, and the list can be signed by its owner: [0.6.12](#0612-passes-follow-the-access-rules-owner-signed-lists-npm-and-php-drop-in).
From 0.6.13 the sign-in popup offers TOKENLOCK Authenticator first: [QR sign-in on your own server](#0613-tokenlock-authenticator-in-the-sign-in-popup).

[Try access demo](https://tokenlock.ai/). Questions: [hello@tokenlock.ai](mailto:hello@tokenlock.ai).

- Next.js middleware + route handlers, Express middleware, a React button, and a Cloudflare Worker template
- TypeScript, ESM + CommonJS, zero dependencies

## 1. Get your keys

Sign in at **https://tokenlock.ai/dashboard**, add your site (its address, e.g. `https://yoursite.com`, plus `http://localhost:3000` while developing) and choose the access rule: Approved Wallets, Approved Wallets + TOKEN, or Token only. You get:

- `pk_…` publishable site key, safe in the browser
- `sk_…` secret key, server only, shown once

```bash
NEXT_PUBLIC_TOKENLOCK_SITE_KEY=pk_…
TOKENLOCK_SECRET_KEY=sk_…
```

## 0.6.13: TOKENLOCK Authenticator in the sign-in popup

**What the visitor sees.** The sign-in popup lists TOKENLOCK Authenticator first, then XCP Wallet, Unisat, Xverse,
Leather and Horizon Wallet, then "Paste a signature instead" as before. On a computer, a click shows a QR code and a
match code; the visitor scans it with TOKENLOCK Authenticator, checks that the match code is the same on both screens,
and signs with the app's signing key. On an iPhone the tap opens the app directly. The popup shows "Verified" and then
ends the way a wallet sign-in ends. The message signed, the signature checks, the pass, the 10-minute nonce and the 24 h
pass limit are unchanged.

**Hosted sites (Token only, Approved Wallets, Approved Wallets + TOKEN through tokenlock.ai): nothing to do.** The popup
is hosted `gate.js`; `<SignInWithBitcoin />`, the Next.js and Express examples and the Cloudflare Worker get the button
from it.

**PHP drop-in.** Upload the whole `tokenlock/` folder from this release (new files `qr.php`, `qr-lib.php` and
`qrcode.js`; `signin.js` and `signin-ui.php` must come from the same release). The button is on by default. Settings in
`config.php`: `'qr_relay' => 'hosted'` (default), `false` (no button) or your relay's https origin (experimental);
`'qr_store' => 'file'` (default), `'sqlite'` or `'redis'` (with `'qr_redis'`); `'qr_dir'` (default
`<tokenlock-data>/qr`). A wrong value is a configuration error (500, the reason in the error log), never a silent
default. Needs PHP's `curl` for the relay call; the sqlite store needs `pdo_sqlite`. See `php/README.md`.

**Node (self-verify).** `@tokenlock/sdk/qr` (new subpath, zero dependencies) adds the three routes the popup calls:

```ts
import { tokenSelfVerify, localApprovedWallets, fileNonceStore } from '@tokenlock/sdk/self-verify';
import { qrSessions, fileQrStore } from '@tokenlock/sdk/qr';

const verifier = tokenSelfVerify({ site: 'https://shop.example', store: fileNonceStore('/var/lib/shop/nonces'),
  passSecret: process.env.TOKENLOCK_PASS_SECRET!, mode: 'wallets', policy: localApprovedWallets({ mode: 'wallets', file: '/var/lib/shop/approved-wallets.txt' }) });
const qr = qrSessions({ verifier, site: 'https://shop.example', siteName: 'Shop', store: fileQrStore('/var/lib/shop/qr') });
app.use('/api/tokenlock/qr', qr.express()); // POST /create, GET /:id/status, POST /:id/claim (same origin only)
```

The claim answers what `verifier.verify()` answers (the pass), once. On the page, hosted `gate.js` 1.2.0 shows the
button with `ProveItGate.renderSigner(box, { message, onSigned, qr: { mode: 'own', base: '/api/tokenlock/qr', done } })`.
Full example: `examples/self-verify-qr/`. Stores: `memoryQrStore()`, `fileQrStore(dir)`, `redisQrStore(client)`.

**`qrRelay` / `qr_relay`.**

- `'hosted'` (default): the phone talks to TOKENLOCK's hosted mailbox; your server posts its challenge there, reads
  the signature back and checks everything itself (signature, Approved Wallets, Token balances on your servers, its own
  single-use nonce) and issues its own pass. The mailbox never decides. The QR hand-off sends your site's address, the
  one-time sign-in message and the visitor's signature to tokenlock.ai. Nothing else. Set
  `qrRelay: false` to turn the button off.
- `false`: no TOKENLOCK Authenticator button; the routes answer 404 `qr_off`.
- `'https://relay.example.com'` (experimental): your server answers the app's two routes itself (Node `qr.appExpress()`;
  PHP rewrite lines in `php/README.md`). Needs a TOKENLOCK Authenticator build that allows your host; today's app only
  opens tokenlock.ai.

**Limits.** A sign-in lasts 10 minutes and is used once; tokenlock.ai deletes the hand-off 2 minutes after that (12 minutes at most). The app is iPhone only; elsewhere the popup shows the QR code.
A site set to accept any name (`any_name`) shows the button disabled ("not available here").

## 0.6.12: passes follow the access rules; owner-signed lists (npm and PHP drop-in)

- **Passes end when the access rules change.** Every local pass (`tl3`, from `verifySignIn`, `tokenSelfVerify` or the
  PHP drop-in) now carries `f`, a fingerprint of the rules in force when it was issued: the mode, the required Token(s)
  (normalized, as a set) and the Approved Wallets with each one's status. `verifyLocalPass`, `tokenRecheck` and
  `tokenSelfVerify().checkPass` work it out again on every check and refuse the pass with `pass_policy_changed` ("This
  site's access rules changed since you signed in. Sign in again.") when it differs or is missing. Changing the Token,
  adding, removing or revoking an Approved Wallet, or switching the mode signs everyone out once; writing the same Token
  in another case or order, or the same list in another order, does not. The pass re-issued after a Token re-check keeps
  its `f`. **Passes issued by 0.6.11 or older have no `f` and are refused after the upgrade: visitors sign in once
  more.** If you mint passes yourself with `issuePass`, add `f: passFingerprint(policy)` (exported, with
  `passFingerprintText`). Hosted Token only (`pp1` passes, checked by tokenlock.ai) is not covered: see the CHANGELOG.
- **Owner-signed lists (`requireSigned`).** `localApprovedWallets({ mode, file, requireSigned: true, ownerAddresses,
  signatureFile, serialFile, site })` accepts the list only when one of `ownerAddresses` signed it with a normal wallet
  message signature (BIP-322 or legacy). The signed text is `approvedWalletsText({ serial, site, network, mode, tokens,
  addresses })`, byte-for-byte the same as the PHP drop-in's (`php/tools/approved-wallets-text.php` prints it offline).
  The signature file holds `serial: N` and `signature: …`. The highest accepted serial is kept in `serialFile`; a lower
  one is refused (`approved_wallets_rollback`), the same one is accepted with the same list. A missing signature is
  `approved_wallets_unsigned`, a signature that does not match the list, site, mode, Token(s) and serial from an owner
  address is `approved_wallets_bad_signature`. `ownerAddresses`, `signatureFile`, `serialFile` and `site` without
  `requireSigned: true` are refused (`approved_wallets_invalid`), so a signature is never assumed to be checked when it
  is not. No signing key is ever in the SDK. `serialFile` holds the serial and the SHA-256 of the signed text: the same
  serial with other content is refused too (`approved_wallets_rollback`), and an empty or unreadable file is
  `approved_wallets_invalid`. Rollback protection lives only in that file: keep it safe, and after restoring or moving
  it, raise the serial and sign again. Writes are a temp file and a rename, queued within one process; give each process
  its own `serialFile` (Node has no file lock).
- **Token only passes need the Token only check.** A pass from `tokenSelfVerify` in Token only mode carries the
  fingerprint of the site's Token(s). Check it with `checkPass()` / `tokenRecheck()`, or with
  `verifyLocalPass(pass, { passSecret, site, identityOnly: true, fingerprint: passFingerprint(null, { mode: 'token',
  tokens: ['YOURTOKEN'] }) })`. Plain `verifyLocalPass` with no policy and no `fingerprint` refuses it
  (`pass_policy_changed`); it stays fail closed. The log viewer's `selfVerifyIdentity()` takes the same `fingerprint`.
- **Options checked at setup:** `localApprovedWallets()` given an array, a string, a number or an object with only
  unknown keys throws `approved_wallets_invalid` at once.

## 0.6.11: Approved Wallets on your own server (npm and PHP drop-in)

Token only with "Do your own check" was already independent of tokenlock.ai. From 0.6.11, Approved Wallets and
Approved Wallets + TOKEN can be too: the list of Approved Wallets comes from your code or a file on your server, and
nothing is fetched from tokenlock.ai. Default behaviour is unchanged: nothing below turns on unless you set it.

```ts
import { localApprovedWallets, tokenSelfVerify, verifyLocalPass, memoryNonceStore } from '@tokenlock/sdk/self-verify';

const policy = localApprovedWallets({ mode: 'wallets', addresses: ['bc1q…'] }); // or file: '/srv/approved-wallets.txt'
const tl = tokenSelfVerify({ site: 'https://example.com', store: memoryNonceStore(), passSecret: process.env.PASS_SECRET!, mode: 'wallets', policy });
// challenge() and verify() as for Token only; on each protected request:
const v = await verifyLocalPass(pass, { passSecret: process.env.PASS_SECRET!, policy, site: 'https://example.com', resource: { path, method } });
```

- **Approved Wallets:** `mode: 'wallets'` (new in `tokenSelfVerify`): no Token is asked for and no balance is read.
- **Approved Wallets + TOKEN:** `localApprovedWallets({ mode: 'wallets_token', addresses, assets: ['TOKENLOCK'] })` (`assets` is required in this mode) with
  `tokenSelfVerify({ mode: 'wallets_token', policy, tokenCheck: { servers: … } })`: the Token balance comes from the
  balance servers you choose.
- **The list:** `addresses`, a plain `file` (one Bitcoin address a line, `#` starts a comment; refused when it is a
  symlink, writable by group or others, or over 256 KiB), or both. It is read again on every check, so an Approved
  Wallet you remove is refused at once. Each listed wallet may open every route (`'*'`); for rules per route, use
  `localPolicy()` with your own keys.
- **Fails closed:** an empty list (`approved_wallets_empty`), a line that is not a Bitcoin address of your `network`,
  a duplicate, or an unsafe file (`approved_wallets_invalid`) refuses every sign-in and every pass. It never lets
  everyone in.
- **Same rules as the PHP drop-in** (`'approved_wallets_local'` in `config.php`; see `php/README.md`, "Approved Wallets
  on your own server"): the same parsing, address normalization, key ids and refusals, checked against shared test
  vectors. Sign-in log events carry `extra.policy_source` (`local` or `tokenlock`), and the CSV has a `policy_source`
  column at the end.
- `signedPolicy()` (the signed list from tokenlock.ai) stays available as an optional source.

## 0.6.9: Token checks and a sign-in log on your own server (npm and PHP drop-in)

npm `@tokenlock/sdk` and the PHP drop-in are both **0.6.9** (npm 0.6.7 and 0.6.8 were never published; their changes ship here). Default behaviour is unchanged: nothing below turns on unless you set it.

- **Token checks on your own server (new, opt-in):** Token only and Approved Wallets + TOKEN sites can check the Token on their own server against balance servers they choose (TOKENLOCK's lookup by default, public Counterparty API servers, their own node, or any JSON URL), with ordered fallback or N-of-M agreement, failing closed. PHP: a `token_check` block or a settings file outside the web root. npm: `tokenSelfVerify` / `tokenCheckProvider` in `@tokenlock/sdk/self-verify`, plus the edge-safe `@tokenlock/sdk/token-check`. See [docs/token-check-setup.md](docs/token-check-setup.md).
- **Sign-in log on your own server:** sign-ins your server checks itself never reach TOKENLOCK, so your server keeps its own log of them (TOKENLOCK never sees it; since 0.6.10 it keeps hashed IPs only unless you opt in to full IPs). No access decision changes.
- **PHP drop-in:** on by default when a folder above the web root is writable, with an owner-only viewer at `tokenlock/log.php`. See `php/README.md`, "Local sign-in log".
- **npm (new, opt-in):** `@tokenlock/sdk/signin-log` (`createSigninLog`, `kvLog` for Vercel KV / Upstash / Redis, `webhookLog`, the admin-only `signinLogViewer`) and `@tokenlock/sdk/signin-log/node` (`fileLog`, `selfVerifyIdentity`). Pass `signinLog: log` (and `request`) to `createChallenge`, `verifySignIn` and `verifyLocalPass`, or to the Next.js and Express adapters. Same records as the PHP drop-in (schema 1, SHA-256 chain per month, same CSV). Logging never blocks or fails a sign-in.
- Setup guide for site owners (PHP and npm): [docs/signin-log-setup.md](docs/signin-log-setup.md).

## 0.6.7: PHP drop-in copy (Approved Wallets + TOKEN heading; Token only footnote)

npm `@tokenlock/sdk` stays **0.6.6**. The PHP drop-in is **0.6.7**: the Approved Wallets + TOKEN sign-in card heading is "Approved Wallets + TOKEN" (was "Approved Wallets only"), and the Token only footnote says "held a Token on Bitcoin" (was lowercase "token"). The signed line `Requires: an approved wallet` is unchanged.

## 0.6.6: sign-in errors that name the cause; Token only settings fix

Current release: npm `@tokenlock/sdk` **0.6.13**, PHP drop-in **0.6.13**. No access decision changes:

- **Self-verify reasons (Node and PHP, the same text):** `not_registered` reads "This wallet is not an Approved Wallet
  for this site." (Node used older wording), and the Approved Wallets sign-in with no policy configured reads "This
  sign-in is for Approved Wallets, and no access policy is configured to list them." The signed challenge line
  `Requires: an approved wallet` is unchanged.
- **PHP drop-in sign-in page:** when the access policy cannot be used, the page shows a neutral "Sign-in unavailable"
  card and names the cause (the policy could not be loaded, is out of date, could not be read, an update was refused,
  the cache is not writable, GMP is off, the settings are invalid) instead of the Approved Wallets card and "Try again
  in a minute". The challenge and verify JSON `error` is the same text. Still fails closed.
- **tokenlock.ai (hosted):** choosing Token only in the dashboard now always leaves a site whose access policy can be
  signed. Before, switching from Approved Wallets to Token only could leave a settings pair the policy endpoint refuses
  (503 `access_unavailable`), which a self-verify page reported as "Sign-in is not available right now."

## 0.6.5: wording (Approved Wallets sign-in message, XCP Wallet button)

Release: npm `@tokenlock/sdk` **0.6.5**, PHP drop-in **0.6.4**. Wording only; no access decision changes:

- **Approved Wallets sign-in message.** A self-verify challenge that asks for no Token (Approved Wallets) now starts
  with `Sign in with your wallet`, in Node (`buildMessage`) and PHP alike. Token modes (Token only, Approved Wallets +
  TOKEN) still start with `Sign in with your Token`. The other lines and their order are unchanged. A challenge issued
  before you upgrade and still open (10 minutes by default) no longer verifies; the visitor signs in again.
- **PHP drop-in:** the refusal for a wallet that is not on the list reads "This wallet is not an Approved Wallet for
  this site.", and the first wallet button reads "XCP Wallet".

## 0.6.4: docs only

Docs-only release of `@tokenlock/sdk`. The README (and `php/README.md`) now match the product copy on
[tokenlock.ai](https://tokenlock.ai). No code changes. Runtime behavior and the PHP drop-in are unchanged from 0.6.3.

## 0.6.3: safer matchers, a literal sign-in page, and no cache without a hint

SDK and PHP drop-in 0.6.3. Three fixes, the same in Node and PHP:

- **A `RegExp` in `protect`, `publicPaths` or `apiPaths` with the `g` (global) or `y` (sticky) flag is refused at
  startup (`bad_config`).** Such an expression remembers where its last match ended, so the same protected path could go
  unmatched on a later request and be let through unchecked. Drop the flag (`i`, `m`, `u` and `s` are fine), or use a
  string pattern such as `'/members/:path*'` or a function.
- **`signInPage` must be one literal path, such as `'/signin'`** (PHP: `'sign_in_page'`). Wildcards, `:params`, a query,
  a fragment, a host, percent-escapes or a trailing slash are refused at startup (`bad_config`). Only that exact page is
  left open, even when `protect` covers it: `/signin` opens, `/signin/child`, `/signin-x` and the rest of `protect` stay
  locked. 0.6.2 treated the setting as a pattern, so `'/members/:path*'` or `'*'` could open a protected section. In the
  PHP early block, the built-in exclusion is now the TOKENLOCK folder and the exact sign-in page; a sign-in page at the
  site root (`'/signin'`) no longer turns into `/*`.
- **Token only answers are cached only as long as the API says.** The SDK reuses a good Token only answer for at most the
  API's `cache_max_s` (never past the pass expiry, never more than 60 s). An answer without a usable `cache_max_s` is not
  cached; 0.6.2 kept it for 60 s. Approved Wallets answers are never cached, as before. For a Token only site that needs a
  revoked pass to stop working on the very next request, set `cache: false` (PHP: `'cache' => false`) on every instance
  from the start.

Upgrading: if your `signInPage` or a matcher is refused, the error says what to change. PHP drop-in users: upload the
whole `tokenlock/` folder, keeping your `config.php`. See the [CHANGELOG](./CHANGELOG.md).

## 0.6.2: PHP drop-in sign-in fix

SDK and PHP drop-in 0.6.2. In 0.6.1, `php/tokenlock/signin.js` did not parse (a regular
expression held raw U+2028 / U+2029 line separators), so the Sign in button did nothing. 0.6.2 fixes that line (same
characters, written as `\u2028\u2029`), loads the script as `signin.js?v=0.6.2` so browsers fetch the fixed file, and adds
tests that parse every shipped browser script and refuse raw non-ASCII in shipped JavaScript. PHP drop-in users: upload
`tokenlock/signin.js`, `tokenlock/signin-ui.php` and `tokenlock/tokenlock.php` (or the whole `tokenlock/` folder, keeping
your `config.php`). See the [CHANGELOG](./CHANGELOG.md).

## 0.6.1: PHP drop-in sign-in UI for every access mode

0.6.1 (SDK and PHP drop-in 0.6.1): the PHP drop-in ships its own sign-in UI: the card, the dark
wallet modal (one-click sign with XCP Wallet, shown as "Bitcoin wallet", Unisat, Xverse, Leather and Horizon Wallet;
automatic submit after the signature; "Paste a signature instead"), and the granted page, with copy that follows the
site's access mode. The mode is decided on the server: Token only keeps the hosted Token check; Approved Wallets and
Approved Wallets + TOKEN sign in on your server with self-verify (`'self_verify'` in `config.php`). `signin.php` no longer
loads `gate.js` from another site. The granted page has an optional slot for your own content or a video. Self-verify
checks themselves are unchanged from 0.6.0. See [php/README.md](./php/README.md#sign-in-ui-for-every-access-mode-061)
and the [CHANGELOG](./CHANGELOG.md).

## 0.6.0: Approved Wallets in self-verify

0.6.0 (SDK and PHP drop-in 0.6.0) made self-verify work in all three access modes: Token only,
Approved Wallets + TOKEN and Approved Wallets. In Approved Wallets no Token is checked: your server checks the wallet
signature and the signed list of Approved Wallets from the TOKENLOCK API (Enterprise or a pilot), and every other check
still runs. New: `createChallenge({ approvedWallets: true })`, and `holdings` is optional in `verifySignIn` when the
signed list is for Approved Wallets. Older versions (SDK 0.5.4, PHP drop-in 0.5.5 and earlier) refuse the new list with
`policy_invalid`, so upgrade before you switch a self-verify site to Approved Wallets. See
[Approved Wallets self-verify](#approved-wallets-self-verify-060) and the [CHANGELOG](./CHANGELOG.md).

## 0.5.4: wallet signature compatibility

0.5.4 made self-verify accept the same wallet signatures as the hosted check: Freewallet's CRLF
signatures, BIP-322 "full" signatures, wrapped base64 and hex signatures. Malformed or non-standard signatures (BIP-137
headers outside 27-42, high-S or non-SIGHASH_ALL BIP-322 witnesses) and padded or upper-case addresses are rejected
everywhere, with a `signature_format` field and a reason that names the problem. The only API addition is
`signatureFormatProblem` (plus `FORMAT_PROBLEMS`). Details: [CHANGELOG](./CHANGELOG.md) and
[docs/self-verify-spec.md](./docs/self-verify-spec.md).

## 0.5.3: new package name `@tokenlock/sdk`

The SDK is now published as **`@tokenlock/sdk`**. Same code, same API, same subpaths
(`/next`, `/express`, `/react`, `/self-verify`). The old package name `@proveitonchain/tokenlock` is deprecated and
gets no new releases; existing installs keep working. To switch:

```bash
npm uninstall @proveitonchain/tokenlock && npm install @tokenlock/sdk
```

Then change imports from `@proveitonchain/tokenlock…` to `@tokenlock/sdk…` (for example
`@tokenlock/sdk/next`). Nothing else changes.

## Upgrading to 0.5.2 (TOKENLOCK MCP on tokenlock.ai)

0.5.2 documentation now points at the TOKENLOCK-only MCP server at https://tokenlock.ai/mcp and
the developer guide at https://tokenlock.ai/developers. Authorization and the default API origin are unchanged from
0.5.1 (https://tokenlock.ai).

## Upgrading to 0.5.1 (default origin is now tokenlock.ai)

The default hosted API origin, the `gate.js` URL and the dashboard, docs and advisory links are now
https://tokenlock.ai. Nothing else changes: authorization, path matching and fail-closed checks are the same as
0.5.0. `apiBase` / `api` / `TOKENLOCK_API` still override the origin. 0.5.0 installs that still use the previous default
origin keep working: that host serves the same `/api/v1/gate/*` and `/api/v1/tokenlock/*` routes.

## Upgrading to 0.5.0 (security release, behavior changes)

0.5.0 is the security release prepared as 0.4.5 (never published as 0.4.5) plus fixes from
later reviews. It is a minor version because it **denies sign-ins and passes that 0.4.4 accepted** and adds options
(`site`, owned-name checks). If you use `anyName` (any name on Bitcoin): numeric assets (`A…`), subassets and a balance
of a name the wallet does not own are now refused (`bad_name` / `not_holder`); `site` options and challenges that are
not an `http(s)` origin answer `bad_site`, and a pass for another site `wrong_site`. On the hosted service, an
entitlement revocation on a token-mode site now denies sign-in and verify (`entitlement_revoked`). See the CHANGELOG.
Projects on `^0.4.x` do not pick up 0.5.0 automatically: change the dependency to `^0.5.0`.

**Upgrade from 0.4.4.** An external review found
that a registered key with missing permissions was treated as a wildcard:

| Registered key's `permissions` | 0.4.4 | 0.5.0 |
| --- | --- | --- |
| missing, `null`, `{}`, `{ routes: null, methods: null }`, or `routes` / `methods` missing or `null` | read as `routes: ['*']`, `methods: ['*']`: every route and method allowed | `policy_invalid` for that key (any request with a resource) |
| `routes` / `methods` not a list of strings | `policy_invalid` (hosted: `access_data_invalid`) | `policy_invalid` everywhere |
| `routes: []` or `methods: []` | nothing granted | unchanged |
| explicit `['*']` | wildcard | unchanged (the only wildcard) |

This applies to self-verify `evaluate()` / `verifyLocalPass()`, the PHP drop-in and the hosted access check. Give every
registered key explicit `routes`, `methods` and `environments`. Identity-only checks are unchanged.

**Authorization contract 1.1** ([AUTHORIZATION-CONTRACT.md](AUTHORIZATION-CONTRACT.md); upgrade checklist [UPGRADE-0.4.5.md](UPGRADE-0.4.5.md)) is the one rule for Node, PHP, the
Cloudflare Worker and the hosted API, with shared test vectors (`docs/authorization-vectors-v1.json`). Also in 0.5.0:

| Key / request | 0.4.5 RC1 and earlier | 0.5.0 |
|---|---|---|
| `environments` missing or `null` | any environment | `policy_invalid` for that key (any request with a resource) |
| `environments: ['production']`, request without an environment | allowed | `environment_not_allowed` (set `environment` in your guard / drop-in / worker config) |
| route `'/api/'` (trailing slash) | prefix (`/api/*`) | exact (`/api`); write `'/api/*'` for a prefix |
| `environments: []` | any environment | no environment (`environment_not_allowed`); write `['*']` for any |
| hosted: approving a revoked key | reactivated with its previous grants | `400` unless `routes`, `methods`, `environments` and `expires_at` are sent |
| hosted: a change not stored in every durable store | `200` | `503 not_durable` (in effect now; repeat until `200`) |
| `permissions` with an unknown field (e.g. `route`) | field ignored | `policy_invalid` for that key; hosted write `400 bad_permissions` |
| hosted: restoring an older backup after a revocation | could restore the revoked key | the key is revoked again or held |
| hosted `/api/v1/gate/verify` with path / method / environment and no secret key | answered | `secret_key_required` (the SDK always sends the key) |
| hosted admin API: key created / approved without routes, methods or environments | stored `'*'` | `400 permissions_required`; `'*'` only when sent |

The enterprise example's `checkPass(pass, { path, method })` now works without an `environment`. The starter
projects depend on `^0.5.0`.

## Upgrading to 0.4.4 (security correction)

0.4.4 was a security correction with no new features (superseded by 0.5.0). **0.4.3 is deprecated: upgrade.** An external
review and a widened audit (every exported function fuzzed) found validation that only ran on some paths:

| You call | 0.4.3 | 0.4.4 |
| --- | --- | --- |
| Self-verify `evaluate(tokenModePolicy, { …, resource })` | `allowed: true` (resource never looked at, even `{ pth }` or an array path) | resource validated first, then `policy_required` |
| `evaluate(policy, { address, held })` (no resource, no `identityOnly`) | identity check implied | `bad_resource`: pass `resource` or `identityOnly: true` |
| `evaluate(…, { held: null })` or a `held` that is not a list of strings | holdings check skipped | `bad_input` |
| A `localPolicy` (or any policy) whose `expires_at` has passed | still authorized | `policy_expired`, wherever the policy is used |
| A policy whose `issued_at` is in the future (beyond 5 min skew) | accepted unless it came in a signed bundle | `policy_invalid` |
| `verifyLocalPass(pass, { passSecret: '' })` (or shorter than 32 characters, or missing) | verified passes forged with that key | `bad_secret` |
| `verifyLocalPass('garbage', { …, resource: { path: '/a/../b', … } })` | `valid: true, allowed: false, code: 'bad_path'` (pass never checked) | `valid: false` |
| Cloudflare worker `strictCheck(answer, resource)` with a malformed resource; `verify()` with a resource whose fields are inherited | checked anyway | `bad_resource` |

If you check only `valid`, the `bad_path` row matters: upgrade. The starter projects in `examples/` depend on `^0.4.4`,
set `tokenOnly: true` (holder sites) and call `getPass(undefined, { identityOnly: true })`. Hosted API: the lower-level
functions behind `/api/v1/gate/verify` now validate what they are given, and the "site still accepts this token" check
also runs when a pass is verified without a secret key. PHP drop-in 0.4.4 has the same fixes. Advisory:
https://tokenlock.ai/security/advisories/2026-11-18#correction-044

## Upgrading to 0.4.3 (security correction, breaking: explicit identity-only)

0.4.3 was a security correction with no new features (superseded by 0.4.4). In 0.4.2 a
mistyped, unknown, empty, `null` or non-string resource field (e.g. `{ pth: '/admin' }`, `{ path: '' }`) was dropped
and the call became an identity-only check. Since 0.4.3 every authorization call uses one strict schema:

| You call | 0.4.2 | 0.4.3 |
| --- | --- | --- |
| `verifyPass(pass, { secretKey })` / `getPass(req)` with no resource | identity-only check | throws `bad_resource`: say `{ identityOnly: true }` |
| `{ identityOnly: true }` (alone) | n/a | identity-only check (supported) |
| Unknown field or option (`pth`, `route`, `identity_only`…) | dropped → identity-only | throws `bad_resource` |
| `path` without `method`, or the reverse | partial check | throws `bad_resource` |
| Empty, whitespace-only, padded, `null` or non-string `path`/`method`/`environment` | dropped / sliced | throws `bad_resource` |
| Relative or non-canonical path (`admin`, `/a/../b`, `%2e%2e`, `%252e`) | `bad_path` or identity | `{ valid: false, code: 'bad_path' }` |
| `authorize(req, …)` without `{ path, method }` | identity-only | throws `bad_resource` |

Server-side: the hosted API applies the same schema to `/api/v1/gate/verify` (malformed → `bad_resource` /
`bad_path`). Advisory: https://tokenlock.ai/security/advisories/2026-11-18#correction-043

## Upgrading to 0.4.2 (security hardening, breaking: removed options)

0.4.2 was a security-hardening release with no new features (deprecated; superseded by 0.4.3). It removes every way to weaken the
fail-closed behavior by configuration:

| Removed | What happens now |
| --- | --- |
| `failOpen` (any value) | Configuration error (`TokenlockError`, `code: 'bad_config'`) when the middleware or client is created. A TOKENLOCK API that can't answer always denies protected requests (`503`) |
| `checkResource` (any value) | Configuration error. The path, method and environment are always sent and checked. Token-only sites use `tokenOnly: true` |
| `strict: false` (loose mode) | Configuration error, on the client, the middleware and per call. `strict: true` is still accepted; strict is always on |
| Unknown middleware options (typos such as `tokenonly`), wrong types (e.g. `tokenOnly: 'false'`), a missing or malformed secret key, an empty `protect` | Configuration error at startup instead of being ignored |
| Cloudflare worker: `TOKENLOCK_FAIL_OPEN`, `TOKENLOCK_CHECK_RESOURCE`, `TOKENLOCK_STRICT` set to anything; an invalid `TOKENLOCK_TOKEN_ONLY` / `TOKENLOCK_TIMEOUT_MS` / `TOKENLOCK_API`; a missing or non-`sk_` secret | `500 bad_config` on protected paths, nothing served |

Also new in 0.4.2 (all deny, never allow): answers larger than 64 KiB, answers that are not a JSON object, answers with
wrong types or missing fields, and contradictory answers (`valid: true` together with an error code, `error` or
`identity_valid: false`; `allowed` disagreeing with `access.allowed`; an access `reason` other than `ok`; two resource
echoes naming different resources; an identity answer naming a resource). Self-verify rejects malformed policies
(`policy_invalid`) and holdings answers whose `held` is not a boolean. The Cloudflare worker has a fail-closed fetch
timeout (`TOKENLOCK_TIMEOUT_MS`, default 8000): a slow or hung API is answered `503`. On the hosted side, a storage
error reading a site's settings is an outage (`503`), never a token-only answer. (0.5.0: a site that has never had
access settings, so its site record carries no access-state flag, is answered on its token rules alone while the access
store is down; see the CHANGELOG, RC8.)

What to do: remove `failOpen`, `checkResource` and `strict: false` from your configuration (and the Cloudflare
variables above). Nothing else changes for a correct configuration.

## Upgrading to 0.4.0 (breaking: explicit route authorization)

0.4.0 fixes [security advisory 2026-11-18](https://tokenlock.ai/security/advisories/2026-11-18): **no route,
method or environment is authorized unless a policy explicitly permits it.** Identity and token checks are unchanged.

| You call | 0.3.x | 0.4.0 |
| --- | --- | --- |
| `verifyPass(pass, { identityOnly: true })` / `getPass(req, { identityOnly: true })` (identity only; explicit since 0.4.3) | allowed | allowed (unchanged) |
| A resource (`path`, `method` or `environment`) on a **token-only** site (registered keys off) | `allowed: true`, nothing checked | `{ valid: false, allowed: false, code: 'policy_required', identity_valid: true }` |
| A resource on a site with **registered keys** | checked against the key | checked against the key (unchanged) |
| Self-verify `verifyLocalPass` with a resource and no `policy` (0.3.2 and earlier) or a token-mode policy | `allowed: true` | `policy_required` |
| Next/Express middleware on a token-only site | every holder let in | **`403 policy_required`** unless you set `tokenOnly: true` |

What to do:
- **Token-only site using the middleware** (any holder may open every protected path): add `tokenOnly: true`. The
  middleware then checks identity and token only. If the site later turns on registered keys, every request is
  still checked against the key's routes (`tokenOnly` can't bypass a route policy).
- **Your own calls with a resource** on a token-only site: drop the resource and pass `identityOnly: true` (an explicit identity-only check; since 0.4.3 leaving both out throws `bad_resource`), or turn on registered
  keys and grant the routes. Treat `policy_required` as a configuration error (the middleware answers 403).
- **Self-verify**: pass a registered-keys `policy` whenever you pass a `resource`; use identity-only checks otherwise.
- **PHP drop-in**: upgrade to PHP 0.4.0 or later (current 0.5.0) and set `'token_only' => true` (or `TOKENLOCK_TOKEN_ONLY=1`) on token-only sites.
- **Cloudflare worker example**: set `TOKENLOCK_TOKEN_ONLY = "1"` on token-only sites.

The hosted API answers `policy_required` to every client version, SDK and PHP 0.2.x/0.3.x included (since 18 Nov 2026,
9:03 PM PT), so token-only sites still on 0.2.x/0.3.x middleware deny protected paths until they upgrade.

### Fail-closed guarantee

No protected path, method or environment is authorized unless a policy explicitly permits it. Since 0.4.2 there is
no setting that turns this off. Each of these denies:

| Situation | Answer |
| --- | --- |
| A resource with no applicable route policy (token-only site, no `tokenOnly`) | `403 policy_required` (`identity_valid: true` if the pass is good) |
| SDK/PHP/Cloudflare clients 0.2.x/0.3.x sending a resource to the hosted API on a token-only site | `policy_required` (hosted API, every client version) |
| `tokenOnly: true` on a site that has registered keys | the route, method and environment are still checked against the key |
| TOKENLOCK API unreachable, timing out (`timeoutMs`, default 8 s) or answering 5xx | `503 tokenlock_unavailable`, `retry-after: 15` |
| Self-verify: policy bundle can't be fetched, is expired or has a bad signature | `policy_unavailable` / `policy_expired` |
| Self-verify: holdings source fails or sources disagree | `lookup_failed` / `lookup_disagreement` |
| Self-verify: a resource with no policy, or a token-mode policy | `policy_required` |
| Self-verify: a malformed policy (wrong types, unknown mode or key status, unparseable dates, non-integer `seq`) | `policy_invalid` |
| An invalid configuration (removed or unknown options, wrong types, missing or malformed secret key) | startup error `bad_config` (Cloudflare worker: `500 bad_config`) |
| A malformed, oversized (> 64 KiB), non-JSON or contradictory API answer | denied (`bad_answer` → `503`, or the specific deny code) |

Remaining limits (not configuration switches): on hosted registered-keys sites, a pass younger than
2 × `recheck_holdings_s` keeps working during a holdings-source outage unless `require_fresh_holdings` is on (the route
policy is still enforced). A site switched between token-only and registered keys can take up to 30 s per server
instance to be seen by the hosted API. Identity answers on Token only sites are reused for at most the API's
`cache_max_s` (never past the pass expiry, never more than 60 s); an answer without a usable `cache_max_s` is not
cached, and `cache: false` asks the API every time.
Self-verify code in versions you installed earlier keeps its old behavior until you upgrade.

## 2. Install

```bash
npm install @tokenlock/sdk
```

## MCP (AI agents)

TOKENLOCK has its own MCP server (Streamable HTTP, no API key) at https://tokenlock.ai/mcp. It exposes four tools
(`tokenlock_info`, `check_token_access`, `start_token_signin`, `finish_token_signin`) and nothing else. Setup and a
Cursor example are in the [developer guide](https://tokenlock.ai/developers#mcp):

```json
{
  "mcpServers": {
    "tokenlock": { "url": "https://tokenlock.ai/mcp" }
  }
}
```

## 3. Lock your pages (Next.js)

**`middleware.ts`**

```ts
import { tokenlock } from '@tokenlock/sdk/next';

export default tokenlock({
  protect: ['/members/:path*'], // TOKENLOCK decides which paths are protected (canonical, case-insensitive)
  signInPage: '/signin',
  tokenOnly: true, // any holder may open every protected path (Token only). Leave out to require route rules.
});

// Keep this broad. Next's own matcher is case-sensitive and would skip /MEMBERS
// if it were ['/members/:path*']. TOKENLOCK then applies `protect`.
export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
```

**`app/api/tokenlock/[action]/route.ts`**: exchanges the pass for an HttpOnly cookie, and signs out

```ts
import { tokenlockRoutes } from '@tokenlock/sdk/next';
export const { GET, POST } = tokenlockRoutes();
```

## 4. Sign-in page

**`app/signin/page.tsx`**

```tsx
import { SignInWithBitcoin } from '@tokenlock/sdk/react';

export default function SignIn() {
  return <SignInWithBitcoin siteKey={process.env.NEXT_PUBLIC_TOKENLOCK_SITE_KEY!} redirectTo="/members" />;
}
```

The button opens a picker (TOKENLOCK Authenticator first, then XCP Wallet, Unisat, Xverse, Leather and Horizon Wallet, and other browser wallets when installed) and always lets people paste a signature from any wallet with "Sign message" (Sparrow, Electrum, Bitcoin Core).

## 5. Who is signed in: `getPass`

```tsx
import { getPass } from '@tokenlock/sdk/next';

export default async function Members() {
  const pass = await getPass(undefined, { identityOnly: true }); // null, or { address, assets_held, name, expires_at, … }
  return <p>Signed in as {pass?.address}</p>;
}
```

Sign out: link to `/api/tokenlock/signout`.

## Express

```js
import express from 'express';
import { tokenlock } from '@tokenlock/sdk/express';

const app = express();
app.use(tokenlock({ protect: ['/members/:path*'], signInPage: '/signin', tokenOnly: true }));
app.get('/members', (req, res) => res.send(`Hi ${req.tokenlock.address}`));
```

The Express middleware also serves `POST /api/tokenlock/session` and `/api/tokenlock/signout`. Your sign-in page can use the script tag:

```html
<script src="https://tokenlock.ai/gate.js" data-site-key="pk_…"></script>
<script>
  ProveItGate.signIn().then(({ pass }) =>
    fetch('/api/tokenlock/session', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ pass }) })
  ).then((r) => r.ok && (location.href = '/members'));
</script>
```

## Any server: core API

```ts
import { verifyPass, getPass, createChallenge, TokenlockClient } from '@tokenlock/sdk';

const v = await verifyPass(pass, { secretKey: process.env.TOKENLOCK_SECRET_KEY, identityOnly: true }); // identity only
if (v.valid) { /* v.address, v.assets_held, v.site_id, v.expires_at */ }

const visitor = await getPass(req, { identityOnly: true }); // reads the tokenlock_pass cookie and checks it
const ch = await createChallenge({ siteKey: 'pk_…', origin: 'https://yoursite.com' }); // build your own wallet flow

const client = new TokenlockClient({ secretKey, siteKey }); // low-level REST client
await client.request('POST', '/api/v1/gate/verify', { pass, identity_only: true });
```

| Function | What it does |
| --- | --- |
| `verifyPass(pass, { secretKey, path, method, environment? })` or `verifyPass(pass, { secretKey, identityOnly: true })` | `{ valid, address, assets_held, site_id, expires_at }` or `{ valid: false, code }`. A bad, expired or out-of-scope pass is an answer, not an exception. Throws `TokenlockError` when there is no answer: missing configuration (`no_secret_key`; `no_fetch` on runtimes without `fetch`), a non-2xx HTTP response from the API (`status` = HTTP status, e.g. 429 or 5xx, `code` from the API), or a network error or timeout (`network`, status 0). See [Errors](#errors-tokenlockerror). |
| `getPass(req, opts?)` | The verified pass from the request cookie, or `null`. Pass `{ path, method, environment? }` or `{ identityOnly: true }` (required since 0.4.3; anything else throws `bad_resource`). Works with Fetch `Request`, `NextRequest`, Express/Node `req`. |
| `authorize(req, { path, method, environment })` | Strict, uncached check for one action (agent APIs, sensitive operations). `{ valid: true, allowed: true, … }` or `{ valid: false, allowed: false, code, reason }`. |
| `canonicalPath(path)` | The path used for matching (see Path rules), or `null` to reject. |
| `resourcePath(path)` | The canonical path lowercased: what is sent to the API, cached and compared with the answer. |
| `safeNext(v, fallback?)` | A same-site path to go back to after sign-in, else `fallback`. Ship it to the browser as `${safeNext.toString()}`. |
| `clearCache(pass?)` | Drops every cached answer for that pass (all routes), or everything. |
| `createChallenge({ siteKey, origin })` | Starts a sign-in: `{ challenge_id, message, assets }`. |
| `TokenlockClient` | `verifyPass`, `createChallenge`, `signIn`, and `request()` for any `/api/v1` call (sends `Authorization: Bearer sk_…`). |
| `passCookie`, `clearPassCookie`, `readPass`, `createMatcher`, `safeNext` | Helpers used by the adapters. |

### Errors (`TokenlockError`)

`verifyPass`, `getPass`, `authorize`, `createChallenge` and `TokenlockClient.request` throw `TokenlockError` (`{ message, status, code }`) when they can't get an answer. A denied pass is never thrown; it comes back as `{ valid: false, code }`.

| When | `status` | `code` | `isUnavailable(e)` |
| --- | --- | --- | --- |
| No secret key (option or `TOKENLOCK_SECRET_KEY`); no site key for `createChallenge` | 0 | `no_secret_key` / `no_site_key` | false (fix your config) |
| No `fetch` in this runtime (Node < 18 without `{ fetch }`), thrown when the client is created | 0 | `no_fetch` | true |
| `authorize()` without `{ path, method }`; any call with a missing or malformed resource (`verifyPass`/`getPass` with neither a resource nor `identityOnly: true`, unknown fields such as `pth`) | 400 | `bad_resource` | false (fix the call) |
| The API answered with a non-2xx status (400, 401, 402, 429 rate limited, 5xx …) | the HTTP status | the API's `code`, if any | true only for 5xx |
| Network error or timeout (`timeoutMs`, default 8000) | 0 | `network` | true |

Custom server (Express-style handler; the same pattern works in any framework): fail closed on every error, and tell "can't check right now" apart from a config bug.

```ts
import { verifyPass, TokenlockError, isUnavailable, denialStatus } from '@tokenlock/sdk';

async function requireAccess(req, res, next) {
  const pass = readCookie(req, 'tokenlock_pass');
  try {
    const v = await verifyPass(pass, { secretKey: process.env.TOKENLOCK_SECRET_KEY, path: req.path, method: req.method });
    if (v.valid && v.allowed !== false) { req.tokenlock = v; return next(); }
    return res.status(denialStatus(v.code)).json({ code: v.code, reason: v.reason, correlation_id: v.correlation_id });
  } catch (e) {
    if (!(e instanceof TokenlockError)) throw e;
    if (isUnavailable(e)) {                          // network, timeout, 5xx: deny, ask the client to retry
      res.set('Retry-After', '5');
      return res.status(503).json({ code: 'tokenlock_unavailable' });
    }
    console.error('[tokenlock]', e.status, e.code, e.message); // no_secret_key, 401/402/429 …: config or plan problem
    return res.status(e.status === 429 ? 429 : 500).json({ code: 'tokenlock_error' });
  }
}
```

### Options (Next and Express)

| Option | Default | |
| --- | --- | --- |
| `protect` | (required) | `'/members/:path*'`, `'/admin'`, a `RegExp` (not `g` or `y`), or `(path) => boolean` |
| `signInPage` | (required) | One literal path such as `'/signin'`. Visitors without a valid pass go here with `?next=<path>`. Only this exact page is left open, even if `protect` covers it |
| `secretKey` | `process.env.TOKENLOCK_SECRET_KEY` | |
| `cookieName` | `tokenlock_pass` | HttpOnly, Secure, SameSite=Lax, ends when the pass ends. Two TOKENLOCK apps on one origin must each set their own `cookieName` (and `cookiePath`), or signing in to one signs the other out |
| `cookiePath` | `/` | Set it to the folder the app protects when other apps share the origin |
| `maxAgeSeconds` | `86400` | Upper bound on a sign-in |
| `publicPaths` | none | Paths inside `protect` that stay open |
| `afterSignOut` | `/` | |
| `sessionPath`, `signOutPath` (Express) | `/api/tokenlock/session`, `/api/tokenlock/signout` | |
| `environment` | none | Sent with each check, e.g. `'production'` |
| `strict` | on | Always on since 0.4.2. `strict: true` is accepted; `strict: false` throws `bad_config` |
| `timeoutMs` | `8000` | 1–120000. A slow API denies protected requests with `503` |
| `apiPaths` | none | Paths that always get JSON 401/403 (API mode) |
| `caseSensitive` | `false` | `/ADMIN` is the same as `/admin` unless set |
| `cache` | `true` | Token only answers are reused for at most the API's `cache_max_s`; an answer without one is not cached. `false` asks the API on every request (set it on every instance when a revoked pass must stop on the very next request). Approved Wallets answers are never cached |
| `cache` | `true` | `false` asks the API on every request |
| `signinLog` | none | 0.6.9. A sign-in log from `createSigninLog()` (`@tokenlock/sdk/signin-log`): logs the pass exchange after a hosted sign-in, sign-out and refused passes on protected paths. Never changes an answer. See [docs/signin-log-setup.md](docs/signin-log-setup.md) |
| `tokenOnly` | `false` | 0.4.0. Token-only site: any holder may open every protected path (identity + token check). Without it, a site with no route policy answers `403 policy_required`. On a site with Approved Wallets, routes are still enforced. Must be a boolean |

Removed in 0.4.2 (passing them throws `bad_config`): `failOpen`, `checkResource`, `strict: false`. Unknown middleware options are
refused too (`bad_config`). Since 0.4.3 unknown options and authorization fields are refused on every call as well
(`verifyPass`, `getPass`, `authorize`, `client.verifyPass`, `verifyLocalPass`: `bad_resource`), so a typo can't silently weaken protection.

### `<SignInWithBitcoin />` props

`siteKey` (required), `redirectTo` (default: `?next=` or `/`), `sessionUrl` (`/api/tokenlock/session`), `label` (`Sign in with your Token`), `title`, `passTtlSeconds` (3600), `className`, `style`, `onSignedIn`, `onError`. Also exported: `SignOutLink`, `loadGate()`.

## Cloudflare

`examples/cloudflare-worker/worker.js` puts the same check in front of any site, with no dependencies.

## How it stays safe

**Server-side check recommended.** This package checks the pass on your server, so locked content is never sent until the pass is checked. A browser-only setup with `gate.js` that just hides content in the page is a soft gate: the content still reaches the visitor and can be bypassed with an extension or dev tools. Fine for teasers and soft paywalls, not for anything that must stay private.

- The secret key never leaves your server. Passes are checked with it, so a pass made for another site is refused.
- The pass cookie is HttpOnly, Secure and SameSite=Lax, and the session endpoint refuses requests from other sites.
- Good checks are cached in memory (see "Revocation window") and never past the pass's expiry.
- Your dashboard shows every sign-in attempt, and Business plans can get webhook alerts on failure spikes.
- A pass proves the visitor controlled the wallet at sign-in. If your rule requires a Token, holdings are also checked. It does not prove who they are.

## Plans

Unlimited sign-ins on every plan; plans are priced by monthly active wallets (each wallet that signs in to your sites counts once a month). Free: 1 site, 100 active wallets a month, Token only. Business ($149/mo) includes 20 sites, 10,000 active wallets, branding and webhooks, plus Approved Wallets and Approved Wallets + TOKEN. Enterprise is a custom annual contract, with the same Approved Wallets modes. Paid in BTC. See https://tokenlock.ai/pricing. Going over never breaks your site. Approved Wallets and Approved Wallets + TOKEN need Business, Enterprise, or a pilot.

A successful sign-in (`TokenlockClient.signIn`, `ProveItGate.signIn`) also returns `usage`: `{ month, active_wallets, limit, pct, over, new_wallet, site_signins, signins: 'unlimited', note? }` (type `SignInUsage`). `over` is informational only; sign-ins keep working.

MIT

## Enterprise access controls

Sites with **Approved Wallets** or **Approved Wallets + TOKEN** (Business, Enterprise, or a pilot) check every request against the wallet's routes, methods, environment and expiry. In **strict** mode (the default) the SDK never caches Approved Wallets answers, so a revoke or permission change is visible on the next request. A Token transfer is noticed on the next hosted holdings re-check (at most `recheck_holdings_s`, 300 seconds by default), not immediately, even with `cache: false`. See [Revocation window](#revocation-window). Organizations are optional unless the site turns on `require_org`. The same site secret verifies passes and manages access, organizations and Approved Wallets; separate credentials are planned, not shipped. **Token only** sites have no route rules: since 0.4.0 a check that names a path, method or environment answers `policy_required`; use identity-only checks or the middleware's `tokenOnly: true`. Full docs: https://tokenlock.ai/docs/enterprise

```js
const info = await verifyPass(pass, { secretKey, path: '/api/partner/prices', method: 'GET', environment: 'production' });
if (!info.valid) return res.status(403).json({ code: info.code, correlation_id: info.correlation_id });
info.access; // { mode: 'registered_keys', allowed, reason, key: { id, label, owner_type, owner_name }, permissions, key_expires_at }
```

- The Express and Next.js middleware send the request path and method with each pass check (set `environment: 'production'` to check environments). An out-of-scope route answers `403` JSON instead of redirecting to sign-in.
- `correlation_id` matches the entry in your decision log. See [Decision records: retention, modification and purge](#decision-records-retention-modification-and-purge) for where those records live, who can change or purge them, and why retention is not tamper evidence.

## Security model

### Sessions: a bearer pass, not a per-request signature

The wallet signature happens once, at sign-in. It gets the visitor (or agent) a **pass**: a signed, expiring bearer token kept in an HttpOnly cookie (or sent by an agent). Each request presents that pass; it is **not** a fresh signature per request. Anyone who steals the pass can use it until it expires or the key is revoked, so keep passes short for agents (`pass_ttl_s`), serve over HTTPS, and never log them. Per-request signing for agent APIs (each request signed by the agent's key over method, path, body hash and a timestamp) is on the roadmap.

### Path rules v1.1 (the same in every adapter and on the API)

Paths are matched in canonical form, case-insensitively: query and fragment dropped; percent-decoded **once**; `//` collapsed; trailing `/` dropped. Requests are **rejected with 400 `bad_path`** if the path has a backslash, a control byte, an encoded `/` `\` NUL `%` `.` or `;` (`%2f`, `%5c`, `%00`, `%25`, `%2e`, `%3b`), invalid encoding, any `;` (path parameters) or any `.` or `..` segment. Ambiguous forms are refused rather than resolved, because frameworks and proxies resolve them differently: `/admin/..` is `/` to a URL parser but is served by an `/admin/*` route in Express or a PHP router. So `/ADMIN`, `/admin/`, `//admin` and `/%61dmin` are all `/admin`, while `/admin;x`, `/./admin`, `/admin/..` and `/admin%2f..` are refused. The resource sent to the API, the cache key and the check of the API's answer all use the canonical path lowercased (`resourcePath()`). Test vectors: `test/fixtures/path-vectors.json`.

**Authorization paths are case-insensitive:** `/Admin`, `/ADMIN` and `/admin` are one authorization identity, even if your app routes them to different pages. A rule for `/admin/*` also covers `/ADMIN/x`, and a public carve-out for `/join` also opens `/JOIN`. Don't rely on case to separate protected and public routes.

**If a proxy, CDN or load balancer sits in front of your app**, make sure it passes the path through unchanged, or normalizes it the same way for both TOKENLOCK and the app: TOKENLOCK must see the same path your app routes on. Don't let a proxy decode `%2f`, strip `;params` or resolve `..` *after* the TOKENLOCK check. Put TOKENLOCK in the app (or in the same worker that forwards the request), not in a separate hop that routes on a different form. Keep your app's own routes as specific as the protected patterns, and protect whole prefixes (`/admin/:path*`) rather than single pages. On Cloudflare Workers and in Next.js the platform hands the code an already-parsed URL (dot segments resolved), and the worker forwards that same URL to your origin, so both see the same path.

What our tests do and don't show: the adapter tests (`npm test`, and `test/integration/` with real Express 4 and 5 apps, a Next.js app with middleware, the PHP built-in server with a router, and the Cloudflare worker in Miniflare) check that every alternate URL form is refused or decided on the route the app actually serves. They run against a local copy of the API. They don't establish the security of the hosted verification service or isolation between tenants; an independent security review is on the roadmap.

Next.js: keep `config.matcher` broad (the quickstart above, or leave it out). Next's own matcher is case-sensitive, so `matcher: ['/members/:path*']` or `['/admin/:path*']` would never run the middleware for `/MEMBERS` or `/ADMIN`. TOKENLOCK's `protect` option is what decides which application paths are locked. Write `protect` / `publicPaths` patterns the way Next routes them: without the `basePath` and without the i18n locale prefix (`'/members/:path*'` also locks `/fr/members` and `/docs/members`). Since 0.5.0 the middleware matches both the app path and the full path, so a pattern that includes the prefix still locks; `publicPaths` are judged on the app path.

### Strict mode (default)

An answer counts only if it is complete, unambiguous and says `allowed: true` for **exactly** the path, method and environment you asked about (the API echoes them back). Anything else (missing fields, wrong types, an unknown access mode, a different resource, an expired pass, a contradiction such as `valid: true` with an error code, an answer over 64 KiB or not a JSON object) is a denial. Since 0.4.2 strict mode is the only mode, for identity checks too; `strict: false`, `failOpen` and `checkResource` were removed and throw `bad_config`. When the API can't answer, protected requests are denied with `503`.

### Revocation window

Three kinds of change reach your server at different speeds. Only admin changes to Approved Wallets can be **0 s**.

**1. Key revocation and expiry** (admin revokes or expires a key, suspends its organization, or revokes an asset):

| Setup | How long the old access can still get in |
| --- | --- |
| **Hosted verification**, strict (default), Approved Wallets | **0 s**: never cached; every protected request asks the API, which reads the key live |
| **Hosted verification**, `cache: false`, Approved Wallets | **0 s** for these admin changes (holdings changes still follow table 3) |
| **Hosted verification**, Token only sites (no Approved Wallets) | No keys to revoke (access controls are off). An existing pass stays good until it expires or the site revokes it on the hosted API. A good answer is reused for at most the API's `cache_max_s` (the hosted API sends at most 5 s once a site has revoked a pass); an answer without a usable `cache_max_s` is not cached. For revocation on the very next request, set `cache: false` on every instance |
| 0.1.x SDKs (hosted) | up to 60 s |
| **Self-verify**, signed policy bundle | On the next successful policy refresh (**60 s** by default). If refreshes fail, the cached bundle is used until it expires (**600 s** by default, the bundle's `ttl`), then access fails closed (`policy_expired`) |
| **Self-verify**, `localPolicy` | On your next `get()` of that policy (you control how fresh it is) |

**2. Permission changes** (routes, methods, environments, key expiry date): same timing as table 1, for each setup.

**3. Holdings changes** (the token is transferred away from the wallet):

| Setup | When the transfer is noticed |
| --- | --- |
| **Hosted verification**, Approved Wallets (strict or `cache: false`) | On the next hosted holdings re-check: up to `recheck_holdings_s` (**300 s** by default; 60–86400, or 0 = only at sign-in) after the last successful check. The key is then paused (`pending_approval`). `cache: false` only turns off the SDK's own cache; it does **not** shorten this hosted re-check interval |
| **Hosted verification**, token-only sites | Holdings are checked at sign-in only. An existing pass stays good until it expires (15 min by default, at most 24 h); the next sign-in is refused |
| **Self-verify** | Holdings are read at sign-in (`verifySignIn`). `verifyLocalPass` does not re-read them, so a pass stays good until it expires (`pass_ttl_s`, 900 s by default, capped by the key and agent TTLs). The policy bundle carries key status, not live holdings; the hosted re-check does not apply. Use short pass lifetimes, or re-check holdings yourself, if a transfer must cut access sooner |

During a holdings-source outage, hosted verification keeps passes younger than 2 × `recheck_holdings_s` working unless `require_fresh_holdings` is on. See https://tokenlock.ai/docs/enterprise#timing.

`clearCache(pass)` drops every cached answer for that pass, for all routes.

### API mode

Requests with `Accept: application/json` (and not `text/html`), or under `apiPaths`, get JSON instead of a redirect, for every denial: `401` when there is no pass or it is invalid or expired (sign in again), `403` when signed in but not allowed (route, method, environment, revoked, expired or pending key, organization, entitlement), `400` for a rejected path, `503` when the API can't answer. Body: `{ error, code, reason, correlation_id }`.

## Self-verify

For Enterprise or pilot sites. Run the whole sign-in on your own server: you issue the challenge, keep the nonce, verify the wallet signature locally
(BIP-322 and legacy; XCP Wallet, Horizon, Unisat, Xverse, Leather) and read holdings from a source you choose. There is no call to our API for the check itself.
Guide: https://tokenlock.ai/docs/self-verify · spec: [docs/self-verify-spec.md](docs/self-verify-spec.md)

```js
import { createChallenge, verifySignIn, verifyLocalPass, fileNonceStore, tokenscanProvider, requireAgreement,
  proveitonchainProvider, signedPolicy } from '@tokenlock/sdk/self-verify';

const store = fileNonceStore('/var/lib/tokenlock-nonces');            // or redisNonceStore(client) for many servers
const holdings = requireAgreement([tokenscanProvider(), proveitonchainProvider()]); // fail closed if they disagree
const cfg = { store, holdings, passSecret: process.env.MY_PASS_SECRET };  // 32+ chars, never sent to us

const c = await createChallenge({ site: 'https://shop.example', assets: ['CLUBTOKEN'], store });
// … the wallet signs c.message …
const r = await verifySignIn({ challenge_id: c.challenge_id, address, signature }, cfg);
if (r.valid) setCookie('tl_pass', r.pass);                              // HttpOnly, Secure
const v = await verifyLocalPass(cookie, { passSecret: process.env.MY_PASS_SECRET, identityOnly: true, site: 'https://shop.example' });
```

`site` (0.5.0, optional) refuses a pass issued for another site (`wrong_site`). Use one `passSecret` per site.

**Sign-in log (0.6.9, optional).** Add `signinLog: log, request: req` to the options of `createChallenge`, the `cfg` of
`verifySignIn` and the options of `verifyLocalPass` (refused passes only) to keep a log of every attempt on your server:
`const log = createSigninLog({ sink: fileLog({ dir: '/var/lib/myapp/tokenlock-data/signin-log' }) })` from
`@tokenlock/sdk/signin-log/node`, or `kvLog(redis)` / `webhookLog({ url, secret })` from `@tokenlock/sdk/signin-log`.
Setup guide: [docs/signin-log-setup.md](docs/signin-log-setup.md).
With `anyName: true`, the visitor must **own** a registered name (4–12 letters A–Z, not starting with A), as on hosted
sign-in: numeric assets and a balance of someone else's name are refused.

### Enterprise self-verify (Approved Wallets, path, method, environment)

Pin the policy-signing key, pull a signed policy bundle, and enforce **both** `valid` and `allowed` for a resource. A runnable copy of this flow (including expired-bundle and holdings-outage cases) is in [`examples/self-verify-enterprise.mjs`](examples/self-verify-enterprise.mjs) and is exercised by `test/self-verify-enterprise.test.mjs`.

```js
import { createChallenge, verifySignIn, verifyLocalPass, fileNonceStore,
  tokenscanProvider, signedPolicy } from '@tokenlock/sdk/self-verify';

// Pin the key from https://tokenlock.ai/.well-known/tokenlock-policy-keys.json (kid → hex).
const publicKeys = { [process.env.TOKENLOCK_POLICY_KID]: process.env.TOKENLOCK_POLICY_PUBLIC_KEY };
const policy = signedPolicy({
  siteId: process.env.TOKENLOCK_SITE_ID,
  secretKey: process.env.TOKENLOCK_SECRET_KEY, // fetches GET /api/v1/tokenlock/access/policy
  publicKeys,                                  // unknown kid or a bad signature → fail closed
  refreshSeconds: 60,                          // default: pull a fresh bundle every 60 s
  // retryMinSeconds: 5, retryMaxSeconds: 60,  // defaults: after a failed load, wait 5 s, 10 s, 20 s … (max 60 s)
                                               // before the next attempt; calls in between don't hit the network
  // ttlSeconds: 600,                          // optional; the API's default bundle lifetime is 600 s
});
const store = fileNonceStore('/var/lib/tokenlock-nonces');
const holdings = tokenscanProvider(); // or proveitonchainProvider(), or requireAgreement([...])
const cfg = { store, holdings, passSecret: process.env.MY_PASS_SECRET, policy };

const c = await createChallenge({ site: 'https://app.example', assets: ['TOKENLOCK'], store });
const r = await verifySignIn({ challenge_id: c.challenge_id, address, signature }, cfg);
// r.valid is false with code lookup_failed if the holdings provider is down,
// or policy_expired / policy_unavailable if the bundle cannot be used.
if (!(r.valid && r.pass)) deny(r.code, r.reason);

const v = await verifyLocalPass(r.pass, {
  passSecret: process.env.MY_PASS_SECRET,
  policy,
  resource: { path: '/api/reports/q3', method: 'GET', environment: 'production' },
});
// Enforce both: valid = authentic, unexpired pass still granted; allowed = this resource is in scope.
if (!(v.valid && v.allowed)) deny(v.code, v.reason); // route_not_allowed, policy_expired, policy_required, …
```

Approved Wallets offline: `signedPolicy({ siteId, secretKey, publicKeys: { kid: key } })` pulls a BIP-340-signed bundle
(Enterprise or pilot), checks it against the key you pinned from `/.well-known/tokenlock-policy-keys.json`, refreshes
every 60 s, uses the cached bundle while refreshes fail until it expires (default 600 s), then fails closed. After a
failed load it backs off (5 s, doubling, capped at `refreshSeconds`) and concurrent calls share one in-flight load, so an
outage doesn't add a slow request to every call. `policy.status()` reports `failures`, `last_error` and `next_retry_at`
for health checks. Or use `localPolicy(...)` if you keep the policy yourself.

### Approved Wallets self-verify (0.6.0)

In Approved Wallets the signed list decides who gets in: no Token is checked, so you don't configure a holdings source.
Your server still checks the wallet signature, the wallet's status and expiry, its organization and, for a resource, its
routes, methods and environments. The signed list comes from the TOKENLOCK API (`GET /api/v1/tokenlock/access/policy`,
Enterprise or a pilot) and needs SDK and PHP drop-in 0.6.0 or later. A runnable copy is `createApprovedWalletsVerifier`
in [`examples/self-verify-enterprise.mjs`](examples/self-verify-enterprise.mjs).

```js
import { createChallenge, verifySignIn, verifyLocalPass, fileNonceStore, signedPolicy } from '@tokenlock/sdk/self-verify';

const policy = signedPolicy({ siteId: process.env.TOKENLOCK_SITE_ID, secretKey: process.env.TOKENLOCK_SECRET_KEY,
  publicKeys: { [process.env.TOKENLOCK_POLICY_KID]: process.env.TOKENLOCK_POLICY_PUBLIC_KEY } });
const store = fileNonceStore('/var/lib/tokenlock-nonces');
const cfg = { store, passSecret: process.env.MY_PASS_SECRET, policy };          // no holdings

const c = await createChallenge({ site: 'https://app.example', approvedWallets: true, store });
// c.message reads "Requires: an approved wallet"; the wallet signs it
const r = await verifySignIn({ challenge_id: c.challenge_id, address, signature }, cfg);
if (!(r.valid && r.pass)) deny(r.code, r.reason);  // not_registered, key_revoked, pending_approval, key_expired, …
const v = await verifyLocalPass(r.pass, { passSecret: process.env.MY_PASS_SECRET, policy,
  resource: { path: '/api/reports/q3', method: 'GET', environment: 'production' } });
if (!(v.valid && v.allowed)) deny(v.code, v.reason);
```

- **How fast a change reaches you.** The list is refreshed every 60 seconds by default. If refreshes fail, the last signed
  list keeps working until it expires: 5 minutes by default in Approved Wallets, 10 minutes in the other modes. After that
  every sign-in and pass check is refused until a refresh works. A removed or revoked wallet's pass stops working at the
  next successful refresh.
- **Old versions refuse the new list.** SDK 0.5.4, PHP drop-in 0.5.5 and earlier answer `policy_invalid` for an Approved
  wallets list, so they deny everyone instead of asking for a Token.
- **A list that drops the Token requirement must be newer.** After a list that requires a Token, an Approved Wallets list
  is accepted only with a higher `state_version`; otherwise the refresh is refused (`policy_relaxation`) and the stricter
  list stays in force. A brand-new process has nothing to compare with, so its first list is accepted on its signature.
- `createChallenge({ approvedWallets: true })` takes no `assets` or `anyName` (`bad_options`). A challenge for approved
  wallets with no `policy` configured answers `policy_required`; under a list that requires a Token it answers
  `not_holder`. A Token sign-in with no `holdings` configured answers `lookup_failed`.
- Passes issued in Approved Wallets carry no Token (`assets_held: []`) and stay bound to the wallet's key id.
- TOKENLOCK does not log self-verify decisions. If you need an audit trail, keep your own log of the `verifySignIn` and
  `verifyLocalPass` results. The PHP drop-in (0.6.8 or later) keeps one on your server for you (see `php/README.md`,
  "Local sign-in log"); TOKENLOCK never sees it, and it stores IP addresses on the site owner's server.

**Policy validity window (0.4.4).** Every policy is checked against the current time wherever it is used (signed bundle,
`localPolicy`, a custom source, or a policy passed to `evaluate()`): past `expires_at` it answers `policy_expired`, and an
`issued_at` more than 5 minutes in the future is `policy_invalid`. A `localPolicy` that leaves out `expires_at` does not
expire. `evaluate(policy, { address, held, resource | identityOnly: true, now? })` checks the request first, then `held`
(a list of asset names), then the policy, then the mode. `verifyLocalPass` needs a `passSecret` of at least 32 characters.

**A `resource` needs a policy.** `verifyLocalPass(pass, { passSecret, resource })` without `policy` answers
`{ valid: false, allowed: false, code: 'policy_required' }`: route, method and environment rules live in the policy, so
they can't be checked without one (0.3.2 answered `allowed: true`). For an identity-only check pass `identityOnly: true` instead of `resource` (explicit since 0.4.3; no resource and no `identityOnly` answers `bad_resource`).
A token-mode policy (Approved Wallets off) has no per-route rules either, so since 0.4.0 a `resource` with it also
answers `policy_required` (0.3.3 and earlier: `allowed: true`). The answer includes `identity_valid: true` when the pass
itself is good.

| Mode | You still trust |
|---|---|
| our holdings provider | our reading of the chain (and the bundle signer, if used) |
| tokenscan / your node via `httpJsonProvider` | that source (two sources with `requireAgreement`) |
| `localPolicy` + your node | No TOKENLOCK-hosted verification or external holdings provider required. You still depend on your own software and node infrastructure. |

All modes fail closed: lookup errors, an expired or unverifiable policy, replays and bad signatures all deny. The
`./self-verify` entry bundles the noble cryptography libraries, so there are no extra dependencies to install. PHP:
`tokenlock/self-verify.php` in the PHP drop-in (it needs the GMP extension), with the same formats. A pass issued by one
side verifies on the other.

## Decision log coverage (hosted API)

This is what the hosted TOKENLOCK service records when a check reaches our API (production as of 0.3.0, including authorized verifies). The SDK itself does not write this log.

| Event | What is recorded |
| --- | --- |
| Successful hosted resource check | Yes. Written as `kind: "pass_check"`, `outcome: "authorized"`, `reason: "ok"`, with the resource (`path`, `method`, `environment` when sent), key, owner, wallet, `correlation_id` (the sign-in nonce when the pass has one), and timestamps. These rows count toward the plan's monthly decision cap. |
| Denied hosted resource check | Yes. Same `pass_check` shape: `outcome: "denied"`, the reason code (`route_not_allowed`, `key_revoked`, …), `reason_text`, resource, key, and `correlation_id` when present. Sign-in denials are a separate `kind: "signin"` row with the same correlation id. |
| Locally cached SDK or PHP decision | No hosted event. A cache hit never reaches our API, so it cannot appear in the hosted log. In strict mode, registered-key checks reach the hosted API on every protected request. The service attempts to log each decision, and a logging failure does not block access. If you need a log of cache hits, record them on your server. |
| Self-verify decision | Not written to the hosted log. The PHP drop-in 0.6.8 writes a local sign-in log on your server (never sent to TOKENLOCK; it includes IP addresses). Since 0.6.9 the npm SDK does the same when you pass `signinLog` (see [docs/signin-log-setup.md](docs/signin-log-setup.md)). |
| Logging failure | Access still proceeds. `recordDecision` catches Redis errors and does not fail the verify or sign-in. The decision webhook (Business and Enterprise, opt-in) is one POST, 3 second timeout, no retries; delivery is best-effort, not at-least-once. A failed webhook leaves the row in the Redis export until retention or the cap drops it. |

Full fields, retention, caps and export: https://tokenlock.ai/docs/enterprise#logging

## Decision records: retention, modification and purge

This is how the hosted TOKENLOCK service stores decision and access records today (not something the SDK itself stores). Full version: https://tokenlock.ai/docs/enterprise#decision-records

**Where records live.** Access state (settings, organizations, keys, owner names and emails, open requests) lives in Upstash Redis. After each admin change, a durable backup is written to Vercel Blob at an HMAC-hashed path, encrypted with AES-256-GCM. A separate encrypted journal records key and policy changes and is replayed after a restore so a later revoke is not undone by an older snapshot. The backup holds state, keys and requests. It does not include the decision log or the admin-action history list. The decision log records sign-in outcomes, denied pass checks, and successful verifies that reach the API (these count toward the monthly cap). SDK or PHP cache hits and self-verify decisions are not hosted-logged. The log lives in Upstash Redis only, in a per-site list for each day. Site documents live in Vercel Blob.

**Retention and caps** (decision log): 14 days / 500 rows a month on Free, 30 / 2,000 on Starter, 90 / 10,000 on Pro, 180 / 25,000 on Business and 365 / 100,000 on Enterprise. The per-day list cap is ceil(monthly/10). The Redis keys expire one day after the retention window. If a site goes over the per-day list cap, the oldest rows for that day are dropped; the daily counts remain. The decisions API returns `monthly_used`, `today_count` and `warnings` at 80% and at the cap.

**Soft deletion.** Deleting a site marks the site document `deleted` with a `deleted_at` time and removes it from your account list, but the document stays in storage. The site's publishable key, secret key and outstanding passes stop working immediately. Soft deletion does not purge Redis access state, the encrypted Blob backup or journal, or decision-log keys. Decision-log keys expire with their retention TTL. Access state, the backup and the journal have no automatic expiry. To request permanent deletion of owner details, backups, journals and residual site records, email gotproof@oplanbtc.com.

**Who can modify or purge them.** You (the site dashboard or the site secret key) can export the decision log (`GET /access/decisions/export`, CSV or JSONL) and can change your settings, keys and organizations. You cannot edit or delete individual decision records; there is no customer API for that. You can soft-delete the site, which hides it from your account and immediately stops its credentials, but does not erase the stored records above. TOKENLOCK operators who have the live Redis credentials can read, change or delete any of these Redis keys. Operators who have the Vercel Blob credentials can read the ciphertext of a backup, overwrite it or delete it; operators who also have the backup encryption key can decrypt it. The platform admin token can turn enterprise-access pilot on or off for a site; it is not a decision-log editor.

**Retention alone is not tamper evidence.** Anyone with the credentials above can change or delete stored records. Entries are not hash-chained, and there is no signed or anchored digest, so a later change would not be evident from the log itself.

**Current mitigations.** Export the log to your own systems (`GET /access/decisions/export` is a read of whatever is still in Redis). On Business and Enterprise you can opt in to a signed decision webhook: each logged decision is POSTed once to your HTTPS URL, HMAC-SHA256 in `x-tokenlock-signature`, 3 second timeout, no retries. Delivery is best-effort, not at-least-once. Webhook retries and a SIEM sink are planned, not shipped. Decision logs are not included in the Blob backup; if Redis is lost, in-window rows may be gone.

**Roadmap (planned, not shipped):** hash-chained log entries with a periodic signed or anchored digest; webhook retries and a SIEM sink; separate verify-only, admin, and read-only audit-export credentials (today the same `sk_…` verifies passes and manages access).

