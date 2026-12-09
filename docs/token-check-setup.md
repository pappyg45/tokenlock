# Token checks on your own server

Status: PHP drop-in 0.6.9 and npm `@tokenlock/sdk` 0.6.9 (`@tokenlock/sdk/self-verify`, `@tokenlock/sdk/token-check`).

TOKENLOCK has three access modes: **Approved Wallets**, **Approved Wallets + TOKEN** and **Token only**. With a
`token_check` block set to `'source' => 'self'`, your own server runs the whole Token sign-in:

1. your server issues a one-time challenge (10 minutes, single use);
2. the wallet signs it, and your server checks the signature (BIP-322 and legacy signatures, no network);
3. your server reads the address's Token balance from the **balance servers you choose**;
4. your server issues its own pass (your secret, at most 24 hours).

Every attempt, pass or fail, lands in your local sign-in log (PHP 0.6.8+; npm: `signinLog`, or your own `onSignin` hook), including
"This address does not hold TOKENLOCK." refusals that a hosted Token only sign-in never sends to your server.

The same `token_check` block also moves the Token check of **Approved Wallets + TOKEN** onto your balance servers.
Without a `token_check` block nothing changes: Token only keeps the hosted check, and Approved Wallets + TOKEN keeps
`'self_verify' => 'holdings'`.

## What you now trust

You trust the balance servers you pick. A server that lies can let a wallet in or keep it out. Use your own node, or
ask two or more servers and require them to agree (`'strategy' => 'agree'`). Every failure (timeout, error status,
redirect, oversized or unreadable answer) is treated as **no answer**; when not enough servers answer, sign-in is
refused with `balance_unavailable`. An error never lets anyone in.

## Choosing balance servers

| Preset         | What it is                                                          | Type              |
| -------------- | ------------------------------------------------------------------- | ----------------- |
| `tokenlock`    | TOKENLOCK's holdings lookup, `https://tokenlock.ai` (the default)  | `tokenlock`       |
| `counterparty` | Counterparty Core API, `https://api.counterparty.io:4000`          | `counterparty-v2` |
| `xcp.io`       | Counterparty Core API, `https://api.xcp.io`                        | `counterparty-v2` |
| `tokenscan`    | tokenscan.io explorer API, `https://tokenscan.io/api`              | `tokenscan`       |

Server types for your own servers:

- `counterparty-v2` (recommended): Counterparty Core API v2, `GET {url}/v2/addresses/{address}/balances?verbose=true`,
  every page. Reads `quantity_normalized` (else `quantity` with `divisible`). Balances attached to UTXOs of the address
  add up. Unconfirmed rows are not counted unless `'unconfirmed' => true`.
- `counterparty-v1`: the legacy JSON-RPC API (`get_balances` + `get_asset_info`, POST to `url`). Counterparty Core
  11.3.0 turned it off by default; a node must run with `--enable-api-v1`. For a subasset, name its numeric `A…` asset.
- `template`: any JSON URL. `url` has `{address}` and `{asset}`; `quantity_path` (npm: `quantityPath`) is a dot path to
  the quantity, where `*` walks a list and the values add up. `quantity_format` `'normalized'` ("1.5") or `'raw'`
  (integer base units, then `divisible` true/false is required). A missing path is "no answer", never zero.
- `tokenlock`, `tokenscan`: the same readers as the presets, at another URL.

Per server: `timeout_ms` (500-15000), `name` (for your logs), `auth` for a private node:
`'auth' => array('header' => 'Authorization', 'env' => 'CP_NODE_AUTH')` reads the value from that environment
variable on each request (or `'value' => '…'`). The value is never logged; if the variable is empty the server is
skipped as "no answer", never asked without it. URLs must be `https://` with no `user:password`; plain `http://` is
allowed only with `'allow_http' => true` for `localhost` or a private IP (your node on the same network). Redirects are
never followed, and answers over 1 MiB are refused.

Strategies:

- `'strategy' => 'fallback'` (default): ask the servers in order; the first one that answers decides (a "does not hold"
  answer is an answer: the next server is not asked for a better one).
- `'strategy' => 'agree', 'agree' => N`: ask in order until N servers have answered; they must agree on every Token,
  else `balance_unavailable` (logged as `balance_disagreement`). Fewer than N answers is `balance_unavailable`.

Quantities are compared exactly (8 decimal places, no floating point). `'min'` sets the smallest qualifying amount
(`'1'`, `'0.5'`, or per Token `array('TOKENLOCK' => '100')`); default: any amount above 0. Several Tokens in `'assets'`
mean any one is enough.

`'cache_seconds'` (default 60, 0-300, 0 = off) reuses a **positive** answer for that long, so a holder who signs in twice
does not hit the servers twice. A "does not hold" answer and every error are never cached. Tradeoff: a wallet that moves
its Token away can still sign in for up to `cache_seconds`.

## PHP drop-in (0.6.9)

Token only on your own server, `tokenlock/config.php` (no `self_verify` block):

```php
'token_check' => array(
    'source' => 'self',
    'assets' => array('TOKENLOCK'),                 // the Token(s) that unlock the site
    // 'pass_secret_env' => 'TOKENLOCK_PASS_SECRET', // optional; or 'pass_secret' => '32+ random characters'.
    //                                              // Left out: this server makes its own key (see below).
    // 'servers' => 'tokenlock',                    // the default
    // 'pass_ttl_seconds' => 900,                   // 60-86400
    // 'recheck_holdings_seconds' => 300,           // 0.6.10: re-read the Token balance of a signed-in pass this
    //                                              // often (default 300; 0 = off; 60-3600)
),
```

### Without touching config.php: a settings file

The same settings can live in a JSON file in the data folder outside the web root (the sign-in log's folder,
`<parent of DOCUMENT_ROOT>/tokenlock-data/`):

- `tokenlock-data/token-check.<install>.json` applies to one copy of the drop-in. `<install>` is the copy's folder under
  the web root with `/` turned into `-`: `/tokenlock` is `tokenlock`, `/wallets/tokenlock` is `wallets-tokenlock`.
  0.6.10: the exact per-copy name adds 6 hex of SHA-256 of the folder path (`printf 'wallets/tokenlock' | sha256sum |
  cut -c1-6`), for example `token-check.wallets-tokenlock-1a2b3c.json`, because `/wallets/tokenlock` and
  `/wallets-tokenlock` share the short name. The short name still works; the exact name wins when both exist.
- `tokenlock-data/token-check.json` applies to every copy without its own file.

```json
{ "source": "self", "assets": ["TOKENLOCK"], "servers": ["tokenlock", "xcp.io"] }
```

Rules: `chmod 600` (a file readable or writable by group or others is ignored), not a symlink, not inside the web root,
64 KiB at most, the same keys as `token_check` (no `http`). A `token_check` in `config.php` wins over any file. A file
that is refused or invalid is ignored with one `error_log` line (`token_check_file_refused` / `token_check_file_invalid`)
and sign-in stays on the hosted check. When this PHP has no GMP or no curl, the file is ignored too
(`self_verify_unavailable`), so the hosted sign-in keeps working instead of breaking.

### The pass key

With no `pass_secret` / `pass_secret_env`, the first sign-in makes `tokenlock-data/.pass-key-<install>-<6 hex>` (0.6.10; a 0.6.9
`.pass-key-<install>` is renamed to it once, so nobody is signed out): 32 random bytes
as hex, `0600`, written to a temp file and linked into place. One key per copy, so a pass from one copy does not open
another. It is never logged or shown. If it cannot be read or made (folder not writable, inside the web root, file
damaged), sign-in is refused rather than weakened; the damaged file is left for you to delete. Deleting the key signs
everyone out of that copy.

**Addon domains and subdomains (0.6.10).** On cPanel-style hosting an addon domain or subdomain is often served from a
folder inside the main site's web root, such as `/home/you/public_html/addon.example`. The folder above it is then the
main site's web root, so a `tokenlock-data` folder there could be downloaded from the main site. The drop-in therefore
does not use the default folder when the folder above your web root is named `public_html`, `www`, `htdocs`, `html` or
`httpdocs`, or holds `index.php`, `index.html` or `.htaccess`. The sign-in log is then off, and Token only sign-in on
your own server is refused until you name a folder outside every web root in `config.php`:
`'data_dir' => '/home/you/tokenlock-data'` (and `'signin_log' => array('dir' => ...)` if the log goes elsewhere).
Every data folder also gets a deny-all `.htaccess` and an empty `index.html`.

### Servers

Your own node first, then a public server if it is down:

```php
'servers' => array(
    array('type' => 'counterparty-v2', 'url' => 'https://node.example.com:4000', 'name' => 'own-node',
          'auth' => array('header' => 'Authorization', 'env' => 'CP_NODE_AUTH'), 'timeout_ms' => 2000),
    'xcp.io',
),
```

Two public servers that must agree:

```php
'servers' => array('counterparty', 'xcp.io', 'tokenscan'),
'strategy' => 'agree',
'agree' => 2,
```

A custom indexer:

```php
'servers' => array(array('type' => 'template', 'url' => 'https://indexer.example/balance/{address}/{asset}',
                         'quantity_path' => 'data.balance')),
```

Approved Wallets + TOKEN keeps its `self_verify` block (the signed list of Approved Wallets); add a `token_check` block
with `'source' => 'self'` and your `servers` to read the Token from them. `assets` and `pass_secret` come from the
signed policy and `self_verify`.

What changes for the visitor: nothing. Same card ("Sign in with your Token"), same wallet buttons (XCP Wallet first),
same refusal ("This address does not hold TOKENLOCK."). Behind it, `challenge.php` and `verify.php` on your site
answer instead of the hosted sign-in.

Answers and log codes with `token_check` on:

| code                  | when                                                                  |
| --------------------- | --------------------------------------------------------------------- |
| `ok`                  | signed in                                                             |
| `no_token`            | the address does not hold the Token (or not `min` of it)             |
| `not_approved`        | Approved Wallets + TOKEN: the wallet is not an Approved Wallet       |
| `balance_unavailable` | not enough balance servers answered, or they disagreed               |
| `bad_signature`, `expired`, `unknown_challenge`, `bad_address` | as before                    |

Each sign-in log row adds `extra.balance_servers` (host[:port] of the servers that answered, never a URL path, query or
header), and on failures `extra.balance_failed` (`host=reason`) and `extra.balance_result`.

Upload for 0.6.9: `tokenlock/token-check.php` (new), `tokenlock/tokenlock.php`, `tokenlock/signin-ui.php`,
`tokenlock/signin.php`, `tokenlock/signin.js`, `tokenlock/challenge.php`, `tokenlock/verify.php`,
`tokenlock/log-viewer.php`, `tokenlock/signin-log.php`, `tokenlock/.htaccess`. Never overwrite your `config.php`.

Needs PHP 7.4+, GMP (signature checks) and curl. Protected pages keep working as they are: `tokenlock_ui_require()`,
`tokenlock_require()`, `tokenlock_pass()` and `early.php` `protect` rules check the site's own pass locally (identity and
Token at sign-in; no route rules in Token only). `session.php` (the hosted pass hand-off) answers 409 on such a site.

## npm (`@tokenlock/sdk/self-verify`)

```ts
import { tokenSelfVerify, fileNonceStore } from '@tokenlock/sdk/self-verify';

const tl = tokenSelfVerify({
  site: 'https://shop.example',
  store: fileNonceStore('/var/lib/tokenlock-nonces'),   // Redis / KV on serverless (redisNonceStore)
  passSecret: process.env.TOKENLOCK_PASS_SECRET!,
  assets: ['TOKENLOCK'],
  tokenCheck: { servers: ['tokenlock', 'xcp.io'] },     // same presets, types and strategies as PHP
  onSignin: (event) => myLog.write(event),               // every attempt; never changes the answer
});

// GET /tokenlock/challenge → await tl.challenge()
// POST /tokenlock/verify   → const r = await tl.verify(body); if (r.ok) set your pass cookie to r.pass
```

Approved Wallets + TOKEN: `mode: 'wallets_token'` with `policy` (your `signedPolicy(...)` or `localPolicy(...)`).
Own node with auth: `{ type: 'counterparty-v2', url: 'https://node.example.com:4000', auth: { header: 'Authorization', env: 'CP_NODE_AUTH' } }`.
Check Token only passes on protected routes with `await tl.checkPass(pass)` (0.6.10), or on its own with
`tokenRecheck(pass, { passSecret, site, assets, tokenCheck })`. Since 0.6.12 a Token only pass carries the fingerprint
of the site's Token(s), and plain `verifyLocalPass(pass, { passSecret, identityOnly: true, site })` refuses it
(`pass_policy_changed`). For an identity check without the balance re-check, add
`fingerprint: passFingerprint(null, { mode: 'token', tokens: ['YOURTOKEN'] })`. Beyond that identity check,
`checkPass` / `tokenRecheck` refuse a pass that names none of the site's Tokens now (`bad_pass`; for example one
minted for no Token; a pass from before the Token changed is `pass_policy_changed`) or that lives longer than 24 h, and re-reads the Token balance every
`recheckHoldingsSeconds` (default 300, as hosted Token only; 0 = off; 60-3600). The answer tells you what to do:
`ok` opens the page; `pass`, when set, is the same pass re-issued with the time of the re-check (same expiry): set it as
the cookie; `clearCookie` (no longer holds the Token: `no_token`, or signed out, forged or expired) means clear the
cookie and send the visitor to sign in (401); `balance_unavailable` (503) means no balance server answered: refuse and
keep the cookie. `verifyLocalPass` alone checks identity only and never re-reads the balance. The PHP drop-in does the
same on its own (`'token_check' => array('recheck_holdings_seconds' => 300)`, the default).

Cloudflare Workers and other edge runtimes: `@tokenlock/sdk/token-check` (`tokenCheckSettings`, `checkBalances`,
`tokenCheckProvider`) uses `fetch` only. Pass `env` for `auth.env` lookups, and a `cache` (for example KV) if you want
the positive cache shared across isolates. The full sign-in helper (`@tokenlock/sdk/self-verify`) uses `node:crypto`,
so in Workers it needs the `nodejs_compat` flag.

`onSignin(event)` gets the PHP sign-in log fields: `t`, `event` (`challenge` | `signin`), `via` (`self-verify`), `mode`,
`result`, `code`, `address`, `tokens_required`, `tokens_held`, `holder_check`, `nonce`, `nonce_issued`, `nonce_expires`,
`pass_id` (first 16 hex of SHA-256 of the pass; the pass itself is never in an event), `pass_expires` and `extra`
(`balance_servers`, `balance_failed`, `balance_cached`, `balance_result`, `signature_format`, `key_id`). A throwing or
slow hook (over `hookTimeoutMs`, default 2000) never changes the answer.

**Into the npm sign-in log (0.6.9).** Pass a log from `createSigninLog()` (`@tokenlock/sdk/signin-log` or
`@tokenlock/sdk/signin-log/node`) as `signinLog`, and the request to `challenge(req)` / `verify(body, req)`. Every
attempt is then written to your `fileLog`, `kvLog` or `webhookLog` sink in the same schema 1 records as the PHP log,
with the visitor's IP and browser. `onSignin` still works alongside it (it now also gets the request as a second
argument), and `toSigninLogEvent(event)` converts an event yourself.

```ts
import { createSigninLog, fileLog } from '@tokenlock/sdk/signin-log/node';
const log = createSigninLog({ sink: fileLog({ dir: '/var/lib/myapp/tokenlock-data/signin-log' }) });
const tl = tokenSelfVerify({ site, store, passSecret, assets: ['TOKENLOCK'], signinLog: log });
// await tl.challenge(req); await tl.verify(body, req);
```

## Privacy

The sign-in log stores wallet addresses and IP addresses (raw by default, or `'ip' => 'hash'`). Say so in your
privacy notice. Your balance servers see the addresses you look up; the `tokenlock` preset sends them to TOKENLOCK.
