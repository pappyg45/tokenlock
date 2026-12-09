# Sign-in log on your own server: setup guide

For site owners. PHP drop-in 0.6.9 and npm `@tokenlock/sdk` 0.6.9 (the PHP log first shipped in drop-in 0.6.8).

## What it is

When your server checks sign-ins itself (the PHP drop-in, or self-verify with the npm package), those sign-ins never
reach TOKENLOCK. So TOKENLOCK has no record of them, and your TOKENLOCK dashboard cannot show them. The sign-in log
fixes that: your server keeps its own record of every attempt, on your server, and only you can read it.

Each entry says what happened (sign-in passed or failed, and why), when (UTC), which wallet, which access rule
(Approved Wallets, Approved Wallets + TOKEN or Token only), the visitor's IP address and browser, and the page.
Entries are grouped by month (`signins-YYYY-MM.jsonl`). Each entry is linked to the one before it, so if someone edits
or deletes an entry in the middle, the viewer shows "chain broken" from that point. Removing entries from the end of a
month cannot be detected this way.

Logging never blocks a sign-in. If the log cannot be written, the sign-in still works and one warning goes to your
server's error log (with no wallet addresses or IPs in it).

## PHP drop-in: 3 steps

1. **Upload 0.6.9.** Replace your `tokenlock/` folder with the 0.6.9 files. Keep your own `config.php`. The log is
   on by default: the drop-in creates the folder `<parent of your web root>/tokenlock-data/signin-log/` by itself.
   For example, if your site is served from `/home/you/public_html`, the log goes to
   `/home/you/tokenlock-data/signin-log/`. That folder is outside the web root, so nobody can open it from a browser.
   The drop-in refuses to log anywhere inside the web root.

   **Addon domains and subdomains (0.6.10).** On cPanel-style hosting an addon domain or subdomain is often served from a
   folder inside the main site's web root, such as `/home/you/public_html/addon.example`. The folder above it is then the
   main site's web root, so a `tokenlock-data` folder there could be downloaded from the main site. The drop-in therefore
   does not use the default folder when the folder above your web root is named `public_html`, `www`, `htdocs`, `html` or
   `httpdocs`, or holds `index.php`, `index.html` or `.htaccess`. The sign-in log is then off, and Token only sign-in on
   your own server is refused until you name a folder outside every web root in `config.php`:
   `'data_dir' => '/home/you/tokenlock-data'` (and `'signin_log' => array('dir' => ...)` if the log goes elsewhere).
   Every data folder also gets a deny-all `.htaccess` and an empty `index.html`.
2. **Add your wallet to `admins.txt`.** Create the file `admins.txt` in that log folder, with your wallet address on
   one line (one address per line; lines starting with `#` are notes). Or list the addresses in `config.php`:
   `'signin_log' => array('admins' => array('bc1q...'))`.
3. **Open `/tokenlock/log.php`.** Sign in with that wallet. You see the newest entries first, with filters for pass,
   fail and sign-ins only, and a **Download CSV** button.

## Token only sites: log failed sign-ins too (PHP drop-in, settings file)

On a Token only site the default is the hosted check, so a wallet that does not hold the Token is turned away
by the hosted check and your server never sees it: your log only shows the sign-ins that passed. To log every attempt, let your own
server check the Token. No `config.php` change is needed:

1. **Create the settings file** `<parent of your web root>/tokenlock-data/token-check.<install>.json`, next to the
   `signin-log/` folder. `<install>` is the drop-in's folder under the web root with `/` turned into `-`: `tokenlock`
   for `/tokenlock`, `wallets-tokenlock` for `/wallets/tokenlock`. (A file named `token-check.json` applies to every
   copy.) For example:

   ```json
   {"source":"self","assets":["TOKENLOCK"],"servers":["tokenlock","xcp.io"],"cache_seconds":60}
   ```

2. **Make it private:** `chmod 600` on the file. The drop-in ignores a file that others can read, a link, a file
   inside the web root or one that is not valid, and keeps the hosted sign-in (one line in your error log says why).
3. **Sign in again.** There is no pass secret to set: on the first sign-in the server makes its own pass key,
   `tokenlock-data/.pass-key-<install>-<6 hex>` (random, `0600`, one per copy; 0.6.10 adds the 6 hex of the folder path). If it cannot make or read that key, sign-in
   is refused rather than let anyone in.

After that, every attempt is in your log, including refusals such as `no_token` ("This address does not hold
TOKENLOCK."), with which balance server answered. If none of your servers answers, sign-in is refused
(`balance_unavailable`). A `token_check` block in `config.php` takes priority over the file. The drop-in needs PHP's
GMP and curl extensions for this; without them the file is ignored and the hosted sign-in keeps working. To go back,
delete the settings file. All balance server options: [docs/token-check-setup.md](token-check-setup.md).

npm sites get the same with `tokenSelfVerify({ ..., signinLog: log })` from `@tokenlock/sdk/self-verify`: pass the
request to `challenge(req)` and `verify(body, req)` so each entry has the visitor's IP and browser.

## npm package (self-verify)

Install or update: `npm install @tokenlock/sdk@0.6.12`. Then create one log and hand it to the sign-in functions.

### Express or another Node server: files on disk

```js
import { createSigninLog, fileLog, selfVerifyIdentity, signinLogViewer } from '@tokenlock/sdk/signin-log/node';
import { createChallenge, verifySignIn, verifyLocalPass } from '@tokenlock/sdk/self-verify';

// A folder OUTSIDE anything you serve to the web (created 0700, files 0600).
const log = createSigninLog({ sink: fileLog({ dir: '/var/lib/myapp/tokenlock-data/signin-log' }), site: 'https://shop.example' });

// Add signinLog and request to the calls you already make:
const challenge = await createChallenge({ site, assets, store, signinLog: log, request: req });
const result = await verifySignIn(body, { ...config, signinLog: log, request: req });
const check = await verifyLocalPass(pass, { passSecret, policy, resource, signinLog: log, request: req }); // logs refused passes only

// The viewer (admins: put your wallet in admins.txt in the log folder, or pass admins: ['bc1q...'] to createSigninLog).
// It reads the pass from the tokenlock_pass cookie; if your cookie has another name, add cookieName: 'your_cookie'.
app.get('/admin/signin-log', signinLogViewer({ log, identify: selfVerifyIdentity({ passSecret, policy, site }) }).express);
// Token only (tokenSelfVerify, no policy): pass the fingerprint of your Token(s) instead of policy (0.6.12):
//   selfVerifyIdentity({ passSecret, site, fingerprint: passFingerprint(null, { mode: 'token', tokens: ['YOURTOKEN'] }) })
// (passFingerprint is exported by @tokenlock/sdk/self-verify).
```

The files are the same as the PHP drop-in's, so the PHP viewer and the npm viewer can read each other's logs.

### Next.js on Vercel: Upstash Redis or Vercel KV

Vercel functions have no lasting disk, so keep the log in a Redis store instead:

```js
// lib/signin-log.js
import { Redis } from '@upstash/redis';
import { createSigninLog, kvLog } from '@tokenlock/sdk/signin-log';
export const log = createSigninLog({ sink: kvLog(Redis.fromEnv()), admins: ['bc1q...'] });
```

Pass `signinLog: log, request` to `createChallenge`, `verifySignIn` and `verifyLocalPass` as above (in a route
handler, `request` is the `Request`). For the viewer, add `app/admin/signin-log/route.js`:

```js
import { signinLogViewer } from '@tokenlock/sdk/signin-log';
import { selfVerifyIdentity } from '@tokenlock/sdk/signin-log/node';
import { log } from '@/lib/signin-log';
export const { GET } = signinLogViewer({ log, identify: selfVerifyIdentity({ passSecret: process.env.PASS_SECRET, policy, site }) });
```

Each month is one list in the store. Old months expire by themselves after the retention period.

### Your own endpoint: webhook

```js
import { createSigninLog, webhookLog } from '@tokenlock/sdk/signin-log';
const log = createSigninLog({ sink: webhookLog({ url: 'https://logs.example.com/tokenlock', secret: process.env.SIGNIN_LOG_WEBHOOK_SECRET }) });
```

Each entry is sent as JSON with a POST, over HTTPS only. Redirects are not followed. Every request carries
`x-tokenlock-timestamp` and `x-tokenlock-signature`; check them on your side with `verifyWebhookSignature()`. You can
send to several places at once: `sink: [kvLog(redis), webhookLog({ ... })]`. A webhook alone cannot back the viewer.

### Hosted sign-in (Token only) with the npm adapters

The Next.js and Express adapters also take `signinLog: log`. They then log what your server sees of hosted sign-ins
(marked `via: hosted`), sign-outs and refused passes. TOKENLOCK keeps its own log of hosted sign-ins as well. To leave
hosted entries out, set `hosted: false`.

## Options

| What | PHP (`config.php`) | npm (`createSigninLog`) |
| --- | --- | --- |
| Keep full IPs (opt in; default is hashed IPs only since 0.6.10) | `'signin_log' => array('ip' => 'raw')` | `ip: 'raw'` |
| Days to keep (default 90) | `'retention_days' => 90` | `retentionDays: 90` |
| Size cap per month | `'max_bytes' => 20971520` | `maxBytes: 20971520` |
| Behind a proxy or CDN | `'trusted_proxies' => array('10.0.0.0/8')` | `trustedProxies: ['10.0.0.0/8']` (Node), `proxy: 'vercel'` or `'cloudflare'` |
| Turn the log off | `'signin_log' => false` | do not pass `signinLog` |

**IP addresses.** Since 0.6.10 each entry has only a hash of the visitor's IP address by default. The hash uses a
random key that stays on your server (`.ip-key` in the log folder), so the same IP always gives the same hash in your
log only. To keep the IP address itself as well, set `'ip' => 'raw'` (PHP) or `ip: 'raw'` (npm). Forwarding headers (`X-Forwarded-For`,
`CF-Connecting-IP`) are only believed when the request comes from a proxy you listed.

**Retention.** Whole months are deleted once every day in them is older than the retention period. When a month
reaches the size cap, one `log_full` entry is written and nothing more until the next month.

**CSV.** The viewer's Download CSV button exports every entry in the retention period that matches the filters.
Cells that start with `=`, `+`, `-`, `@` or a tab get a leading `'` so spreadsheet apps do not run them as formulas.

## Privacy

The log holds personal data: IP addresses, wallet addresses and browser details. Tell your visitors in your own privacy
notice that you keep a sign-in log, what it holds and for how long. Keep the default `ip: 'hash'` unless you need full IPs. Keep
the log folder (or store) private, and only list the wallets that really need to read it.

## Troubleshooting

- **The viewer shows 503 "No admin wallets are set".** Add your wallet address to `admins.txt` in the log folder
  (npm: or `admins: [...]` in `createSigninLog`).
- **The viewer shows 503 and says the log is off or not usable.** The log folder (or store) could not be used. Check your server's error log for a
  line starting `[TOKENLOCK] local sign-in log` (PHP) or `[TOKENLOCK] sign-in log` (npm).
- **403 "This wallet is not an admin for this log".** You signed in with a wallet that is not on the list. Check the
  address in `admins.txt`.
- **401 / you are sent to sign in.** Sign in first with an admin wallet, then open the viewer again.
- **Only passes show up on a Token only site.** Failed hosted sign-ins never reach your server. Turn on the settings
  file above so your server checks the Token itself.
- **No entries.** Check that the log folder exists outside the web root and that the web server user can write to it
  (PHP: the parent of your web root must be writable once, so the drop-in can create `tokenlock-data`). Then look at
  the error log for the reason.
