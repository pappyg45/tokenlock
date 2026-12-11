# TOKENLOCK Authenticator on your own server (Express, 0.6.13)

An Approved Wallets site that checks every sign-in on its own server (`tokenSelfVerify`) and offers TOKENLOCK
Authenticator first in the sign-in popup: a QR code on a computer, the app itself on an iPhone. The visitor signs with
the app's signing key; your server checks the signature, the list of Approved Wallets and its own single-use nonce, and
issues its own pass, exactly as for a wallet sign-in.

1. Make a private folder outside anything you serve, e.g. `/var/lib/myapp/tokenlock-data`, with
   `approved-wallets.txt` in it (one Approved Wallet a line).
2. `npm install`
3. `TOKENLOCK_SITE_ORIGIN=http://localhost:3000 TOKENLOCK_DATA_DIR=/var/lib/myapp/tokenlock-data TOKENLOCK_PASS_SECRET=… npm start`,
   then open http://localhost:3000/members.

`TOKENLOCK_PASS_SECRET` is 32 or more random characters used only by this site; keep it out of your code and your repo.

## What leaves your server

`qrRelay: 'hosted'` (the default) sends the QR hand-off through TOKENLOCK's hosted mailbox: the phone talks to
tokenlock.ai, and your server reads the signature back and decides. The QR hand-off sends your site's address, the
one-time sign-in message and the visitor's signature to tokenlock.ai. Nothing else. Set
`qrRelay: false` to turn the button off.

`qrRelay: 'https://relay.example.com'` (experimental) answers the app's two routes on your own server
(`qr.appExpress()` mounted at the root, for `/api/v1/gate/qr-session/…` and `/q/:id`). Needs a TOKENLOCK Authenticator
build that allows your host; today's app only opens tokenlock.ai.

## Pieces

- `qrSessions({ verifier, site, siteName, store })`: `verifier` is the `tokenSelfVerify()` object the site already uses
  (Approved Wallets, Approved Wallets + TOKEN or Token only; an "any name" Token site answers `qr_not_supported`).
- `fileQrStore(dir)` keeps one file per session (folder 0700, files 0600). `memoryQrStore()` is for one process;
  `redisQrStore(client)` for several (an ioredis-style client with `eval`).
- `qr.express()` serves `POST /create`, `GET /:id/status` (header `X-Poll-Key`) and `POST /:id/claim` for the page,
  same origin only. The claim answers what `verify()` answers, once; the page posts the pass to `/api/tokenlock/session`
  as after a wallet sign-in.
- The popup is hosted `gate.js` (1.2.0 or later): `ProveItGate.renderSigner(box, { message, onSigned, qr: { mode: 'own',
  base: '/api/tokenlock/qr', done } })`. Without `qr` it is the wallet picker as before.

A sign-in lasts 10 minutes and is used once; tokenlock.ai deletes the hand-off 2 minutes after that
(12 minutes at most). The app is iPhone only; on other phones and on computers the popup shows the QR code.
