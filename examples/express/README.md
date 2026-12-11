# TOKENLOCK + Express

1. Create a site at https://tokenlock.ai/dashboard with `http://localhost:3000` as a site address and pick its tokens.
2. `npm install`
3. `TOKENLOCK_SITE_KEY=pk_… TOKENLOCK_SECRET_KEY=sk_… npm start`, then open http://localhost:3000/members.

The sign-in popup is hosted `gate.js`: from 0.6.13 it offers TOKENLOCK Authenticator first (a QR code on a computer, the app on an iPhone), then the wallets. Nothing to change here.

Needs `@tokenlock/sdk` 0.5.3 or later (the same code was published as `@proveitonchain/tokenlock` 0.5.0–0.5.2). `server.js` sets `tokenOnly: true` (a holder site: any wallet holding one of your tokens may open /members). If you turn on registered keys and want each key's routes enforced, remove it.

## Optional: sign-in log on your server (0.6.9)

Keep your own record of sign-ins (pass exchange, sign-out, refused passes), in files outside anything you serve:

```js
import { createSigninLog, fileLog, signinLogViewer, hostedIdentity } from '@tokenlock/sdk/signin-log/node';
const log = createSigninLog({ sink: fileLog({ dir: '/var/lib/myapp/tokenlock-data/signin-log' }) });
app.use(tokenlock({ protect: ['/members/:path*'], signInPage: '/signin', tokenOnly: true, signinLog: log }));
// Admin-only viewer: put your wallet address in admins.txt in the log folder.
app.get('/admin/signin-log', signinLogViewer({ log, identify: hostedIdentity() }).express);
```

Self-verify sites pass `signinLog: log, request: req` to `createChallenge`, `verifySignIn` and `verifyLocalPass`, and use
`selfVerifyIdentity({ passSecret, policy, site })` for the viewer. See `docs/signin-log-setup.md`.
