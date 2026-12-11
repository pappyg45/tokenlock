# TOKENLOCK + Next.js (App Router)

1. Create a site at https://tokenlock.ai/dashboard with `http://localhost:3000` as a site address and pick the tokens that unlock it.
2. `cp .env.example .env.local` and paste your keys.
3. `npm install && npm run dev`, then open http://localhost:3000/members.

The button opens hosted `gate.js`: from 0.6.13 it offers TOKENLOCK Authenticator first (a QR code on a computer, the app on an iPhone), then the wallets. Nothing to change here.

Files: `middleware.ts` (locks /members), `app/api/tokenlock/[action]/route.ts` (pass → cookie, sign out), `app/signin/page.tsx` (button), `app/members/page.tsx` (`getPass(undefined, { identityOnly: true })`). Needs `@tokenlock/sdk` 0.5.3 or later (the same code was published as `@proveitonchain/tokenlock` 0.4.4–0.5.2).

`middleware.ts` sets `tokenOnly: true` (a holder site: any wallet holding one of your tokens may open /members). If you turn on registered keys in the dashboard and want each key's routes enforced, remove it.

## Optional: sign-in log on your server (0.6.9)

On Vercel there is no lasting disk, so keep the log in Upstash Redis or Vercel KV (`npm install @upstash/redis`):

```ts
// lib/signin-log.ts
import { Redis } from '@upstash/redis';
import { createSigninLog, kvLog } from '@tokenlock/sdk/signin-log';
export const log = createSigninLog({ sink: kvLog(Redis.fromEnv()), admins: ['bc1q...your wallet'] });

// app/api/tokenlock/[action]/route.ts
export const { GET, POST } = tokenlockRoutes({ signinLog: log });

// app/admin/signin-log/route.ts (admin-only viewer)
import { signinLogViewer, hostedIdentity } from '@tokenlock/sdk/signin-log';
export const { GET } = signinLogViewer({ log, identify: hostedIdentity() });
```

`middleware.ts` also takes `signinLog: log` (refused passes on protected paths). Self-verify sites pass
`signinLog: log, request` to `createChallenge`, `verifySignIn` and `verifyLocalPass`. See `docs/signin-log-setup.md`.
