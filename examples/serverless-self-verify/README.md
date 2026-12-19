# Self-verify on serverless hosts (Astro and Next.js on Vercel), 0.6.15

A site that checks sign-ins on its own server (`tokenSelfVerify` / `liveSelfVerify`) and runs on Vercel or another
serverless host. The helpers are in `@tokenlock/sdk/self-verify`.

- **Origin.** `requestOrigin(request)` reads `X-Forwarded-Host` + `X-Forwarded-Proto` (first value) and `Host` before
  `request.url`, so the signed message never says `Site: https://localhost` on Vercel. Set `site` (or
  `TOKENLOCK_SITE_ORIGIN`) to pin it, and `allowedHosts` to accept only your own hosts.
- **Pass cookie.** `passCookieHeader(pass, { path })` defaults to `Path=/` and drops a trailing slash (`/wallets/`
  becomes `/wallets`), so a 308 from `/wallets/` to `/wallets` never drops the cookie.
- **Live access mode.** `liveSelfVerify({ policy: signedPolicy(...), ... })` reads the signed policy from
  `GET /api/v1/tokenlock/access/policy` and follows the dashboard: Token only, Approved Wallets, or
  Approved Wallets + TOKEN. `current()` gives the mode name for the page copy.
- **No caching.** Every route sets `export const prerender = false` (Astro) or `export const dynamic = 'force-dynamic'`
  (Next.js) and answers with `Cache-Control: no-store`.
- **Sign-in log.** `objectStoreLog(store)` keeps the log in an async object store (Vercel Blob) and `kvLog(redis)` in
  Vercel KV / Upstash. The admin viewer has a **Sign out** button.
- **Admin sign-in.** `adminLogSignIn({ site, passSecret, admins })` signs admins in against the admin wallet list only,
  never the site's access policy, so a mode change can never lock the owner out of the log.

`lib/tokenlock.js` is shared by both frameworks. Astro routes are in `astro/`, Next.js routes in `next/`.
