import { memoryNonceStore, redisNonceStore, signedPolicy, liveSelfVerify, requestOrigin, adminLogSignIn } from '@tokenlock/sdk/self-verify';
import { createSigninLog, kvLog } from '@tokenlock/sdk/signin-log';

// Challenges must be shared between serverless instances: use Redis / KV (redisNonceStore) in production.
export const store = globalThis.__tlStore ||= (globalThis.__tlRedis ? redisNonceStore(globalThis.__tlRedis) : memoryNonceStore());

export const SITE = process.env.TOKENLOCK_SITE_ORIGIN || undefined; // e.g. https://shop.example
export const siteOf = (request) => requestOrigin(request, { site: SITE, allowedHosts: (process.env.TOKENLOCK_ALLOWED_HOSTS || '').split(',').filter(Boolean) }) || SITE;

const policy = signedPolicy({
  siteId: process.env.TOKENLOCK_SITE_ID,
  secretKey: process.env.TOKENLOCK_SECRET_KEY,
  publicKeys: JSON.parse(process.env.TOKENLOCK_POLICY_KEYS || '{}'),
});

// Follows the dashboard mode (Token only, Approved Wallets, Approved Wallets + TOKEN).
let live, liveSite;
export function verifier(request) {
  const site = siteOf(request);
  if (!live || liveSite !== site) { liveSite = site; live = liveSelfVerify({ site, store, passSecret: process.env.TOKENLOCK_PASS_SECRET, policy, tokenCheck: { presets: ['tokenlock'] } }); }
  return live;
}

export const log = globalThis.__tlLog ||= createSigninLog({ sink: kvLog(globalThis.__tlKv), admins: (process.env.TOKENLOCK_ADMINS || '').split(',') });
export const adminSignIn = adminLogSignIn({ site: SITE || 'https://shop.example', passSecret: process.env.TOKENLOCK_PASS_SECRET, admins: () => log.admins(), store });
