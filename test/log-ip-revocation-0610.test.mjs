// 0.6.10: sign-in log IPs and pass revocation, SDK side. Throwaway keys only.
//   1. Sign-in log IP default: a default-config row has ip null and an ip_hash; ip: 'raw' opts in.
//   3. Local pass revocation: revokedBefore refuses passes issued before it, allows those issued after.
// Run: node --test test/log-ip-revocation-0610.test.mjs (after npm run build; part of npm test)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSigninLog, kvLog, memoryKvStore } from '../dist/signin-log.js';
import { issuePass, verifyLocalPass, tokenRecheck, revokedBeforeMs, passFingerprint } from '../dist/self-verify.js';

const req = () => new Request('https://good.example/tokenlock/verify', { method: 'POST', headers: { 'x-real-ip': '203.0.113.7', 'x-forwarded-for': '198.51.100.1' } });

test('sign-in log: hashed IP by default, raw opt-in', async () => {
  const store = memoryKvStore();
  const log = createSigninLog({ sink: kvLog(store), proxy: 'vercel' });
  assert.equal(log.settings.ip, 'hash');
  await log.record({ event: 'signin', result: 'pass', code: 'ok' }, req());
  const [r] = (await log.read({})).rows;
  assert.equal(r.ip, null, 'no raw IP');
  assert.match(r.ip_hash, /^[0-9a-f]{16}$/, 'the keyed hash');
  assert.ok(!JSON.stringify(r).includes('203.0.113.7'));
  const raw = createSigninLog({ sink: kvLog(memoryKvStore()), proxy: 'vercel', ip: 'raw' });
  await raw.record({ event: 'signin', result: 'pass', code: 'ok' }, req());
  assert.equal((await raw.read({})).rows[0].ip, '203.0.113.7', "ip: 'raw' keeps the IP");
});

test('revokedBefore', async () => {
  const S = 'r'.repeat(40); const cut = '2026-12-08T12:00:00Z'; const ms = Date.parse(cut);
  // 0.6.12 retarget: the pass carries the no-policy fingerprint (f) that these identity-only checks expect. Was: no f.
  const mk = (i) => issuePass({ sub: 'bc1qx', h: ['TOKENLOCK'], k: 'token', n: 'b'.repeat(32), s: 'https://good.example', i, e: i + 900_000, f: passFingerprint(null) }, S);
  const v = (p, now, revokedBefore) => verifyLocalPass(p, { passSecret: S, identityOnly: true, site: 'https://good.example', now, revokedBefore });
  let r = await v(mk(ms - 1000), ms + 1000, cut);
  assert.deepEqual([r.valid, r.code], [false, 'pass_revoked'], 'issued before: refused');
  assert.equal((await v(mk(ms + 1000), ms + 2000, cut)).valid, true, 'issued after: allowed');
  assert.equal((await v(mk(ms - 1000), ms + 1000, ms)).code, 'pass_revoked', 'ms works too');
  assert.equal((await v(mk(ms + 1000), ms + 2000, 'yesterday')).code, 'bad_resource', 'unreadable: refused, never ignored');
  assert.equal(revokedBeforeMs('2026-12-08'), null, 'a time and a zone are required');
  r = await tokenRecheck(mk(ms - 1000), { passSecret: S, site: 'https://good.example', assets: ['TOKENLOCK'], recheckHoldingsSeconds: 0, now: ms + 1000, revokedBefore: cut });
  assert.deepEqual([r.ok, r.code, r.clearCookie], [false, 'pass_revoked', true], 'tokenRecheck honours it');
});
