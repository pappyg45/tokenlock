// 0.6.10: the Token only pass check (tokenRecheck, tokenSelfVerify().checkPass) requires the pass to
// name a Token the site names now, caps its lifetime at 24 h, and re-reads the Token balance every
// recheckHoldingsSeconds (default 300). Throwaway pass secret; the balance source is a fake fetch (no network).
// Run: npx tsx --test test/token-pass-0610.test.ts (imports the TypeScript sources directly)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { issuePass, tokenRecheck, tokenSelfVerify, memoryNonceStore } from '../src/self-verify/index.ts';

const SECRET = 'p'.repeat(40);
const SITE = 'https://good.example';
const ADDR = 'bc1qholder';
const NODE = 'https://node.example';
type Route = [number, unknown] | 'down';
function fakeBalances(route: () => Route) {
  const calls: string[] = [];
  const fetch = async (url: string) => {
    calls.push(url);
    const r = route();
    if (r === 'down') throw Object.assign(new Error('down'), { name: 'TypeError' });
    return new Response(JSON.stringify(r[1]), { status: r[0] });
  };
  return { fetch, calls };
}
const rows = (held: boolean) => [200, { result: held ? [{ asset: 'TOKENLOCK', quantity_normalized: '1' }] : [], result_count: held ? 1 : 0 }] as Route;
const T0 = Date.UTC(2026, 11, 8, 12, 0, 0);
const mint = (o: { h?: string[]; i?: number; e?: number; s?: string; r?: number } = {}) =>
  issuePass({ sub: ADDR, h: o.h ?? ['TOKENLOCK'], k: 'token', n: 'b'.repeat(32), s: o.s ?? SITE, i: o.i ?? T0, e: o.e ?? T0 + 900_000, ...(o.r !== undefined ? { r: o.r } : {}) }, SECRET);
const cfg = (held: () => Route, extra: Record<string, unknown> = {}) => {
  const b = fakeBalances(held);
  return { b, c: { passSecret: SECRET, site: SITE, assets: ['TOKENLOCK'], tokenCheck: { servers: [{ type: 'counterparty-v2' as const, url: NODE, name: 'node' }], cacheSeconds: 0, fetch: b.fetch }, ...extra } };
};

test('a pass that names no Token fails (h: [], same key)', async () => {
  const { c, b } = cfg(() => rows(true));
  const r = await tokenRecheck(mint({ h: [] }), { ...c, now: T0 + 1000 });
  assert.deepEqual([r.ok, r.status, r.code, r.clearCookie], [false, 401, 'bad_pass', true]);
  assert.equal(b.calls.length, 0, 'no balance lookup for a pass that is refused anyway');
});

test('a pass for OLDTOKEN fails once the site names NEWTOKEN', async () => {
  const { c } = cfg(() => rows(true));
  const p = mint({ h: ['OLDTOKEN'] });
  assert.equal((await tokenRecheck(p, { ...c, assets: ['OLDTOKEN'], now: T0 + 1000 })).ok, true, 'accepted while the site names OLDTOKEN');
  const r = await tokenRecheck(p, { ...c, assets: ['NEWTOKEN'], now: T0 + 1000 });
  assert.deepEqual([r.ok, r.code], [false, 'bad_pass']);
  assert.equal((await tokenRecheck(p, { ...c, assets: ['newtoken', 'oldtoken'], now: T0 + 1000 })).ok, true, 'names are compared as Token names (any one is enough)');
});

test('a pass that lives longer than 24 h fails (e - i = 90000 s)', async () => {
  const { c } = cfg(() => rows(true));
  const r = await tokenRecheck(mint({ e: T0 + 90_000_000 }), { ...c, now: T0 + 1000 });
  assert.deepEqual([r.ok, r.code], [false, 'bad_pass']);
  assert.equal((await tokenRecheck(mint({ e: T0 + 86_400_000 }), { ...c, now: T0 + 1000 })).ok, true, 'exactly 24 h is fine');
});

test('re-check at i + 301 s: balance 0 → refused and the cookie is cleared; balance held → allowed and re-issued', async () => {
  let held = false;
  const { c, b } = cfg(() => rows(held), { recheckHoldingsSeconds: 300 });
  const p = mint();
  let r = await tokenRecheck(p, { ...c, now: T0 + 299_000 });
  assert.deepEqual([r.ok, b.calls.length], [true, 0], 'inside 300 s: no lookup');
  r = await tokenRecheck(p, { ...c, now: T0 + 301_000 });
  assert.deepEqual([r.ok, r.status, r.code, r.clearCookie], [false, 401, 'no_token', true]);
  assert.equal(b.calls.length, 1);
  held = true;
  r = await tokenRecheck(p, { ...c, now: T0 + 301_000 });
  assert.deepEqual([r.ok, r.status, r.code, r.clearCookie], [true, 200, 'ok', false]);
  assert.ok(typeof r.pass === 'string' && r.pass !== p, 'the pass is re-issued with the time of the re-check');
  const body = JSON.parse(Buffer.from(r.pass!.split('.')[1], 'base64url').toString());
  assert.deepEqual([body.i, body.e, body.r], [T0, T0 + 900_000, T0 + 301_000], 'same issue time and expiry, never longer');
  const calls = b.calls.length;
  r = await tokenRecheck(r.pass!, { ...c, now: T0 + 500_000 });
  assert.deepEqual([r.ok, b.calls.length], [true, calls], 'the next 300 s count from the re-check');
});

test('no balance server answers: 503 balance_unavailable, fails closed, the cookie is kept', async () => {
  const { c } = cfg(() => 'down');
  const r = await tokenRecheck(mint(), { ...c, now: T0 + 301_000 });
  assert.deepEqual([r.ok, r.status, r.code, r.clearCookie], [false, 503, 'balance_unavailable', false]);
});

test('recheckHoldingsSeconds: 0 = off; bad values are configuration errors', async () => {
  const { c, b } = cfg(() => rows(false), { recheckHoldingsSeconds: 0 });
  assert.equal((await tokenRecheck(mint(), { ...c, now: T0 + 800_000 })).ok, true);
  assert.equal(b.calls.length, 0);
  for (const bad of [30, 3601, 1.5, '300']) await assert.rejects(tokenRecheck(mint(), { ...c, recheckHoldingsSeconds: bad as any }), /recheckHoldingsSeconds/);
  assert.throws(() => tokenSelfVerify({ site: SITE, store: memoryNonceStore(), passSecret: SECRET, assets: ['TOKENLOCK'], recheckHoldingsSeconds: 59 }), /recheckHoldingsSeconds/);
});

test('identity checks still come first: wrong site, forged, expired', async () => {
  const { c } = cfg(() => rows(true));
  assert.equal((await tokenRecheck(mint({ s: 'https://evil.example' }), { ...c, now: T0 + 1000 })).code, 'wrong_site');
  assert.equal((await tokenRecheck(mint().slice(0, -2) + 'AA', { ...c, now: T0 + 1000 })).code, 'bad_pass');
  assert.equal((await tokenRecheck(mint(), { ...c, now: T0 + 900_001 })).code, 'expired');
});

test('tokenSelfVerify().checkPass uses the same rules with its own settings', async () => {
  let held = true;
  const b = fakeBalances(() => rows(held));
  const tsv = tokenSelfVerify({ site: SITE, store: memoryNonceStore(), passSecret: SECRET, assets: ['TOKENLOCK'],
    tokenCheck: { servers: [{ type: 'counterparty-v2', url: NODE, name: 'node' }], cacheSeconds: 0, fetch: b.fetch } });
  assert.equal((await tsv.checkPass(mint(), T0 + 301_000)).ok, true, 'default 300 s: re-checked, held');
  held = false;
  const r = await tsv.checkPass(mint(), T0 + 301_000);
  assert.deepEqual([r.ok, r.code, r.clearCookie], [false, 'no_token', true]);
  assert.equal((await tsv.checkPass(mint({ h: [] }), T0 + 1000)).code, 'bad_pass');
});
