// r38 (0.6.9): tokenSelfVerify (r37) wired into the npm sign-in log (r36). A Token only / Approved Wallets + TOKEN
// attempt reaches createSigninLog() sinks through `signinLog`, with the request's IP and browser, and the PHP field
// names. Written with the change, so not an independent review. No network: balance servers are a mock fetch.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import * as SV from '../dist/self-verify.js';
import * as L from '../dist/signin-log.js';
import * as N from '../dist/signin-log/node.js';

const sha = (b) => createHash('sha256').update(b).digest();
function signLegacy(priv, message, base = 39) {
  const m = Buffer.from(message, 'utf8');
  const len = m.length < 253 ? Buffer.from([m.length]) : Buffer.from([253, m.length & 255, m.length >> 8]);
  const h = sha(sha(Buffer.concat([Buffer.from('\x18Bitcoin Signed Message:\n'), len, m])));
  const s = secp256k1.sign(h, priv, { prehash: false, format: 'recovered' });
  return Buffer.concat([Buffer.from([base + s[0]]), Buffer.from(s.slice(1))]).toString('base64');
}
const wallet = () => { const priv = secp256k1.utils.randomSecretKey(); return { priv, address: SV._addr.p2wpkh(secp256k1.getPublicKey(priv, true)) }; };
const SECRET = 'x'.repeat(40);
const XCP = 'https://api.xcp.io/v2/addresses/';
const v2 = (rows) => JSON.stringify({ result: rows, result_count: rows.length });
const mockFetch = (routes) => async (url) => {
  for (const [p, r] of Object.entries(routes)) if (url.startsWith(p)) { if (r === 'down') throw new TypeError('down'); return new Response(r, { status: 200 }); }
  return new Response('not found', { status: 404 });
};
const req = (ip = '203.0.113.7') => new Request('https://pepe.example/tokenlock/verify', { method: 'POST', headers: { 'user-agent': 'r38-test', 'x-real-ip': ip, 'x-vercel-id': 'iad1::abc' } });

test('W1 Token only: pass, no_token and balance_unavailable land in a kvLog with PHP field names; onSignin still fires', async () => {
  const H = wallet(), X = wallet();
  const store = L.memoryKvStore();
  const log = L.createSigninLog({ sink: L.kvLog(store), proxy: 'vercel', site: 'https://pepe.example', ip: 'raw' }); // 0.6.10: raw is opt-in
  const hook = [];
  const fetch = mockFetch({ [XCP + H.address]: v2([{ asset: 'TOKENLOCK', quantity_normalized: '1' }]), [XCP + X.address]: v2([]) });
  const tl = SV.tokenSelfVerify({ site: 'https://pepe.example', store: SV.memoryNonceStore(), passSecret: SECRET, assets: ['TOKENLOCK'], tokenCheck: { servers: 'xcp.io', cacheSeconds: 0, fetch }, signinLog: log, onSignin: (e, r) => { hook.push([e.code, r instanceof Request]); } });
  const go = async (w) => { const c = await tl.challenge(req()); return tl.verify({ challenge_id: c.challenge_id, address: w.address, signature: signLegacy(w.priv, c.message) }, req()); };
  const ok = await go(H);
  assert.equal(ok.ok, true);
  assert.equal((await go(X)).code, 'no_token');
  const down = SV.tokenSelfVerify({ site: 'https://pepe.example', store: SV.memoryNonceStore(), passSecret: SECRET, assets: ['TOKENLOCK'], tokenCheck: { servers: 'xcp.io', cacheSeconds: 0, fetch: mockFetch({ [XCP]: 'down' }) }, signinLog: log });
  const c = await down.challenge(req());
  assert.equal((await down.verify({ challenge_id: c.challenge_id, address: H.address, signature: signLegacy(H.priv, c.message) }, req())).code, 'balance_unavailable');
  const { rows, chains } = await log.read();
  for (const st of Object.values(chains)) assert.equal(st.ok, true, 'one intact chain');
  const sign = rows.filter((r) => r.event === 'signin').reverse(); // oldest first
  assert.deepEqual(sign.map((r) => [r.result, r.code, r.holder_check, r.mode, r.via]), [
    ['pass', 'ok', 'held', 'Token only', 'self-verify'], ['fail', 'no_token', 'not_held', 'Token only', 'self-verify'], ['fail', 'balance_unavailable', 'lookup_failed', 'Token only', 'self-verify']]);
  assert.equal(rows.filter((r) => r.event === 'challenge').length, 3);
  assert.deepEqual([sign[0].ip, sign[0].ua, sign[0].sig_type, sign[0].address, sign[1].address], ['203.0.113.7', 'r38-test', 'legacy', H.address, X.address]);
  assert.match(sign[0].pass_id, /^[0-9a-f]{16}$/);
  assert.match(sign[0].nonce, /^[0-9a-f]{32}$/);
  assert.equal(sign[0].extra.balance_servers, 'api.xcp.io');
  assert.equal(sign[2].extra.balance_failed, 'api.xcp.io=network');
  const all = JSON.stringify(rows);
  assert.ok(!all.includes('tl3.') && !all.includes(ok.pass), 'no pass in the log');
  assert.deepEqual(hook.filter(([c]) => c !== 'issued'), [['ok', true], ['no_token', true]], 'onSignin gets the event and the request');
});

test('W2 Approved Wallets + TOKEN into fileLog (Node): not_approved and no_token, chain verifies, toSigninLogEvent maps the mode', async () => {
  const dir = join(mkdtempSync(join(tmpdir(), 'tl-r38-')), 'signin-log');
  try {
    const W = wallet(), V = wallet(), X = wallet();
    const key = (id, w) => ({ id, address: w.address, status: 'active', owner_type: 'human', org_id: null, assets: [], permissions: { routes: ['*'], methods: ['*'], environments: ['*'] }, expires_at: null, pass_ttl_s: null });
    const policy = SV.localPolicy({ v: 1, mode: 'registered_keys', assets: ['TOKENLOCK'], keys: [key('key_w', W), key('key_v', V)] });
    const hold = v2([{ asset: 'TOKENLOCK', quantity_normalized: '1' }]);
    const fetch = mockFetch({ [XCP + W.address]: hold, [XCP + X.address]: hold, [XCP + V.address]: v2([]) });
    const log = N.createSigninLog({ sink: N.fileLog({ dir }), ip: 'hash', proxy: 'vercel' });
    const tl = SV.tokenSelfVerify({ site: 'https://partners.example', store: SV.memoryNonceStore(), passSecret: SECRET, mode: 'wallets_token', policy, tokenCheck: { servers: 'xcp.io', cacheSeconds: 0, fetch }, signinLog: log });
    const go = async (w) => { const c = await tl.challenge(req()); return tl.verify({ challenge_id: c.challenge_id, address: w.address, signature: signLegacy(w.priv, c.message) }, req()); };
    assert.deepEqual([(await go(W)).code, (await go(V)).code, (await go(X)).code], ['ok', 'no_token', 'not_approved']);
    const files = readdirSync(dir).filter((f) => /^signins-\d{4}-\d{2}\.jsonl$/.test(f));
    assert.equal(files.length, 1);
    const lines = readFileSync(join(dir, files[0]), 'utf8').trim().split('\n');
    assert.deepEqual(L.verifyChain(files[0], lines), { ok: true, lines: 6, broken_at: null });
    const sign = lines.map((l) => JSON.parse(l)).filter((r) => r.event === 'signin');
    assert.deepEqual(sign.map((r) => [r.code, r.mode]), [['ok', 'Approved Wallets + TOKEN'], ['no_token', 'Approved Wallets + TOKEN'], ['not_approved', 'Approved Wallets + TOKEN']]);
    assert.deepEqual([sign[0].ip, typeof sign[0].ip_hash, sign[0].extra.key_id, sign[2].address], [null, 'string', 'key_w', X.address], 'ip: hash keeps the hash only');
    assert.match(sign[0].ip_hash, /^[0-9a-f]{16}$/);
  } finally { rmSync(dirname2(dir), { recursive: true, force: true }); }
  const ev = SV.toSigninLogEvent({ t: '2026-12-06T17:00:00.000Z', event: 'signin', via: 'self-verify', mode: 'Token only', result: 'fail', code: 'no_token', address: 'bc1qx', tokens_required: ['TOKENLOCK'], tokens_held: null, holder_check: 'not_held', nonce: null, nonce_issued: null, nonce_expires: null, pass_id: null, pass_expires: null, extra: { balance_servers: 'tokenlock.ai', balance_cached: undefined } }, 'sig');
  assert.deepEqual([ev.mode, ev.now, ev.signature, ev.extra], ['token', Date.parse('2026-12-06T17:00:00.000Z'), 'sig', { balance_servers: 'tokenlock.ai' }]);
});

test('W3 a sink that hangs or throws never changes the answer; no signinLog keeps r37 behaviour', async () => {
  const H = wallet();
  const fetch = mockFetch({ [XCP + H.address]: v2([{ asset: 'TOKENLOCK', quantity_normalized: '1' }]) });
  const slow = { name: 'slow', append: () => new Promise(() => {}) };
  const bad = { name: 'bad', append: async () => { throw new Error('disk full'); } };
  for (const sink of [slow, bad]) {
    const log = L.createSigninLog({ sink, timeoutMs: 50 });
    const tl = SV.tokenSelfVerify({ site: 'https://pepe.example', store: SV.memoryNonceStore(), passSecret: SECRET, assets: ['TOKENLOCK'], tokenCheck: { servers: 'xcp.io', cacheSeconds: 0, fetch }, signinLog: log, hookTimeoutMs: 500 });
    const c = await tl.challenge();
    const t0 = Date.now();
    const r = await tl.verify({ challenge_id: c.challenge_id, address: H.address, signature: signLegacy(H.priv, c.message) });
    assert.equal(r.ok, true, sink.name);
    assert.ok(Date.now() - t0 < 2000, sink.name + ' bounded');
  }
  const tl = SV.tokenSelfVerify({ site: 'https://pepe.example', store: SV.memoryNonceStore(), passSecret: SECRET, assets: ['TOKENLOCK'], tokenCheck: { servers: 'xcp.io', cacheSeconds: 0, fetch } });
  const c = await tl.challenge();
  assert.equal((await tl.verify({ challenge_id: c.challenge_id, address: H.address, signature: signLegacy(H.priv, c.message) })).ok, true);
});

function dirname2(p) { return p.replace(/\/signin-log$/, ''); }
