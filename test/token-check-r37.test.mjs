// r37: Token checks on your own server (token-check.ts) and the Token only / Approved Wallets + TOKEN sign-in helper
// (token-signin.ts). Written with the change, so not an independent review. No network: every balance server is a mock
// fetch; one test starts a local http server on 127.0.0.1 for the redirect and size limits.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import * as SV from '../dist/self-verify.js';
import * as TC from '../dist/token-check.js';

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

/** routes: url prefix → [status, body] | 'down' | fn(url, init). Records calls. */
function mockFetch(routes) {
  const calls = [];
  const f = async (url, init = {}) => {
    calls.push({ url, init });
    for (const [p, r] of Object.entries(routes)) {
      if (!url.startsWith(p)) continue;
      if (r === 'down') throw Object.assign(new Error('down'), { name: 'TypeError' });
      const [status, body] = typeof r === 'function' ? r(url, init) : r;
      return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status, headers: status >= 300 && status < 400 ? { location: 'https://evil.example/' } : {} });
    }
    return new Response('not found', { status: 404 });
  };
  f.calls = calls;
  return f;
}
const v2 = (rows, extra = {}) => [200, { result: rows, result_count: rows.length, ...extra }];
const settings = (o, routes) => { const fetch = mockFetch(routes); return { n: TC.tokenCheckSettings({ servers: 'xcp.io', cacheSeconds: 0, ...o, fetch }), fetch }; };
const check = async (n, addr = 'bc1qholder', assets = ['TOKENLOCK']) => { try { const r = await TC.checkBalances(n, addr, assets); return { ok: true, ...r }; } catch (e) { return { ok: false, code: e.code, meta: e.meta }; } };

test('quantities: holder, non-holder, divisible / indivisible raw, min, JSON number, rows add up, unconfirmed, subasset', async () => {
  let { n, fetch } = settings({}, { [XCP]: v2([{ asset: 'TOKENLOCK', quantity: '100000000', quantity_normalized: '1.00000000', divisible: true }]) });
  let r = await check(n);
  assert.deepEqual([r.holdings.TOKENLOCK, r.meta.servers], [{ held: true, how: 'balance', quantity: '1' }, ['api.xcp.io']]);
  assert.match(fetch.calls[0].url, /^https:\/\/api\.xcp\.io\/v2\/addresses\/bc1qholder\/balances\?limit=500&verbose=true$/);
  assert.equal(fetch.calls[0].init.redirect, 'manual');
  assert.equal((await check(settings({}, { [XCP]: v2([{ asset: 'PEPECASH', quantity_normalized: '5' }]) }).n)).holdings.TOKENLOCK.held, false, 'other assets only');
  assert.equal((await check(settings({}, { [XCP]: v2([]) }).n)).holdings.TOKENLOCK.held, false, 'empty list');
  assert.deepEqual((await check(settings({ min: '1' }, { [XCP]: v2([{ asset: 'TOKENLOCK', quantity: '50000000', divisible: true }]) }).n)).holdings.TOKENLOCK, { held: false, how: null, quantity: '0.5' });
  assert.equal((await check(settings({ min: 0.5 }, { [XCP]: v2([{ asset: 'TOKENLOCK', quantity: '50000000', divisible: 1 }]) }).n)).holdings.TOKENLOCK.held, true, 'divisible 1');
  assert.deepEqual((await check(settings({ min: '2' }, { [XCP]: v2([{ asset: 'TOKENLOCK', quantity: '3', divisible: 0 }]) }).n)).holdings.TOKENLOCK, { held: true, how: 'balance', quantity: '3' }, 'indivisible');
  assert.equal((await check(settings({ min: { TOKENLOCK: '5' } }, { [XCP]: v2([{ asset: 'TOKENLOCK', quantity_normalized: '4.99999999' }]) }).n)).holdings.TOKENLOCK.held, false, 'exact min');
  assert.equal((await check(settings({}, { [XCP]: v2([{ asset: 'TOKENLOCK', quantity_normalized: 0.00000001 }]) }).n)).holdings.TOKENLOCK.held, true, 'JSON number');
  assert.equal((await check(settings({ min: '2' }, { [XCP]: v2([{ asset: 'TOKENLOCK', quantity_normalized: '1' }, { asset: 'TOKENLOCK', quantity_normalized: '1', utxo: 'ab:0' }]) }).n)).holdings.TOKENLOCK.held, true, 'rows add up');
  assert.equal((await check(settings({}, { [XCP]: v2([{ asset: 'TOKENLOCK', quantity_normalized: '7', confirmed: false }]) }).n)).holdings.TOKENLOCK.held, false, 'unconfirmed skipped');
  assert.equal((await check(settings({ unconfirmed: true }, { [XCP]: v2([{ asset: 'TOKENLOCK', quantity_normalized: '7', confirmed: false }]) }).n)).holdings.TOKENLOCK.held, true);
  r = await check(settings({}, { [XCP]: v2([{ asset: 'A12345678901234567', asset_longname: 'PEPE.gold', quantity_normalized: '1' }]) }).n, 'bc1qholder', ['PEPE.gold']);
  assert.equal(r.holdings['PEPE.gold'].held, true, 'subasset long name');
  // paging
  ({ n, fetch } = settings({}, { [XCP]: (url) => (url.includes('offset=500') ? v2([{ asset: 'TOKENLOCK', quantity_normalized: '1' }]) : v2([{ asset: 'XCP', quantity_normalized: '1' }], { next_offset: 500 })) }));
  assert.deepEqual([(await check(n)).holdings.TOKENLOCK.held, fetch.calls.length], [true, 2]);
  assert.equal((await check(settings({}, { [XCP]: v2([{ asset: 'XCP', quantity_normalized: '1' }], { next_cursor: 'same' }) }).n)).code, 'balance_unavailable', 'repeating cursor');
});

test('fail closed: down, error status, redirect, bad JSON, malformed rows and quantities, missing auth env', async () => {
  const cases = {
    down: 'down', s500: [500, '{}'], s503: [503, ''], redirect: [302, ''], badjson: [200, '<html>'], empty: [200, ''],
    errorfield: [200, { error: 'x', result: [] }], notlist: [200, { result: { TOKENLOCK: 1 } }], noasset: [200, { result: [{ quantity_normalized: '1' }] }],
    exp: [200, { result: [{ asset: 'TOKENLOCK', quantity_normalized: '1e3' }] }], nodiv: [200, { result: [{ asset: 'TOKENLOCK', quantity: '5', divisible: null }] }],
    neg: [200, { result: [{ asset: 'TOKENLOCK', quantity_normalized: '-1' }] }],
  };
  for (const [k, route] of Object.entries(cases)) {
    const r = await check(settings({}, { [XCP]: route }).n);
    assert.deepEqual([r.ok, r.code, r.holdings], [false, 'balance_unavailable', undefined], k);
  }
  assert.deepEqual((await check(settings({}, { [XCP]: [302, ''] }).n)).meta.failed, { 'api.xcp.io': 'redirect' });
  // slow server → timeout
  const slow = async (url, init) => new Promise((_, rej) => init.signal.addEventListener('abort', () => rej(Object.assign(new Error('aborted'), { name: 'AbortError' }))));
  const n = TC.tokenCheckSettings({ servers: 'xcp.io', cacheSeconds: 0, timeoutMs: 500, fetch: slow });
  assert.deepEqual((await check(n)).meta.failed, { 'api.xcp.io': 'timeout' });
  // auth
  const own = { type: 'counterparty-v2', url: 'https://node.example', auth: { header: 'Authorization', env: 'NODE_AUTH' } };
  let s = settings({ servers: [own], env: {} }, { 'https://node.example': v2([{ asset: 'TOKENLOCK', quantity_normalized: '1' }]) });
  let r = await check(s.n);
  assert.deepEqual([r.code, s.fetch.calls.length, r.meta.failed], ['balance_unavailable', 0, { 'node.example': 'auth_missing' }]);
  s = settings({ servers: [own], env: { NODE_AUTH: 'Basic dGVzdA==' } }, { 'https://node.example': v2([{ asset: 'TOKENLOCK', quantity_normalized: '1' }]) });
  r = await check(s.n);
  assert.equal(s.fetch.calls[0].init.headers.Authorization, 'Basic dGVzdA==');
  assert.ok(!JSON.stringify(r.meta).includes('dGVzdA'));
  // provider maps to the verifier's codes
  const p = TC.tokenCheckProvider(settings({}, { [XCP]: 'down' }).n);
  await assert.rejects(p.holdings('bc1q', ['TOKENLOCK']), (e) => e.code === 'lookup_failed');
});

test('servers: presets, fallback order, agree N, template, v1 JSON-RPC, tokenlock preset, positive-only cache', async () => {
  const hold = v2([{ asset: 'TOKENLOCK', quantity_normalized: '10' }]), none = v2([]);
  const CP = 'https://api.counterparty.io:4000/';
  let r = await check(settings({ servers: ['counterparty', 'xcp.io'] }, { [CP]: 'down', [XCP]: hold }).n);
  assert.deepEqual([r.ok, r.meta.servers, r.meta.failed], [true, ['api.xcp.io'], { 'api.counterparty.io:4000': 'network' }]);
  let s = settings({ servers: ['counterparty', 'xcp.io'] }, { [CP]: none, [XCP]: hold });
  assert.deepEqual([(await check(s.n)).holdings.TOKENLOCK.held, s.fetch.calls.length], [false, 1], 'first answer wins');
  const two = { servers: ['counterparty', 'xcp.io', 'tokenscan'], strategy: 'agree', agree: 2 };
  r = await check(settings(two, { [CP]: hold, [XCP]: hold }).n);
  assert.deepEqual(r.meta.servers, ['api.counterparty.io:4000', 'api.xcp.io']);
  assert.equal((await check(settings(two, { [CP]: hold, [XCP]: none }).n)).code, 'balance_disagreement');
  assert.equal((await check(settings(two, { [CP]: 'down', [XCP]: hold, 'https://tokenscan.io/': 'down' }).n)).code, 'balance_unavailable');
  // template
  const tpl = { servers: [{ type: 'template', url: 'https://indexer.example/bal/{address}/{asset}', quantityPath: 'data.balance' }] };
  assert.equal((await check(settings(tpl, { 'https://indexer.example/bal/bc1qholder/TOKENLOCK': [200, { data: { balance: '3.5' } }] }).n)).holdings.TOKENLOCK.quantity, '3.5');
  assert.equal((await check(settings(tpl, { 'https://indexer.example/': [200, { data: {} }] }).n)).code, 'balance_unavailable', 'missing path');
  const raw = { servers: [{ type: 'template', url: 'https://indexer.example/b?a={address}', quantityPath: 'result.*.quantity', quantityFormat: 'raw', divisible: true }], min: '1' };
  assert.equal((await check(settings(raw, { 'https://indexer.example/': [200, { result: [{ quantity: 60000000 }, { quantity: '40000000' }] }] }).n)).holdings.TOKENLOCK.held, true);
  // v1
  const v1 = { servers: [{ type: 'counterparty-v1', url: 'https://mynode.example:4000/api/' }] };
  s = settings(v1, { 'https://mynode.example:4000/api/': (url, init) => { const j = JSON.parse(init.body); return j.method === 'get_asset_info' ? [200, { result: [{ asset: 'TOKENLOCK', divisible: false }] }] : [200, { result: [{ address: 'bc1qholder', asset: 'TOKENLOCK', quantity: 2 }] }]; } });
  assert.deepEqual((await check(s.n)).holdings.TOKENLOCK, { held: true, how: 'balance', quantity: '2' });
  assert.equal(s.fetch.calls[0].init.method, 'POST');
  // tokenlock preset (default)
  s = settings({ servers: undefined }, { 'https://tokenlock.ai/api/v1/tokenlock/holdings?address=bc1qholder&assets=TOKENLOCK': [200, { holdings: { TOKENLOCK: { held: true, how: 'balance', quantity: '12' } } }] });
  assert.deepEqual((await check(s.n)).holdings.TOKENLOCK, { held: true, how: 'balance', quantity: '12' });
  const d = TC.tokenCheckSettings({ fetch: async () => null });
  assert.deepEqual([d.servers[0].type, d.servers[0].url, d.strategy, d.timeoutMs, d.cacheSeconds], ['tokenlock', 'https://tokenlock.ai', 'fallback', 3000, 60]);
  // cache: positive only
  s = settings({ cacheSeconds: 60 }, { [XCP]: hold });
  await check(s.n); r = await check(s.n);
  assert.deepEqual([s.fetch.calls.length, r.meta.cached], [1, true]);
  s = settings({ cacheSeconds: 60 }, { [XCP]: none });
  await check(s.n); await check(s.n);
  assert.equal(s.fetch.calls.length, 2, 'not-held never cached');
});

test('options are checked (fail closed on typos)', () => {
  const bad = [{ servers: [{ type: 'counterparty-v2', url: 'http://node.example' }] }, { servers: [{ type: 'counterparty-v2', url: 'http://127.0.0.1:4000' }] },
    { servers: [{ type: 'counterparty-v2', url: 'https://u:p@node.example' }] }, { servers: 'nope' }, { servers: [{ type: 'counterparty-v2', url: 'https://n.example', follow: true }] },
    { fallback: true }, { servers: ['xcp.io', 'tokenlock'], strategy: 'agree', agree: 3 }, { agree: 2 }, { min: '0' }, { min: '1e2' },
    { servers: [{ type: 'template', url: 'https://x.example/{address}' }] }, { timeoutMs: 60000 }];
  for (const o of bad) assert.throws(() => TC.tokenCheckSettings({ fetch: async () => null, ...o }), (e) => e.code === 'bad_options', JSON.stringify(o));
  assert.doesNotThrow(() => TC.tokenCheckSettings({ fetch: async () => null, servers: ['tokenlock', 'xcp.io', { preset: 'counterparty', timeoutMs: 2000 }, { type: 'counterparty-v2', url: 'http://127.0.0.1:4000', allowHttp: true, auth: { header: 'Authorization', env: 'CP_AUTH' } }], strategy: 'agree', agree: 2 }));
});

test('real fetch: redirect not followed, oversized body cut off (local server on 127.0.0.1)', async () => {
  const srv = createServer((req, res) => {
    if (req.url.startsWith('/redirect')) { res.writeHead(302, { location: 'http://127.0.0.1:1/evil' }); return res.end('{}'); }
    if (req.url.startsWith('/big')) { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"result":"' + 'a'.repeat(1_100_000) + '"}'); }
    res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ result: [{ asset: 'TOKENLOCK', quantity_normalized: '1' }] }));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const mk = (path) => TC.tokenCheckSettings({ cacheSeconds: 0, servers: [{ type: 'template', url: base + path + '?a={address}', allowHttp: true, quantityPath: 'result.*.quantity_normalized' }] });
    assert.equal((await check(mk('/ok'))).holdings.TOKENLOCK.held, true, 'plain request');
    const r1 = await check(mk('/redirect'));
    assert.deepEqual([r1.code, r1.meta.failed], ['balance_unavailable', { [`127.0.0.1:${srv.address().port}`]: 'redirect' }]);
    const r2 = await check(mk('/big'));
    assert.deepEqual(r2.meta.failed, { [`127.0.0.1:${srv.address().port}`]: 'too_large' });
  } finally { srv.close(); }
});

test('tokenSelfVerify: Token only pass / no_token / balance_unavailable / bad_signature, with onSignin events', async () => {
  const H = wallet(), N = wallet();
  const events = [];
  const fetch = mockFetch({ [XCP + H.address]: v2([{ asset: 'TOKENLOCK', quantity_normalized: '1' }]), [XCP + N.address]: v2([]) });
  const store = SV.memoryNonceStore();
  const tl = SV.tokenSelfVerify({ site: 'https://pepe.example', store, passSecret: SECRET, assets: ['TOKENLOCK'], tokenCheck: { servers: 'xcp.io', cacheSeconds: 0, fetch }, onSignin: (e) => { events.push(e); } });
  const go = async (w, bad = false) => { const c = await tl.challenge(); return tl.verify({ challenge_id: c.challenge_id, address: w.address, signature: signLegacy(bad ? wallet().priv : w.priv, c.message) }); };
  const c = await tl.challenge();
  assert.match(c.message, /^Sign in with your Token\nSite: https:\/\/pepe\.example\nRequires: TOKENLOCK\nVia: self-verify\n/);
  let r = await tl.verify({ challenge_id: c.challenge_id, address: H.address, signature: signLegacy(H.priv, c.message) });
  assert.deepEqual([r.ok, r.assets_held], [true, ['TOKENLOCK']]);
  // 0.6.12 follow-up retarget: a Token only pass carries the fingerprint of the site's Token(s), so it is checked with
  // that fingerprint (or checkPass / tokenRecheck); plain verifyLocalPass with no policy refuses it. Was: the plain call
  // expected [true, true, H.address].
  const lp = await SV.verifyLocalPass(r.pass, { passSecret: SECRET, identityOnly: true, site: 'https://pepe.example', fingerprint: SV.passFingerprint(null, { mode: 'token', tokens: ['TOKENLOCK'] }) });
  assert.deepEqual([lp.valid, lp.allowed, lp.address], [true, true, H.address], 'the pass checks locally (with the Token only fingerprint)');
  const plain = await SV.verifyLocalPass(r.pass, { passSecret: SECRET, identityOnly: true, site: 'https://pepe.example' });
  assert.deepEqual([plain.valid, plain.code], [false, 'pass_policy_changed'], 'plain verifyLocalPass (no policy, no fingerprint) refuses it');
  r = await go(N);
  assert.deepEqual([r.ok, r.status, r.code, r.error], [false, 403, 'no_token', 'This address does not hold TOKENLOCK.']);
  r = await go(H, true);
  assert.equal(r.code, 'bad_signature');
  const down = SV.tokenSelfVerify({ site: 'https://pepe.example', store, passSecret: SECRET, assets: ['TOKENLOCK'], tokenCheck: { servers: 'xcp.io', cacheSeconds: 0, fetch: mockFetch({ [XCP]: 'down' }) }, onSignin: (e) => events.push(e) });
  const c2 = await down.challenge();
  r = await down.verify({ challenge_id: c2.challenge_id, address: H.address, signature: signLegacy(H.priv, c2.message) });
  assert.deepEqual([r.ok, r.code], [false, 'balance_unavailable']);
  const sign = events.filter((e) => e.event === 'signin');
  assert.deepEqual(sign.map((e) => [e.result, e.code, e.holder_check]), [['pass', 'ok', 'held'], ['fail', 'no_token', 'not_held'], ['fail', 'bad_signature', 'not_checked'], ['fail', 'balance_unavailable', 'lookup_failed']]);
  assert.deepEqual([sign[0].mode, sign[0].via, sign[0].extra.balance_servers, sign[0].tokens_required], ['Token only', 'self-verify', 'api.xcp.io', ['TOKENLOCK']]);
  assert.match(sign[0].pass_id, /^[0-9a-f]{16}$/);
  assert.equal(sign[3].extra.balance_failed, 'api.xcp.io=network');
  assert.equal(sign[1].address, N.address, 'the failed address is in the event');
  assert.ok(!JSON.stringify(events).includes('tl3.'), 'no pass token in events');
  assert.equal(events.filter((e) => e.event === 'challenge').length, 4);
});

test('tokenSelfVerify: Approved Wallets + TOKEN through the same balance servers (no_token, not_approved), hook errors ignored', async () => {
  const W = wallet(), V = wallet(), X = wallet();
  const key = (id, w) => ({ id, address: w.address, status: 'active', owner_type: 'human', org_id: null, assets: [], permissions: { routes: ['*'], methods: ['*'], environments: ['*'] }, expires_at: null, pass_ttl_s: null });
  const policy = SV.localPolicy({ v: 1, mode: 'registered_keys', assets: ['TOKENLOCK'], keys: [key('key_w', W), key('key_v', V)] });
  const hold = v2([{ asset: 'TOKENLOCK', quantity_normalized: '1' }]);
  const fetch = mockFetch({ [XCP + W.address]: hold, [XCP + X.address]: hold, [XCP + V.address]: v2([]) });
  const store = SV.memoryNonceStore();
  const tl = SV.tokenSelfVerify({ site: 'https://partners.example', store, passSecret: SECRET, mode: 'wallets_token', policy, tokenCheck: { servers: 'xcp.io', cacheSeconds: 0, fetch }, onSignin: () => { throw new Error('sink down'); } });
  const go = async (w) => { const c = await tl.challenge(); return tl.verify({ challenge_id: c.challenge_id, address: w.address, signature: signLegacy(w.priv, c.message) }); };
  let r = await go(W);
  assert.deepEqual([r.ok, r.key_id], [true, 'key_w'], 'listed holder (a throwing hook does not change the answer)');
  r = await go(V);
  assert.deepEqual([r.code, r.error], ['no_token', 'This address does not hold TOKENLOCK.']);
  r = await go(X);
  assert.deepEqual([r.code, r.error], ['not_approved', 'This wallet is not an Approved Wallet for this site.']);
});

test('token-check entry has no node: imports (edge runtimes)', async () => {
  const { readFileSync } = await import('node:fs');
  for (const f of ['../dist/token-check.js', '../dist/token-check.cjs']) assert.ok(!/["']node:/.test(readFileSync(new URL(f, import.meta.url), 'utf8')), f);
});
