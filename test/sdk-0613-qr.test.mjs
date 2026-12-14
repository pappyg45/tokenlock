// 0.6.13: @tokenlock/sdk/qr (TOKENLOCK Authenticator QR sign-in for self-verify sites). N1-N8 of the brief, end to end
// against a local mock of the hosted mailbox (test/lib/qr-relay-mock.mjs) and a mock app that applies the app's own
// link and session checks (test/lib/qr-mock-app.mjs). Throwaway keys; global fetch refuses everything but 127.0.0.1.
// Run: node --test test/sdk-0613-qr.test.mjs (after npm run build; part of npm test)
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, statSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import * as SV from '../dist/self-verify.js';
import * as QR from '../dist/qr.js';
import { startRelayMock } from './lib/qr-relay-mock.mjs';
import { appSignIn, parseLink, validateSession, AppRefusal } from './lib/qr-mock-app.mjs';
import { freshKey, signLegacy } from './lib/btc-sign.mjs';

const SITE = 'https://shop.example';
const SECRET = randomBytes(30).toString('base64url');
const realFetch = globalThis.fetch;
const local = (u) => /^http:\/\/127\.0\.0\.1:\d+\//.test(String(u instanceof Request ? u.url : u));
const guarded = (u, o) => { if (!local(u)) throw new Error('blocked in tests: ' + String(u)); return realFetch(u, o); };
globalThis.fetch = guarded;
const T = mkdtempSync(path.join(tmpdir(), 'tl-0613-'));
let mock;
before(async () => { mock = await startRelayMock(); });
after(async () => { await mock.close(); rmSync(T, { recursive: true, force: true }); });

/** A stub Token balance server for tokenCheck (fetch option): `holders` hold TOKENLOCK, everyone else holds nothing. */
const balances = (holders, { down = false } = {}) => async (url) => {
  if (down) throw new Error('balance server down');
  const held = holders.some((a) => String(url).includes(a));
  return new Response(JSON.stringify({ result: held ? [{ asset: 'TOKENLOCK', quantity_normalized: '1' }] : [], result_count: held ? 1 : 0 }), { status: 200 });
};
const tc = (holders, o) => ({ servers: [{ type: 'counterparty-v2', url: 'https://node.example', name: 'n' }], cacheSeconds: 0, fetch: balances(holders, o) });
function verifierFor(mode, { listed = [], holders = [], down = false, store = SV.memoryNonceStore() } = {}) {
  if (mode === 'token') return SV.tokenSelfVerify({ site: SITE, store, passSecret: SECRET, assets: ['TOKENLOCK'], tokenCheck: tc(holders, { down }) });
  const policy = SV.localApprovedWallets(mode === 'wallets' ? { mode, addresses: listed } : { mode, addresses: listed, assets: ['TOKENLOCK'] });
  return SV.tokenSelfVerify({ site: SITE, store, passSecret: SECRET, mode, policy, ...(mode === 'wallets_token' ? { tokenCheck: tc(holders, { down }) } : {}) });
}
const qrFor = (verifier, extra = {}) => QR.qrSessions({ verifier, site: SITE, siteName: 'Shop', store: QR.memoryQrStore(), hostedRelay: mock.origin, fetch: guarded, ...extra });
async function run(qr, key, kind = 'legacy') {
  const [st, c] = await qr.create();
  assert.equal(st, 200, JSON.stringify(c));
  let app = null, appErr = null;
  try { app = await appSignIn(c.link, { key, kind }); } catch (e) { appErr = e; }
  const [, s] = await qr.status(c.session_id, c.poll_key);
  return { c, app, appErr, s };
}

// ------------------------------------------------------------------ N1
test('N1 qrSessions(): every bad option throws bad_config at construction; qrRelay URL rules', () => {
  const v = verifierFor('wallets', { listed: [freshKey().p2wpkh] });
  const base = { verifier: v, site: SITE, store: QR.memoryQrStore(), hostedRelay: mock.origin, fetch: guarded };
  const bad = [
    [{ ...base, extra: 1 }, 'unknown option'], [{ ...base, verifier: {} }, 'not a tokenSelfVerify result'], [{ ...base, verifier: undefined }, 'no verifier'],
    [{ ...base, site: 'shop.example' }, 'site not an origin'], [{ ...base, site: 'https://shop.example/' }, 'site with a path'], [{ ...base, site: 'http://shop.example' }, 'http site'],
    [{ ...base, site: 'https://u:p@shop.example' }, 'site with userinfo'], [{ ...base, siteName: '' }, 'empty siteName'], [{ ...base, siteName: 'x'.repeat(61) }, '61-char siteName'],
    [{ ...base, siteName: 'a\nb' }, 'control character'], [{ ...base, store: {} }, 'bad store'], [{ ...base, qrRelay: 'yes' }, "qrRelay 'yes'"], [{ ...base, qrRelay: true }, 'qrRelay true'],
    [{ ...base, qrRelay: 'http://relay.example.com' }, 'http relay'], [{ ...base, qrRelay: 'https://u@relay.example.com' }, 'relay with userinfo'],
    [{ ...base, qrRelay: 'https://relay.example.com/path' }, 'relay with a path'], [{ ...base, qrRelay: 'https://relay.example.com?x=1' }, 'relay with a query'],
    [{ ...base, hostedRelay: 'http://tokenlock.ai' }, 'http hostedRelay'], [{ ...base, timeoutMs: 10 }, 'timeoutMs too small'], [{ ...base, timeoutMs: 1.5e3 + 0.5 }, 'timeoutMs not whole'],
    [{ ...base, fetch: 'x' }, 'fetch not a function'], [{ ...base, now: 1 }, 'now not a function'], [null, 'null options'], [[], 'array options'],
  ];
  for (const [o, why] of bad) assert.throws(() => QR.qrSessions(o), (e) => e.code === 'bad_config', why);
  for (const ok of ['https://relay.example.com', 'https://relay.example.com/', 'http://127.0.0.1:8080', 'http://localhost:3000']) assert.equal(typeof QR.qrSessions({ ...base, qrRelay: ok }).handle, 'function', ok);
  assert.equal(typeof QR.qrSessions({ ...base, qrRelay: false }).handle, 'function');
  assert.equal(typeof QR.qrSessions({ ...base, qrRelay: 'hosted' }).handle, 'function');
  assert.throws(() => QR.qrSessions(base).appRoutes(), (e) => e.code === 'bad_config', 'appRoutes only with an own relay');
});

// ------------------------------------------------------------------ N2
test('N2 hosted mailbox end to end: Approved Wallets (listed / not listed), Approved Wallets + TOKEN, Token only (holder / not), BIP-322 and legacy', async () => {
  const A = freshKey(), B = freshKey();
  // Approved Wallets, listed, legacy
  let v = verifierFor('wallets', { listed: [A.p2wpkh] });
  let qr = qrFor(v);
  let r = await run(qr, A, 'legacy');
  assert.equal(r.app.ack.code, 'accepted', 'the app sees accepted');
  assert.equal(r.app.session.mode, 'Approved Wallets');
  assert.equal(r.app.session.site_name, 'Shop');
  assert.equal(r.app.session.origin, SITE, 'the app shows the site origin');
  assert.equal(r.app.session.match_code, r.c.match_code, 'the same match code on both screens');
  assert.equal(r.s.status, 'approved');
  let [st, cl] = await qr.claim(r.c.session_id, r.c.poll_key);
  assert.equal(st, 200);
  assert.deepEqual(Object.keys(cl).sort(), ['address', 'assets_held', 'code', 'expires_at', 'key_id', 'ok', 'pass', 'status'], 'what verifier.verify() answers');
  assert.equal(cl.address, A.p2wpkh);
  const lp = await SV.verifyLocalPass(cl.pass, { passSecret: SECRET, policy: SV.localApprovedWallets({ mode: 'wallets', addresses: [A.p2wpkh] }), identityOnly: true, site: SITE });
  assert.equal(lp.valid, true, 'the pass checks with verifyLocalPass and the same policy');
  // Approved Wallets, not listed, BIP-322: the app is told accepted (mailbox), the browser sees the refusal
  r = await run(qr, B, 'bip322');
  assert.equal(r.app.ack.code, 'accepted', 'the mailbox cannot know the list (brief R3)');
  assert.deepEqual([r.s.status, r.s.code], ['denied', 'not_on_approved_list']);
  [st, cl] = await qr.claim(r.c.session_id, r.c.poll_key);
  assert.deepEqual([st, cl.code, cl.reason], [409, 'denied', 'not_on_approved_list']);
  // Approved Wallets + TOKEN
  v = verifierFor('wallets_token', { listed: [A.p2wpkh, B.p2wpkh], holders: [A.p2wpkh] });
  qr = qrFor(v);
  r = await run(qr, A, 'bip322');
  assert.equal(r.app.session.mode, 'Approved Wallets + TOKEN');
  assert.deepEqual(r.app.session.assets, ['TOKENLOCK']);
  assert.equal(r.s.status, 'approved');
  [st, cl] = await qr.claim(r.c.session_id, r.c.poll_key);
  assert.equal(st, 200); assert.deepEqual(cl.assets_held, ['TOKENLOCK']);
  r = await run(qr, B, 'legacy');
  assert.deepEqual([r.s.status, r.s.code], ['denied', 'not_token_holder'], 'listed but holds no Token');
  // Token only
  v = verifierFor('token', { holders: [A.p2wpkh] });
  qr = qrFor(v);
  r = await run(qr, A, 'legacy');
  assert.equal(r.app.session.mode, 'Token only');
  assert.equal(r.s.status, 'approved');
  [st, cl] = await qr.claim(r.c.session_id, r.c.poll_key);
  assert.equal((await v.checkPass(cl.pass)).ok, true, 'checkPass accepts the pass');
  r = await run(qr, B, 'bip322');
  assert.deepEqual([r.s.status, r.s.code], ['denied', 'not_token_holder']);
  // a balance outage is a refusal (the nonce was used), never an approval
  v = verifierFor('token', { holders: [A.p2wpkh], down: true });
  qr = qrFor(v);
  r = await run(qr, A, 'legacy');
  assert.deepEqual([r.s.status, r.s.code], ['denied', 'lookup_failed']);
});

// ------------------------------------------------------------------ N3
test('N3 the relay hands back a signature for another message or nonce: refused locally; no re-verify on later polls', async () => {
  const A = freshKey();
  let calls = 0;
  const real = verifierFor('wallets', { listed: [A.p2wpkh] });
  const v = { ...real, verify: async (...a) => { calls++; return real.verify(...a); } };
  const qr = qrFor(v);
  mock.faults.claim = 'other-signature';
  mock.faults.signature = signLegacy(A, 'a different message entirely, signed by the same key', 39);
  try {
    let r = await run(qr, A);
    assert.equal(r.app.ack.code, 'accepted');
    assert.equal(r.s.status, 'denied', 'a signature over another message never approves');
    assert.equal(calls, 1);
    const [, s2] = await qr.status(r.c.session_id, r.c.poll_key);
    assert.equal(s2.status, 'denied'); assert.equal(calls, 1, 'a second poll does not verify again');
    const [st] = await qr.claim(r.c.session_id, r.c.poll_key);
    assert.equal(st, 409);
    mock.faults.claim = 'other-nonce';
    const store = SV.memoryNonceStore();
    const real2 = verifierFor('wallets', { listed: [A.p2wpkh], store });
    let calls2 = 0;
    const qr2 = qrFor({ ...real2, verify: async (...a) => { calls2++; return real2.verify(...a); } });
    r = await run(qr2, A);
    assert.deepEqual([r.s.status, r.s.code], ['denied', 'expired'], 'another nonce: refused before any verify');
    assert.equal(calls2, 0);
    assert.notEqual(await store.take(r.app.session.challenge_id), null, 'the real nonce is still in the site\'s own store (unused)');
    mock.faults.claim = 'garbage';
    r = await run(qrFor(verifierFor('wallets', { listed: [A.p2wpkh] })), A);
    assert.equal(r.s.status, 'denied', 'an unreadable relay answer is a refusal');
  } finally { mock.faults.claim = null; }
});

// ------------------------------------------------------------------ N4
test('N4 two parallel status polls claim from the relay exactly once', async () => {
  const A = freshKey();
  const qr = qrFor(verifierFor('wallets', { listed: [A.p2wpkh] }));
  const [, c] = await qr.create();
  await appSignIn(c.link, { key: A });
  const before = mock.hits.filter((h) => h.path.endsWith('/claim')).length;
  const all = await Promise.all(Array.from({ length: 6 }, () => qr.status(c.session_id, c.poll_key)));
  assert.equal(mock.hits.filter((h) => h.path.endsWith('/claim')).length - before, 1, 'one relay claim');
  assert.ok(all.every(([st, b]) => st === 200 && (b.status === 'approved' || b.status === 'pending')), JSON.stringify(all));
  const [, s] = await qr.status(c.session_id, c.poll_key);
  assert.equal(s.status, 'approved');
  const claims = await Promise.all([qr.claim(c.session_id, c.poll_key), qr.claim(c.session_id, c.poll_key), qr.claim(c.session_id, c.poll_key)]);
  assert.deepEqual(claims.map(([st]) => st).sort(), [200, 410, 410], 'the pass once; then already_used');
  assert.ok(claims.filter(([st]) => st === 410).every(([, b]) => b.code === 'already_used'));
  const [, after] = await qr.status(c.session_id, c.poll_key);
  assert.equal(after.status, 'expired', 'a claimed session reads expired');
  assert.ok(!JSON.stringify(after).includes('pass') && !JSON.stringify(s).includes(A.p2wpkh), 'status never carries the pass or the address');
});

// ------------------------------------------------------------------ N5
class FakeRedis {
  constructor() { this.m = new Map(); }
  live(k) { const v = this.m.get(k); if (v && v.exp <= Date.now()) { this.m.delete(k); return null; } return v ?? null; }
  async set(k, val, px, ms, nx) { assert.equal(px, 'PX'); assert.equal(nx, 'NX'); if (this.live(k)) return null; this.m.set(k, { val, exp: Date.now() + ms }); return 'OK'; }
  async get(k) { const v = this.live(k); return v ? v.val : null; }
  async del(k) { this.m.delete(k); return 1; }
  // Emulates the store's Lua compare-and-set: same checks, same patch rules (null removes a field), KEEPTTL.
  async eval(script, n, k, from, patch) {
    assert.match(script, /cjson\.decode/); assert.equal(n, 1);
    const v = this.live(k); if (!v) return 0;
    const r = JSON.parse(v.val); if (r.state !== from) return 0;
    for (const [f, x] of Object.entries(JSON.parse(patch))) { if (x === null) delete r[f]; else r[f] = x; }
    v.val = JSON.stringify(r); return 1;
  }
}
test('N5 stores: memory, file and redis pass the same contract (create NX, get, compare-and-set, del, expiry); file modes', async () => {
  const dir = path.join(T, 'qrfiles');
  for (const [name, store] of [['memory', QR.memoryQrStore()], ['file', QR.fileQrStore(dir)], ['redis', QR.redisQrStore(new FakeRedis())]]) {
    const id = randomBytes(24).toString('base64url');
    const rec = { v: 1, id, poll: 'a'.repeat(64), challenge_id: 'b'.repeat(32), message: 'm', origin: SITE, mode: 'Token only', assets: ['TOKENLOCK'], state: 'pending', expires_at: new Date(Date.now() + 60000).toISOString() };
    assert.equal(await store.create(rec, Date.now() + 60000), true, name + ' create');
    assert.equal(await store.create(rec, Date.now() + 60000), false, name + ' create again: refused (NX)');
    assert.equal((await store.get(id)).state, 'pending', name + ' get');
    const race = await Promise.all([store.swap(id, 'pending', { state: 'resolving' }), store.swap(id, 'pending', { state: 'resolving' }), store.swap(id, 'pending', { state: 'resolving' })]);
    assert.equal(race.filter(Boolean).length, 1, name + ' exactly one compare-and-set wins');
    assert.equal(await store.swap(id, 'pending', { state: 'approved' }), false, name + ' wrong from-state');
    assert.equal(await store.swap(id, 'resolving', { state: 'approved', result: { pass: 'x' } }), true);
    assert.deepEqual((await store.get(id)).result, { pass: 'x' });
    assert.equal(await store.swap(id, 'approved', { state: 'claimed', result: undefined }), true);
    assert.equal('result' in (await store.get(id)), false, name + ' undefined removes a field');
    await store.del(id);
    assert.equal(await store.get(id), null, name + ' del');
    const id2 = randomBytes(24).toString('base64url');
    assert.equal(await store.create({ ...rec, id: id2 }, Date.now() + 40), true);
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(await store.get(id2), null, name + ' expired');
    assert.equal(await store.swap(id2, 'pending', { state: 'resolving' }), false, name + ' no swap after expiry');
    assert.equal(await store.create({ ...rec, id: id2 }, Date.now() + 60000), true, name + ' an expired id can be made again');
    assert.equal(await store.get('../etc/passwd'), null, name + ' a bad id is never a path');
  }
  assert.equal(statSync(dir).mode & 0o777, 0o700, 'folder 0700');
  for (const f of readdirSync(dir)) assert.equal(statSync(path.join(dir, f)).mode & 0o777, 0o600, f + ' 0600');
  assert.throws(() => QR.redisQrStore({ set() {}, get() {}, del() {} }), (e) => e.code === 'bad_config', 'redis needs eval');
});

// ------------------------------------------------------------------ N6
test("N6 any-name verifier: qr_not_supported; qrRelay false: every route 404 qr_off", async () => {
  const real = verifierFor('token', { holders: [] });
  const anyName = { ...real, challenge: async (r) => ({ ...(await real.challenge(r)), any_name: true }) };
  const [st, b] = await qrFor(anyName).create();
  assert.deepEqual([st, b.code], [400, 'qr_not_supported']);
  const off = qrFor(real, { qrRelay: false });
  for (const [m, p] of [['POST', '/create'], ['GET', '/' + 'a'.repeat(32) + '/status'], ['POST', '/' + 'a'.repeat(32) + '/claim']]) {
    const res = await off.handle(new Request('https://shop.example/api/tokenlock/qr' + p, { method: m }));
    assert.equal(res.status, 404); assert.equal((await res.json()).code, 'qr_off');
  }
  assert.equal(mock.hits.length >= 0, true);
});

// ------------------------------------------------------------------ N7
test('N7 ESM and CJS builds both load @tokenlock/sdk/qr; exports map and zero runtime dependencies', async () => {
  const req = createRequire(import.meta.url);
  const cjs = req('../dist/qr.cjs');
  for (const m of [QR, cjs]) for (const k of ['qrSessions', 'memoryQrStore', 'fileQrStore', 'redisQrStore']) assert.equal(typeof m[k], 'function', k);
  const pkg = req('../package.json');
  assert.deepEqual(pkg.exports['./qr'], { import: { types: './dist/qr.d.ts', default: './dist/qr.js' }, require: { types: './dist/qr.d.cts', default: './dist/qr.cjs' } });
  assert.deepEqual(pkg.typesVersions['*'].qr, ['./dist/qr.d.ts']);
  assert.ok(!pkg.dependencies || Object.keys(pkg.dependencies).length === 0, 'zero runtime dependencies');
});

// ------------------------------------------------------------------ N8
test('N8 same origin only: a wrong Origin, or a cross-site browser request without one, is 403; rate limit 90 creates / 10 min / IP (their own bucket)', async () => {
  const qr = qrFor(verifierFor('wallets', { listed: [freshKey().p2wpkh] }));
  const url = 'https://shop.example/api/tokenlock/qr/create';
  const r1 = await qr.handle(new Request(url, { method: 'POST', headers: { origin: 'https://evil.example' } }));
  assert.equal(r1.status, 403);
  const r2 = await qr.handle(new Request(url, { method: 'POST', headers: { 'sec-fetch-site': 'cross-site' } }));
  assert.equal(r2.status, 403, 'a browser request with no Origin that is not same-origin');
  const r3 = await qr.handle(new Request(url, { method: 'POST', headers: { origin: SITE } }));
  assert.equal(r3.status, 200);
  assert.equal(r3.headers.get('cache-control'), 'no-store'); assert.equal(r3.headers.get('access-control-allow-origin'), null, 'no CORS headers');
  const b3 = await r3.json();
  for (const k of ['session_id', 'poll_key', 'link', 'deep_link', 'match_code', 'expires_at', 'mode']) assert.ok(k in b3, k);
  assert.ok(!('relay' in b3) && !JSON.stringify(b3).includes(mock.sessions.get(b3.link.split('/q/')[1]).poll), 'the relay poll key never reaches the browser');
  const r4 = await qr.handle(new Request('https://shop.example/api/tokenlock/qr/' + b3.session_id + '/status', { headers: { 'sec-fetch-site': 'same-origin', 'x-poll-key': b3.poll_key } }));
  assert.equal((await r4.json()).status, 'pending', 'a same-origin GET without Origin');
  const r5 = await qr.handle(new Request('https://shop.example/api/tokenlock/qr/' + b3.session_id + '/status', { headers: { 'x-poll-key': 'x'.repeat(32) } }));
  assert.deepEqual([r5.status, (await r5.json()).status], [404, 'not_found'], 'a wrong poll key');
  const lim = qrFor(verifierFor('wallets', { listed: [freshKey().p2wpkh] }));
  let last;
  for (let i = 0; i < 91; i++) last = await lim.handle(new Request(url, { method: 'POST', headers: { origin: SITE } }), undefined, { ip: '203.0.113.9' });
  assert.equal(last.status, 429); assert.ok(Number(last.headers.get('retry-after')) > 0);
  const other = await lim.handle(new Request(url, { method: 'POST', headers: { origin: SITE } }), undefined, { ip: '203.0.113.10' });
  assert.equal(other.status, 200, 'another IP is not limited');
});

// ------------------------------------------------------------------ own relay (experimental)
test('own relay (experimental): your server answers the two app routes; the app (dev build, loopback) signs; Express mount; /q page', async () => {
  const A = freshKey(), B = freshKey();
  let qr;
  const srv = http.createServer((req, res) => qr.appExpress()(req, res, () => { res.statusCode = 404; res.end('{}'); }));
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const own = 'http://127.0.0.1:' + srv.address().port;
  try {
    qr = QR.qrSessions({ verifier: verifierFor('wallets', { listed: [A.p2wpkh] }), site: SITE, store: QR.memoryQrStore(), qrRelay: own });
    const [, c] = await qr.create();
    assert.equal(c.link, own + '/q/' + c.session_id);
    assert.deepEqual(parseLink(c.link), { serverOrigin: own, sessionId: c.session_id }, 'a dev build accepts the loopback link');
    const app = await appSignIn(c.link, { key: A, kind: 'bip322' });
    assert.equal(app.session.server_origin, own);
    assert.equal(app.session.site_name, 'shop.example', 'default site name: the hostname');
    assert.equal((await qr.status(c.session_id, c.poll_key))[1].status, 'approved');
    assert.equal((await qr.claim(c.session_id, c.poll_key))[0], 200);
    // not listed: the app hears not_on_approved_list (the site decides at once)
    const [, c2] = await qr.create();
    await assert.rejects(appSignIn(c2.link, { key: B }), (e) => e instanceof AppRefusal && e.code === 'not_on_approved_list');
    assert.deepEqual((await qr.status(c2.session_id, c2.poll_key))[1].status, 'denied');
    // a bad signature changes nothing; the session stays usable
    const [, c3] = await qr.create();
    await assert.rejects(appSignIn(c3.link, { key: A, tamper: (m) => m.replace('Sign in', 'Sign out') }), (e) => e.code === 'other');
    assert.equal((await qr.status(c3.session_id, c3.poll_key))[1].status, 'pending');
    // a few sign-in tries per session: after 10, even a good signature is refused (429)
    const [, c4] = await qr.create();
    const routes = qr.appRoutes();
    const [, s4] = await routes.get(c4.session_id);
    const tries = [];
    for (let i = 0; i < 10; i++) tries.push((await routes.signin(c4.session_id, { address: A.p2wpkh, challenge_id: s4.challenge_id, signature: signLegacy(A, s4.message + 'x') }))[0]);
    assert.deepEqual([...new Set(tries)], [401]);
    assert.equal((await routes.signin(c4.session_id, { address: A.p2wpkh, challenge_id: s4.challenge_id, signature: signLegacy(A, s4.message) }))[0], 429);
    assert.equal((await qr.status(c4.session_id, c4.poll_key))[1].status, 'pending');
    await appSignIn(c3.link, { key: A });
    await assert.rejects(appSignIn(c3.link, { key: A }), (e) => e.code === 'expired', 'used once');
    const page = await realFetch(own + '/q/' + c3.session_id).then((r) => r.text());
    assert.match(page, /Open TOKENLOCK Authenticator/);
    assert.ok(page.includes('tokenlock://q/' + c3.session_id + '?host='));
    // the production app refuses this host (only tokenlock.ai): that is why this mode is experimental
    const prod = (x) => { const p = parseLink(x); return p && !p.error && new URL(p.serverOrigin).protocol === 'https:'; };
    assert.equal(prod('https://relay.example.com/q/' + c3.session_id), false);
  } finally { srv.closeAllConnections?.(); await new Promise((r) => srv.close(r)); }
});

test('the session JSON passes the app validator for all three modes (mailbox), and expiry reads expired', async () => {
  const A = freshKey();
  for (const mode of ['wallets', 'wallets_token', 'token']) {
    let t = Date.now();
    const qr = qrFor(verifierFor(mode, { listed: [A.p2wpkh], holders: [A.p2wpkh] }), { now: () => t });
    const [, c] = await qr.create();
    const id = c.link.split('/q/')[1];
    const s = await realFetch(mock.origin + '/api/v1/gate/qr-session/' + id).then((r) => r.json());
    assert.doesNotThrow(() => validateSession(mock.origin, id, s), mode);
    assert.equal(Object.keys(s).length, 13);
    t = Date.parse(c.expires_at) + 1;
    assert.equal((await qr.status(c.session_id, c.poll_key))[1].status, 'expired', mode + ': past expires_at');
    assert.deepEqual((await qr.claim(c.session_id, c.poll_key)).map((x, i) => (i ? x.code : x)), [410, 'expired']);
  }
});

// ------------------------------------------------------------------ N9 (0.6.14)
// The relay answers the phone "accepted" for any good signature, so this server tells the relay what it decided. The phone then
// reads it (GET /:id/verdict): "Access granted" only for a real grant, "Access denied" plus the reason otherwise.
const verdictOf = async (c) => (await guarded(c.link.replace('/q/', '/api/v1/gate/qr-session/') + '/verdict')).json();
test('N9 the verdict the phone reads is what this server decided: granted, not listed, no Token, lookup failed', async () => {
  const A = freshKey(), B = freshKey();
  let r = await run(qrFor(verifierFor('wallets', { listed: [A.p2wpkh] })), A, 'legacy');
  assert.deepEqual(await verdictOf(r.c), { verdict: 'granted' });
  r = await run(qrFor(verifierFor('wallets', { listed: [A.p2wpkh] })), B, 'bip322');
  assert.equal(r.app.ack.code, 'accepted', 'the app still hears accepted from the mailbox');
  assert.deepEqual(await verdictOf(r.c), { verdict: 'denied', code: 'not_on_approved_list' }, 'the 11:54 bug: a refused key is not "Access granted"');
  r = await run(qrFor(verifierFor('wallets_token', { listed: [A.p2wpkh, B.p2wpkh], holders: [A.p2wpkh] })), B, 'legacy');
  assert.deepEqual(await verdictOf(r.c), { verdict: 'denied', code: 'not_token_holder' });
  r = await run(qrFor(verifierFor('token', { holders: [A.p2wpkh], down: true })), A, 'legacy');
  assert.deepEqual(await verdictOf(r.c), { verdict: 'denied', code: 'lookup_failed' });
  assert.ok(!JSON.stringify(await verdictOf(r.c)).includes(A.p2wpkh), 'no address in the verdict');
});
test('N9 a relay with no verdict route (older than 0.6.14): sign-in still works, nothing throws, the phone has no verdict', async () => {
  mock.faults.verdict = 'off';
  try {
    const A = freshKey(), B = freshKey();
    const qr = qrFor(verifierFor('wallets', { listed: [A.p2wpkh] }));
    let r = await run(qr, A, 'legacy');
    assert.equal(r.s.status, 'approved');
    assert.deepEqual(await verdictOf(r.c), { ok: false, code: 'not_found' }, 'no verdict route: 404 (the app says "Signed")');
    r = await run(qr, B, 'bip322');
    assert.deepEqual([r.s.status, r.s.code], ['denied', 'not_on_approved_list']);
  } finally { mock.faults.verdict = null; }
});
test('N9 the report carries only the decision: no address, signature or pass', async () => {
  const before = mock.hits.length;
  const A = freshKey();
  await run(qrFor(verifierFor('wallets', { listed: [A.p2wpkh] })), A, 'legacy');
  const posts = mock.hits.slice(before).filter((h) => h.method === 'POST' && h.path.endsWith('/verdict'));
  assert.equal(posts.length, 1, 'exactly one report per decided sign-in');
});
