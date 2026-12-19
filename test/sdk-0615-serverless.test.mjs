// 0.6.15: serverless self-verify fixes (origin behind a proxy, pass cookie Path, live policy sync, no-store routes,
// responsive media and dark card, object-store log and viewer Sign out) and the admin-only sign-in for the log viewer.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import * as SV from '../dist/self-verify.js';
import * as CORE from '../dist/index.js';
import * as L from '../dist/signin-log.js';

const sha = (b) => createHash('sha256').update(b).digest();
function signLegacy(priv, message) {
  const m = Buffer.from(message, 'utf8');
  const len = m.length < 253 ? Buffer.from([m.length]) : Buffer.from([253, m.length & 255, m.length >> 8]);
  const h = sha(sha(Buffer.concat([Buffer.from('\x18Bitcoin Signed Message:\n'), len, m])));
  const s = secp256k1.sign(h, priv, { prehash: false, format: 'recovered' });
  return Buffer.concat([Buffer.from([39 + s[0]]), Buffer.from(s.slice(1))]).toString('base64');
}
const wallet = () => { const priv = secp256k1.utils.randomSecretKey(); return { priv, address: SV._addr.p2wpkh(secp256k1.getPublicKey(priv, true)) }; };
const SECRET = 'p'.repeat(40);
const read = (f) => readFileSync(new URL('../' + f, import.meta.url), 'utf8');

// ---------------------------------------------------------------- 1. origin
test('1 requestOrigin: Vercel/Astro request.url https://localhost yields the forwarded public origin', () => {
  const r = new Request('https://localhost/api/tokenlock/challenge', { method: 'POST', headers: { 'x-forwarded-host': '1776.love', 'x-forwarded-proto': 'https', host: 'localhost' } });
  assert.equal(SV.requestOrigin(r), 'https://1776.love');
  const r2 = new Request('https://localhost/api/tokenlock/qr', { headers: { 'x-forwarded-host': 'www.1776.love, internal', 'x-forwarded-proto': 'https,http' } });
  assert.equal(SV.requestOrigin(r2), 'https://www.1776.love');
  const node = { url: '/api/tokenlock/challenge', headers: { host: '1776.love', 'x-forwarded-proto': 'https' } };
  assert.equal(SV.requestOrigin(node), 'https://1776.love');
  const fwd = new Request('https://localhost/x', { headers: { forwarded: 'for=192.0.2.1;host=1776.love;proto=https' } });
  assert.equal(SV.requestOrigin(fwd), 'https://1776.love');
});

test('1 requestOrigin: genuine local dev stays localhost; configured site wins; bad hosts ignored; allowedHosts enforced', () => {
  assert.equal(SV.requestOrigin(new Request('http://localhost:4321/api', { headers: { host: 'localhost:4321' } })), 'http://localhost:4321');
  assert.equal(SV.requestOrigin(new Request('http://localhost:4321/api', { headers: { host: 'localhost:4321', 'x-forwarded-host': 'localhost:4321', 'x-forwarded-proto': 'http' } })), 'http://localhost:4321');
  assert.equal(SV.requestOrigin(new Request('https://localhost/api', { headers: { 'x-forwarded-host': 'evil.example' } }), { site: 'https://1776.love' }), 'https://1776.love');
  assert.equal(SV.requestOrigin(new Request('https://localhost/api', { headers: { 'x-forwarded-host': 'evil.example/path' , host: '1776.love' } }), { allowedHosts: ['1776.love'] }), 'https://1776.love');
  assert.equal(SV.requestOrigin(new Request('https://localhost/api', { headers: { 'x-forwarded-host': 'evil.example' } }), { allowedHosts: ['1776.love', 'www.1776.love'] }), null);
  assert.equal(SV.requestOrigin(new Request('https://shop.example/api', { headers: { 'x-forwarded-host': 'evil.example' } }), { trustForwarded: false }), 'https://shop.example');
  assert.equal(SV.requestOrigin(new Request('https://shop.example/api')), 'https://shop.example');
  assert.equal(SV.requestOrigin({ url: '/relative', headers: {} }), null);
});

test('1 the challenge Site line uses the forwarded origin', async () => {
  const site = SV.requestOrigin(new Request('https://localhost/api/tokenlock/challenge', { headers: { 'x-forwarded-host': '1776.love', 'x-forwarded-proto': 'https' } }));
  const c = await SV.createChallenge({ site, assets: ['TOKENLOCK'], store: SV.memoryNonceStore() });
  assert.match(c.message, /\nSite: https:\/\/1776\.love\n/);
  assert.doesNotMatch(c.message, /localhost/);
});

// ---------------------------------------------------------------- 2. cookie Path
const cookieMatches = (cookiePath, reqPath) => reqPath === cookiePath || (reqPath.startsWith(cookiePath) && (cookiePath.endsWith('/') || reqPath[cookiePath.length] === '/'));
test('2 pass cookie Path: default /, trailing slash dropped, redirects keep the cookie', () => {
  assert.equal(SV.passCookiePath(), '/');
  assert.equal(SV.passCookiePath('/wallets/'), '/wallets');
  assert.equal(SV.passCookiePath('/wallets'), '/wallets');
  assert.equal(SV.passCookiePath('/'), '/');
  assert.equal(SV.passCookiePath('/a; Domain=evil'), '/');
  assert.equal(SV.passCookiePath('wallets'), '/');
  assert.match(SV.passCookieHeader('tl3.x.y', { path: '/wallets/' }), /; Path=\/wallets;/);
  assert.match(SV.passCookieHeader('tl3.x.y'), /; Path=\/;/);
  assert.match(SV.clearPassCookieHeader({ path: '/wallets/' }), /; Path=\/wallets; Max-Age=0;/);
  assert.equal(cookieMatches('/wallets/', '/wallets'), false); // the bug
  assert.equal(cookieMatches(SV.passCookiePath('/wallets/'), '/wallets'), true);
  assert.equal(CORE.cookiePath('/holders/'), '/holders');
  const c = CORE.passCookie('tl3.x.y', { expires_at: new Date(Date.now() + 60000).toISOString() }, { path: '/wallets/' });
  assert.match(c, /; Path=\/wallets;/);
  assert.match(CORE.clearPassCookie({ path: '/wallets/' }), /; Path=\/wallets;/);
  assert.match(CORE.passCookie('tl3.x.y', { expires_at: new Date(Date.now() + 60000).toISOString() }), /; Path=\/;/);
});

// ---------------------------------------------------------------- 3. live policy
const policySrc = (get) => ({ get: async () => get(), source: 'tokenlock' });
test('3 policyAccessMode matches the PHP drop-in rule', () => {
  assert.equal(SV.policyAccessMode({ v: 1, mode: 'token' }), 'token');
  assert.equal(SV.policyAccessMode({ v: 2, mode: 'registered_keys', token_required: false }), 'wallets');
  assert.equal(SV.policyAccessMode({ v: 1, mode: 'registered_keys' }), 'wallets_token');
  assert.equal(SV.policyAccessMode({ v: 1, mode: 'registered_keys', token_required: false }), null);
  assert.equal(SV.policyAccessMode(null), null);
});

test('3 liveSelfVerify follows the dashboard between Token only and Approved Wallets', async () => {
  const W = wallet();
  const meta = { typ: 'tokenlock.policy', site_id: 's1', seq: 1, issued_at: new Date(Date.now() - 60e3).toISOString(), expires_at: new Date(Date.now() + 300e3).toISOString(), orgs: [], revoked_assets: [], keys: [] };
  let pol = { ...meta, v: 1, mode: 'token', assets: ['TOKENLOCK'] };
  const live = SV.liveSelfVerify({ site: 'https://1776.love', store: SV.memoryNonceStore(), passSecret: SECRET, policy: policySrc(() => pol),
    tokenCheck: { servers: 'xcp.io', cacheSeconds: 0, fetch: async () => new Response(JSON.stringify({ result: [{ asset: 'TOKENLOCK', quantity_normalized: '1' }] }), { status: 200 }) } });
  let c = await live.challenge();
  assert.equal(c.ok, true); assert.equal(c.mode_name, 'Token only'); assert.match(c.message, /Requires: TOKENLOCK/);
  pol = { ...meta, v: 2, mode: 'registered_keys', token_required: false, keys: [{ id: 'k1', address: W.address, status: 'active' }] };
  const cur = await live.current();
  assert.equal(cur.mode_name, 'Approved Wallets');
  c = await live.challenge();
  assert.equal(c.ok, true, JSON.stringify(c)); assert.equal(c.mode_name, 'Approved Wallets'); assert.match(c.message, /Requires: an approved wallet/);
  const v = await live.verify({ challenge_id: c.challenge_id, address: W.address, signature: signLegacy(W.priv, c.message) });
  assert.equal(v.ok, true, JSON.stringify(v)); assert.equal(v.mode_name, 'Approved Wallets');
  assert.notEqual(v.error, 'This sign-in is for Approved Wallets, and no access policy is configured to list them.');
  const X = wallet();
  c = await live.challenge();
  const nv = await live.verify({ challenge_id: c.challenge_id, address: X.address, signature: signLegacy(X.priv, c.message) });
  assert.equal(nv.ok, false); assert.equal(nv.code, 'not_approved');
  pol = { ...meta, v: 1, mode: 'token', assets: ['TOKENLOCK'] };
  c = await live.challenge();
  assert.equal(c.mode_name, 'Token only');
});

test('3 liveSelfVerify fails closed when the policy cannot be loaded', async () => {
  const live = SV.liveSelfVerify({ site: 'https://1776.love', store: SV.memoryNonceStore(), passSecret: SECRET, policy: { get: async () => { const e = new Error('x'); e.code = 'policy_unavailable'; throw e; } } });
  const c = await live.challenge();
  assert.equal(c.ok, false); assert.equal(c.status, 503); assert.equal(c.code, 'policy_unavailable');
  assert.throws(() => SV.liveSelfVerify({ site: 'https://x.example', store: SV.memoryNonceStore(), passSecret: SECRET }), /policy/);
});

// ---------------------------------------------------------------- 4. no caching
test('4 serverless routes are dynamic and answer no-store', async () => {
  const base = 'examples/serverless-self-verify/';
  for (const f of ['astro/src/pages/api/tokenlock/challenge.ts', 'astro/src/pages/api/tokenlock/verify.ts', 'astro/src/pages/api/tokenlock/admin-signin.ts', 'astro/src/pages/admin/signin-log.ts']) assert.match(read(base + f), /export const prerender = false;/, f);
  for (const f of ['next/app/api/tokenlock/challenge/route.js', 'next/app/api/tokenlock/verify/route.js', 'next/app/api/tokenlock/admin-signin/route.js', 'next/app/admin/signin-log/route.js']) assert.match(read(base + f), /export const dynamic = 'force-dynamic';/, f);
  assert.equal(SV.ASTRO_DYNAMIC.prerender, false);
  assert.equal(SV.NEXT_DYNAMIC.dynamic, 'force-dynamic');
  const r = SV.jsonNoStore({ ok: true });
  assert.match(r.headers.get('cache-control'), /no-store/);
  assert.match(SV.noStore(new Response('x', { headers: { 'cache-control': 'public, max-age=60' } })).headers.get('cache-control'), /no-store/);
  assert.match(read('examples/next-app/app/api/tokenlock/[action]/route.ts'), /export const dynamic = 'force-dynamic';/);
});

// ---------------------------------------------------------------- 5. CSS
test('5 page.css keeps video and media inside the card and offers a dark card', () => {
  const css = read('php/tokenlock/page.css');
  const m = /\.card video[^{]*\{([^}]*)\}/.exec(css);
  assert.ok(m, 'video rule');
  for (const d of ['max-width: 100%', 'width: 100%', 'height: auto']) assert.ok(m[1].includes(d), d);
  assert.match(css, /\.card\.dark \{/);
  assert.match(css, /body\.tl-dark/);
  assert.match(css, /#F7931A/i);
});

// ---------------------------------------------------------------- 6. object store log + Sign out
test('6 objectStoreLog (Vercel Blob style) stores, chains and reads records; viewer shows Sign out', async () => {
  const store = L.memoryObjectStore();
  const log = L.createSigninLog({ sink: L.objectStoreLog(store), site: 'https://1776.love' });
  for (let i = 0; i < 5; i++) await log.record({ event: 'signin', result: i % 2 ? 'fail' : 'pass', code: 'ok', mode: 'token' });
  const data = await log.read({});
  assert.equal(data.rows.length, 5);
  assert.ok(Object.values(data.chains).every((c) => c.ok), JSON.stringify(data.chains));
  const admin = wallet();
  await store.put('tokenlock/signin-log/admins.txt', admin.address + '\n');
  assert.deepEqual(await log.admins(), [admin.address]);
  const viewer = L.signinLogViewer({ log, identify: async () => admin.address });
  const res = await viewer.GET(new Request('https://1776.love/admin/signin-log', { headers: { cookie: 'tokenlock_pass=abc' } }));
  const html = await res.text();
  assert.equal(res.status, 200);
  assert.match(html, />Sign out<\/a>/);
  assert.match(html, /href="\/api\/tokenlock\/signout"/);
  assert.match(res.headers.get('cache-control'), /no-store/);
  const v2 = L.signinLogViewer({ log, identify: async () => admin.address, signOutPath: '//evil.example' });
  assert.doesNotMatch(await (await v2.GET(new Request('https://1776.love/admin/signin-log', { headers: { cookie: 'tokenlock_pass=abc' } }))).text(), /evil/);
});

// ---------------------------------------------------------------- 7. admin sign-in for the log viewer
async function adminLogin(a, w) {
  const c = await a.challenge();
  if (!c.ok) return c;
  return a.verify({ challenge_id: c.challenge_id, address: w.address, signature: signLegacy(w.priv, c.message) });
}
test('7 admin can open the log viewer with no Approved Wallets policy, in Token only and in Approved Wallets; non-admins refused', async () => {
  const admin = wallet(), other = wallet();
  for (const scenario of ['no policy', 'Token only', 'Approved Wallets']) {
    const store = L.memoryKvStore();
    const log = L.createSigninLog({ sink: L.kvLog(store), admins: [admin.address] });
    const a = SV.adminLogSignIn({ site: 'https://1776.love', passSecret: SECRET, admins: () => log.admins(), store: SV.memoryNonceStore() });
    // The site's own verifier, as configured for this scenario (it is never consulted by the admin sign-in).
    const sitePolicy = scenario === 'Approved Wallets' ? SV.localPolicy({ v: 2, mode: 'registered_keys', token_required: false, keys: [], orgs: [], revoked_assets: [] }) : undefined;
    const viewer = L.signinLogViewer({ log, identify: N_identity(sitePolicy), adminSignIn: { identify: a.identify, page: '/api/tokenlock/admin-signin' } });

    const ok = await adminLogin(a, admin);
    assert.equal(ok.ok, true, scenario + ' ' + JSON.stringify(ok));
    const res = await viewer.GET(new Request('https://1776.love/admin/signin-log', { headers: { cookie: `${a.cookieName}=${encodeURIComponent(ok.pass)}` } }));
    assert.equal(res.status, 200, scenario);
    assert.match(await res.text(), /Sign-in log/);

    const no = await adminLogin(a, other);
    assert.equal(no.ok, false, scenario); assert.equal(no.code, 'not_admin', scenario);

    const anon = await viewer.GET(new Request('https://1776.love/admin/signin-log'));
    assert.equal(anon.status, 401, scenario);
    assert.match(await anon.text(), /\/api\/tokenlock\/admin-signin\?next=/);

    // A forged admin cookie and a site pass in the admin cookie are refused.
    const forged = SV.issueAdminPass({ sub: other.address, s: 'https://1776.love', i: Date.now(), e: Date.now() + 60000 }, SECRET);
    assert.equal((await viewer.GET(new Request('https://1776.love/admin/signin-log', { headers: { cookie: `${a.cookieName}=${encodeURIComponent(forged)}` } }))).status, 401); // a valid admin pass for a non-admin reads as not signed in as admin
    assert.equal(SV.readAdminPass(SV.issuePass({ sub: admin.address, h: [], k: null, n: 'x', s: 'https://1776.love', i: Date.now(), e: Date.now() + 60000 }, SECRET), { passSecret: SECRET }), null);
  }
});
function N_identity(policy) {
  // selfVerifyIdentity with the site's policy (or none): identity only.
  return async (pass) => { const v = await SV.verifyLocalPass(pass, { passSecret: SECRET, identityOnly: true, ...(policy ? { policy } : {}) }); return v.valid && v.allowed ? v.address : null; };
}

test('7 admin challenge is single use, bound to its own message, and an admin removed from the list loses access', async () => {
  const admin = wallet();
  let list = [admin.address];
  const a = SV.adminLogSignIn({ site: 'https://1776.love', passSecret: SECRET, admins: () => list });
  const c = await a.challenge();
  assert.match(c.message, /^Sign in to the TOKENLOCK sign-in log\nSite: https:\/\/1776\.love\nRole: admin\n/);
  // signed site message instead of the admin message: refused
  const siteMsg = SV.buildMessage({ site: 'https://1776.love', assets: [], any_name: false, nonce: c.challenge_id, issued_at: '', expires_at: '' });
  assert.equal((await a.verify({ challenge_id: c.challenge_id, address: admin.address, signature: signLegacy(admin.priv, siteMsg) })).code, 'bad_signature');
  assert.equal((await a.verify({ challenge_id: c.challenge_id, address: admin.address, signature: signLegacy(admin.priv, c.message) })).code, 'unknown_challenge');
  const ok = await adminLogin(a, admin);
  const req = new Request('https://1776.love/x', { headers: { cookie: `${a.cookieName}=${ok.pass}` } });
  assert.equal(await a.identify(req), admin.address);
  list = [wallet().address];
  assert.equal(await a.identify(req), null);
  list = [];
  assert.equal((await a.challenge()).code, 'no_admins');
  // HTTP handler sets the admin cookie
  list = [admin.address];
  const ch = await (await a.handle(new Request('https://1776.love/api/tokenlock/admin-signin?action=challenge', { method: 'POST' }))).json();
  const vr = await a.handle(new Request('https://1776.love/api/tokenlock/admin-signin?action=verify', { method: 'POST', headers: { 'content-type': 'application/json', origin: 'https://1776.love' }, body: JSON.stringify({ challenge_id: ch.challenge_id, address: admin.address, signature: signLegacy(admin.priv, ch.message) }) }));
  assert.equal(vr.status, 200);
  assert.match(vr.headers.get('set-cookie'), /^tokenlock_admin=tla1\./);
  assert.match(vr.headers.get('set-cookie'), /Path=\//);
  assert.equal((await vr.json()).pass, undefined);
  const bad = await a.handle(new Request('https://1776.love/api/tokenlock/admin-signin?action=challenge', { method: 'POST', headers: { origin: 'https://evil.example' } }));
  assert.equal(bad.status, 403);
  const page = await a.routes().GET();
  assert.equal(page.status, 200);
  assert.match(page.headers.get('cache-control'), /no-store/);
});

test('7 the old failure is reproduced without the fix: an Approved Wallets challenge with no policy', async () => {
  const W = wallet(), store = SV.memoryNonceStore();
  const c = await SV.createChallenge({ site: 'https://1776.love', approvedWallets: true, store });
  const r = await SV.verifySignIn({ challenge_id: c.challenge_id, address: W.address, signature: signLegacy(W.priv, c.message) }, { store, passSecret: SECRET });
  assert.equal(r.code, 'policy_required');
});

test('7 admin GET ?action=signout clears the admin cookie', async () => {
  const a = SV.adminLogSignIn({ site: 'https://1776.love', passSecret: SECRET, admins: [wallet().address] });
  const r = await a.routes().GET(new Request('https://1776.love/api/tokenlock/admin-signin?action=signout'));
  assert.equal(r.status, 303);
  assert.match(r.headers.get('set-cookie'), /^tokenlock_admin=; Path=\/; Max-Age=0/);
});
