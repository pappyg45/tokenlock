// 0.6.0: self-verify for Approved wallets (signed policy v2: mode registered_keys, token_required false).
// V1 server-signed fixtures, V2 validation, V3 sign-in without holdings, V4 challenge, V5 mode mismatches, V6 passes,
// V7 refresh safety, V8 size, V9 old clients refuse v2, V10 contract and properties, V11 corruption fuzz.
// Runs against the built package (`npm run build` first), like the rest of the suite.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { secp256k1, schnorr } from '@noble/curves/secp256k1.js';
import * as SV from '../dist/self-verify.js';
import { runProperties, mulberry32 } from './vectors/prop-gen.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FX = (f) => join(ROOT, 'test/fixtures', f);
const json = (f) => JSON.parse(readFileSync(FX(f), 'utf8'));
const sha = (b) => createHash('sha256').update(b).digest();
const sha256hex = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');
const SECRET = 'approved-wallets-pass-secret-xxxxxxxxxxxxxx';
const SITE = 'https://partners.example';
const SITE_ID = 'site_aw';

// ------------------------------------------------------------------ helpers (throwaway keys, generated at runtime)
const SK = secp256k1.utils.randomSecretKey();
const PK = Buffer.from(schnorr.getPublicKey(SK)).toString('hex');
const KEYS = { kaw: PK };
function signBytes(bytes, sk = SK, kid = 'kaw') {
  const tag = sha(Buffer.from('TOKENLOCK/policy/v1'));
  const msg = sha(Buffer.concat([tag, tag, bytes]));
  return { v: 1, typ: 'tokenlock.policy-bundle', alg: 'BIP340', kid, payload: Buffer.from(bytes).toString('base64url'), sig: Buffer.from(schnorr.sign(msg, sk)).toString('hex') };
}
const signBundle = (payload) => signBytes(Buffer.from(JSON.stringify(payload)));
const wallet = () => { const priv = secp256k1.utils.randomSecretKey(); return { priv, address: SV._addr.p2wpkh(secp256k1.getPublicKey(priv, true)) }; };
function signLegacy(priv, message) {
  const m = Buffer.from(message, 'utf8');
  const len = m.length < 253 ? Buffer.from([m.length]) : Buffer.from([253, m.length & 255, m.length >> 8]);
  const h = sha(sha(Buffer.concat([Buffer.from('\x18Bitcoin Signed Message:\n'), len, m])));
  const s = secp256k1.sign(h, priv, { prehash: false, format: 'recovered' });
  return Buffer.concat([Buffer.from([39 + s[0]]), Buffer.from(s.slice(1))]).toString('base64');
}
const GRANT = { routes: ['/api/*'], methods: ['GET'], environments: ['production'] };
const key = (id, address, extra = {}) => ({ id, address, status: 'active', owner_type: 'agent', org_id: null, assets: [], permissions: GRANT, expires_at: null, pass_ttl_s: null, ...extra });
function v2(now, keys, extra = {}) {
  return { v: 2, typ: 'tokenlock.policy', site_id: SITE_ID, seq: 1, state_version: 1, change_seq: 1, issued_at: new Date(now - 60e3).toISOString(), expires_at: new Date(now + 300e3).toISOString(),
    mode: 'registered_keys', token_required: false, assets: [], any_name: false, origins: [SITE], settings: { require_org: false }, orgs: [{ id: 'org_ok', status: 'approved' }, { id: 'org_sus', status: 'suspended' }], revoked_assets: [], keys, ...extra };
}
function v1(now, keys, extra = {}) {
  const p = v2(now, keys, { assets: ['TOKENLOCK'], ...extra });
  p.v = 1; delete p.token_required; delete p.change_seq;
  return p;
}
const tick = () => new Promise((r) => setTimeout(r, 5));
const spy = () => { const s = { calls: 0, name: 'spy', async holdings() { s.calls++; return {}; } }; return s; };
const thrower = () => ({ name: 'throws', calls: 0, async holdings() { this.calls++; throw new Error('must not be reached'); } });
const passBody = (pass) => JSON.parse(Buffer.from(pass.split('.')[1], 'base64url').toString('utf8'));
const code = async (fn) => { try { await fn(); return 'no error'; } catch (e) { return e?.code ?? String(e); } };
const codeSync = (fn) => { try { fn(); return 'no error'; } catch (e) { return e?.code ?? String(e); } };
async function signInWith({ w, policy, holdings, now = Date.now(), challenge = { approvedWallets: true }, name }) {
  const store = SV.memoryNonceStore();
  const c = await SV.createChallenge({ site: SITE, store, now, ...challenge });
  const cfg = { store, passSecret: SECRET, ...(policy ? { policy } : {}), ...(holdings ? { holdings } : {}) };
  return SV.verifySignIn({ challenge_id: c.challenge_id, address: w.address, signature: signLegacy(w.priv, c.message), ...(name !== undefined ? { name } : {}) }, cfg, now);
}

// ------------------------------------------------------------------ V1
test('V1 server-signed fixtures: v2 and v1 + TOKEN bundles verify and decide as the server does; v2 canonical bytes', () => {
  for (const [file, ver] of [['policy-bundle-wallets.json', 2], ['policy-bundle-plus.json', 1]]) {
    const F = json(file);
    const now = Date.parse(F.now);
    const p = SV.verifyPolicyBundle(F.bundle, { publicKeys: { [F.kid]: F.public_key }, siteId: 'site_fixture', now });
    assert.equal(p.v, ver, file);
    if (ver === 2) assert.equal(p.token_required, false);
    else assert.equal(Object.prototype.hasOwnProperty.call(p, 'token_required'), false);
    const bad = [];
    for (const c of F.cases) {
      const r = SV.evaluate(p, { address: c.address, held: c.held, ...c.request, now });
      if (r.allowed !== c.expect.allowed || r.reason !== c.expect.reason) bad.push(`${c.address} ${JSON.stringify(c.request)} got ${r.reason}, want ${c.expect.reason}`);
    }
    assert.deepEqual(bad, [], `${file}: ${bad.join('; ')}`);
    assert.equal(F.cases.length, ver === 2 ? 24 : 28);
  }
  const golden = readFileSync(FX('policy-bundle-v2-golden.txt'), 'utf8').replace(/\n$/, '');
  const parsed = JSON.parse(golden);
  assert.equal(JSON.stringify(parsed), golden, 'canonical bytes survive a JSON round trip');
  assert.deepEqual(Object.keys(parsed), ['v', 'typ', 'site_id', 'seq', 'state_version', 'change_seq', 'issued_at', 'expires_at', 'mode', 'token_required', 'assets', 'any_name', 'origins', 'settings', 'orgs', 'revoked_assets', 'keys']);
  SV.validatePolicy(parsed, Date.parse('2026-12-02T00:01:00.000Z'));
  const r = SV.evaluate(parsed, { address: parsed.keys[0].address, held: [], identityOnly: true, now: Date.parse('2026-12-02T00:01:00.000Z') });
  assert.deepEqual([r.allowed, r.reason], [true, 'ok']);
});

// ------------------------------------------------------------------ V2
test('V2 validation: malformed v2 / v1 policies are policy_invalid; change_seq is optional and shape-checked', () => {
  const now = Date.now();
  const base = v2(now, [key('key_a', 'bc1qvalidationwallet0000000000000000000001')]);
  SV.validatePolicy(base, now);
  const noChange = { ...base }; delete noChange.change_seq;
  SV.validatePolicy(noChange, now); // optional on read
  const without = { ...base }; delete without.token_required;
  const cases = [
    ['v2 without token_required', without],
    ...[true, 'false', 0, null, [], {}].map((t) => [`v2 token_required ${JSON.stringify(t)}`, { ...base, token_required: t }]),
    ['v2 mode token', { ...base, mode: 'token' }],
    ...[false, null, true].map((t) => [`v1 with token_required ${JSON.stringify(t)}`, { ...base, v: 1, token_required: t }]),
    ['v3', { ...base, v: 3 }],
    ['v "2"', { ...base, v: '2' }],
    ...[-1, 1.5, '5', 2 ** 53, 1e300].map((c) => [`change_seq ${JSON.stringify(c)}`, { ...base, change_seq: c }]),
  ];
  for (const [label, p] of cases) {
    assert.equal(codeSync(() => SV.validatePolicy(p, now)), 'policy_invalid', label);
    const r = SV.evaluate(p, { address: 'bc1qvalidationwallet0000000000000000000001', held: [], identityOnly: true, now });
    assert.deepEqual([r.allowed, r.reason], [false, 'policy_invalid'], label);
  }
  // A v1 policy written through localPolicy keeps the v1 default and still requires a Token.
  const lp = SV.localPolicy({ keys: [key('key_a', 'bc1qvalidationwallet0000000000000000000001')] });
  return lp.get().then((p) => {
    assert.equal(p.v, 1);
    assert.equal(SV.evaluate(p, { address: 'bc1qvalidationwallet0000000000000000000001', held: [], identityOnly: true, now }).reason, 'not_holder');
  });
});

// ------------------------------------------------------------------ V3
test('V3 sign-in without a holdings provider: the key list decides, holdings are never read, name is ignored', async () => {
  const now = Date.now();
  const W = Array.from({ length: 8 }, wallet);
  const keys = [
    key('key_ok', W[0].address, { pass_ttl_s: 120 }),
    key('key_rev', W[2].address, { status: 'revoked' }),
    key('key_pend', W[3].address, { status: 'pending_approval' }),
    key('key_exp', W[4].address, { expires_at: new Date(now - 1000).toISOString() }),
    key('key_sus', W[5].address, { org_id: 'org_sus' }),
    key('key_noorg', W[6].address),
  ];
  const policy = SV.localPolicy(v2(now, keys));
  const s = spy();
  const r = await signInWith({ w: W[0], policy, now });
  assert.equal(r.code, 'ok'); assert.equal(r.valid, true);
  assert.deepEqual(r.assets_held, []);
  assert.equal(r.key_id, 'key_ok');
  assert.equal(r.expires_at, new Date(now + 120e3).toISOString(), 'per-key pass_ttl_s caps the pass');
  assert.deepEqual([passBody(r.pass).h, passBody(r.pass).k], [[], 'key_ok']);
  const v = await SV.verifyLocalPass(r.pass, { passSecret: SECRET, policy, identityOnly: true, now: now + 1000 });
  assert.deepEqual([v.valid, v.allowed, v.code, v.key_id], [true, true, 'ok', 'key_ok']);
  for (const [w, want] of [[W[1], 'not_registered'], [W[2], 'key_revoked'], [W[3], 'pending_approval'], [W[4], 'key_expired'], [W[5], 'org_not_approved']]) {
    const x = await signInWith({ w, policy, holdings: s, now });
    assert.deepEqual([x.valid, x.code, x.pass], [false, want, undefined], want);
  }
  const reqOrg = SV.localPolicy(v2(now, keys, { settings: { require_org: true } }));
  assert.equal((await signInWith({ w: W[6], policy: reqOrg, holdings: s, now })).code, 'org_required');
  assert.equal((await signInWith({ w: W[0], policy, holdings: s, now })).code, 'ok');
  const t = thrower();
  assert.equal((await signInWith({ w: W[0], policy, holdings: t, now })).code, 'ok', 'a provider that throws is never reached');
  assert.equal((await signInWith({ w: W[0], policy, holdings: t, now, name: '!!not a name!!' })).code, 'ok', 'name ignored');
  assert.equal((await signInWith({ w: W[0], policy, now, challenge: { anyName: true }, name: 'PEPECASH' })).code, 'ok', 'name ignored on an any-name record');
  assert.equal(s.calls, 0, 'holdings spy never called');
  assert.equal(t.calls, 0);
  // key expiry caps the pass like before (never below 60 s)
  const soon = SV.localPolicy(v2(now, [key('key_soon', W[7].address, { expires_at: new Date(now + 90e3).toISOString() })]));
  assert.equal((await signInWith({ w: W[7], policy: soon, now })).expires_at, new Date(now + 90e3).toISOString());
});

test('V3 example: createApprovedWalletsVerifier signs in a listed wallet with no holdings and checks a resource', async () => {
  const { createApprovedWalletsVerifier, APPROVED_WALLETS_BUNDLE_TTL_SECONDS } = await import('../examples/self-verify-enterprise.mjs');
  assert.equal(APPROVED_WALLETS_BUNDLE_TTL_SECONDS, 300);
  const now = Date.now();
  const w = wallet(), stranger = wallet();
  const bundle = signBundle(v2(now, [key('key_w', w.address)]));
  const ver = createApprovedWalletsVerifier({ siteId: SITE_ID, publicKeys: KEYS, passSecret: SECRET, site: SITE, store: SV.memoryNonceStore(), load: async () => bundle });
  const c = await ver.challenge();
  assert.equal(c.message.split('\n')[2], 'Requires: an approved wallet');
  const r = await ver.signIn({ challenge_id: c.challenge_id, address: w.address, signature: signLegacy(w.priv, c.message) });
  assert.deepEqual([r.valid, r.key_id, r.assets_held], [true, 'key_w', []]);
  assert.equal((await ver.checkPass(r.pass, { path: '/api/reports/q3', method: 'GET', environment: 'production' })).ok, true);
  assert.equal((await ver.checkPass(r.pass, { path: '/admin', method: 'GET', environment: 'production' })).code, 'route_not_allowed');
  const c2 = await ver.challenge();
  assert.equal((await ver.signIn({ challenge_id: c2.challenge_id, address: stranger.address, signature: signLegacy(stranger.priv, c2.message) })).code, 'not_registered');
});

// ------------------------------------------------------------------ V4
test('V4 createChallenge: approvedWallets true; bad_options otherwise; other modes unchanged', async () => {
  const now = Date.parse('2026-12-02T12:00:00.000Z');
  const puts = [];
  const store = { async put(n, r, e) { puts.push(r); }, async take() { return null; } };
  const c = await SV.createChallenge({ site: SITE, approvedWallets: true, store, now });
  const lines = c.message.split('\n');
  // 0.6.4 retarget: an Approved Wallets challenge starts with "Sign in with your wallet". Was: 'Sign in with your Token'.
  assert.deepEqual([lines[0], lines[2], lines[3]], ['Sign in with your wallet', 'Requires: an approved wallet', 'Via: self-verify']);
  assert.equal(lines.length, 8);
  assert.equal(c.approved_wallets, true);
  assert.deepEqual([c.assets, c.any_name, c.mode], [[], false, 'self-verify']);
  assert.equal(puts[0].approved_wallets, true);
  assert.deepEqual(puts[0].assets, []);
  for (const o of [{ assets: ['TOKENLOCK'] }, { anyName: true }, { assets: ['TOKENLOCK'], anyName: true }])
    assert.equal(await code(() => SV.createChallenge({ site: SITE, approvedWallets: true, store, ...o })), 'bad_options', JSON.stringify(o));
  for (const val of ['true', 1, false, null, {}])
    assert.equal(await code(() => SV.createChallenge({ site: SITE, approvedWallets: val, store })), 'bad_options', JSON.stringify(val));
  const err = await SV.createChallenge({ site: SITE, approvedWallets: 'true', store }).catch((x) => x);
  assert.equal(err.status, 400);
  assert.equal(await code(() => SV.createChallenge({ site: SITE, store })), 'asset_required', 'no option and no assets: as before');
  // Other modes: same record and result keys as 0.5.x, no new key
  puts.length = 0;
  const t = await SV.createChallenge({ site: SITE, assets: ['TOKENLOCK'], anyName: true, store, now });
  assert.deepEqual(Object.keys(puts[0]), ['v', 'nonce', 'site', 'assets', 'any_name', 'issued_at', 'expires_at', 'pass_ttl_s']);
  assert.deepEqual(Object.keys(t), ['challenge_id', 'message', 'assets', 'any_name', 'origin', 'issued_at', 'expires_at', 'mode']);
  assert.equal(t.message.split('\n')[2], 'Requires: TOKENLOCK or any name on Bitcoin');
  const snap = { ...puts[0], nonce: 'N' };
  assert.deepEqual(snap, { v: 1, nonce: 'N', site: SITE, assets: ['TOKENLOCK'], any_name: true, issued_at: '2026-12-02T12:00:00.000Z', expires_at: '2026-12-02T12:10:00.000Z', pass_ttl_s: 900 });
});

// ------------------------------------------------------------------ V5
test('V5 mode mismatches: Approved wallets record vs policy; Token record under v2; Token path without holdings', async () => {
  const now = Date.now();
  const w = wallet();
  const keys = [key('key_w', w.address)];
  assert.equal((await signInWith({ w, now })).code, 'policy_required', 'approved_wallets record and no policy');
  const noPol = await signInWith({ w, now });
  // r31i: was assert.match(noPol.reason, /approved wallets/);
  assert.equal(noPol.reason, 'This sign-in is for Approved Wallets, and no access policy is configured to list them.'); // the same text as PHP
  assert.equal((await signInWith({ w, policy: SV.localPolicy({ mode: 'token' }), holdings: SV.staticProvider({ [w.address]: ['TOKENLOCK'] }), now })).code, 'not_holder', 'token-mode policy');
  assert.equal((await signInWith({ w, policy: SV.localPolicy(v1(now, keys)), holdings: SV.staticProvider({ [w.address]: ['TOKENLOCK'] }), now })).code, 'not_holder', 'v1 registered (+ TOKEN) policy');
  const s = spy();
  const tok = await signInWith({ w, policy: SV.localPolicy(v2(now, keys)), holdings: s, now, challenge: { assets: ['TOKENLOCK'] } });
  assert.deepEqual([tok.code, tok.assets_held, tok.key_id, s.calls], ['ok', [], 'key_w', 0], 'Token record + v2 policy takes the wallet path');
  assert.equal((await signInWith({ w, now, challenge: { assets: ['TOKENLOCK'] } })).code, 'lookup_failed', 'Token path, no holdings configured');
  assert.equal((await signInWith({ w, policy: SV.localPolicy(v1(now, keys)), now, challenge: { assets: ['TOKENLOCK'] } })).code, 'lookup_failed', 'Token path with a v1 policy, no holdings');
});

// ------------------------------------------------------------------ V6
test('V6 passes: wallet-only pass under v2, then v1 + TOKEN, Token pass under v2, key binding, revocation at refresh', async () => {
  const now = Date.now();
  const w = wallet(), w2 = wallet();
  const keys = [key('key_w', w.address), key('key_np', w2.address, { permissions: undefined })];
  delete keys[1].permissions;
  const pol = SV.localPolicy(v2(now, keys));
  const r = await signInWith({ w, policy: pol, now });
  assert.equal(r.code, 'ok');
  const chk = (pass, o) => SV.verifyLocalPass(pass, { passSecret: SECRET, now: now + 1000, ...o });
  const res = (path, method, environment) => ({ path, method, ...(environment ? { environment } : {}) });
  assert.deepEqual(await chk(r.pass, { policy: pol, resource: res('/api/reports', 'GET', 'production') }).then((x) => [x.valid, x.allowed, x.code]), [true, true, 'ok']);
  for (const [rr, want] of [[res('/admin', 'GET', 'production'), 'route_not_allowed'], [res('/api/reports', 'POST', 'production'), 'method_not_allowed'], [res('/api/reports', 'GET', 'staging'), 'environment_not_allowed']]) {
    const x = await chk(r.pass, { policy: pol, resource: rr });
    assert.deepEqual([x.valid, x.allowed, x.code], [true, false, want], want);
  }
  assert.equal((await chk(r.pass, { policy: pol, identityOnly: true })).code, 'ok');
  const r2 = await signInWith({ w: w2, policy: pol, now });
  assert.equal(r2.code, 'ok', 'a key without permissions signs in (identity only)');
  assert.equal((await chk(r2.pass, { policy: pol, resource: res('/api/reports', 'GET', 'production') })).code, 'policy_invalid', 'no explicit permissions + resource');
  assert.equal((await chk(r.pass, { policy: SV.localPolicy(v1(now, keys.slice(0, 1))), identityOnly: true })).code, 'not_holder', 'wallet-only pass under a v1 + TOKEN policy');
  // 0.6.12 retarget: the pass carries the fingerprint (f) of the v2 policy it is checked under, as sign-in sets it. Was: no f.
  const tokenPass = SV.issuePass({ sub: w.address, h: ['TOKENLOCK'], k: 'key_w', n: 'n'.repeat(32), s: SITE, i: now, e: now + 600e3, f: SV.passFingerprint(await pol.get()) }, SECRET);
  assert.equal((await chk(tokenPass, { policy: pol, identityOnly: true })).code, 'ok', 'Token pass under v2 while the key is active');
  assert.equal((await chk(tokenPass, { policy: SV.localPolicy(v2(now, [key('key_w', w.address, { status: 'revoked' })])), identityOnly: true })).code, 'key_revoked');
  const kNull = SV.issuePass({ sub: w.address, h: [], k: null, n: 'n'.repeat(32), s: SITE, i: now, e: now + 600e3 }, SECRET);
  assert.equal((await chk(kNull, { policy: pol, identityOnly: true })).code, 'not_registered', 'k null under v2');
  const kOther = SV.issuePass({ sub: w.address, h: [], k: 'key_np', n: 'n'.repeat(32), s: SITE, i: now, e: now + 600e3 }, SECRET);
  assert.equal((await chk(kOther, { policy: pol, identityOnly: true })).code, 'not_registered', 'key id mismatch');
  // revocation and removal arrive with the next successful refresh
  let serve = signBundle(v2(now, keys, { seq: 1, state_version: 1 }));
  const src = SV.signedPolicy({ siteId: SITE_ID, secretKey: 'unused', publicKeys: KEYS, refreshSeconds: 0, load: async () => serve });
  assert.equal((await SV.verifyLocalPass(r.pass, { passSecret: SECRET, policy: src, identityOnly: true })).code, 'ok');
  serve = signBundle(v2(now, [key('key_w', w.address, { status: 'revoked' })], { seq: 2, state_version: 2 })); await tick();
  assert.equal((await SV.verifyLocalPass(r.pass, { passSecret: SECRET, policy: src, identityOnly: true })).code, 'key_revoked');
  serve = signBundle(v2(now, [], { seq: 3, state_version: 3 })); await tick();
  assert.equal((await SV.verifyLocalPass(r.pass, { passSecret: SECRET, policy: src, identityOnly: true })).code, 'not_registered');
});

// ------------------------------------------------------------------ V7
test('V7 refresh safety: relaxation guard, tightening, rollback, expiry, replay', async () => {
  const now = Date.now();
  const w = wallet();
  const keys = [key('key_w', w.address)];
  const verify = (b, extra = {}) => SV.verifyPolicyBundle(b, { publicKeys: KEYS, siteId: SITE_ID, now, ...extra });
  const prevPlus = v1(now, keys, { state_version: 3 });
  const prevToken = { ...v1(now, [], { state_version: 3 }), mode: 'token' };
  const withSv = (p, sv) => { const q = { ...p }; if (sv === undefined) delete q.state_version; else q.state_version = sv; return q; };
  // [previous, state_versions refused, first state_version accepted]; a missing state_version counts as -1
  for (const [label, prev, refused, accepted] of [
    ['previous v1 + TOKEN (state_version 3)', prevPlus, [undefined, 0, 3], 4],
    ['previous token mode (state_version 3)', prevToken, [undefined, 0, 3], 4],
    ['previous v1 without state_version', withSv(prevPlus, undefined), [undefined], 0],
  ]) {
    for (const sv of refused) assert.equal(codeSync(() => verify(signBundle(withSv(v2(now, keys, { seq: 5 }), sv)), { previous: prev })), 'policy_relaxation', `${label}: v2 state_version ${sv}`);
    assert.equal(verify(signBundle(withSv(v2(now, keys, { seq: 5 }), accepted)), { previous: prev }).v, 2, `${label}: state_version ${accepted} accepted`);
  }
  assert.equal(verify(signBundle(v2(now, keys, { seq: 5, state_version: 0 }))).v, 2, 'first load (no previous) is accepted on its signature alone');
  assert.equal(verify(signBundle(v2(now, keys, { seq: 5, state_version: 0 })), { previous: v2(now, keys, { state_version: 9 }) }).v, 2, 'v2 after v2: no relaxation check (seq rules only)');
  const err = await (async () => { try { verify(signBundle(v2(now, keys, { seq: 5, state_version: 3 })), { previous: prevPlus }); } catch (e) { return e; } })();
  assert.deepEqual([err.status, err.message], [502, 'Policy bundle removes the Token requirement without a newer state version.']);
  // v2 → v1 tightening is accepted (existing downgrade rule still applies to a registered → token drop)
  assert.equal(verify(signBundle(v1(now, keys, { seq: 6, state_version: 4 })), { previous: v2(now, keys, { state_version: 4 }) }).v, 1);
  assert.equal(await code(() => verify(signBundle(v2(now, keys, { seq: 4 })), { minSeq: 5 })), 'policy_rollback', 'rollback by seq applies to v2');
  // expired v2 bundle: every sign-in and pass check is refused
  const dead = signBundle(v2(now - 900e3, keys, { expires_at: new Date(now - 1000).toISOString() }));
  assert.equal(await code(() => verify(dead)), 'policy_expired');
  const deadSrc = SV.signedPolicy({ siteId: SITE_ID, secretKey: 'unused', publicKeys: KEYS, load: async () => dead });
  assert.equal((await signInWith({ w, policy: deadSrc, now })).code, 'policy_expired');
  const pass = SV.issuePass({ sub: w.address, h: [], k: 'key_w', n: 'n'.repeat(32), s: SITE, i: now, e: now + 600e3 }, SECRET);
  assert.equal((await SV.verifyLocalPass(pass, { passSecret: SECRET, policy: deadSrc, identityOnly: true })).code, 'policy_expired');
  // replay of an old v2 bundle after a v1 bundle with a higher state_version: refused, the v1 policy stays in force
  const oldV2 = signBundle(v2(now, keys, { seq: 10, state_version: 1 }));
  const newV1 = signBundle(v1(now, keys, { seq: 11, state_version: 2 }));
  const laterV2SameSv = signBundle(v2(now, keys, { seq: 12, state_version: 2 }));
  let serve = oldV2;
  const src = SV.signedPolicy({ siteId: SITE_ID, secretKey: 'unused', publicKeys: KEYS, refreshSeconds: 0, retryMinSeconds: 0.1, retryMaxSeconds: 0.1, load: async () => serve });
  assert.equal((await src.get()).v, 2);
  serve = newV1; await tick(); assert.equal((await src.get()).v, 1);
  serve = oldV2; await tick(); assert.equal((await src.get()).v, 1, 'replayed v2 (older seq) refused, v1 kept');
  assert.equal(src.status().last_error, 'policy_rollback');
  await new Promise((r) => setTimeout(r, 150));
  serve = laterV2SameSv; assert.equal((await src.get()).v, 1, 'v2 with the same state_version refused, v1 kept');
  assert.equal(src.status().last_error, 'policy_relaxation');
  assert.equal((await SV.verifyLocalPass(pass, { passSecret: SECRET, policy: src, identityOnly: true })).code, 'not_holder', 'the stricter v1 policy keeps deciding');
});

// ------------------------------------------------------------------ V8
test('V8 size: a decoded payload over 2 MiB is policy_invalid; exactly 2 MiB is accepted', () => {
  const now = Date.now();
  assert.equal(SV.MAX_POLICY_BYTES, 2097152);
  const sized = (n) => {
    const p = v1(now, [], { origins: [''] });
    const len = Buffer.byteLength(JSON.stringify(p));
    p.origins[0] = 'x'.repeat(n - len);
    const b = Buffer.from(JSON.stringify(p));
    assert.equal(b.length, n);
    return signBytes(b);
  };
  assert.equal(SV.verifyPolicyBundle(sized(2097152), { publicKeys: KEYS, siteId: SITE_ID, now }).v, 1, 'exactly 2 MiB accepted');
  let e; try { SV.verifyPolicyBundle(sized(2097153), { publicKeys: KEYS, siteId: SITE_ID, now }); } catch (x) { e = x; }
  assert.deepEqual([e?.code, e?.message, e?.status], ['policy_invalid', 'Policy bundle is too large.', 502]);
  // the size check runs before the signature check: an oversized bundle with a garbage signature is still "too large"
  const big = sized(2097153); big.sig = '00'.repeat(64);
  assert.equal(codeSync(() => SV.verifyPolicyBundle(big, { publicKeys: KEYS, siteId: SITE_ID, now })), 'policy_invalid');
});

// ------------------------------------------------------------------ V9
// Old clients must fail loudly on a v2 bundle. The 0.5.4 self-verify is rebuilt from the v0.5.4 tag with this repo's
// node_modules (esbuild, @noble). When the tag or esbuild is not available, test/fixtures/sdk-0.5.4-policy-gate.mjs (a
// frozen copy of the 0.5.4 verifyPolicyBundle and validatePolicy) stands in, and the test says so.
async function oldSdk() {
  const tmp = mkdtempSync(join(tmpdir(), 'tl-054-'));
  try {
    const show = (p) => execFileSync('git', ['show', `v0.5.4:${p}`], { cwd: ROOT, stdio: ['ignore', 'pipe', 'ignore'] }).toString();
    for (const p of ['src/core.ts', 'src/self-verify/index.ts', 'src/self-verify/btcsig.ts']) { mkdirSync(join(tmp, dirname(p)), { recursive: true }); writeFileSync(join(tmp, p), show(p)); }
    const esbuild = await import('esbuild');
    const out = join(tmp, 'self-verify-0.5.4.mjs');
    await esbuild.build({ entryPoints: [join(tmp, 'src/self-verify/index.ts')], bundle: true, format: 'esm', platform: 'node', outfile: out, nodePaths: [join(ROOT, 'node_modules')], logLevel: 'silent' });
    const mod = await import(pathToFileURL(out).href);
    return { mod, how: 'built from the v0.5.4 tag', cleanup: () => rmSync(tmp, { recursive: true, force: true }) };
  } catch (e) {
    rmSync(tmp, { recursive: true, force: true });
    return { mod: await import('./fixtures/sdk-0.5.4-policy-gate.mjs'), how: 'frozen copy (tag build unavailable: ' + String(e?.message || e).split('\n')[0] + ')', cleanup: () => {} };
  }
}
test('V9 old clients: SDK 0.5.4 and PHP 0.5.5 refuse a v2 bundle with policy_invalid; 0.6.0 accepts the same bundle', async (t) => {
  const F = json('policy-bundle-wallets.json');
  const now = Date.parse(F.now);
  const opts = { publicKeys: { [F.kid]: F.public_key }, siteId: 'site_fixture', now };
  assert.equal(SV.verifyPolicyBundle(F.bundle, opts).v, 2, '0.6.0 accepts it');
  const old = await oldSdk();
  t.diagnostic('Node 0.5.4: ' + old.how);
  try {
    assert.equal(codeSync(() => old.mod.verifyPolicyBundle(F.bundle, opts)), 'policy_invalid', 'Node 0.5.4 bundle');
    const payload = JSON.parse(Buffer.from(F.bundle.payload, 'base64url').toString('utf8'));
    assert.equal(codeSync(() => old.mod.validatePolicy(payload, now)), 'policy_invalid', 'Node 0.5.4 validatePolicy');
    if (old.mod.evaluate) for (const c of F.cases) assert.equal(old.mod.evaluate(payload, { address: c.address, held: c.held, ...c.request, now }).allowed, false, 'Node 0.5.4 allows nothing');
  } finally { old.cleanup(); }
  // PHP 0.5.5 (the drop-in before 0.6.0, from git history) in a subprocess; skipped only when php or git history is missing
  let php = null; try { php = execFileSync('php', ['-r', 'echo extension_loaded("gmp") ? "gmp" : "nogmp";']).toString(); } catch { /* no php */ }
  if (!php || php !== 'gmp') { t.diagnostic('PHP 0.5.5 check needs php with GMP: ' + (php || 'php not found') + '; covered by php/test/self-verify-approved-wallets-060.php'); return; }
  const out = execFileSync('php', [join(ROOT, 'php/test/self-verify-approved-wallets-060.php'), '--old-client-only'], { cwd: ROOT }).toString();
  assert.match(out, /PHP 0\.5\.5 refuses v2: policy_invalid/);
});

// ------------------------------------------------------------------ V10
const VEC = join(ROOT, 'docs/authorization-vectors-v1.json');
const CONTRACT = join(ROOT, 'AUTHORIZATION-CONTRACT.md');
function decide(x) {
  const now = Date.parse(x.now);
  const common = { site_id: 'site_vectors', seq: 1, issued_at: new Date(now - 60e3).toISOString(), expires_at: new Date(now + 3600e3).toISOString(), settings: x.state.settings, orgs: x.state.orgs, revoked_assets: x.state.revoked_assets };
  const policy = x.token_required === false
    ? { v: 2, typ: 'tokenlock.policy', ...common, state_version: 1, change_seq: 1, mode: 'registered_keys', token_required: false, keys: x.key == null ? [] : [x.key] }
    : { v: 1, typ: 'tokenlock.policy', ...common, mode: x.policy_mode === 'token' ? 'token' : 'registered_keys', keys: x.key === undefined ? [] : [x.key] };
  const r = SV.evaluate(policy, { address: x.address, held: x.held, ...x.request, now });
  return { allowed: r.allowed === true, reason: r.reason };
}
test('V10 contract 1.3.0: files equal the handoff, all 194 vectors pass, Node and PHP agree, v2 properties hold', (t) => {
  assert.equal(sha256hex(VEC), '8f2c5e8b1432bf1ac3e706f1450dfe25202a3eabe6c26b0a304c5def044f86f6');
  assert.equal(sha256hex(CONTRACT), 'e254f50c07540bb00a28432fa969a5b8dd714019bf549974ba305afd1980d5a7');
  const V = JSON.parse(readFileSync(VEC, 'utf8'));
  assert.equal(V.contract_version, '1.3.0'); assert.equal(V.vectors.length, 194);
  assert.equal(V.vectors.filter((v) => v.token_required === false).length, 19);
  const node = {}, fails = [];
  for (const vec of V.vectors) {
    const d = decide({ ...vec, now: V.now }); node[vec.id] = d;
    const want = vec.expect.platform_reason?.node ?? vec.expect.reason;
    if (d.allowed !== vec.expect.allowed || d.reason !== want) fails.push(`${vec.id}: ${JSON.stringify(d)}`);
  }
  assert.deepEqual(fails, []);
  // Node and PHP agree (PHP side: php/test/authz-contract.php writes its decisions with AUTHZ_RESULTS)
  let phpOk = false; try { execFileSync('php', ['-v']); phpOk = true; } catch { /* no php */ }
  if (phpOk) {
    const dir = mkdtempSync(join(tmpdir(), 'tl-authz-'));
    try {
      execFileSync('php', [join(ROOT, 'php/test/authz-contract.php')], { env: { ...process.env, AUTHZ_RESULTS: dir }, stdio: ['ignore', 'ignore', 'ignore'] });
      const php = JSON.parse(readFileSync(join(dir, 'php-selfverify.json'), 'utf8')).results;
      const diff = V.vectors.filter((v) => !v.expect.platform_reason && (php[v.id]?.allowed !== node[v.id].allowed || php[v.id]?.reason !== node[v.id].reason)).map((v) => v.id);
      assert.deepEqual(diff, [], 'Node and PHP disagree');
      assert.equal(Object.keys(php).length, 194);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  } else t.diagnostic('php not found: Node/PHP agreement checked by php/test/authz-contract.php only');
  // Monotonicity with the v2 policy: removal, corruption and narrowing (grant, revoke, expire, suspend org) never allow more
  const st = runProperties((c) => decide({ ...c, token_required: false }));
  assert.equal(st.violations_total, 0, JSON.stringify(st.violations.slice(0, 5)));
  assert.ok(st.bases === 300 && st.evaluations > 1e6);
  assert.ok(st.base_allowed > 0, 'some base decisions allow (the property is not vacuous)');
});

// ------------------------------------------------------------------ V11
test('V11 corruption of a v2 payload field never turns a deny into an allow', () => {
  const F = json('policy-bundle-wallets.json');
  const now = Date.parse(F.now);
  const base = JSON.parse(Buffer.from(F.bundle.payload, 'base64url').toString('utf8'));
  const JUNK = [null, 0, -1, 1.5, '', 'x', 'false', true, false, [], [5], [null], {}, { a: 1 }, 2 ** 53];
  const TOP = ['v', 'typ', 'site_id', 'seq', 'state_version', 'change_seq', 'issued_at', 'expires_at', 'mode', 'token_required', 'assets', 'any_name', 'origins', 'settings', 'orgs', 'revoked_assets', 'keys'];
  const KEYF = ['id', 'address', 'status', 'owner_type', 'org_id', 'assets', 'permissions', 'expires_at', 'pass_ttl_s'];
  const rnd = mulberry32(6060);
  const baseDecision = F.cases.map((c) => SV.evaluate(base, { address: c.address, held: c.held, ...c.request, now }).allowed);
  assert.ok(baseDecision.some((x) => !x) && baseDecision.some((x) => x));
  const clone = (x) => JSON.parse(JSON.stringify(x));
  const mutants = [];
  for (const f of TOP) for (const j of JUNK) { const p = clone(base); p[f] = j; mutants.push([`${f}=${JSON.stringify(j)}`, p]); }
  for (const f of ['v', 'typ', 'seq', 'issued_at', 'expires_at', 'mode', 'token_required', 'orgs', 'revoked_assets', 'keys']) { const p = clone(base); delete p[f]; mutants.push([`delete ${f}`, p]); }
  for (let i = 0; i < 400; i++) {
    const p = clone(base); const k = Math.floor(rnd() * p.keys.length); const f = KEYF[Math.floor(rnd() * KEYF.length)]; const j = JUNK[Math.floor(rnd() * JUNK.length)];
    // valid values that legitimately change a grant (an org_id of null, an expires_at of null, assets of []) are not corruption
    if ((f === 'org_id' || f === 'expires_at' || f === 'pass_ttl_s') && j === null) continue;
    if (f === 'assets' && Array.isArray(j) && j.length === 0) continue;
    p.keys[k][f] = j; mutants.push([`keys[${k}].${f}=${JSON.stringify(j)}`, p]);
  }
  const viol = []; let signed = 0;
  mutants.forEach(([label, p], mi) => {
    F.cases.forEach((c, ci) => {
      let allowed; try { allowed = SV.evaluate(p, { address: c.address, held: c.held, ...c.request, now }).allowed === true; } catch { allowed = false; }
      if (allowed && !baseDecision[ci]) viol.push(`${label} :: ${c.address} ${JSON.stringify(c.request)}`);
    });
    // a sample also goes through the signed-bundle path
    if (mi % 20 === 0) {
      const b = signBundle(p); signed++;
      let v; try { v = SV.verifyPolicyBundle(b, { publicKeys: KEYS, siteId: 'site_fixture', now }); } catch (e) { if (!(e instanceof SV.SelfVerifyError)) throw e; v = null; }
      if (v) F.cases.forEach((c, ci) => { if (SV.evaluate(v, { address: c.address, held: c.held, ...c.request, now }).allowed && !baseDecision[ci]) viol.push(`signed ${label}`); });
    }
  });
  assert.ok(mutants.length > 500 && signed > 20, `${mutants.length} corruptions, ${signed} through the signed-bundle path`);
  assert.deepEqual(viol.slice(0, 10), [], `${viol.length} deny → allow`);
});
