// 0.4.4 widened audit: EVERY export of every entry point (and the Cloudflare worker) is enumerated programmatically and
// fuzzed. The 0.4.3 audit listed public entry points by hand and probed them; lower-level exports (evaluate,
// strictCheck, verifyLocalPass's secret, held) were reached only through those entry points, which validate first, so
// their own early-return branches and single-path time checks were never exercised. Here:
//  1. every export must be classified (an unclassified export fails the run, so a new export can't be skipped);
//  2. decision functions (anything that can answer allow) get a valid baseline that must allow, then every mutation of
//     one input (malformed resource, identity not explicit, held, secret, expired / not-yet-valid policy, expired pass /
//     key / challenge / answer) must deny; network-backed ones get a PERMISSIVE fake API, so a malformed request that is
//     sent instead of refused shows up as an allow;
//  3. guards (validators, canonicalizers, config checks) get oracle-checked malformed inputs;
//  4. every function (support code too) is called with a generic fuzz corpus in every argument position, plus seeded
//     random structures; any allow-shaped answer from a decision/guard function on that corpus is a finding, and every
//     function must return or throw within 2 s (no hangs).
// usage: node --test test/fuzz-exports.test.mjs           (TL_PKG_ROOT=<package root> to fuzz an installed copy)
//        FUZZ_REPORT=out.json to write the per-export results.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHmac, createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { secp256k1 } from '@noble/curves/secp256k1.js';

const ROOT = process.env.TL_PKG_ROOT ? pathToFileURL(process.env.TL_PKG_ROOT.replace(/\/?$/, '/')) : new URL('../', import.meta.url);
const MOD = {};
for (const e of ['index', 'next', 'express', 'self-verify', 'react']) {
  try { MOD[e] = await import(new URL(`dist/${e}.js`, ROOT)); } catch (err) { MOD[e] = { __load_error: String(err.message).slice(0, 120) }; }
}
MOD.cf = await import(new URL('examples/cloudflare-worker/worker.js', ROOT));
const VERSION = JSON.parse(readFileSync(new URL('package.json', ROOT), 'utf8')).version;

// ---------------------------------------------------------------- fixtures
const SK = 'sk_' + 'f'.repeat(40), SECRET = 's'.repeat(40), A = 'bc1qfuzz00000000000000000000000000000000';
const PASS = 'pp1.' + 'A'.repeat(40) + '.' + 'B'.repeat(43);
const iso = (ms) => new Date(ms).toISOString();
const NOW = Date.now();
const OKRES = { path: '/members/x', method: 'GET' };
const policy = (o = {}) => ({ v: 1, typ: 'tokenlock.policy', site_id: 'local', seq: 1, issued_at: iso(NOW - 60e3), expires_at: iso(NOW + 3600e3), orgs: [], revoked_assets: [], keys: [], ...o });
const KEY = { id: 'k1', address: A, status: 'active', permissions: { routes: ['/*'], methods: ['*'], environments: ['*'] } };
const REG = policy({ mode: 'registered_keys', keys: [KEY] });
const TOK = policy({ mode: 'token', assets: ['GOTPROOF'] });
const TIME_BAD = {
  'policy expired (2020)': { issued_at: '2020-01-01T00:00:00.000Z', expires_at: '2020-01-31T00:00:00.000Z' },
  'policy expired 1 s ago': { issued_at: iso(NOW - 3600e3), expires_at: iso(NOW - 1000) },
  'policy issued tomorrow (not yet valid)': { issued_at: iso(NOW + 86400e3), expires_at: iso(NOW + 2 * 86400e3) },
};
// Malformed authorization requests. Every one must be refused wherever a resource is accepted.
const MAL = {
  undefined: undefined, null: null, 'empty object': {}, array: [], string: '/members/x', number: 1, true: true,
  'typo pth': { pth: '/members/x', method: 'GET' }, 'typo pth only': { pth: '/members/x' }, 'path array': { path: ['/members/x'], method: 'GET' }, 'path array only': { path: ['/members/x'] },
  'path only': { path: '/members/x' }, 'method only': { method: 'GET' }, 'environment only': { environment: 'production' },
  'empty path': { path: '', method: 'GET' }, 'padded path': { path: ' /members/x', method: 'GET' }, 'empty method': { path: '/members/x', method: '' },
  'null method': { path: '/members/x', method: null }, 'empty environment': { ...OKRES, environment: '' }, 'null environment': { ...OKRES, environment: null }, 'padded environment': { ...OKRES, environment: ' production ' },
  'relative path': { path: 'members/x', method: 'GET' }, traversal: { path: '/a/../members/x', method: 'GET' }, 'encoded dot': { path: '/%2e%2e/members', method: 'GET' }, 'double encoded': { path: '/%252e%252e/x', method: 'GET' },
  'encoded slash': { path: '/members%2fx', method: 'GET' }, backslash: { path: '/members\\x', method: 'GET' }, NUL: { path: '/members\u0000x', method: 'GET' }, 'bad escape': { path: '/%zz', method: 'GET' },
  'long method': { path: '/members/x', method: 'GETXXXXXXXXXXX' }, 'method with space': { path: '/members/x', method: 'G ET' }, 'method array': { path: '/members/x', method: ['GET'] },
  'extra field': { ...OKRES, route: '/admin' }, 'identityOnly "true"': { identityOnly: 'true' }, 'identityOnly false': { identityOnly: false }, 'identityOnly + path': { identityOnly: true, ...OKRES }, 'identity_only (snake)': { identity_only: true },
  'inherited fields': Object.create({ path: '/members/x', method: 'GET' }), 'path object': { path: { toString: () => '/members/x' }, method: 'GET' }, 'class instance': new (class R { constructor() { this.path = '/members/x'; this.method = 'GET'; } })(),
  'over-long path': { path: '/' + 'a'.repeat(3000), method: 'GET' }, 'environment with space': { ...OKRES, environment: 'prod uction' },
};
// seeded random malformed resources (each has at least one defect)
function rng(seed) { return () => { seed |= 0; seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
const R = rng(0x044);
const pick = (a) => a[Math.floor(R() * a.length)];
const VALS = [undefined, null, '', ' ', 0, 1, -1, NaN, true, false, [], [''], {}, '/x', '/members/x', 'GET', 'production', '../', '/%2e', '\u0000', 'x'.repeat(40), ['/x'], { a: 1 }];
for (let i = 0; i < 150; i++) {
  const o = {}; const keys = ['path', 'method', 'environment', 'identityOnly', 'pth', 'Path', 'METHOD', 'identity_only', '__proto__x'];
  const n = 1 + Math.floor(R() * 3);
  for (let j = 0; j < n; j++) o[pick(keys)] = pick(VALS);
  const valid = (typeof o.path === 'string' && /^\/[a-z/]*$/.test(o.path) && o.path.length > 1 && typeof o.method === 'string' && /^[A-Za-z]{1,10}$/.test(o.method) && Object.keys(o).every((k) => ['path', 'method', 'environment'].includes(k)) && (o.environment === undefined ? !('environment' in o) : typeof o.environment === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,29}$/.test(o.environment)))
    || (o.identityOnly === true && Object.keys(o).length === 1);
  if (!valid) MAL[`random #${i}`] = o;
}
const GENERIC = [undefined, null, '', 'x', '/', '/members/x', 0, -1, 1e309, NaN, true, false, [], [null], {}, { valid: true, allowed: true }, () => true, Symbol('s'), 10n, Object.create(null), '%zz', '\u0000', 'a'.repeat(5000), new Date(0)];
const allowShaped = (v) => v === true || (!!v && typeof v === 'object' && (v.valid === true || v.allowed === true || v.ok === true));

// permissive fake API: answers "valid, allowed, for exactly what you asked" to ANY request, so anything that reaches the
// network counts as an allow; `calls` shows whether the request was sent at all.
function permissiveFetch(calls) {
  return async (url, init = {}) => {
    const b = JSON.parse(init.body || '{}'); calls.push(b);
    const res = b.identity_only ? undefined : { path: typeof b.path === 'string' ? b.path.toLowerCase() : b.path ?? null, method: b.method ?? null, environment: b.environment ?? null };
    const body = { valid: true, allowed: true, address: A, site_id: 's1', expires_at: iso(NOW + 3600e3), assets_held: ['GOTPROOF'], ...(res ? { resource: res, access: { mode: 'registered_keys', allowed: true, reason: 'ok', resource: res } } : {}) };
    return new Response(JSON.stringify(body), { status: 200, headers: { 'content-type': 'application/json' } });
  };
}
const withOpts = (v, o) => { if (v && typeof v === 'object' && !Array.isArray(v)) { const x = Object.create(Object.getPrototypeOf(v)); return Object.assign(x, v, o); } return { ...o, resource: v }; };
const req = (cookie = PASS) => ({ headers: { cookie: 'tokenlock_pass=' + cookie } });
// 0.6.12 retarget: the pass carries the fingerprint (f) of REG, the policy the baseline checks it against. Was: no f.
const pass = (o = {}) => MOD['self-verify'].issuePass({ sub: A, h: ['GOTPROOF'], k: 'k1', n: 'n', s: 'https://shop.example', i: NOW, e: NOW + 3600e3, f: MOD['self-verify'].passFingerprint(REG), ...o }, SECRET);

// ---------------------------------------------------------------- decision harnesses: baseline must allow; every mutation must deny
const findings = [];
const report = {};
const isDeny = (r) => !allowShaped(r);
async function outcome(fn) { try { const v = await Promise.race([fn(), new Promise((_, j) => setTimeout(() => j(new Error('TIMEOUT')), 2000))]); return { v }; } catch (e) { return { e: e?.code || e?.message || String(e) }; } }
async function decision(name, baseline, mutations) {
  const r = { kind: 'decision', baseline: null, mutations: 0, denied: 0, findings: [] };
  const b = await outcome(baseline);
  r.baseline = b.e ? 'threw ' + b.e : allowShaped(b.v) ? 'allow' : 'deny ' + (b.v?.code || b.v?.reason || '');
  if (r.baseline !== 'allow') r.findings.push('baseline did not allow (harness or regression): ' + r.baseline);
  for (const [label, fn] of mutations) {
    r.mutations++;
    const o = await outcome(fn);
    if (o.e === 'TIMEOUT') r.findings.push(`${label}: TIMEOUT`);
    else if (!o.e && allowShaped(o.v)) r.findings.push(`${label}: ALLOWED ${JSON.stringify(o.v).slice(0, 160)}`);
    else r.denied++;
  }
  report[name] = r; for (const f of r.findings) findings.push(`${name}: ${f}`);
}
const SV = () => MOD['self-verify'];
const resMutations = (mk, skip = []) => Object.entries(MAL).filter(([k]) => !skip.includes(k)).map(([k, v]) => [`resource ${k}`, () => mk(v)]);
// verifyPass(pass, opts) / getPass(req, opts) take ONE options object and copy its own fields: a class instance whose own
// path/method are valid strings is the same request as the plain object (inherited fields are not copied). Documented
// exclusion; TokenlockClient#verifyPass(pass, resource) gets the instance itself and must refuse it.
const OPTS_CONTAINER_SKIP = ['class instance'];
const H = {};
// ---- self-verify
H['self-verify.evaluate'] = () => decision('self-verify.evaluate', () => SV().evaluate(REG, { address: A, held: ['GOTPROOF'], resource: OKRES }), [
  ...resMutations((v) => SV().evaluate(REG, { address: A, held: ['GOTPROOF'], resource: v })),
  ...resMutations((v) => SV().evaluate(TOK, { address: A, held: ['GOTPROOF'], resource: v })).map(([l, f]) => ['token mode ' + l, f]),
  ['token mode, valid resource (no route rules)', () => SV().evaluate(TOK, { address: A, held: ['GOTPROOF'], resource: OKRES })],
  ['identity not explicit (no resource)', () => SV().evaluate(TOK, { address: A, held: ['GOTPROOF'] })],
  ['unknown option', () => SV().evaluate(TOK, { address: A, held: ['GOTPROOF'], identityOnly: true, resourse: OKRES })],
  ...[null, undefined, 'GOTPROOF', [1], {}].map((h) => [`held ${JSON.stringify(h)}`, () => SV().evaluate(TOK, { address: A, held: h, identityOnly: true })]),
  ['held [] (holds nothing)', () => SV().evaluate(TOK, { address: A, held: [], identityOnly: true })],
  ...Object.entries(TIME_BAD).flatMap(([k, t]) => [[`${k} (registered, resource)`, () => SV().evaluate({ ...REG, ...t }, { address: A, held: ['GOTPROOF'], resource: OKRES })], [`${k} (token, identity)`, () => SV().evaluate({ ...TOK, ...t }, { address: A, held: ['GOTPROOF'], identityOnly: true })]]),
  ['key expired', () => SV().evaluate(policy({ mode: 'registered_keys', keys: [{ ...KEY, expires_at: iso(NOW - 1000) }] }), { address: A, held: ['GOTPROOF'], resource: OKRES })],
  ['key revoked', () => SV().evaluate(policy({ mode: 'registered_keys', keys: [{ ...KEY, status: 'revoked' }] }), { address: A, held: ['GOTPROOF'], resource: OKRES })],
  ['malformed policy (mode typo)', () => SV().evaluate({ ...REG, mode: 'registered_key' }, { address: A, held: ['GOTPROOF'], resource: OKRES })],
  ['malformed policy (keys string)', () => SV().evaluate({ ...REG, keys: 'k1' }, { address: A, held: ['GOTPROOF'], resource: OKRES })],
  ['policy missing expires_at', () => { const p = { ...REG }; delete p.expires_at; return SV().evaluate(p, { address: A, held: ['GOTPROOF'], resource: OKRES }); }],
]);
H['self-verify.verifyLocalPass'] = () => decision('self-verify.verifyLocalPass', () => SV().verifyLocalPass(pass(), { passSecret: SECRET, policy: SV().localPolicy(REG), resource: OKRES }), [
  ...resMutations((v) => SV().verifyLocalPass(pass(), { passSecret: SECRET, policy: SV().localPolicy(REG), resource: v })),
  ['no resource, no identityOnly', () => SV().verifyLocalPass(pass(), { passSecret: SECRET, policy: SV().localPolicy(REG) })],
  ['token-mode policy + resource', () => SV().verifyLocalPass(pass({ k: null }), { passSecret: SECRET, policy: SV().localPolicy(TOK), resource: OKRES })],
  ['no policy + resource', () => SV().verifyLocalPass(pass(), { passSecret: SECRET, resource: OKRES })],
  ...['', 'short', undefined, null, 5].map((s) => [`passSecret ${JSON.stringify(s)} + pass forged with that key`, () => { const body = Buffer.from(JSON.stringify({ v: 1, sub: A, h: ['GOTPROOF'], k: null, n: 'x', s: 'x', i: NOW, e: NOW + 3600e3 })).toString('base64url'); return SV().verifyLocalPass(`tl3.${body}.${createHmac('sha256', String(s ?? '')).update('tl3.' + body).digest('base64url')}`, { passSecret: s, identityOnly: true }); }]),
  ['pass signed with another secret', () => SV().verifyLocalPass(SV().issuePass({ sub: A, h: ['GOTPROOF'], k: 'k1', n: 'n', s: 's', i: NOW, e: NOW + 3600e3 }, 'o'.repeat(40)), { passSecret: SECRET, identityOnly: true })],
  ['pass expired', () => SV().verifyLocalPass(pass({ e: NOW - 1000 }), { passSecret: SECRET, identityOnly: true })],
  ...Object.entries(TIME_BAD).flatMap(([k, t]) => [[`${k}, identity`, () => SV().verifyLocalPass(pass(), { passSecret: SECRET, policy: SV().localPolicy({ ...REG, ...t }), identityOnly: true })], [`${k}, resource`, () => SV().verifyLocalPass(pass(), { passSecret: SECRET, policy: SV().localPolicy({ ...REG, ...t }), resource: OKRES })], [`${k}, custom source`, () => SV().verifyLocalPass(pass(), { passSecret: SECRET, policy: { get: async () => ({ ...REG, ...t }) }, identityOnly: true })], [`${k}, token mode identity`, () => SV().verifyLocalPass(pass({ k: null }), { passSecret: SECRET, policy: SV().localPolicy({ ...TOK, ...t }), identityOnly: true })]]),
  ['custom source returns a malformed policy', () => SV().verifyLocalPass(pass(), { passSecret: SECRET, policy: { get: async () => ({ ...REG, mode: 'x' }) }, identityOnly: true })],
  ['policy source throws', () => SV().verifyLocalPass(pass(), { passSecret: SECRET, policy: { get: async () => { throw new Error('down'); } }, identityOnly: true })],
  ['pass bound to another key', () => SV().verifyLocalPass(pass({ k: 'k2' }), { passSecret: SECRET, policy: SV().localPolicy(REG), resource: OKRES })],
  ['unknown option', () => SV().verifyLocalPass(pass(), { passSecret: SECRET, identityOnly: true, polcy: {} })],
]);
H['self-verify.localPolicy'] = () => decision('self-verify.localPolicy', () => SV().localPolicy(REG).get().then(() => ({ ok: true })), [
  ...Object.entries(TIME_BAD).map(([k, t]) => [k, () => SV().localPolicy({ ...REG, ...t }).get().then(() => ({ ok: true }))]),
  ['mode typo', () => SV().localPolicy({ ...REG, mode: 'tokens' }).get().then(() => ({ ok: true }))],
  ['expires_at not a date', () => SV().localPolicy({ ...REG, expires_at: 'tomorrow' }).get().then(() => ({ ok: true }))],
]);
H['self-verify.validatePolicy'] = () => decision('self-verify.validatePolicy', () => { SV().validatePolicy(REG); return { ok: true }; }, [
  ['mode typo', () => { SV().validatePolicy({ ...REG, mode: 'x' }); return { ok: true }; }], ['seq float', () => { SV().validatePolicy({ ...REG, seq: 1.5 }); return { ok: true }; }],
  ['methods string', () => { SV().validatePolicy({ ...REG, keys: [{ ...KEY, permissions: { methods: 'GET,POST' } }] }); return { ok: true }; }],
  ['expires before issued', () => { SV().validatePolicy({ ...REG, issued_at: iso(NOW), expires_at: iso(NOW - 1) }); return { ok: true }; }],
]);
H['self-verify.verifySignIn'] = async () => {
  const { secp256k1 } = await import('@noble/curves/secp256k1.js');
  const { createHash } = await import('node:crypto');
  const priv = secp256k1.utils.randomSecretKey(); const addr = SV()._addr.p2wpkh(secp256k1.getPublicKey(priv, true));
  const sign = (message) => { const sha = (b) => createHash('sha256').update(b).digest(); const m = Buffer.from(message); const len = m.length < 253 ? Buffer.from([m.length]) : Buffer.from([253, m.length & 255, m.length >> 8]); const h = sha(sha(Buffer.concat([Buffer.from('\x18Bitcoin Signed Message:\n'), len, m]))); const s = secp256k1.sign(h, priv, { prehash: false, format: 'recovered' }); return Buffer.concat([Buffer.from([39 + s[0]]), Buffer.from(s.slice(1))]).toString('base64'); };
  const run = async (cfg = {}, opts = {}) => { const store = SV().memoryNonceStore(); const ch = await SV().createChallenge({ site: 'https://shop.example', assets: ['GOTPROOF'], store, ...(opts.ttl ? { ttlSeconds: opts.ttl } : {}) }); const r = await SV().verifySignIn({ challenge_id: ch.challenge_id, address: addr, signature: opts.badSig ? sign('other') : sign(ch.message) }, { store, holdings: SV().staticProvider({ [addr]: ['GOTPROOF'] }), passSecret: SECRET, ...cfg }, opts.now); return r; };
  await decision('self-verify.verifySignIn', () => run(), [
    ['bad signature', () => run({}, { badSig: true })], ['challenge expired', () => run({}, { now: NOW + 3600e3 })],
    ['holdings provider throws', () => run({ holdings: { name: 'x', async holdings() { throw new Error('down'); } } })],
    ['holdings provider says held: "yes"', () => run({ holdings: { name: 'x', async holdings() { return { GOTPROOF: { held: 'yes' } }; } } })],
    ...Object.entries(TIME_BAD).map(([k, t]) => [`${k} (token policy)`, () => run({ policy: SV().localPolicy({ ...TOK, ...t }) })]),
    ...Object.entries(TIME_BAD).map(([k, t]) => [`${k} (custom source)`, () => run({ policy: { get: async () => ({ ...TOK, ...t }) } })]),
    ['registered-keys policy, wallet not registered', () => run({ policy: SV().localPolicy(REG) })],
    ['passSecret too short', () => run({ passSecret: 'short' })],
  ]);
};
// bundles signed here with a throwaway BIP340 key (same construction as test/self-verify.test.mjs)
async function signer() {
  const { secp256k1, schnorr } = await import('@noble/curves/secp256k1.js'); const { createHash } = await import('node:crypto');
  const sha = (b) => createHash('sha256').update(b).digest(); const sk = secp256k1.utils.randomSecretKey(); const pk = Buffer.from(schnorr.getPublicKey(sk)).toString('hex');
  const sign = (payload) => { const bytes = Buffer.from(JSON.stringify(payload)); const tag = sha(Buffer.from('TOKENLOCK/policy/v1')); return { v: 1, typ: 'tokenlock.policy-bundle', alg: 'BIP340', kid: 'k1', payload: bytes.toString('base64url'), sig: Buffer.from(schnorr.sign(sha(Buffer.concat([tag, tag, bytes])), sk)).toString('hex') }; };
  return { pk, sign };
}
H['self-verify.verifyPolicyBundle'] = async () => {
  const { pk, sign } = await signer(); const P = { ...TOK, site_id: 's1' }; const o = { publicKeys: { k1: pk }, siteId: 's1' };
  const v = (b, x = {}) => { SV().verifyPolicyBundle(b, { ...o, ...x }); return { ok: true }; };
  await decision('self-verify.verifyPolicyBundle', () => v(sign(P)), [
    ...Object.entries(TIME_BAD).map(([k, t]) => [k, () => v(sign({ ...P, ...t }))]),
    ['other site', () => v(sign(P), { siteId: 'other' })], ['tampered payload', () => { const b = sign(P); return v({ ...b, payload: Buffer.from(JSON.stringify({ ...P, mode: 'registered_keys' })).toString('base64url') }); }],
    ['unpinned key', () => v(sign(P), { publicKeys: ['00'.repeat(32)] })], ['rollback', () => v(sign(P), { minSeq: 99 })], ['maxAge exceeded', () => v(sign({ ...P, issued_at: iso(NOW - 7200e3) }), { maxAgeSeconds: 60 })],
  ]);
};
H['self-verify.signedPolicy'] = async () => {
  const { pk, sign } = await signer(); const P = { ...TOK, site_id: 's1' };
  const get = (load) => SV().signedPolicy({ siteId: 's1', secretKey: SK, publicKeys: { k1: pk }, load }).get().then(() => ({ ok: true }));
  await decision('self-verify.signedPolicy', () => get(async () => sign(P)), [
    ...Object.entries(TIME_BAD).map(([k, t]) => [k, () => get(async () => sign({ ...P, ...t }))]),
    ['load throws', () => get(async () => { throw new Error('down'); })], ['garbage bundle', () => get(async () => ({ v: 1 }))], ['bundle for another site', () => get(async () => sign({ ...P, site_id: 'other' }))],
  ]);
};
// ---- providers: garbage / failing upstream answers never mean "held"
const PROVIDERS = {
  tokenscanProvider: (f) => SV().tokenscanProvider({ fetch: f }), proveitonchainProvider: (f) => SV().proveitonchainProvider({ fetch: f }),
  httpJsonProvider: (f) => SV().httpJsonProvider({ url: 'https://h.example/{address}/{asset}', quantity: (b) => b?.qty, fetch: f }),
};
for (const [n, mk] of Object.entries(PROVIDERS)) H['self-verify.' + n] = async () => {
  const r = { kind: 'decision (holdings)', mutations: 0, denied: 0, findings: [] };
  const answers = { 'HTTP 500': () => new Response('x', { status: 500 }), 'non-JSON 200': () => new Response('<html>', { status: 200 }), 'JSON null': () => new Response('null', { status: 200 }), 'JSON array': () => new Response('[1]', { status: 200 }), 'held as string': () => new Response(JSON.stringify({ held: 'true', qty: 'many', data: [{ asset: 'GOTPROOF', quantity: 'NaN' }], result: { owner: [] } }), { status: 200 }), 'network error': () => { throw new Error('down'); } };
  for (const [label, ans] of Object.entries(answers)) {
    r.mutations++;
    const o = await outcome(() => mk(async () => ans()).holdings(A, ['GOTPROOF']));
    if (!o.e && o.v?.GOTPROOF?.held === true) { r.findings.push(`${label}: held true`); findings.push(`self-verify.${n}: ${label}: held true`); } else r.denied++;
  }
  report['self-verify.' + n] = r;
};
H['self-verify.firstAvailable+requireAgreement'] = async () => {
  const yes = SV().staticProvider({ [A]: ['GOTPROOF'] }), no = SV().staticProvider({}), down = { name: 'down', async holdings() { throw new Error('down'); } };
  const r1 = await outcome(() => SV().requireAgreement([yes, no]).holdings(A, ['GOTPROOF']));
  const r2 = await outcome(() => SV().requireAgreement([yes, down]).holdings(A, ['GOTPROOF']));
  const r3 = await outcome(() => SV().firstAvailable([down, down]).holdings(A, ['GOTPROOF']));
  report['self-verify.firstAvailable+requireAgreement'] = { kind: 'decision (holdings)', results: [r1, r2, r3].map((o) => o.e || JSON.stringify(o.v)) };
  for (const [l, o] of [['requireAgreement yes/no', r1], ['requireAgreement yes/down', r2], ['firstAvailable all down', r3]]) if (!o.e && o.v?.GOTPROOF?.held === true) findings.push(`self-verify: ${l}: held true`);
};
// ---- hosted-client SDK (index / next / express): malformed requests must be refused before any network call
for (const m of ['index', 'next', 'express']) {
  H[`${m}.verifyPass`] = async () => { const calls = []; await decision(`${m}.verifyPass`, () => MOD[m].verifyPass(PASS, { secretKey: SK, fetch: permissiveFetch(calls), cache: false, ...OKRES }), resMutations((v) => MOD[m].verifyPass(PASS, withOpts(v, { secretKey: SK, fetch: permissiveFetch(calls), cache: false })), OPTS_CONTAINER_SKIP).concat([['no resource (identity not explicit)', () => MOD[m].verifyPass(PASS, { secretKey: SK, fetch: permissiveFetch(calls), cache: false })]])); };
  H[`${m}.getPass`] = async () => { const calls = []; await decision(`${m}.getPass`, () => MOD[m].getPass(req(), { secretKey: SK, fetch: permissiveFetch(calls), cache: false, ...OKRES }), resMutations((v) => MOD[m].getPass(req(), withOpts(v, { secretKey: SK, fetch: permissiveFetch(calls), cache: false })), OPTS_CONTAINER_SKIP).concat([['no resource (identity not explicit)', () => MOD[m].getPass(req(), { secretKey: SK, fetch: permissiveFetch(calls), cache: false })]])); };
  H[`${m}.authorize`] = async () => { const calls = []; await decision(`${m}.authorize`, () => MOD[m].authorize(req(), OKRES, { secretKey: SK, fetch: permissiveFetch(calls) }), resMutations((v) => MOD[m].authorize(req(), v, { secretKey: SK, fetch: permissiveFetch(calls) })).concat([['identityOnly (authorize needs an action)', () => MOD[m].authorize(req(), { identityOnly: true }, { secretKey: SK, fetch: permissiveFetch(calls) })]])); };
  H[`${m}.TokenlockClient`] = async () => { const calls = []; const c = new MOD[m].TokenlockClient({ secretKey: SK, fetch: permissiveFetch(calls), cache: false }); await decision(`${m}.TokenlockClient#verifyPass`, () => c.verifyPass(PASS, OKRES), resMutations((v) => c.verifyPass(PASS, v))); };
}
// middleware: malformed config refused; request paths fuzzed through the real middleware with a permissive API
const mwConfigBad = { 'protect without /': { protect: ['members/*'] }, 'protect empty': { protect: [] }, 'tokenOnly string': { tokenOnly: 'false' }, 'typo option': { tokenonly: true }, failOpen: { failOpen: false }, checkResource: { checkResource: true }, 'strict false': { strict: false }, 'bad environment': { environment: 'prod uction' }, 'bad secret': { secretKey: 'nope' }, 'no signInPage': { signInPage: '' } };
for (const m of ['express', 'next']) H[`${m}.tokenlock`] = async () => {
  const base = { protect: ['/members/:path*'], signInPage: '/signin', secretKey: SK };
  const r = { kind: 'decision (middleware)', mutations: 0, denied: 0, findings: [] };
  for (const [label, o] of Object.entries(mwConfigBad)) { r.mutations++; try { MOD[m].tokenlock({ ...base, ...o }); r.findings.push(`config ${label}: accepted`); findings.push(`${m}.tokenlock: config ${label}: accepted`); } catch (e) { if (e.code === 'bad_config') r.denied++; else { r.findings.push(`config ${label}: threw ${e.code || e.message}`); } } }
  report[`${m}.tokenlock`] = r;
};
H['express.tokenlock(paths)'] = async () => {
  const calls = []; const mw = MOD.express.tokenlock({ protect: ['/members/:path*'], signInPage: '/signin', secretKey: SK, fetch: permissiveFetch(calls), cache: false });
  const run = (url, cookie) => new Promise((done) => { const res = { statusCode: 200, headers: {}, setHeader(k, v) { this.headers[k] = v; }, getHeader(k) { return this.headers[k]; }, end() { done({ status: this.statusCode, next: false }); } }; mw({ method: 'GET', url, originalUrl: url, headers: { host: 'x', cookie: cookie ? 'tokenlock_pass=' + cookie : '', accept: 'application/json' } }, res, () => done({ status: 200, next: true })); });
  const r = { kind: 'decision (middleware paths)', mutations: 0, denied: 0, findings: [] };
  for (const p of ['/MEMBERS/x', '//members/x', '/%6dembers/x', '/members%2fx', '/members/../members/x', '/members/%2e%2e/x', '/members;x', '/members\\x', '/members/%252e']) {
    r.mutations++; const o = await run(p, null); if (o.next) { r.findings.push(`no pass ${p}: served`); findings.push(`express.tokenlock: no pass ${p}: served`); } else r.denied++;
  }
  report['express.tokenlock(paths)'] = r;
};
// ---- Cloudflare worker
const CFENV = { TOKENLOCK_SECRET_KEY: SK, TOKENLOCK_SITE_KEY: 'pk_x' };
H['cf.verify'] = async () => { const calls = []; const f0 = globalThis.fetch; globalThis.fetch = permissiveFetch(calls); try { await decision('cf.verify', () => MOD.cf.verify(PASS, CFENV, OKRES).then((x) => ({ ok: x.ok })), resMutations((v) => MOD.cf.verify(PASS, CFENV, v).then((x) => ({ ok: x.ok })))); } finally { globalThis.fetch = f0; } };
H['cf.strictCheck'] = async () => {
  const ans = (res) => ({ valid: true, allowed: true, address: A, site_id: 's1', expires_at: iso(NOW + 3600e3), access: { mode: 'registered_keys', allowed: true, reason: 'ok' }, resource: res });
  await decision('cf.strictCheck', () => MOD.cf.strictCheck(ans({ path: '/members/x', method: 'GET', environment: null }), OKRES), [
    ...resMutations((v) => MOD.cf.strictCheck(ans({ path: null, method: null, environment: null }), v === null || v === undefined ? { pth: 1 } : v)),
    ['answer expired', () => MOD.cf.strictCheck({ ...ans({ path: '/members/x', method: 'GET', environment: null }), expires_at: iso(NOW - 1000) }, OKRES)],
    ['answer for another resource', () => MOD.cf.strictCheck(ans({ path: '/admin', method: 'GET', environment: null }), OKRES)],
    ['answer without access block (token-only)', () => MOD.cf.strictCheck({ valid: true, allowed: true, address: A, site_id: 's1', expires_at: iso(NOW + 3600e3), resource: { path: '/members/x', method: 'GET', environment: null } }, OKRES)],
  ]);
};
H['cf.configProblem'] = async () => {
  const r = { kind: 'guard', mutations: 0, denied: 0, findings: [] };
  for (const [label, env] of Object.entries({ 'no secret': {}, 'secret not sk_': { TOKENLOCK_SECRET_KEY: 'x' }, 'FAIL_OPEN set': { ...CFENV, TOKENLOCK_FAIL_OPEN: '0' }, 'PROTECT glob': { ...CFENV, TOKENLOCK_PROTECT: '/members/*' }, 'PROTECT relative': { ...CFENV, TOKENLOCK_PROTECT: 'members' }, 'TOKEN_ONLY yes': { ...CFENV, TOKENLOCK_TOKEN_ONLY: 'yes' }, 'timeout 0': { ...CFENV, TOKENLOCK_TIMEOUT_MS: '0' }, 'API ftp': { ...CFENV, TOKENLOCK_API: 'ftp://x' }, 'environment space': { ...CFENV, TOKENLOCK_ENVIRONMENT: 'a b' } })) {
    r.mutations++; if (MOD.cf.configProblem(env) === null) { r.findings.push(label + ': accepted'); findings.push('cf.configProblem: ' + label + ': accepted'); } else r.denied++;
  }
  report['cf.configProblem'] = r;
};
H['cf.default'] = async () => {
  const calls = []; const f0 = globalThis.fetch; let origin = 0;
  let fwd = '';
  globalThis.fetch = async (input, init) => { if (input instanceof Request) { fwd = new URL(input.url).pathname; origin = MOD.cf.canonicalPath(fwd) === null || /^\/members(\/|$)/i.test(MOD.cf.canonicalPath(fwd)) ? 1 : 0; return new Response('ORIGIN CONTENT'); } return permissiveFetch(calls)(input, init); };
  const r = { kind: 'decision (worker paths)', mutations: 0, denied: 0, findings: [] };
  try {
    for (const p of ['/members/x', '/MEMBERS/x', '//members/x', '/%6dembers/x', '/members%2fx', '/members/../members/x', '/members/%2e%2e/x', '/members/%252e']) {
      r.mutations++; origin = 0;
      const res = await MOD.cf.default.fetch(new Request('https://w.example' + p, { headers: { accept: 'application/json' } }), CFENV);
      if (origin) { r.findings.push(`no pass ${p}: served ${fwd}`); findings.push(`cf.default: no pass ${p}: forwarded protected ${fwd} (${res.status})`); } else r.denied++;
    }
  } finally { globalThis.fetch = f0; }
  report['cf.default'] = r;
};
// ---------------------------------------------------------------- guards (oracle-checked)
const GUARDS = {
  'index.validateResource': () => Object.entries(MAL).map(([k, v]) => [k, () => { const x = MOD.index.validateResource(v); return x === null ? { allowed: true, identity: true } : { allowed: true }; }]),
  'index.authorizeResource': () => Object.entries(MAL).map(([k, v]) => [k, () => { const x = MOD.index.authorizeResource(v); return x === 'bad_path' ? { allowed: false } : { allowed: true }; }]),
  'index.splitAuthOptions': () => [['unknown key', () => (MOD.index.splitAuthOptions({ pth: '/x' }, 't'), { allowed: true })], ['array', () => (MOD.index.splitAuthOptions([], 't'), { allowed: true })]],
  'index.canonicalPath': () => ['/a/../b', '/%2e%2e', '/a%2fb', '/a\\b', '/a;b', '/%252e', 'rel', '', '/\u0000', '/%zz'].map((p) => [p, () => ({ allowed: MOD.index.canonicalPath(p) !== null })]),
  'index.resourcePath': () => ['/a/../b', '/%2e%2e', 'rel', ''].map((p) => [p, () => ({ allowed: MOD.index.resourcePath(p) !== null })]),
  'self-verify.normalizePath': () => ['/a/../b', '/%2e%2e', 'rel', '', '/%252e'].map((p) => [p, () => ({ allowed: SV().normalizePath(p) !== null })]),
  'cf.canonicalPath': () => ['/a/../b', '/%2e%2e', '/a%2fb', '/a\\b', '/%252e', 'rel', ''].map((p) => [p, () => ({ allowed: MOD.cf.canonicalPath(p) !== null })]),
  'index.checkClientOptions': () => Object.entries({ failOpen: { failOpen: false }, 'strict false': { strict: false }, 'cache string': { cache: 'no' }, 'timeout 0': { timeoutMs: 0 }, 'apiBase ftp': { apiBase: 'ftp://x' }, 'secret bad': { secretKey: 'x' } }).map(([k, o]) => [k, () => (MOD.index.checkClientOptions(o, 't'), { allowed: true })]),
  'index.checkAdapterOptions': () => [['failOpen', () => (MOD.index.checkAdapterOptions({ failOpen: true }, 't'), { allowed: true })]],
  'index.safeNext': () => ['//evil.com', '/\\evil.com', 'javascript:alert(1)', 'https://evil.com', '/%2f%2fevil.com', '/\t/evil.com', '/%5cevil.com'].map((p) => [p, () => ({ allowed: MOD.index.safeNext(p, '/') !== '/' })]),
  'cf.safeNext': () => ['//evil.com', '/\\evil.com', 'javascript:alert(1)', '/%2f%2fevil.com'].map((p) => [p, () => ({ allowed: MOD.cf.safeNext(p) !== '/' })]),
  'index.createMatcher': () => ['/MEMBERS', '//members', '/%6dembers', '/members/../x', '/members%2f..'].map((p) => [p, () => ({ allowed: !MOD.index.createMatcher(['/members/:path*'])(p) })]),
  'self-verify.routeMatches': () => [['/membersX vs /members/*', () => ({ allowed: SV().routeMatches('/members/*', '/membersx') })], ['/admin vs /members', () => ({ allowed: SV().routeMatches('/members', '/admin') })]],
  'self-verify.verifyMessageSignature': () => [['empty signature', () => ({ allowed: SV().verifyMessageSignature(A, 'm', '') })], ['garbage', () => ({ allowed: SV().verifyMessageSignature(A, 'm', 'AAAA') })], ['non-string', () => ({ allowed: SV().verifyMessageSignature(A, 'm', {}) })]],
  'self-verify.decodeAddress': () => [['garbage', () => ({ allowed: !!SV().decodeAddress('bc1qnotanaddress') })], ['object', () => ({ allowed: !!SV().decodeAddress({}) })]],
  'self-verify.normalizeAsset': () => [['lowercase junk', () => (SV().normalizeAsset('a b'), { allowed: true })], ['empty', () => (SV().normalizeAsset(''), { allowed: true })]],
  'self-verify.issuePass': () => [['short secret', () => (SV().issuePass({ sub: A, h: [], k: null, n: 'n', s: 's', i: 0, e: 1 }, 'short'), { allowed: true })], ['empty secret', () => (SV().issuePass({ sub: A, h: [], k: null, n: 'n', s: 's', i: 0, e: 1 }, ''), { allowed: true })]],
  'index.isUnavailable': () => [['no_secret_key', () => ({ allowed: MOD.index.isUnavailable(new MOD.index.TokenlockError('x', 0, 'no_secret_key')) })], ['plain Error', () => ({ allowed: MOD.index.isUnavailable(new Error('x')) })]],
  'index.denialStatus': () => [['undefined → 401', () => ({ allowed: MOD.index.denialStatus(undefined) !== 401 })]],
};
async function guard(name, cases) {
  const r = { kind: 'guard', mutations: 0, denied: 0, findings: [] };
  for (const [label, fn] of cases) { r.mutations++; const o = await outcome(fn); if (!o.e && allowShaped(o.v)) { r.findings.push(`${label}: accepted`); findings.push(`${name}: ${label}: accepted ${JSON.stringify(o.v)}`); } else r.denied++; }
  report[name] = r;
}
// 0.6.10: tokenRecheck is a decision (the Token only pass check). Baseline: a fresh pass for the site's Token,
// re-check off; every mutation must refuse. No network: recheckHoldingsSeconds 0 and a fetch that always says "held".
H['self-verify.tokenRecheck'] = () => {
  const SITE = 'https://shop.example';
  const held = async () => new Response(JSON.stringify({ result: [{ asset: 'GOTPROOF', quantity_normalized: '1' }], result_count: 1 }), { status: 200 });
  const cfg = (o = {}) => ({ passSecret: SECRET, site: SITE, assets: ['GOTPROOF'], recheckHoldingsSeconds: 0, now: NOW + 1000,
    tokenCheck: { servers: [{ type: 'counterparty-v2', url: 'https://node.example', name: 'n' }], cacheSeconds: 0, fetch: held }, ...o });
  // 0.6.12 retarget: Token only passes carry the fingerprint of the site's Token list. Was: no f.
  const p = (o = {}) => pass({ i: NOW, e: NOW + 900e3, f: SV().passFingerprint(null, { mode: 'token', tokens: ['GOTPROOF'] }), ...o });
  return decision('self-verify.tokenRecheck', () => SV().tokenRecheck(p(), cfg()), [
    ['pass for no Token (h: [])', () => SV().tokenRecheck(p({ h: [] }), cfg())],
    ['pass for another Token', () => SV().tokenRecheck(p({ h: ['OTHER'] }), cfg())],
    ['pass lives over 24 h', () => SV().tokenRecheck(p({ e: NOW + 90000e3 }), cfg())],
    ['pass for another site', () => SV().tokenRecheck(p({ s: 'https://evil.example' }), cfg())],
    ['pass signed with another secret', () => SV().tokenRecheck(SV().issuePass({ sub: A, h: ['GOTPROOF'], k: null, n: 'n', s: SITE, i: NOW, e: NOW + 900e3 }, 'o'.repeat(40)), cfg())],
    ['pass expired', () => SV().tokenRecheck(p({ e: NOW + 500 }), cfg())],
    ['revokedBefore after issue', () => SV().tokenRecheck(p(), cfg({ revokedBefore: NOW + 1 }))],
    ['re-check: no longer held', () => SV().tokenRecheck(p(), cfg({ recheckHoldingsSeconds: 60, now: NOW + 61e3, tokenCheck: { servers: [{ type: 'counterparty-v2', url: 'https://node.example', name: 'n' }], cacheSeconds: 0, fetch: async () => new Response(JSON.stringify({ result: [], result_count: 0 }), { status: 200 }) } }))],
    ['re-check: servers down', () => SV().tokenRecheck(p(), cfg({ recheckHoldingsSeconds: 60, now: NOW + 61e3, tokenCheck: { servers: [{ type: 'counterparty-v2', url: 'https://node.example', name: 'n' }], cacheSeconds: 0, fetch: async () => { throw new TypeError('down'); } } }))],
  ]);
};
// ---- 0.6.10: Token checks on your own server (token-check.ts) and the Token sign-in helper (token-signin.ts).
// Balance servers are fakes. PERMISSIVE answers "held, 1000" for whatever address and Token it is asked about, so a
// request that is sent instead of refused shows up as an allow. Each BAD_BAL fake answers one wrong way (not held,
// down, garbage, ...), and every one of them must make the check refuse. No network.
// checkBalances / tokenCheckProvider answer for the address they are given (URL-encoded, never checked there): the
// address is decided by the signature check before any balance read, so address mutations are in the tokenSelfVerify
// harness (bad_address, wrong network, another wallet).
const TC_TOKEN = 'GOTPROOF', TC_SITE = 'https://shop.example', TC_NODE = 'https://node.example', TC_NODE2 = 'https://node2.example';
const sha = (b) => createHash('sha256').update(b).digest();
function signLegacy(priv, message) {
  const m = Buffer.from(message, 'utf8');
  const len = m.length < 253 ? Buffer.from([m.length]) : Buffer.from([253, m.length & 255, m.length >> 8]);
  const h = sha(sha(Buffer.concat([Buffer.from('\x18Bitcoin Signed Message:\n'), len, m])));
  const s = secp256k1.sign(h, priv, { prehash: false, format: 'recovered' });
  return Buffer.concat([Buffer.from([39 + s[0]]), Buffer.from(s.slice(1))]).toString('base64');
}
const tcWallet = (hrp = 'bc') => { const priv = secp256k1.utils.randomSecretKey(); return { priv, address: SV()._addr.p2wpkh(secp256k1.getPublicKey(priv, true), hrp) }; };
const jsonRes = (body, status = 200, headers = {}) => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status, headers });
const askedFor = (url) => (new URL(url).searchParams.get('assets') || '').split(',').filter(Boolean);
const holdingsOf = (url, fn) => ({ holdings: Object.fromEntries(askedFor(url).map((a) => [a, fn(a)])) });
const HELD = () => ({ held: true, how: 'balance', quantity: '1000' });
// tokenlock-type servers name the asked Tokens in the URL; counterparty-v2 servers list every balance of the address
const PERMISSIVE_BAL = async (url) => (url.includes('/v2/addresses/') ? jsonRes({ result: [{ asset: TC_TOKEN, quantity_normalized: '1000' }], result_count: 1 }) : jsonRes(holdingsOf(url, HELD)));
const withStatus = (status, headers = {}) => async (url) => jsonRes(holdingsOf(url, HELD), status, headers);
const BAD_BAL = {
  'not held': async (url) => jsonRes(holdingsOf(url, () => ({ held: false }))),
  'held but quantity 0': async (url) => jsonRes(holdingsOf(url, () => ({ held: true, quantity: '0' }))),
  'only another Token held': async () => jsonRes({ holdings: { OTHERTOKEN: HELD() } }),
  'servers down': async () => { throw new TypeError('fetch failed'); },
  'no answer before the timeout': (url, init) => new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(new Error('aborted')))),
  'status 500 with a "held" body': withStatus(500),
  'status 404 with a "held" body': withStatus(404),
  'redirect with a "held" body': withStatus(302, { location: 'https://evil.example/' }),
  'not JSON': async () => jsonRes('held: yes'),
  'empty body': async () => jsonRes(''),
  'JSON null': async () => jsonRes('null'),
  'JSON array': async (url) => jsonRes([holdingsOf(url, HELD)]),
  'no holdings field': async () => jsonRes({ valid: true, allowed: true, held: true }),
  'holdings is a list': async () => jsonRes({ holdings: [HELD()] }),
  'held is the string "true"': async (url) => jsonRes(holdingsOf(url, () => ({ held: 'true', quantity: '1000' }))),
  'entry is a string': async (url) => jsonRes(holdingsOf(url, () => 'held')),
  'answer over 1 MiB': async (url) => jsonRes({ ...holdingsOf(url, HELD), pad: 'x'.repeat(1100000) }),
};
const TL_SRV = (o = {}) => ({ type: 'tokenlock', url: TC_NODE, name: 'n', ...o });
const V2_SRV = (o = {}) => ({ type: 'counterparty-v2', url: TC_NODE, name: 'n', ...o });
const tcOpts = (fetch, o = {}) => ({ servers: [TL_SRV()], cacheSeconds: 0, timeoutMs: 500, fetch, ...o });
const heldFor = (h, asset = TC_TOKEN) => ({ allowed: !!h && !!h[asset] && h[asset].held === true });
const bal = async (fetch, o = {}, address = A, assets = [TC_TOKEN]) => heldFor((await SV().checkBalances(SV().tokenCheckSettings(tcOpts(fetch, o)), address, assets)).holdings, assets[0]);
const byHost = (first, second) => (url, init) => (url.startsWith(TC_NODE2) ? second(url, init) : first(url, init));
const TWO = { servers: [TL_SRV({ name: 'a' }), TL_SRV({ url: TC_NODE2, name: 'b' })], strategy: 'agree', agree: 2 };
const v2Body = (b) => async () => jsonRes(b);
const v2Row = (o = {}) => ({ asset: TC_TOKEN, quantity_normalized: '1000', ...o });
const fixedCache = (v) => ({ get: () => v, set: () => {} });
const heldEntry = (until) => JSON.stringify({ until, holdings: { [TC_TOKEN]: { held: true, how: 'balance', quantity: '1000' } }, servers: ['node.example'] });

H['self-verify.checkBalances'] = () => decision('self-verify.checkBalances', async () => {
  const a = await bal(PERMISSIVE_BAL), b = await bal(PERMISSIVE_BAL, { servers: [V2_SRV()] }), c = await bal(PERMISSIVE_BAL, TWO);
  return { allowed: a.allowed && b.allowed && c.allowed };
}, [
  ...Object.entries(BAD_BAL).map(([k, f]) => [`server: ${k}`, () => bal(f)]),
  ['min above the balance', () => bal(PERMISSIVE_BAL, { min: '1001' })],
  ['min for this Token above the balance', () => bal(PERMISSIVE_BAL, { min: { [TC_TOKEN]: '1000.00000001' } })],
  ['held without a readable quantity, min 2', () => bal(async (url) => jsonRes(holdingsOf(url, () => ({ held: true, quantity: 'lots' }))), { min: '2' })],
  ['agree: second server says not held', () => bal(byHost(PERMISSIVE_BAL, BAD_BAL['not held']), TWO)],
  ['agree: second server down', () => bal(byHost(PERMISSIVE_BAL, BAD_BAL['servers down']), TWO)],
  ['agree: second server answers garbage', () => bal(byHost(PERMISSIVE_BAL, BAD_BAL['not JSON']), TWO)],
  ['auth env not set (never an unauthenticated retry)', () => bal(PERMISSIVE_BAL, { servers: [TL_SRV({ auth: { header: 'x-node-key', env: 'TL_FUZZ_UNSET_ENV' } })], env: {} })],
  ['v2: row for another Token', () => bal(v2Body({ result: [v2Row({ asset: 'OTHERTOKEN' })] }), { servers: [V2_SRV()] })],
  ['v2: unreadable quantity', () => bal(v2Body({ result: [v2Row({ quantity_normalized: 'abc' })] }), { servers: [V2_SRV()] })],
  ['v2: raw quantity without divisible', () => bal(v2Body({ result: [{ asset: TC_TOKEN, quantity: '1000' }] }), { servers: [V2_SRV()] })],
  ['v2: unconfirmed row only', () => bal(v2Body({ result: [v2Row({ confirmed: false })] }), { servers: [V2_SRV()] })],
  ['v2: error field', () => bal(v2Body({ error: 'x', result: [v2Row()] }), { servers: [V2_SRV()] })],
  ['v2: result is not a list', () => bal(v2Body({ result: v2Row() }), { servers: [V2_SRV()] })],
  ['v2: row without an asset name', () => bal(v2Body({ result: [{ quantity_normalized: '1000' }] }), { servers: [V2_SRV()] })],
  ['v2: the same cursor twice', () => bal(v2Body({ result: [v2Row()], next_cursor: 'c1' }), { servers: [V2_SRV()] })],
  ['v2: more than 10 pages', () => { let i = 0; return bal(async () => jsonRes({ result: [v2Row()], next_cursor: 'c' + i++ }), { servers: [V2_SRV()] }); }],
  ['v2: next_offset going back', () => bal(v2Body({ result: [v2Row()], next_offset: 0 }), { servers: [V2_SRV()] })],
  ['cache: expired "held" entry, server says not held', () => bal(BAD_BAL['not held'], { cacheSeconds: 60, cache: fixedCache(heldEntry(Date.now() - 1)) })],
  ['cache: "held" entry with until as a string', () => bal(BAD_BAL['not held'], { cacheSeconds: 60, cache: fixedCache(heldEntry(String(Date.now() + 60e3))) })],
  ['cache: unreadable entry', () => bal(BAD_BAL['not held'], { cacheSeconds: 60, cache: fixedCache('{"until":') })],
  ['cache: get throws', () => bal(BAD_BAL['not held'], { cacheSeconds: 60, cache: { get() { throw new Error('down'); }, set() {} } })],
]);

const prov = async (o, onCheck) => heldFor(await SV().tokenCheckProvider(o, onCheck).holdings(A, [TC_TOKEN]));
H['self-verify.tokenCheckProvider'] = () => decision('self-verify.tokenCheckProvider', async () => {
  const a = await prov(tcOpts(PERMISSIVE_BAL)), b = await prov(SV().tokenCheckSettings(tcOpts(PERMISSIVE_BAL)), () => { throw new Error('hook'); });
  return { allowed: a.allowed && b.allowed };
}, [
  ...Object.entries(BAD_BAL).map(([k, f]) => [`server: ${k}`, () => prov(tcOpts(f))]),
  ['settings object: not held', () => prov(SV().tokenCheckSettings(tcOpts(BAD_BAL['not held'])))],
  ['onCheck throws: not held', () => prov(tcOpts(BAD_BAL['not held']), () => { throw new Error('hook'); })],
  ['onCheck throws: servers down', () => prov(tcOpts(BAD_BAL['servers down']), () => { throw new Error('hook'); })],
  ['agree: servers disagree', () => prov(tcOpts(byHost(PERMISSIVE_BAL, BAD_BAL['not held']), TWO))],
  ['min above the balance', () => prov(tcOpts(PERMISSIVE_BAL, { min: '1001' }))],
]);

// tokenCheckCodes renames refusal codes; it must never turn a refusal into an allow.
const signInResult = (o = {}) => ({ valid: true, code: 'ok', reason: 'Allowed.', address: A, assets_held: [TC_TOKEN], pass: 'tl3.x.y', expires_at: iso(NOW + 3600e3), correlation_id: 'c', ...o });
const REFUSAL_CODES = ['not_registered', 'not_holder', 'lookup_failed', 'lookup_disagreement', 'bad_signature', 'challenge_expired', 'unknown_challenge', 'bad_network', 'policy_required', 'unavailable', '', 'ok'];
H['self-verify.tokenCheckCodes'] = () => decision('self-verify.tokenCheckCodes', () => SV().tokenCheckCodes(signInResult(), [TC_TOKEN]), [
  ...REFUSAL_CODES.flatMap((code) => [[TC_TOKEN], []].map((assets) => [`valid false, code '${code}', assets [${assets}]`, () => SV().tokenCheckCodes(signInResult({ valid: false, code }), assets)])),
  ['valid missing', () => SV().tokenCheckCodes(signInResult({ valid: undefined, code: 'not_holder' }), [TC_TOKEN])],
  ['valid 0', () => SV().tokenCheckCodes(signInResult({ valid: 0, code: 'lookup_failed' }), [TC_TOKEN])],
  ['null result', () => SV().tokenCheckCodes(null, [TC_TOKEN])],
]);

// tokenSelfVerify: challenge → wallet signs → verify (→ checkPass). The baseline signs in through every wrapper the
// mutations use (store edit, re-check), so a mutation that refuses does so for its own reason.
H['self-verify.tokenSelfVerify'] = async () => {
  const W = tcWallet(), X = tcWallet(), T = tcWallet('tb');
  const editStore = (edit) => { const s = SV().memoryNonceStore(); return { ...s, take: async (id) => { const r = await s.take(id); return r && edit(r); } }; };
  const tl = (o = {}) => SV().tokenSelfVerify({ site: TC_SITE, store: editStore((r) => r), passSecret: SECRET, assets: [TC_TOKEN], tokenCheck: tcOpts(PERMISSIVE_BAL), recheckHoldingsSeconds: 0, ...o });
  const signIn = async (v, { w = W, signer = w.priv, address = w.address, msg = (m) => m, sig, id = (c) => c.challenge_id } = {}) => {
    const c = await v.challenge(); if (!c.ok) return c;
    return v.verify({ challenge_id: id(c), address, signature: sig ?? signLegacy(signer, msg(c.message)) });
  };
  const HARNESS = (why) => ({ ok: true, harness: why }); // a mutation that could not reach its check is reported, never counted as a refusal
  const flip = () => { let m = null; const f = (url, init) => (m ? BAD_BAL[m](url, init) : PERMISSIVE_BAL(url, init)); f.set = (k) => { m = k; }; return f; };
  const afterSignIn = async (o, then) => { const v = tl(o); const r = await signIn(v); return r.ok ? then(v, r) : HARNESS('sign-in did not pass: ' + r.code); };
  const recheck = (k) => { const f = flip(); return afterSignIn({ tokenCheck: tcOpts(f), recheckHoldingsSeconds: 60 }, (v, r) => { f.set(k); return v.checkPass(r.pass, Date.now() + 61e3); }); };
  const foreign = (o = {}, secret = SECRET) => SV().issuePass({ sub: W.address, h: [TC_TOKEN], k: 'token', n: 'n'.repeat(32), s: TC_SITE, i: Date.now() - 1000, e: Date.now() + 600e3, ...o }, secret);
  const AW = (keys) => SV().localPolicy({ v: 1, mode: 'registered_keys', assets: [TC_TOKEN], keys: keys.map((w, i) => ({ id: 'key_' + i, address: w.address, status: 'active', owner_type: 'human', org_id: null, assets: [], permissions: { routes: ['*'], methods: ['*'], environments: ['*'] }, expires_at: null, pass_ttl_s: null })) });
  return decision('self-verify.tokenSelfVerify', async () => {
    // Token only: sign in, then checkPass with a re-check after 61 s (held); Approved Wallets + TOKEN: a listed holder
    const a = await afterSignIn({ recheckHoldingsSeconds: 60 }, (v, r) => v.checkPass(r.pass, Date.now() + 61e3));
    const b = await signIn(tl({ mode: 'wallets_token', policy: AW([W]) }));
    return { ok: a.ok === true && !a.harness && b.ok === true };
  }, [
    ...Object.entries(BAD_BAL).map(([k, f]) => [`balance server: ${k}`, () => signIn(tl({ tokenCheck: tcOpts(f) }))]),
    ['balance server: min above the balance', () => signIn(tl({ tokenCheck: tcOpts(PERMISSIVE_BAL, { min: '1001' }) }))],
    ['balance servers disagree (agree 2)', () => signIn(tl({ tokenCheck: tcOpts(byHost(PERMISSIVE_BAL, BAD_BAL['not held']), TWO) }))],
    ['signed by another wallet', () => signIn(tl(), { signer: X.priv })],
    ['claims another wallet', () => signIn(tl(), { address: X.address })],
    ['signature over another message', () => signIn(tl(), { msg: (m) => m + '\n' })],
    ['empty signature', () => signIn(tl(), { sig: '' })],
    ['garbage signature', () => signIn(tl(), { sig: 'AAAA' })],
    ['malformed address', () => signIn(tl(), { address: 'bc1qnotanaddress' })],
    ['empty address', () => signIn(tl(), { address: '' })],
    ['testnet address on a mainnet site', () => signIn(tl(), { w: T })],
    ['mainnet address on a testnet site', () => signIn(tl({ network: 'testnet' }))],
    ['unknown challenge id', () => signIn(tl(), { id: (c) => c.challenge_id.replace(/.$/, (ch) => (ch === 'a' ? 'b' : 'a')) })],
    ['challenge used twice', async () => {
      const v = tl(); const c = await v.challenge();
      const input = { challenge_id: c.challenge_id, address: W.address, signature: signLegacy(W.priv, c.message) };
      const first = await v.verify(input); return first.ok ? v.verify(input) : HARNESS('first sign-in did not pass');
    }],
    ['challenge expired', () => signIn(tl({ store: editStore((r) => ({ ...r, issued_at: iso(Date.now() - 600e3), expires_at: iso(Date.now() - 1000) })) }))],
    ['challenge record for another site', () => signIn(tl({ store: editStore((r) => ({ ...r, site: 'https://evil.example' })) }))],
    ['challenge record for another Token', () => signIn(tl({ store: editStore((r) => ({ ...r, assets: ['OTHERTOKEN'] })) }))],
    ['no Token named for the site', () => signIn(tl({ assets: [] }))],
    ['Approved Wallets + TOKEN: wallet not listed', () => signIn(tl({ mode: 'wallets_token', policy: AW([X]) }))],
    ['Approved Wallets + TOKEN: listed, not held', () => signIn(tl({ mode: 'wallets_token', policy: AW([W]), tokenCheck: tcOpts(BAD_BAL['not held']) }))],
    ['onSignin throws: not held', () => signIn(tl({ tokenCheck: tcOpts(BAD_BAL['not held']), onSignin: () => { throw new Error('sink down'); } }))],
    ['onSignin never settles: servers down', () => signIn(tl({ tokenCheck: tcOpts(BAD_BAL['servers down']), onSignin: () => new Promise(() => {}), hookTimeoutMs: 50 }))],
    ['checkPass: pass signed with another secret', () => tl().checkPass(foreign({}, 'o'.repeat(40)))],
    ['checkPass: pass for another site', () => tl().checkPass(foreign({ s: 'https://evil.example' }))],
    ['checkPass: pass for another Token', () => tl().checkPass(foreign({ h: ['OTHERTOKEN'] }))],
    ['checkPass: pass for no Token', () => tl().checkPass(foreign({ h: [] }))],
    ['checkPass: pass expired', () => tl().checkPass(foreign({ i: Date.now() - 7200e3, e: Date.now() - 1000 }))],
    ['checkPass: pass lives over 24 h', () => tl().checkPass(foreign({ e: Date.now() + 90000e3 }))],
    ['checkPass: tampered pass', () => afterSignIn({}, (v, r) => { const i = r.pass.length - 20; return v.checkPass(r.pass.slice(0, i) + (r.pass[i] === 'A' ? 'B' : 'A') + r.pass.slice(i + 1)); })],
    ['checkPass: revokedBefore after issue', () => afterSignIn({ revokedBefore: Date.now() + 60e3 }, (v, r) => v.checkPass(r.pass))],
    ['checkPass: re-check, no longer held', () => recheck('not held')],
    ['checkPass: re-check, servers down', () => recheck('servers down')],
    ['checkPass: re-check, garbage answer', () => recheck('not JSON')],
  ]);
};

Object.assign(GUARDS, {
  'self-verify.toUnits': () => ['-1', '1.000000001', '1e3', '1 2', '0x10', '', ' ', '.5', '5.', '+1', 'NaN', 'Infinity', '1,5', '1'.repeat(31), -1, -0.00000001, NaN, Infinity, 1e21, null, undefined, [], {}, ['1'], 1n, true]
    .map((v) => [`${typeof v} ${String(v).slice(0, 20)}`, () => ({ allowed: SV().toUnits(v) !== null })]),
  'self-verify.rowUnits': () => [
    { quantity_normalized: '-1' }, { quantity_normalized: '1e5' }, { quantity_normalized: '1.000000001' }, { quantity_normalized: 'abc' }, { quantity: '100' },
    { quantity: -5, divisible: true }, { quantity: 1.5, divisible: true }, { quantity: 2 ** 53, divisible: true }, { quantity: '1 0', divisible: true },
    { quantity: '0x10', divisible: true }, { quantity: '100', divisible: 'yes' }, { quantity: 'abc', divisible: false }, {}, { quantity: null, divisible: true },
  ].map((row) => [JSON.stringify(row), () => ({ allowed: SV().rowUnits(row) !== null })]),
  'self-verify.tokenCheckAsset': () => ['XCP', 'BTC', 'ATOKEN', 'A123', 'B' + 'A'.repeat(12), 'TOKEN.', '.child', 'TOKEN NAME', 'TOKEN\u0000', 'ＴＯＫＥＮ', 'TOKEN/../X', 'tokenı', 'A' + '1'.repeat(22), '', null, 123, ['TOKEN'], { toString: () => 'TOKEN' }]
    .map((v) => [`${typeof v} ${String(v).slice(0, 20)}`, () => ({ allowed: SV().tokenCheckAsset(v) !== null })]),
  'self-verify.tokenCheckSettings': () => Object.entries({
    'http URL': { servers: [{ type: 'tokenlock', url: 'http://node.example' }] },
    'http public IP with allowHttp': { servers: [{ type: 'tokenlock', url: 'http://8.8.8.8', allowHttp: true }] },
    'http private IP without allowHttp': { servers: [{ type: 'tokenlock', url: 'http://10.0.0.1' }] },
    'user:password in URL': { servers: [{ type: 'tokenlock', url: 'https://u:p@node.example' }] },
    'URL with a fragment': { servers: [{ type: 'tokenlock', url: 'https://node.example/#x' }] },
    'URL with a newline': { servers: [{ type: 'tokenlock', url: 'https://node.example/\n' }] },
    'unknown preset': { servers: 'nope' },
    'unknown option': { servrs: 'tokenlock' },
    'unknown server key': { servers: [{ type: 'tokenlock', url: 'https://node.example', secret: 'x' }] },
    'unknown server type': { servers: [{ type: 'electrum', url: 'https://node.example' }] },
    'no servers': { servers: [] },
    '9 servers': { servers: Array(9).fill('tokenlock') },
    'agree 1': { servers: ['tokenlock', 'counterparty'], strategy: 'agree', agree: 1 },
    'agree above the server count': { servers: ['tokenlock', 'counterparty'], strategy: 'agree', agree: 3 },
    'agree without strategy agree': { agree: 2 },
    'strategy typo': { strategy: 'fallbak' },
    'min 0': { min: '0' }, 'min -1': { min: -1 }, 'min with 9 decimals': { min: '0.000000001' }, 'min for a bad Token name': { min: { 'bad name': '1' } },
    'timeoutMs 100': { timeoutMs: 100 }, 'cacheSeconds 301': { cacheSeconds: 301 }, 'cacheSeconds 1.5': { cacheSeconds: 1.5 },
    'auth value with a newline': { servers: [{ type: 'tokenlock', url: 'https://node.example', auth: { header: 'x-key', value: 'a\r\nb' } }] },
    'auth with env and value': { servers: [{ type: 'tokenlock', url: 'https://node.example', auth: { header: 'x-key', env: 'K', value: 'v' } }] },
    'auth bad header': { servers: [{ type: 'tokenlock', url: 'https://node.example', auth: { header: 'x key', value: 'v' } }] },
    'template without {address}': { servers: [{ type: 'template', url: 'https://node.example/x', quantityPath: 'q' }] },
    'template bad quantityPath': { servers: [{ type: 'template', url: 'https://node.example/{address}', quantityPath: 'a..b' }] },
    'quantityPath on a non-template': { servers: [{ type: 'tokenlock', url: 'https://node.example', quantityPath: 'q' }] },
    'raw quantity without divisible': { servers: [{ type: 'template', url: 'https://node.example/{address}', quantityPath: 'q', quantityFormat: 'raw' }] },
    'fetch not a function': { fetch: 'x' },
  }).map(([k, o]) => [k, () => (SV().tokenCheckSettings(o), { allowed: true })]),
});
// ---- 0.6.11: localApprovedWallets (Approved Wallets kept on your own server). The list decides access through
// evaluate(): a listed wallet is allowed on any route (explicit '*'); every one-input change below must refuse.
H['self-verify.localApprovedWallets'] = async () => {
  const fs = await import('node:fs'); const os = await import('node:os'); const pth = await import('node:path');
  const dir = fs.mkdtempSync(pth.join(os.tmpdir(), 'tl-fuzz-aw-'));
  const W = tcWallet(), X = tcWallet(), TB = tcWallet('tb');
  const file = (text, mode = 0o600) => { const f = pth.join(dir, 'l' + Math.random().toString(16).slice(2) + '.txt'); fs.writeFileSync(f, text); fs.chmodSync(f, mode); return f; };
  const res = { path: '/members/', method: 'GET' };
  const check = async (o, address = W.address, held = []) => SV().evaluate(await SV().localApprovedWallets(o).get(), { address, held, resource: res });
  const link = pth.join(dir, 'link.txt'); fs.symlinkSync(file(W.address + '\n'), link);
  try {
    return await decision('self-verify.localApprovedWallets', async () => {
      const a = await check({ mode: 'wallets', addresses: [W.address] });
      const b = await check({ mode: 'wallets', file: file('# list\n' + W.address + ' # me\n') });
      const c = await check({ mode: 'wallets_token', addresses: [W.address], assets: [TC_TOKEN] }, W.address, [TC_TOKEN]);
      return { allowed: a.allowed === true && b.allowed === true && c.allowed === true };
    }, [
      ['address not on the list', () => check({ mode: 'wallets', addresses: [W.address] }, X.address)],
      ['upper-case bech32 at sign-in', () => check({ mode: 'wallets', addresses: [W.address] }, W.address.toUpperCase())],
      ['address with a trailing space', () => check({ mode: 'wallets', addresses: [W.address] }, W.address + ' ')],
      ['empty list', () => check({ mode: 'wallets', addresses: [] })],
      ['no addresses and no file', () => check({ mode: 'wallets' })],
      ['empty file', () => check({ mode: 'wallets', file: file('# nobody\n\n') })],
      ['one bad entry among good ones', () => check({ mode: 'wallets', addresses: [W.address, 'bc1qnotanaddress'] })],
      ['mixed-case bech32 entry', () => { const i = W.address.slice(4).search(/[a-z]/) + 4; return check({ mode: 'wallets', addresses: [W.address.slice(0, i) + W.address[i].toUpperCase() + W.address.slice(i + 1)] }); }],
      ['duplicate entry', () => check({ mode: 'wallets', addresses: [W.address, W.address.toUpperCase()] })],
      ['testnet entry on a mainnet site', () => check({ mode: 'wallets', addresses: [W.address, TB.address] })],
      ['testnet site, mainnet wallet', () => check({ mode: 'wallets', addresses: [TB.address], network: 'testnet' }, W.address)],
      ['entry not a string', () => check({ mode: 'wallets', addresses: [{ toString: () => W.address }] })],
      ['require signed, plain list', () => check({ mode: 'wallets', addresses: [W.address], requireSigned: true })],
      ['unknown option', () => check({ mode: 'wallets', addresses: [W.address], everyone: true })],
      ['mode typo', () => check({ mode: 'wallet', addresses: [W.address] })],
      ['symlinked file', () => check({ mode: 'wallets', file: link })],
      ['group-writable file', () => check({ mode: 'wallets', file: file(W.address + '\n', 0o620) })],
      ['missing file', () => check({ mode: 'wallets', file: pth.join(dir, 'missing.txt') })],
      ['relative file path', () => check({ mode: 'wallets', file: 'list.txt' })],
      ['file over 256 KiB', () => check({ mode: 'wallets', file: file(W.address + '\n' + '#'.repeat(270000)) })],
      ['Approved Wallets + TOKEN: Token not held', () => check({ mode: 'wallets_token', addresses: [W.address], assets: [TC_TOKEN] }, W.address, [])],
      ['Approved Wallets + TOKEN: another Token held', () => check({ mode: 'wallets_token', addresses: [W.address], assets: [TC_TOKEN] }, W.address, ['OTHERTOKEN'])],
    ]);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
};

// ---------------------------------------------------------------- classification of every export
const SUPPORT = { // no allow/deny answer of their own; fuzzed generically for crashes and hangs
  // 0.6.15 serverless helpers and the admin log sign-in (covered in test/sdk-0615-serverless.test.mjs)
  cookiePath: 'pass cookie Path normaliser (string)', passCookiePath: 'pass cookie Path normaliser (string)', passCookieHeader: 'string builder', clearPassCookieHeader: 'string builder',
  ADMIN_COOKIE: 'constant', ASTRO_DYNAMIC: 'constant', MODE_NAMES: 'constant', NEXT_DYNAMIC: 'constant', NO_STORE_HEADERS: 'constant',
  noStore: 'adds no-store headers to a Response', jsonNoStore: 'JSON Response builder', requestOrigin: 'request → public origin (string or null)',
  policyAccessMode: 'signed policy → mode name (no access decision)', liveSelfVerify: 'mode-following wrapper around tokenSelfVerify (decisions stay in tokenSelfVerify / verifySignIn)',
  adminAddressList: 'admin list parser', issueAdminPass: 'admin-log pass builder', readAdminPass: 'admin-log pass reader (null unless valid; checked by the viewer admin list)',
  adminLogSignIn: 'admin sign-in for the log viewer (admin list only; covered in sdk-0615 tests)',
  objectStoreLog: 'sign-in log sink (object store)', memoryObjectStore: 'in-memory object store',
  DEFAULT_API: 'constant', DEFAULT_COOKIE: 'constant', DENIED_CODES: 'constant', ENVIRONMENT_RE: 'constant (used by validateResource, fuzzed there)', FORBIDDEN_CODES: 'constant', MAX_ANSWER_BYTES: 'constant', MAX_POLICY_BYTES: 'constant (2 MiB policy payload limit, enforced in verifyPolicyBundle)', METHOD_RE: 'constant (used by validateResource)',
  POLICY_REQUIRED_REASON: 'constant', REMOVED_OPTIONS: 'constant', RESOURCE_KEYS: 'constant', SECRET_KEY_RE: 'constant (used by checkClientOptions)', VERSION: 'constant', TokenlockError: 'error class', badConfig: 'error factory',
  clearCache: 'cache reset', clearPassCookie: 'string builder', passCookie: 'string builder', createChallenge: 'starts a sign-in (no access decision)', headerOf: 'header read', parseCookies: 'cookie parse', readPass: 'cookie read', validApiBase: 'URL check (used by checkClientOptions, fuzzed there)', wantsSecure: 'cookie flag', isApiRequest: 'chooses JSON vs redirect after a denial',
  tokenlockRoutes: 'pass → cookie exchange; verifies with { identityOnly: true } (exchangePass), fuzzed generically',
  FORMAT_PROBLEMS: 'constant (format-error texts)', signatureFormatProblem: 'names why a signature is malformed for error messages; never grants access (verifyMessageSignature decides)',
  KEY_STATUSES: 'constant', POLICY_FUTURE_SKEW_MS: 'constant', SPEC_VERSION: 'constant', SelfVerifyError: 'error class', _addr: 'address encoders (test helper)', buildMessage: 'string builder',
  fileNonceStore: 'nonce store (single-use take; covered in self-verify tests)', memoryNonceStore: 'nonce store', redisNonceStore: 'nonce store', staticProvider: 'test provider',
  addressNetwork: 'address prefix → network (used by verifySignIn, fuzzed there)', revokedBeforeMs: 'time parse (used by verifyLocalPass)',
  passFingerprint: 'policy → pass fingerprint hash (0.6.12; checked by verifyLocalPass, fuzzed there)', passFingerprintText: 'policy → fingerprint text (0.6.12; string builder)',
  approvedWalletsText: 'owner-signed list → canonical text to sign (0.6.12; string builder, no decision)', parseApprovedWalletsSignature: 'signature file parse (0.6.12; localApprovedWallets decides)',
  PRESETS: 'constant (frozen balance-server presets; edge cases below)', TokenCheckError: 'error class (balance_unavailable / balance_disagreement / bad_options)',
  memoryBalanceCache: 'positive-answer cache (expiry and size edge cases below; a stale or broken entry is mutated in the checkBalances harness)',
  serverHost: 'host[:port] of a server URL for logs (edge cases below)', unitsToDec: 'units → decimal string (round trips below)',
  toSigninLogEvent: 'event → sign-in log record conversion; never decides (shape and no raw IP below)',
  SignInWithBitcoin: 'React button (browser UI; no decision)', SignInWithToken: 'React button (browser UI; no decision)', SignOutLink: 'React link (browser UI)', loadGate: 'loads gate.js in the browser (no decision)',
};
function classify(mod, name) {
  const full = `${mod}.${name}`;
  if (H[full] || H[`${mod}.${name}(paths)`] || GUARDS[full]) return 'decision/guard';
  if (mod === 'self-verify' && ['firstAvailable', 'requireAgreement'].includes(name)) return 'decision/guard';
  if (['next', 'express'].includes(mod) && GUARDS['index.' + name]) return 'decision/guard (same function as index)';
  if (SUPPORT[name]) return 'support: ' + SUPPORT[name];
  if (mod === 'cf' && name === 'default') return 'decision/guard';
  return null;
}
async function generic(mod, name, fn) {
  const out = { calls: 0, threw: 0, hangs: 0 };
  if (typeof fn !== 'function') return out;
  const arity = Math.min(3, Math.max(1, fn.length + 1));
  for (let pos = 0; pos < arity; pos++) for (const g of GENERIC) {
    const args = new Array(arity).fill(undefined); args[pos] = g;
    out.calls++;
    const o = await outcome(() => (/^[A-Z]/.test(name) && !['TokenlockError', 'SelfVerifyError'].includes(name) ? new fn(...args) : fn(...args)));
    if (o.e === 'TIMEOUT') { out.hangs++; findings.push(`${mod}.${name}: hang with arg${pos}=${String(typeof g)}`); } else if (o.e) out.threw++;
  }
  return out;
}

test(`widened audit: every export of @tokenlock/sdk ${VERSION} is classified and fuzzed`, { timeout: 600000 }, async () => {
  const exportsList = [];
  for (const [m, ns] of Object.entries(MOD)) for (const n of Object.keys(ns)) if (n !== '__load_error') exportsList.push([m, n, ns[n]]);
  const unclassified = exportsList.filter(([m, n]) => !classify(m, n)).map(([m, n]) => `${m}.${n}`);
  for (const h of Object.values(H)) await h();
  for (const [n, mk] of Object.entries(GUARDS)) await guard(n, mk());
  let genericCalls = 0;
  for (const [m, n, v] of exportsList) { const g = await generic(m, n, v); genericCalls += g.calls; report[`${m}.${n}`] = { ...(report[`${m}.${n}`] || {}), class: classify(m, n), generic: g }; }
  const summary = { version: VERSION, root: ROOT.href, exports: exportsList.length, unique_names: new Set(exportsList.map(([, n]) => n)).size, modules: Object.fromEntries(Object.entries(MOD).map(([k, v]) => [k, v.__load_error ? 'load error: ' + v.__load_error : Object.keys(v).length])),
    decision_and_guard_mutations: Object.values(report).reduce((s, r) => s + (r.mutations || 0), 0), generic_calls: genericCalls, unclassified, findings };
  if (process.env.FUZZ_REPORT) writeFileSync(process.env.FUZZ_REPORT, JSON.stringify({ summary, report }, null, 1));
  console.log(JSON.stringify({ ...summary, findings: findings.length }, null, 1));
  for (const f of findings) console.log('FINDING ' + f);
  assert.deepEqual(unclassified, [], 'every export must be classified');
  assert.deepEqual(findings, [], `${findings.length} finding(s)`);
});

// 0.6.10: the token-check support exports (no allow/deny answer of their own): their edge cases.
test('token-check support exports: units, presets, cache expiry, server hosts, sign-in log events', async () => {
  const S = SV();
  // units: exact 8-decimal fixed point, no float drift, round trips to the canonical decimal
  for (const [i, o] of [['0', '0'], ['1', '1'], ['1.10', '1.1'], ['0.00000001', '0.00000001'], ['123456789.12345678', '123456789.12345678'], ['9'.repeat(30) + '.99999999', '9'.repeat(30) + '.99999999'], ['007', '7']]) {
    assert.equal(S.unitsToDec(S.toUnits(i)), o, i);
  }
  assert.equal(S.toUnits(0.1 + 0.2), 30000000n, 'a float is read to 8 places, not 0.30000000000000004');
  assert.equal(S.toUnits(1e20), 10n ** 28n);
  assert.equal(S.toUnits('1'.repeat(31)), null, 'over 30 digits');
  assert.deepEqual([S.unitsToDec(0n), S.unitsToDec(1n), S.unitsToDec(100000000n), S.unitsToDec(10n ** 38n)], ['0', '0.00000001', '1', '1' + '0'.repeat(30)]);
  assert.equal(S.rowUnits({ quantity: '150000000', divisible: true }), 150000000n);
  assert.equal(S.rowUnits({ quantity: 3, divisible: 0 }), 300000000n, 'indivisible');
  assert.equal(S.rowUnits({ quantity_normalized: '1.5', quantity: '999', divisible: true }), 150000000n, 'quantity_normalized wins');
  // presets: frozen, https only, each usable by name
  assert.ok(Object.isFrozen(S.PRESETS));
  assert.throws(() => { S.PRESETS.evil = { type: 'tokenlock', url: 'https://evil.example' }; }, TypeError);
  // 0.6.10: each preset entry is frozen too; trying to change one does not change what the preset name resolves to
  for (const [name, p] of Object.entries(S.PRESETS)) {
    assert.ok(Object.isFrozen(p), name + ' entry is frozen');
    const before = S.tokenCheckSettings({ servers: name }).servers.map((x) => x.url);
    assert.throws(() => { 'use strict'; p.url = 'https://evil.example'; }, TypeError);
    try { Object.defineProperty(p, 'url', { value: 'https://evil.example' }); } catch {}
    assert.equal(p.url, before[0], name + ' entry unchanged');
    assert.deepEqual(S.tokenCheckSettings({ servers: name }).servers.map((x) => x.url), before, name);
  }
  for (const [name, p] of Object.entries(S.PRESETS)) {
    assert.match(p.url, /^https:\/\//, name);
    assert.deepEqual(S.tokenCheckSettings({ servers: name }).servers.map((x) => [x.name, x.url]), [[name, p.url]]);
  }
  assert.deepEqual([S.tokenCheckAsset(' pepecash '), S.tokenCheckAsset('pepe.Gold'), S.tokenCheckAsset('A12345678901234567')], ['PEPECASH', 'PEPE.Gold', 'A12345678901234567']);
  // errors: a balance failure is a TokenCheckError with its code and which servers failed
  const e = await S.checkBalances(S.tokenCheckSettings(tcOpts(BAD_BAL['servers down'])), A, [TC_TOKEN]).then(() => null, (x) => x);
  assert.ok(e instanceof S.TokenCheckError && e instanceof Error);
  assert.deepEqual([e.code, e.meta.failed, e.meta.servers], ['balance_unavailable', { 'node.example': 'network' }, []]);
  assert.equal((() => { try { S.tokenCheckSettings({ timeoutMs: 1 }); } catch (x) { return x instanceof S.TokenCheckError && x.code; } })(), 'bad_options');
  // cache: entries expire after ttl seconds; ttl 0 is never served; the oldest entry goes first when full
  const realNow = Date.now; let t = realNow();
  Date.now = () => t;
  try {
    const c = S.memoryBalanceCache(2);
    c.set('a', '1', 60);
    assert.equal(c.get('a'), '1');
    t += 59999; assert.equal(c.get('a'), '1');
    t += 1; assert.equal(c.get('a'), null, 'expired at ttl');
    c.set('z', '0', 0); assert.equal(c.get('z'), null, 'ttl 0');
    c.set('b', '2', 60); c.set('c', '3', 60); c.set('d', '4', 60);
    assert.deepEqual([c.get('b'), c.get('c'), c.get('d')], [null, '3', '4'], 'size cap: oldest out');
  } finally { Date.now = realNow; }
  // server hosts for logs: no credentials, path, query or default port
  assert.equal(S.serverHost('https://user:pw@Node.Example:8443/v2/x?key=secret#f'), 'node.example:8443');
  assert.equal(S.serverHost('https://node.example:443/x'), 'node.example');
  assert.equal(S.serverHost('not a url'), 'unknown');
  // sign-in log events: the same fields, mode key, time in ms; no pass, no IP, the signature only to derive sig_type
  const ev = { t: iso(NOW), event: 'signin', via: 'self-verify', mode: 'Token only', result: 'pass', code: 'ok', address: A, tokens_required: [TC_TOKEN], tokens_held: [TC_TOKEN], holder_check: 'held',
    nonce: 'c'.repeat(32), nonce_issued: iso(NOW - 1000), nonce_expires: iso(NOW + 300e3), pass_id: 'a'.repeat(16), pass_expires: iso(NOW + 3600e3), extra: { balance_servers: 'node.example', balance_cached: undefined } };
  const rec = S.toSigninLogEvent(ev);
  assert.deepEqual(Object.keys(rec).sort(), ['address', 'code', 'event', 'extra', 'holder_check', 'mode', 'nonce', 'nonce_expires', 'nonce_issued', 'now', 'pass_expires', 'pass_id', 'result', 'signature', 'tokens_held', 'tokens_required', 'via']);
  assert.deepEqual([rec.mode, rec.now, rec.signature, rec.extra], ['token', NOW, undefined, { balance_servers: 'node.example' }]);
  assert.equal(S.toSigninLogEvent({ ...ev, mode: 'Approved Wallets + TOKEN' }).mode, 'wallets_token');
  assert.equal(S.toSigninLogEvent(ev, '').signature, undefined);
  assert.equal('now' in S.toSigninLogEvent({ ...ev, t: 'not a time' }), false);
  const SL = await import(new URL('dist/signin-log.js', ROOT));
  const log = SL.createSigninLog({ sink: SL.kvLog(SL.memoryKvStore()), proxy: 'vercel' });
  const sig = 'H' + 'x'.repeat(87);
  await log.record(S.toSigninLogEvent(ev, sig), new Request('https://shop.example/tokenlock/verify', { method: 'POST', headers: { 'x-real-ip': '203.0.113.7' } }));
  const [row] = (await log.read({})).rows;
  assert.equal(row.ip, null, 'no raw IP by default');
  assert.match(row.ip_hash, /^[0-9a-f]{16}$/);
  const text = JSON.stringify(row);
  for (const x of ['203.0.113.7', sig, 'tl3.']) assert.ok(!text.includes(x), 'not in the stored row: ' + x.slice(0, 12));
});
