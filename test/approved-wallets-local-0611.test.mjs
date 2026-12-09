// 0.6.11: Approved Wallets and Approved Wallets + TOKEN with the list kept on your own server (localApprovedWallets).
// Same vectors as the PHP drop-in (php/test/fixtures/local-approved-wallets.json). Throwaway keys, temp files and mock
// balance servers only: every fetch is recorded, and global fetch throws, so no request can leave the process.
// Run: node --test test/approved-wallets-local-0611.test.mjs (after npm run build; part of npm test)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, chmodSync, symlinkSync, rmSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import * as SV from '../dist/self-verify.js';

const V = JSON.parse(readFileSync(new URL('../php/test/fixtures/local-approved-wallets.json', import.meta.url), 'utf8'));
const SITE = 'https://shop.example', SECRET = 'p'.repeat(40), NODE = 'https://balances.example';
const sha = (b) => createHash('sha256').update(b).digest();
function signLegacy(priv, message) {
  const m = Buffer.from(message, 'utf8');
  const len = m.length < 253 ? Buffer.from([m.length]) : Buffer.from([253, m.length & 255, m.length >> 8]);
  const h = sha(sha(Buffer.concat([Buffer.from('\x18Bitcoin Signed Message:\n'), len, m])));
  const s = secp256k1.sign(h, priv, { prehash: false, format: 'recovered' });
  return Buffer.concat([Buffer.from([39 + s[0]]), Buffer.from(s.slice(1))]).toString('base64');
}
const wallet = (hrp = 'bc') => { const priv = secp256k1.utils.randomSecretKey(); return { priv, address: SV._addr.p2wpkh(secp256k1.getPublicKey(priv, true), hrp) }; };
const T = mkdtempSync(path.join(tmpdir(), 'tl-aw-0611-'));
process.on('exit', () => rmSync(T, { recursive: true, force: true }));
let n = 0;
const file = (text, mode = 0o600) => { const f = path.join(T, `list-${n++}.txt`); writeFileSync(f, text); chmodSync(f, mode); return f; };
/** The vectors' PHP block keys as localApprovedWallets options. */
const opts = (c) => {
  const o = { ...c.block };
  if ('require_signed' in o) { o.requireSigned = o.require_signed; delete o.require_signed; }
  if (c.file !== undefined) o.file = file(c.file);
  if (c.network) o.network = c.network;
  return o;
};
const errCode = async (f) => { try { await f(); return null; } catch (e) { return e?.code ?? String(e); } };
// No request may leave the process: global fetch throws, and every fetch handed to the SDK is recorded.
const calls = [];
globalThis.fetch = async (u) => { calls.push(['global', String(u)]); throw new Error('network is off in this test'); };
const recordingFetch = (answer) => async (url) => { calls.push(['balance', String(url)]); return answer(String(url)); };
const rows = (held) => new Response(JSON.stringify({ result: held ? [{ asset: 'TOKENLOCK', quantity_normalized: '1' }] : [], result_count: held ? 1 : 0 }), { status: 200 });

test('1. shared vectors: normalization, key ids, lists and decisions match the PHP drop-in', async () => {
  for (const v of V.normalize) {
    let got = null;
    try { got = (await SV.localApprovedWallets({ mode: 'wallets', addresses: [v.in], network: v.network }).get()).keys[0].address; } catch { got = null; }
    assert.equal(got, v.out, `normalize ${JSON.stringify(v.in)} (${v.network})`);
  }
  for (const k of V.key_ids) {
    const net = SV.addressNetwork(k.address);
    const p = await SV.localApprovedWallets({ mode: 'wallets', addresses: [k.address], network: net }).get();
    assert.equal(p.keys[0].id, k.id, `key id of ${k.address.slice(0, 12)}…`);
  }
  for (const c of V.lists) {
    const o = opts(c);
    let p = null, code = null, msg = '';
    try { p = await SV.localApprovedWallets(o).get(); } catch (e) { code = e.code; msg = e.message; }
    assert.equal(code, c.error, `list: ${c.name}`);
    if (c.error === null) {
      assert.deepEqual(p.keys.map((k) => k.address), c.keys, `list: ${c.name} (addresses)`);
      assert.equal(p.v, c.mode === 'wallets' ? 2 : 1, `list: ${c.name} (policy version)`);
      for (const k of p.keys) assert.deepEqual([k.status, k.permissions], ['active', { routes: ['*'], methods: ['*'], environments: ['*'] }], `list: ${c.name} key ${k.id}`);
      if (c.assets) assert.deepEqual(p.assets, c.assets, `list: ${c.name} (assets)`);
      for (const k of p.keys) assert.deepEqual(k.assets, c.assets ?? [], `list: ${c.name} (each key names the Token, or none)`);
    } else if (c.line) assert.match(msg, new RegExp(`line ${c.line} of `), `list: ${c.name} names line ${c.line}`);
  }
  for (const d of V.decisions) {
    const p = await SV.localApprovedWallets({ mode: 'wallets', addresses: d.list }).get();
    const e = SV.evaluate(p, { address: d.address, held: [], resource: { path: '/members/', method: 'GET' } });
    assert.equal(e.allowed, d.allowed, `decision for ${d.address.slice(0, 12)}…`);
    if (!d.allowed) assert.equal(e.reason, d.reason);
  }
});

test('2/4/5/18. Approved Wallets: sign-in, protected route, list edits, stable key id, no network', async () => {
  calls.length = 0;
  const A = wallet(), B = wallet(), C = wallet();
  const list = file(`# Approved Wallets\n${A.address} # Alice\n${B.address}\n`);
  const policy = SV.localApprovedWallets({ mode: 'wallets', file: list });
  assert.equal(policy.source, 'local');
  const events = [];
  const tl = SV.tokenSelfVerify({ site: SITE, store: SV.memoryNonceStore(), passSecret: SECRET, mode: 'wallets', policy, onSignin: (e) => { events.push(e); } });
  const signIn = async (w) => { const c = await tl.challenge(); return [c, await tl.verify({ challenge_id: c.challenge_id, address: w.address, signature: signLegacy(w.priv, c.message) })]; };
  const [c, a] = await signIn(A);
  assert.deepEqual([c.ok, c.assets, /Requires: an approved wallet/.test(c.message)], [true, [], true]);
  assert.deepEqual([a.ok, a.address, typeof a.pass], [true, A.address, 'string']);
  const [, u] = await signIn(C);
  assert.deepEqual([u.ok, u.code], [false, 'not_approved']);
  // verifySignIn itself (no tokenSelfVerify codes): not_registered, as in the PHP drop-in
  const store = SV.memoryNonceStore();
  const ch = await SV.createChallenge({ site: SITE, approvedWallets: true, store });
  const raw = await SV.verifySignIn({ challenge_id: ch.challenge_id, address: C.address, signature: signLegacy(C.priv, ch.message) }, { store, passSecret: SECRET, policy });
  assert.deepEqual([raw.valid, raw.code], [false, 'not_registered']);
  // 4. protected routes: any path and method (explicit '*'), bound to the key id
  const page = (pass, p = '/members/', m = 'GET') => SV.verifyLocalPass(pass, { passSecret: SECRET, policy, site: SITE, resource: { path: p, method: m } });
  const kid = createHash('sha256').update('tokenlock-local-aw:' + A.address).digest('hex').slice(0, 16);
  let v = await page(a.pass);
  assert.deepEqual([v.valid, v.allowed, v.code, v.key_id], [true, true, 'ok', 'local-' + kid]);
  v = await page(a.pass, '/api/orders', 'DELETE');
  assert.deepEqual([v.allowed, v.code], [true, 'ok']);
  // 5. the file rewritten (other order, other comments, as after a restart): same key id, the pass still works
  writeFileSync(list, `${B.address}\n\n# moved\n${A.address}   # Alice, again\n`);
  v = await page(a.pass);
  assert.deepEqual([v.allowed, v.key_id], [true, 'local-' + kid]);
  // 4. the wallet removed: its pass is refused on the next check
  writeFileSync(list, `${B.address}\n`);
  v = await page(a.pass);
  assert.deepEqual([v.allowed, v.code], [false, 'not_registered']);
  // 2. every attempt is an event with the list's source
  assert.deepEqual(events.map((e) => [e.event, e.mode, e.result, e.code, e.extra.policy_source]), [
    ['challenge', 'Approved Wallets', 'pass', 'issued', 'local'], ['signin', 'Approved Wallets', 'pass', 'ok', 'local'],
    ['challenge', 'Approved Wallets', 'pass', 'issued', 'local'], ['signin', 'Approved Wallets', 'fail', 'not_approved', 'local']]);
  const rec = SV.toSigninLogEvent(events[1]);
  assert.deepEqual([rec.mode, rec.extra.policy_source], ['wallets', 'local']);
  // 18. nothing left the process
  assert.deepEqual(calls, []);
});

test('3/18. Approved Wallets + TOKEN: list here, Token from the balance servers you chose only', async () => {
  calls.length = 0;
  const A = wallet(), B = wallet(), X = wallet();
  const holders = new Set([A.address, X.address]);
  const fetch = recordingFetch((url) => rows([...holders].some((h) => url.includes(h))));
  const policy = SV.localApprovedWallets({ mode: 'wallets_token', addresses: [A.address, B.address], assets: ['tokenlock'] });
  const tl = SV.tokenSelfVerify({ site: SITE, store: SV.memoryNonceStore(), passSecret: SECRET, mode: 'wallets_token', policy,
    tokenCheck: { servers: [{ type: 'counterparty-v2', url: NODE, name: 'node' }], cacheSeconds: 0, fetch } });
  const signIn = async (w) => { const c = await tl.challenge(); return tl.verify({ challenge_id: c.challenge_id, address: w.address, signature: signLegacy(w.priv, c.message) }); };
  const c = await tl.challenge();
  assert.deepEqual(c.assets, ['TOKENLOCK'], "the challenge names the list's Token");
  const a = await signIn(A);
  assert.deepEqual([a.ok, a.assets_held], [true, ['TOKENLOCK']]);
  assert.equal((await signIn(B)).code, 'no_token', 'listed, no Token');
  assert.equal((await signIn(X)).code, 'not_approved', 'holds the Token, not listed');
  const v = await SV.verifyLocalPass(a.pass, { passSecret: SECRET, policy, site: SITE, resource: { path: '/members/', method: 'GET' } });
  assert.deepEqual([v.allowed, v.code], [true, 'ok']);
  const hosts = [...new Set(calls.map(([k, u]) => k + ' ' + new URL(u).host))];
  assert.deepEqual(hosts, ['balance balances.example'], 'only the chosen balance server; nothing to tokenlock.ai');
  assert.ok(!calls.some(([, u]) => /tokenlock\.ai|\/api\/v1\/tokenlock\/(access\/policy|holdings)/.test(u)));
});

test('6-9/16. fail closed: empty, missing, invalid, unsafe file, require signed; Approved Wallets sign-in refused', async () => {
  const A = wallet();
  const outside = file(A.address + '\n');
  const cases = [
    ['empty addresses, no file', { mode: 'wallets', addresses: [] }, 'approved_wallets_empty'],
    ['empty file', { mode: 'wallets', file: file('# nobody yet\n') }, 'approved_wallets_empty'],
    ['a named file that does not exist', { mode: 'wallets', file: path.join(T, 'missing.txt') }, 'approved_wallets_invalid'],
    ['relative file path', { mode: 'wallets', file: 'approved-wallets.txt' }, 'approved_wallets_invalid'],
    ['a line that is not an address', { mode: 'wallets', file: file(`${A.address}\n# ok\nbc1qnotanaddress\n`) }, 'approved_wallets_invalid'],
    ['testnet address on a mainnet site', { mode: 'wallets', addresses: [wallet('tb').address] }, 'approved_wallets_invalid'],
    ['duplicate across addresses and file', { mode: 'wallets', addresses: [A.address.toUpperCase()], file: outside }, 'approved_wallets_invalid'],
    ['group-writable file', { mode: 'wallets', file: file(A.address + '\n', 0o620) }, 'approved_wallets_invalid'],
    ['other-writable file', { mode: 'wallets', file: file(A.address + '\n', 0o602) }, 'approved_wallets_invalid'],
    ['file over 256 KiB', { mode: 'wallets', file: file('# padding\n'.repeat(30000)) }, 'approved_wallets_invalid'],
    ['require signed, plain list', { mode: 'wallets', addresses: [A.address], requireSigned: true }, 'approved_wallets_unsigned'],
  ];
  const link = path.join(T, 'linked.txt');
  symlinkSync(outside, link);
  cases.push(['symlinked file', { mode: 'wallets', file: link }, 'approved_wallets_invalid']);
  for (const [name, o, code] of cases) {
    assert.equal(await errCode(async () => (await SV.localApprovedWallets(o)).get()), code, name);
    if (code === 'approved_wallets_unsigned') continue; // refused at setup (below)
    const policy = SV.localApprovedWallets(o);
    const tl = SV.tokenSelfVerify({ site: SITE, store: SV.memoryNonceStore(), passSecret: SECRET, mode: 'wallets', policy });
    const c = await tl.challenge();
    assert.deepEqual([c.ok, c.status, c.code], [false, 503, code], `${name}: no challenge`);
    const store = SV.memoryNonceStore();
    const ch = await SV.createChallenge({ site: SITE, approvedWallets: true, store });
    const r = await SV.verifySignIn({ challenge_id: ch.challenge_id, address: A.address, signature: signLegacy(A.priv, ch.message) }, { store, passSecret: SECRET, policy });
    assert.equal(r.valid, false, `${name}: sign-in refused`);
  }
  // the safe file (0644, a plain file) is used
  chmodSync(outside, 0o644);
  assert.equal((await SV.localApprovedWallets({ mode: 'wallets', file: outside }).get()).keys[0].address, A.address);
  // bad options throw at setup
  for (const o of [{ mode: 'approved' }, { mode: 'wallets', adresses: [] }, { mode: 'wallets', assets: ['TOKENLOCK'] }, { mode: 'wallets', network: 'signet' }, { mode: 'wallets', requireSigned: 'yes' }]) {
    assert.equal(await errCode(() => SV.localApprovedWallets(o)), 'approved_wallets_invalid', JSON.stringify(o));
  }
  // Approved Wallets + TOKEN needs its Token: missing or empty 'assets' fails at setup (as the PHP drop-in, which takes it from token_check)
  for (const o of [{ mode: 'wallets_token', addresses: [A.address] }, { mode: 'wallets_token', addresses: [A.address], assets: [] }]) {
    let e = null;
    try { SV.localApprovedWallets(o); } catch (x) { e = x; }
    assert.ok(e && e.code === 'approved_wallets_invalid' && /needs 'assets'/.test(e.message), `${JSON.stringify(o.assets)}: refused at setup`);
  }
  const wt = await SV.localApprovedWallets({ mode: 'wallets_token', addresses: [A.address], assets: [' tokenlock '] }).get();
  assert.deepEqual([wt.assets, wt.keys[0].assets], [['TOKENLOCK'], ['TOKENLOCK']], 'with assets: the policy and each key name the Token');
  assert.throws(() => SV.tokenSelfVerify({ site: SITE, store: SV.memoryNonceStore(), passSecret: SECRET, mode: 'wallets' }), /needs `policy`/);
  assert.throws(() => SV.tokenSelfVerify({ site: SITE, store: SV.memoryNonceStore(), passSecret: SECRET, mode: 'wallets', policy: SV.localApprovedWallets({ mode: 'wallets', addresses: [A.address] }), assets: ['TOKENLOCK'] }), /names no Token/);
});

test('signedPolicy is still available and tagged as the tokenlock.ai list', () => {
  const s = SV.signedPolicy({ siteId: 'site_x', secretKey: 'unused-in-this-test', publicKeys: { k1: 'a'.repeat(64) }, fetch: async () => { throw new Error('not called'); } });
  assert.equal(s.source, 'tokenlock');
  assert.equal(SV.localPolicy({ keys: [] }).source, undefined, 'localPolicy is untagged (your own policy)');
});
