// 0.6.12: (1) localApprovedWallets() refuses options that are not an object of known settings (approved_wallets_invalid,
// at setup); (2) local passes carry the fingerprint of the access rules they were issued under (field f) and are refused
// with pass_policy_changed once the rules change; (3) owner-signed lists (requireSigned), with the canonical text and
// signatures shared with the PHP drop-in (test/fixtures/approved-wallets-signed.json, test/fixtures/pass-fingerprint.json).
// Throwaway keys, temp files and mock balance servers only; global fetch throws, so no request can leave the process.
// Run: node --test test/sdk-0612.test.mjs (after npm run build; part of npm test)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, chmodSync, symlinkSync, rmSync, readFileSync, statSync, mkdirSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import * as SV from '../dist/self-verify.js';
import { selfVerifyIdentity } from '../dist/signin-log/node.js';

const SIGNED = JSON.parse(readFileSync(new URL('./fixtures/approved-wallets-signed.json', import.meta.url), 'utf8'));
const FPV = JSON.parse(readFileSync(new URL('./fixtures/pass-fingerprint.json', import.meta.url), 'utf8'));
const SITE = 'https://good.example', SECRET = 'p'.repeat(40);
const sha = (b) => createHash('sha256').update(b).digest();
function signLegacy(priv, message) {
  const m = Buffer.from(message, 'utf8');
  const len = m.length < 253 ? Buffer.from([m.length]) : Buffer.from([253, m.length & 255, m.length >> 8]);
  const h = sha(sha(Buffer.concat([Buffer.from('\x18Bitcoin Signed Message:\n'), len, m])));
  const s = secp256k1.sign(h, priv, { prehash: false, format: 'recovered' });
  return Buffer.concat([Buffer.from([39 + s[0]]), Buffer.from(s.slice(1))]).toString('base64');
}
const wallet = () => { const priv = secp256k1.utils.randomSecretKey(); return { priv, address: SV._addr.p2wpkh(secp256k1.getPublicKey(priv, true)) }; };
const body = (pass) => JSON.parse(Buffer.from(pass.split('.')[1], 'base64url').toString());
const T = mkdtempSync(path.join(tmpdir(), 'tl-0612-'));
process.on('exit', () => rmSync(T, { recursive: true, force: true }));
let n = 0;
const tmp = (name) => path.join(T, `${n++}-${name}`);
const write = (f, text, mode = 0o600) => { writeFileSync(f, text); chmodSync(f, mode); return f; };
const errCode = async (f) => { try { await f(); return 'ok'; } catch (e) { return e?.code ?? String(e); } };
globalThis.fetch = async () => { throw new Error('network is off in this test'); };

// ------------------------------------------------------------------ 1
test('1. localApprovedWallets(): an array, a string, a number, null or only unknown keys throws approved_wallets_invalid at setup', () => {
  const A = wallet();
  for (const bad of [[A.address], [{ mode: 'wallets' }], A.address, '', 42, 0, true, null, { modes: 'wallets' }, { adresses: [A.address], modes: 'wallets' }]) {
    assert.throws(() => SV.localApprovedWallets(bad), (e) => e.code === 'approved_wallets_invalid', JSON.stringify(bad));
  }
  assert.equal(typeof SV.localApprovedWallets({ mode: 'wallets', addresses: [A.address] }).get, 'function', 'a usable object still works');
});

// ------------------------------------------------------------------ 2
test('2a. fingerprint: shared vectors with PHP; Token case and order do not matter; mode, Tokens and the list do', () => {
  for (const c of FPV.cases) {
    const o = {};
    if (c.tokens) o.tokens = c.tokens;
    if (c.mode) o.mode = c.mode;
    assert.equal(SV.passFingerprintText(c.policy, o), c.text, c.id + ' text');
    assert.equal(SV.passFingerprint(c.policy, o), c.fingerprint, c.id + ' fingerprint');
  }
  const fp = (t) => SV.passFingerprint(null, { mode: 'token', tokens: t });
  assert.equal(fp(['tokenlock', 'PEPECASH']), fp(['PEPECASH', 'TokenLock', 'TOKENLOCK']), 'case, order and repeats');
  assert.notEqual(fp(['TOKENLOCK']), fp(['PEPECASH']), 'another Token');
  const byId = Object.fromEntries(FPV.cases.map((c) => [c.id, c.fingerprint]));
  assert.equal(byId['wallets-token'], byId['wallets-token-reordered'], 'list order and Token case do not matter');
  assert.notEqual(byId['wallets-token'], byId['wallets-token-revoked'], 'a revoked wallet changes it');
  assert.match(SV.passFingerprint(null), /^[0-9a-f]{32}$/);
});

test('2b. self-verify passes (localPolicy and localApprovedWallets): refused with pass_policy_changed once the rules change', async () => {
  const A = wallet(), B = wallet();
  const now = Date.now();
  const key = (w, status = 'active') => ({ id: 'k' + w.address.slice(-8), address: w.address, status, assets: [], permissions: { routes: ['*'], methods: ['*'], environments: ['*'] } });
  const plus = (keys, assets = ['TOKENLOCK']) => ({ mode: 'registered_keys', assets, keys });
  const wallets = (keys) => ({ v: 2, token_required: false, mode: 'registered_keys', keys });
  const signIn = async (policy, token) => {
    const store = SV.memoryNonceStore();
    const c = await SV.createChallenge({ site: SITE, store, now, ...(token ? { assets: ['TOKENLOCK'] } : { approvedWallets: true }) });
    return SV.verifySignIn({ challenge_id: c.challenge_id, address: A.address, signature: signLegacy(A.priv, c.message) },
      { store, passSecret: SECRET, policy, holdings: SV.staticProvider({ [A.address]: ['TOKENLOCK'] }) }, now);
  };
  const chk = async (pass, policy, at = now + 1000) => (await SV.verifyLocalPass(pass, { passSecret: SECRET, policy, identityOnly: true, now: at })).code;
  const L = (p) => SV.localPolicy(p);
  // Approved Wallets + TOKEN
  const pol = plus([key(A), key(B)]);
  const r = await signIn(L(pol), true);
  assert.equal(r.code, 'ok');
  assert.equal(body(r.pass).f, SV.passFingerprint(await L(pol).get()), 'the pass carries f');
  assert.equal(await chk(r.pass, L(pol)), 'ok', 'no change');
  assert.equal(await chk(r.pass, L(plus([key(B), key(A)]))), 'ok', 'the same list in another order');
  assert.equal(await chk(r.pass, L(plus([key(A), key(B)], ['PEPECASH']))), 'pass_policy_changed', 'Token changed');
  assert.equal(await chk(r.pass, L(plus([key(A), key(B)], ['tokenlock', 'PEPECASH']))), 'pass_policy_changed', 'a Token added');
  assert.equal(await chk(r.pass, L(plus([key(A), key(B), key(wallet())]))), 'pass_policy_changed', 'a wallet added');
  assert.equal(await chk(r.pass, L(plus([key(A)]))), 'pass_policy_changed', 'a wallet removed');
  assert.equal(await chk(r.pass, L(plus([key(A), key(B, 'revoked')]))), 'pass_policy_changed', 'another wallet revoked');
  assert.equal(await chk(r.pass, L(plus([key(A, 'revoked'), key(B)]))), 'key_revoked', 'this wallet revoked (the more specific code)');
  assert.equal(await chk(r.pass, L(wallets([key(A), key(B)]))), 'pass_policy_changed', 'mode changed to Approved Wallets');
  // Approved Wallets
  const pw = wallets([key(A), key(B)]);
  const r2 = await signIn(L(pw), false);
  assert.equal(r2.code, 'ok');
  assert.equal(await chk(r2.pass, L(pw)), 'ok', 'no change');
  assert.equal(await chk(r2.pass, L(wallets([key(A)]))), 'pass_policy_changed', 'list changed');
  assert.ok(['pass_policy_changed', 'not_holder'].includes(await chk(r2.pass, L(plus([key(A), key(B)])))), 'mode changed to Approved Wallets + TOKEN: refused');
  assert.equal(await chk(r2.pass, L(pw), Date.parse(r2.expires_at) + 1), 'expired', 'unchanged rules: the pass works until it expires');
  // localApprovedWallets (the list on your server)
  const file = write(tmp('list.txt'), `${A.address}\n${B.address}\n`);
  const src = SV.localApprovedWallets({ mode: 'wallets', file });
  const r3 = await signIn(src, false);
  assert.equal(r3.code, 'ok');
  assert.equal(await chk(r3.pass, src), 'ok', 'list unchanged');
  write(file, `${B.address}\n# moved\n${A.address}\n`);
  assert.equal(await chk(r3.pass, src), 'ok', 'list rewritten in another order');
  write(file, `${A.address}\n${B.address}\n${wallet().address}\n`);
  assert.equal(await chk(r3.pass, src), 'pass_policy_changed', 'a wallet added to the file');
  write(file, `${A.address}\n${B.address}\n`);
  assert.equal(await chk(r3.pass, src), 'ok', 'back as it was');
  assert.ok(['pass_policy_changed', 'not_holder'].includes(await chk(r3.pass, SV.localApprovedWallets({ mode: 'wallets_token', file, assets: ['TOKENLOCK'] }))), 'mode changed: refused');
  // 0.6.11 passes, tampered f, a bad fingerprint option
  const old = { ...body(r.pass) }; delete old.f;
  assert.equal(await chk(SV.issuePass(old, SECRET), L(pol)), 'pass_policy_changed', 'a 0.6.11 pass (no f)');
  const parts = r.pass.split('.');
  const t = { ...body(r.pass), f: '0'.repeat(32) };
  assert.equal(await chk(`tl3.${Buffer.from(JSON.stringify(t)).toString('base64url')}.${parts[2]}`, L(pol)), 'bad_pass', 'a tampered f (old HMAC)');
  assert.equal((await SV.verifyLocalPass(r.pass, { passSecret: SECRET, identityOnly: true, fingerprint: 'x' })).code, 'bad_resource', 'a malformed fingerprint option');
});

test('2c. Token only (tokenRecheck): Token changed → pass_policy_changed; the re-issued pass keeps f', async () => {
  const ADDR = 'bc1qholder', i = Date.now() - 10_000;
  const f = SV.passFingerprint(null, { mode: 'token', tokens: ['TOKENLOCK'] });
  const mint = (fp) => SV.issuePass({ sub: ADDR, h: ['TOKENLOCK'], k: 'token', n: 'b'.repeat(32), s: SITE, i, e: i + 900_000, ...(fp ? { f: fp } : {}) }, SECRET);
  const fetch = async () => new Response(JSON.stringify({ result: [{ asset: 'TOKENLOCK', quantity_normalized: '1' }], result_count: 1 }), { status: 200 });
  const c = (assets, now) => ({ passSecret: SECRET, site: SITE, assets, now, tokenCheck: { servers: [{ type: 'counterparty-v2', url: 'https://node.example', name: 'n' }], cacheSeconds: 0, fetch } });
  const p = mint(f);
  assert.equal((await SV.tokenRecheck(p, c(['TOKENLOCK'], i + 1000))).ok, true, 'same Token');
  assert.equal((await SV.tokenRecheck(p, c(['tokenlock'], i + 1000))).ok, true, 'same Token in lower case');
  assert.equal((await SV.tokenRecheck(p, c(['PEPECASH'], i + 1000))).code, 'pass_policy_changed', 'Token switched');
  assert.equal((await SV.tokenRecheck(p, c(['TOKENLOCK', 'PEPECASH'], i + 1000))).code, 'pass_policy_changed', 'a Token added');
  assert.equal((await SV.tokenRecheck(mint(null), c(['TOKENLOCK'], i + 1000))).code, 'pass_policy_changed', 'a 0.6.11 pass (no f)');
  const r = await SV.tokenRecheck(p, c(['TOKENLOCK'], i + 301_000));
  assert.equal(r.ok, true);
  assert.ok(typeof r.pass === 'string' && r.pass !== p, 're-issued after the holdings re-check');
  assert.equal(body(r.pass).f, f, 'the re-issued pass keeps the original f');
  assert.equal((await SV.tokenRecheck(r.pass, c(['PEPECASH'], i + 302_000))).code, 'pass_policy_changed', 'and is refused once the Token changes');
});

// ------------------------------------------------------------------ 3
test('3a. canonical text: byte-identical to the PHP vectors; the PHP helper prints the same bytes when PHP is here', () => {
  for (const v of SIGNED.text) assert.equal(SV.approvedWalletsText(v.input), v.text, v.id);
  for (const bad of [{ serial: 0 }, { serial: 9007199254740992 }, { serial: 1.5 }, { site: 'https://exämple.org' }, { site: 'https://0x7f.1' }, { site: 'https://127.0.0.1' }, { site: 'https://[::1]' }, { site: 'https://shop.example:' }, { site: 'https://shop.example:/members' }, { site: 'ftp://a.example' }, { mode: 'token' }, { addresses: [] }, { addresses: ['nope'] }]) {
    assert.throws(() => SV.approvedWalletsText({ serial: 1, site: 'https://a.example', mode: 'wallets', addresses: [wallet().address], ...bad }), (e) => e.code === 'approved_wallets_invalid', JSON.stringify(bad));
  }
  let php = null;
  try { php = execFileSync('php', ['-r', 'echo PHP_VERSION;'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }); } catch {}
  if (php) {
    const v = SIGNED.text[1].input;
    const out = tmp('text.txt');
    execFileSync('php', [new URL('../php/tools/approved-wallets-text.php', import.meta.url).pathname, `--site=${v.site}`, `--mode=${v.mode}`, `--serial=${v.serial}`, `--tokens=${v.tokens.join(',')}`, `--out=${out}`, ...v.addresses], { stdio: 'ignore' });
    assert.equal(readFileSync(out, 'utf8'), SIGNED.text[1].text, 'php/tools/approved-wallets-text.php');
  }
});

/** A localApprovedWallets source with requireSigned, its signature file and serial file in a fresh folder. */
function signedSource(o = {}) {
  const dir = tmp('signed'); mkdirSync(dir, { mode: 0o700 });
  const sig = path.join(dir, 'approved-wallets.sig'), serial = path.join(dir, 'approved-wallets.serial');
  return { dir, sig, serial, make: (x = {}) => SV.localApprovedWallets({ mode: 'wallets', requireSigned: true, signatureFile: sig, serialFile: serial, site: SITE, ...o, ...x }) };
}
const sigFile = (signer, serial, addresses, { mode = 'wallets', tokens = [], site = SITE } = {}) =>
  `# signed list\nserial: ${serial}\nsignature: ${signLegacy(signer.priv, SV.approvedWalletsText({ serial, site, mode, tokens, addresses }))}\n`;

test('3b. the shared signatures: BIP-322 (P2WPKH, P2TR) and legacy verify; a non-owner is refused', async () => {
  const v = SIGNED.text.find((x) => x.id === SIGNED.signed_text).input;
  for (const s of SIGNED.signatures) {
    const S = signedSource({ mode: v.mode, addresses: v.addresses, assets: v.tokens, site: v.site, ownerAddresses: SIGNED.owner_addresses });
    write(S.sig, `serial: ${v.serial}\nsignature: ${s.signature}\n`);
    assert.equal(await errCode(() => S.make().get()), s.owner ? 'ok' : 'approved_wallets_bad_signature', s.id);
  }
});

test('3c. requireSigned: accepted, tampered, non-owner, unsigned, serials, other site, settings; sign-in works', async () => {
  const O = wallet(), N = wallet(), A = wallet(), B = wallet();
  const S = signedSource({ addresses: [A.address], ownerAddresses: [O.address] });
  write(S.sig, sigFile(O, 5, [A.address]));
  const src = S.make();
  assert.equal((await src.get()).keys.length, 1, 'a list signed by the owner is accepted');
  assert.equal(readFileSync(S.serial, 'utf8').split('\n')[0] /* follow-up retarget: line 1 is the serial. Was: .trim() */, '5', 'the serial is kept');
  assert.equal(statSync(S.serial).mode & 0o777, 0o600, 'the serial file is private');
  // sign-in with the signed list
  const store = SV.memoryNonceStore();
  const ch = await SV.createChallenge({ site: SITE, store, approvedWallets: true });
  const si = await SV.verifySignIn({ challenge_id: ch.challenge_id, address: A.address, signature: signLegacy(A.priv, ch.message) }, { store, passSecret: SECRET, policy: src });
  assert.equal(si.code, 'ok', 'a listed wallet signs in');
  assert.equal(await errCode(() => S.make({ addresses: [A.address, B.address] }).get()), 'approved_wallets_bad_signature', 'an address added without signing again');
  assert.equal(await errCode(() => S.make({ addresses: [B.address] }).get()), 'approved_wallets_bad_signature', 'an address changed');
  const m = /signature: (\S+)/.exec(readFileSync(S.sig, 'utf8'));
  const raw = Buffer.from(m[1], 'base64'); raw[40] ^= 1;
  write(S.sig, `serial: 5\nsignature: ${raw.toString('base64')}\n`);
  assert.equal(await errCode(() => src.get()), 'approved_wallets_bad_signature', 'a flipped signature byte');
  write(S.sig, sigFile(N, 5, [A.address]));
  assert.equal(await errCode(() => src.get()), 'approved_wallets_bad_signature', 'signed by a non-owner');
  assert.equal(await errCode(() => S.make({ ownerAddresses: [N.address, O.address] }).get()), 'ok', 'any one of several owners');
  write(S.sig, sigFile(O, 5, [A.address], { site: 'https://other.example' }));
  assert.equal(await errCode(() => src.get()), 'approved_wallets_bad_signature', 'a signature for another site');
  write(S.sig, sigFile(O, 5, [A.address], { mode: 'wallets_token', tokens: ['TOKENLOCK'] }));
  assert.equal(await errCode(() => src.get()), 'approved_wallets_bad_signature', 'a signature for another mode');
  unlinkSync(S.sig);
  assert.equal(await errCode(() => src.get()), 'approved_wallets_unsigned', 'no signature file');
  assert.equal(await errCode(() => SV.localApprovedWallets({ mode: 'wallets', addresses: [A.address], requireSigned: true })), 'approved_wallets_unsigned', 'a plain list with requireSigned (setup)');
  write(S.sig, 'serial: 5\n');
  assert.equal(await errCode(() => src.get()), 'approved_wallets_bad_signature', 'no signature line');
  // serials
  write(S.sig, sigFile(O, 4, [A.address]));
  assert.equal(await errCode(() => src.get()), 'approved_wallets_rollback', 'a lower serial');
  write(S.sig, sigFile(O, 5, [A.address]));
  assert.equal(await errCode(() => src.get()), 'ok', 'the same serial again');
  write(S.sig, sigFile(O, 6, [A.address, B.address]));
  assert.equal(await errCode(() => S.make({ addresses: [A.address, B.address] }).get()), 'ok', 'a higher serial');
  assert.equal(readFileSync(S.serial, 'utf8').split('\n')[0] /* follow-up retarget: line 1 is the serial. Was: .trim() */, '6');
  write(S.sig, sigFile(O, 5, [A.address]));
  assert.equal(await errCode(() => src.get()), 'approved_wallets_rollback', 'the old serial-5 list replayed after 6');
  write(S.sig, sigFile(N, 99, [A.address]));
  await errCode(() => src.get());
  assert.equal(readFileSync(S.serial, 'utf8').split('\n')[0] /* follow-up retarget: line 1 is the serial. Was: .trim() */, '6', 'a refused signature never moves the serial');
  // file rules and settings
  write(S.sig, sigFile(O, 7, [A.address]), 0o620);
  assert.equal(await errCode(() => src.get()), 'approved_wallets_invalid', 'a signature file writable by group');
  chmodSync(S.sig, 0o600);
  const link = path.join(S.dir, 'link.sig'); symlinkSync(S.sig, link);
  assert.equal(await errCode(() => S.make({ signatureFile: link }).get()), 'approved_wallets_invalid', 'a signature file that is a symlink');
  unlinkSync(S.serial); mkdirSync(S.serial);
  assert.equal(await errCode(() => src.get()), 'approved_wallets_invalid', 'the serial cannot be kept (fails closed)');
  rmSync(S.serial, { recursive: true });
  for (const [bad, why] of [[{ ownerAddresses: [] }, 'empty ownerAddresses'], [{ ownerAddresses: ['nope'] }, 'a bad owner address'], [{ site: 'not a url' }, 'a bad site'],
    [{ serialFile: 'relative.serial' }, 'a relative serialFile'], [{ serialFile: undefined }, 'no serialFile'], [{ signatureFile: 'relative.sig' }, 'a relative signatureFile']]) {
    assert.throws(() => S.make(bad), (e) => e.code === 'approved_wallets_invalid', why);
  }
  for (const k of ['ownerAddresses', 'signatureFile', 'serialFile', 'site']) {
    assert.throws(() => SV.localApprovedWallets({ mode: 'wallets', addresses: [A.address], [k]: k === 'ownerAddresses' ? [O.address] : k === 'site' ? SITE : '/x' }), (e) => e.code === 'approved_wallets_invalid', `${k} without requireSigned`);
  }
  // Approved Wallets + TOKEN: the Token is signed
  const S2 = signedSource({ mode: 'wallets_token', addresses: [A.address], assets: ['TOKENLOCK'], ownerAddresses: [O.address] });
  write(S2.sig, sigFile(O, 1, [A.address], { mode: 'wallets_token', tokens: ['TOKENLOCK'] }));
  assert.equal(await errCode(() => S2.make().get()), 'ok', 'Approved Wallets + TOKEN, signed with its Token');
  assert.equal(await errCode(() => S2.make({ assets: ['PEPECASH'] }).get()), 'approved_wallets_bad_signature', 'another Token: refused until signed again');
});

test('3d. parseApprovedWalletsSignature: the same rules as PHP', () => {
  assert.deepEqual(SV.parseApprovedWalletsSignature('﻿# c\r\nserial: 12\r\nsignature: AbC=\r\n'), { serial: 12, signature: 'AbC=' });
  for (const bad of ['serial: 1', 'signature: x', 'serial: 01\nsignature: x', 'serial: 1\nserial: 2\nsignature: x', 'serial: 1\nsignature: x\nsigner: y', 'serial: 9007199254740992\nsignature: x', 42, null]) {
    assert.equal(SV.parseApprovedWalletsSignature(bad), null, JSON.stringify(bad));
  }
});

// ------------------------------------------------------------------ 0.6.12 follow-up
test('F2. a Token only pass from tokenSelfVerify: selfVerifyIdentity with the fingerprint allows it, without refuses it; checkPass allows it', async () => {
  const H = wallet();
  const fetch = async () => new Response(JSON.stringify({ result: [{ asset: 'TOKENLOCK', quantity_normalized: '1' }], result_count: 1 }), { status: 200 });
  const tl = SV.tokenSelfVerify({ site: SITE, store: SV.memoryNonceStore(), passSecret: SECRET, assets: ['TOKENLOCK'], tokenCheck: { servers: [{ type: 'counterparty-v2', url: 'https://node.example', name: 'n' }], cacheSeconds: 0, fetch } });
  const c = await tl.challenge();
  const r = await tl.verify({ challenge_id: c.challenge_id, address: H.address, signature: signLegacy(H.priv, c.message) });
  assert.equal(r.ok, true);
  const fp = SV.passFingerprint(null, { mode: 'token', tokens: ['TOKENLOCK'] });
  assert.equal(await selfVerifyIdentity({ passSecret: SECRET, site: SITE, fingerprint: fp })(r.pass), H.address, 'with the Token only fingerprint: allowed');
  assert.equal(await selfVerifyIdentity({ passSecret: SECRET, site: SITE })(r.pass), null, 'without it: refused');
  assert.equal((await SV.verifyLocalPass(r.pass, { passSecret: SECRET, site: SITE, identityOnly: true })).code, 'pass_policy_changed', 'plain verifyLocalPass: pass_policy_changed (fails closed)');
  assert.equal((await tl.checkPass(r.pass)).ok, true, 'checkPass: allowed');
  assert.equal((await SV.tokenRecheck(r.pass, { passSecret: SECRET, site: SITE, assets: ['TOKENLOCK'], recheckHoldingsSeconds: 0, tokenCheck: { servers: [{ type: 'counterparty-v2', url: 'https://node.example', name: 'n' }], cacheSeconds: 0, fetch } })).ok, true, 'tokenRecheck: allowed');
});

test('F6. a pass whose f is not 32 hex characters is refused with pass_policy_changed and never throws', async () => {
  const i = Date.now();
  const good = SV.passFingerprint(null);
  for (const f of ['é'.repeat(32), 'é' + good.slice(1), good.toUpperCase(), good + '0', good.slice(1), 'g'.repeat(32), 42, null, ['x']]) {
    const pass = SV.issuePass({ sub: 'bc1qholder', h: [], k: null, n: 'n'.repeat(32), s: SITE, i, e: i + 600e3, f }, SECRET);
    let v;
    await assert.doesNotReject(async () => { v = await SV.verifyLocalPass(pass, { passSecret: SECRET, identityOnly: true, site: SITE }); }, JSON.stringify(f));
    assert.deepEqual([v.valid, v.code], [false, 'pass_policy_changed'], JSON.stringify(f));
  }
});

test('F3. serial file: missing = first use; empty, garbage or symlink refused; temp + rename; a stray temp file ignored', async () => {
  const O = wallet(), A = wallet();
  const S = signedSource({ addresses: [A.address], ownerAddresses: [O.address] });
  const hash = (serial, addrs) => createHash('sha256').update(SV.approvedWalletsText({ serial, site: SITE, mode: 'wallets', addresses: addrs })).digest('hex');
  write(S.sig, sigFile(O, 5, [A.address]));
  assert.equal(await errCode(() => S.make().get()), 'ok', 'missing serial file: first use');
  assert.equal(readFileSync(S.serial, 'utf8'), `5\n${hash(5, [A.address])}\n`, 'serial and SHA-256 of the signed text');
  assert.equal(statSync(S.serial).mode & 0o777, 0o600);
  writeFileSync(path.join(S.dir, '.approved-wallets.serial.deadbeef0000.tmp'), '9');
  assert.equal(await errCode(() => S.make().get()), 'ok', 'a stray partial temp file is ignored');
  const ino = statSync(S.serial).ino;
  write(S.sig, sigFile(O, 6, [A.address]));
  assert.equal(await errCode(() => S.make().get()), 'ok', 'higher serial');
  assert.notEqual(statSync(S.serial).ino, ino, 'replaced by rename (a new inode)');
  for (const [bad, label] of [['', 'empty'], ['\n', 'only a newline'], ['7', 'no newline'], ['x\n', 'garbage'], ['6\nnothex\n', 'bad hash line']]) {
    writeFileSync(S.serial, bad);
    assert.equal(await errCode(() => S.make().get()), 'approved_wallets_invalid', `${label}: refused, never serial 0`);
  }
  unlinkSync(S.serial);
  const other = path.join(S.dir, 'elsewhere'); writeFileSync(other, '1\n'); symlinkSync(other, S.serial);
  assert.equal(await errCode(() => S.make().get()), 'approved_wallets_invalid', 'symlink refused');
});

test('F4. serial and content: same text accepted, other text at the same serial refused, old format upgraded once, higher stored; parallel ends at the highest', async () => {
  const O = wallet(), A = wallet(), B = wallet();
  const S = signedSource({ ownerAddresses: [O.address] });
  const hash = (serial, addrs) => createHash('sha256').update(SV.approvedWalletsText({ serial, site: SITE, mode: 'wallets', addresses: addrs })).digest('hex');
  const at = (addrs) => S.make({ addresses: addrs });
  write(S.sig, sigFile(O, 3, [A.address]));
  assert.equal(await errCode(() => at([A.address]).get()), 'ok');
  write(S.sig, sigFile(O, 3, [A.address]));
  assert.equal(await errCode(() => at([A.address]).get()), 'ok', 'same serial, same text (a new signature)');
  write(S.sig, sigFile(O, 3, [A.address, B.address]));
  assert.equal(await errCode(() => at([A.address, B.address]).get()), 'approved_wallets_rollback', 'same serial, other content, validly signed');
  assert.equal(readFileSync(S.serial, 'utf8'), `3\n${hash(3, [A.address])}\n`, 'unchanged');
  writeFileSync(S.serial, '3\n');
  assert.equal(await errCode(() => at([A.address, B.address]).get()), 'ok', 'no hash kept: accepted once');
  assert.equal(readFileSync(S.serial, 'utf8'), `3\n${hash(3, [A.address, B.address])}\n`, 'and the hash stored');
  write(S.sig, sigFile(O, 3, [A.address]));
  assert.equal(await errCode(() => at([A.address]).get()), 'approved_wallets_rollback', 'then other content at 3 is refused');
  // parallel in one process: serials 4..15 at once end at 15
  const files = [];
  for (let n = 4; n <= 15; n++) { const f = path.join(S.dir, `s${n}.sig`); write(f, sigFile(O, n, [A.address])); files.push([n, f]); }
  files.sort(() => Math.random() - 0.5);
  const got = await Promise.all(files.map(([n, f]) => errCode(() => S.make({ addresses: [A.address], signatureFile: f }).get()).then((c) => [n, c])));
  assert.ok(got.every(([, c]) => c === 'ok' || c === 'approved_wallets_rollback'), JSON.stringify(got));
  assert.equal(readFileSync(S.serial, 'utf8').split('\n')[0], '15', 'ends at the highest serial');
  assert.equal(readFileSync(S.serial, 'utf8'), `15\n${hash(15, [A.address])}\n`);
});

test('F7. the serial file must end exactly: an extra trailing newline or whitespace is refused (same as PHP)', async () => {
  const O = wallet(), A = wallet();
  const S = signedSource({ ownerAddresses: [O.address] });
  const h = (serial) => createHash('sha256').update(SV.approvedWalletsText({ serial, site: SITE, mode: 'wallets', addresses: [A.address] })).digest('hex');
  write(S.sig, sigFile(O, 7, [A.address]));
  const at = () => S.make({ addresses: [A.address] });
  for (const [bad, label] of [
    ['7\n\n', 'a legacy-looking file with an extra newline ("7\\n\\n")'],
    ['7\n' + h(7) + '\n\n', 'a new-format file with an extra trailing newline'],
    ['7\n' + h(7) + '\n ', 'a new-format file with trailing whitespace'],
    ['7\n ', 'a legacy-looking file with trailing whitespace'],
    ['7 \n', 'a serial followed by a space'],
    ['7\r\n', 'a CRLF serial line'],
  ]) {
    writeFileSync(S.serial, bad);
    assert.equal(await errCode(() => at().get()), 'approved_wallets_invalid', label + ': refused (approved_wallets_invalid)');
    assert.equal(readFileSync(S.serial, 'utf8'), bad, label + ': the file is not rewritten');
  }
  writeFileSync(S.serial, '7\n' + h(7) + '\n');
  assert.equal(await errCode(() => at().get()), 'ok', 'valid new format, same serial and text: accepted');
  assert.equal(readFileSync(S.serial, 'utf8'), '7\n' + h(7) + '\n', 'valid new format: unchanged');
  writeFileSync(S.serial, '7\n');
  assert.equal(await errCode(() => at().get()), 'ok', 'valid legacy one-line file: the same serial is accepted once');
  assert.equal(readFileSync(S.serial, 'utf8'), '7\n' + h(7) + '\n', 'valid legacy: the hash is stored');
});
