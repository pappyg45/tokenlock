// 0.6.4: wording only. The Approved Wallets self-verify message starts with "Sign in with your wallet" (Node buildMessage
// and PHP tokenlock_sv_build_message, byte-identical); Token modes keep "Sign in with your Token"; line order unchanged.
// PHP drop-in copy: not_registered reads "not an Approved Wallet"; the XCP Wallet button reads "XCP Wallet".
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { undoSdk064, sdk064Base, sha256, SDK064_FILES, SDK064_BASE_SHA256, SDK064_NEW_FILES, SDK064_BASE } from './lib/sdk064-undo.mjs';
import { R31G_FILES } from './lib/r31g-undo.mjs'; import { R31H_FILES } from './lib/r31h-undo.mjs'; // r31h retarget: C4 file list
import { R31I_FILES } from './lib/r31i-undo.mjs'; // r31i retarget: C4 file list
import { H0610_FILES } from './lib/h0610-undo.mjs'; // h0610 retarget (0.6.10 candidate): the later-packs file list
import { R38_FILES } from './lib/r38-undo.mjs'; // r38 retarget (0.6.9): C4 file list

const ROOT = new URL('..', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const REC = { site: 'https://shop.example', nonce: '0'.repeat(32), issued_at: '2026-12-04T18:00:00.000Z', expires_at: '2026-12-04T18:10:00.000Z' };
const ORDER = ['Site', 'Requires', 'Via', 'Nonce', 'Issued', 'Expires'];

test('C1 Node buildMessage: wallets mode → "Sign in with your wallet"; Token modes → "Sign in with your Token"; the other lines and their order unchanged', async () => {
  const { buildMessage } = await import('../dist/self-verify.js');
  const w = buildMessage({ ...REC, assets: [], any_name: false }).split('\n');
  const t = buildMessage({ ...REC, assets: ['GOTPROOF'], any_name: false }).split('\n');
  const n = buildMessage({ ...REC, assets: [], any_name: true }).split('\n');
  assert.equal(w[0], 'Sign in with your wallet'); assert.equal(t[0], 'Sign in with your Token'); assert.equal(n[0], 'Sign in with your Token');
  for (const m of [w, t, n]) { assert.deepEqual(m.slice(1, 7).map((l) => l.split(':')[0]), ORDER); assert.equal(m[7], 'Signing proves you control this address. It moves no funds.'); assert.equal(m.length, 8); }
  assert.equal(w[2], 'Requires: an approved wallet'); assert.equal(w[3], 'Via: self-verify');
});

test('C2 PHP and Node build byte-identical messages for every mode (needs php)', async (tt) => {
  let php = true; try { execFileSync('php', ['-v'], { stdio: 'ignore' }); } catch { php = false; }
  if (!php) return tt.skip('php is not installed');
  const { buildMessage } = await import('../dist/self-verify.js');
  for (const [assets, any] of [[[], false], [['GOTPROOF'], false], [['A', 'B'], true], [[], true]]) {
    const node = buildMessage({ ...REC, assets, any_name: any });
    const code = `require ${JSON.stringify(new URL('php/tokenlock/self-verify.php', ROOT).pathname)}; echo tokenlock_sv_build_message(json_decode($argv[1], true));`;
    const out = execFileSync('php', ['-r', code, JSON.stringify({ ...REC, assets, any_name: any })], { encoding: 'utf8' });
    assert.equal(out, node, JSON.stringify([assets, any]));
  }
});

// r31g: was test('C3 sources: … versions 0.6.4', …): the PHP drop-in is 0.6.5 now
// r31i retarget (0.6.6). Was: test('C3 sources: Node and PHP pick the first line the same way; PHP copy (not_registered, XCP Wallet); PHP version 0.6.5', () => {
// copyfix (0.6.7). Was: test('C3 … PHP version 0.6.6', () => {
// r38 retarget (0.6.9). Was: test('C3 sources: Node and PHP pick the first line the same way; PHP copy (not_registered, XCP Wallet); PHP version 0.6.7', () => {
test('C3 sources: Node and PHP pick the first line the same way; PHP copy (not_registered, XCP Wallet); PHP version 0.6.9', () => {
  const ts = read('src/self-verify/index.ts');
  assert.match(ts, /return \[!r\.assets\.length && !r\.any_name \? 'Sign in with your wallet' : 'Sign in with your Token', `Site: \$\{r\.site\}`,/);
  const sv = read('php/tokenlock/self-verify.php');
  assert.match(sv, /\$wallets = !count\(\$assets\) && empty\(\$r\['any_name'\]\);/);
  assert.match(sv, /return implode\("\\n", array\(\$wallets \? 'Sign in with your wallet' : 'Sign in with your Token', 'Site: ' \. \$r\['site'\],/);
  assert.match(sv, /'not_registered' => 'This wallet is not an Approved Wallet for this site\.'/); assert.doesNotMatch(sv, /registered key for this site/);
  const js = read('php/tokenlock/signin.js');
  assert.match(js, /\{ id: 'xcpwallet', label: 'XCP Wallet', present:/); assert.doesNotMatch(js, /label: 'Bitcoin wallet'/);
  // r31g retarget. Was: assert.match(js, /TokenlockSignIn = \{ version: '0\.6\.4',/);
  // r31i retarget (0.6.6). Was: assert.match(js, /TokenlockSignIn = \{ version: '0\.6\.5',/);
  // copyfix (0.6.7). Was: assert.match(js, /TokenlockSignIn = \{ version: '0\\.6\\.6',/);
  // r38 retarget (0.6.9). Was: assert.match(js, /TokenlockSignIn = \{ version: '0\.6\.7',/);
  assert.match(js, /TokenlockSignIn = \{ version: '0\.6\.15',/); // 0.6.15 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // r31g retarget. Was: assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.4'\);/);
  // r31i retarget (0.6.6). Was: assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.5'\);/);
  // copyfix (0.6.7). Was: TOKENLOCK_PHP 0.6.6
  // r38 retarget (0.6.9). Was: assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.7'\);/);
  assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.15'\);/); // 0.6.15 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // r31i retarget (npm 0.6.6). Was: assert.equal(JSON.parse(read('package.json')).version, '0.6.5'); // 0.6.5 retarget (npm). Was: '0.6.4'
  // r36 retarget (npm 0.6.8). Was: assert.equal(JSON.parse(read('package.json')).version, '0.6.6');
  // r38 retarget (0.6.9). Was: assert.equal(JSON.parse(read('package.json')).version, '0.6.8');
  assert.equal(JSON.parse(read('package.json')).version, '0.6.15'); // 0.6.15 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
});

test('C4 undo pack: every modified file turns back into the exact published-main d38d99c bytes (was: 0.6.3 8b771757); new files listed apart', () => {
  // 0.6.5 rebase: the undo base is published main d38d99c (docs-only npm 0.6.4; PHP still 0.6.3), tree 53767b56. Was:
  //   assert.equal(execFileSync('git', ['rev-parse', '8b771757898438ad5d7277e1ccd7fda5867688de^{tree}'], …).trim(), '11cc0817…');
  assert.equal(execFileSync('git', ['rev-parse', SDK064_BASE + '^{tree}'], { cwd: ROOT, encoding: 'utf8' }).trim(), '53767b562e986237cded6610351ab0598791d451');
  for (const f of SDK064_FILES) { const b = sdk064Base(f); assert.equal(sha256(b), SDK064_BASE_SHA256[f], f); assert.equal(undoSdk064(f), b, f); }
  for (const f of SDK064_NEW_FILES) { assert.ok(existsSync(new URL(f, ROOT)), f); assert.ok(!SDK064_FILES.includes(f), f); }
  const changed = execFileSync('git', ['diff', '--name-only', '--diff-filter=M', SDK064_BASE], { cwd: ROOT, encoding: 'utf8' }).split('\n').filter(Boolean).sort(); // 0.6.5 rebase. Was: '8b771757…'
  // r31h retarget: r31h (the casing) also modifies two files no earlier pack touched (php/holders/index.php,
  // php/tokenlock/config.sample.php); every other modified file must be exactly a file of the later packs that existed at
  // d38d99c (undoSdk064 peels r31g and r31h first). Was: assert.deepEqual(changed, [...SDK064_FILES].sort());
  for (const f of SDK064_FILES) assert.ok(changed.includes(f), f + ' is modified');
  const atBase = (f) => { try { execFileSync('git', ['cat-file', '-e', `${SDK064_BASE}:${f}`], { cwd: ROOT, stdio: 'ignore' }); return true; } catch { return false; } };
  // r31i retarget: r31i's pack joins the later packs. Was: const later = [...new Set([...R31G_FILES, ...R31H_FILES])].filter(…).sort();
  // r38 retarget (0.6.9). Was: const later = [...new Set([...R31G_FILES, ...R31H_FILES, ...R31I_FILES])].filter((f) => !SDK064_FILES.includes(f) && atBase(f)).sort();
  // h0610 retarget (0.6.10 candidate). Was: const later = [...new Set([...R31G_FILES, ...R31H_FILES, ...R31I_FILES, ...R38_FILES])].filter((f) => !SDK064_FILES.includes(f) && atBase(f)).sort();
  const later = [...new Set([...R31G_FILES, ...R31H_FILES, ...R31I_FILES, ...R38_FILES, ...H0610_FILES])].filter((f) => !SDK064_FILES.includes(f) && atBase(f)).sort();
  assert.deepEqual(changed.filter((f) => !SDK064_FILES.includes(f)), later, 'every other modified file is exactly an r31g / r31h hunk file');
});
