// npm and PHP drop-in 0.6.6 (r31i). Written with the change by the same author, so not an independent review.
// Offline; no dist/ needed (Node strings are read from src/, buildMessage is run from src/ with stripTypeScriptTypes).
//   V1 versions: npm 0.6.6 (package.json, lock top level, src/core.ts VERSION, the worker example); PHP drop-in 0.6.6
//   V2 self-verify reasons twinned: not_registered and the Approved Wallets policy_required text are the same in Node and
//      PHP (both recased together); the signed line "Requires: an approved wallet" unchanged and byte-identical
//   V3 npm prose: README.md, docs/self-verify-spec.md and the examples say "Approved Wallet(s)"; the only lowercase
//      "approved wallet" left is the quoted signed line; README names npm 0.6.6 and PHP drop-in 0.6.6 as current
//   C1 P1 (test debt): the 0.6.3 → d38d99c docs pack inverts its 9 files to the exact 32693b5 bytes, and undoSdk063 runs it
//   C2 O2 / O4 (test debt): see test/default-origin-051.test.mjs (retargeted); the O4 exemption names one line only
//   U1 r31i undo pack: every r31i-modified file turns back into the exact fb87a7c bytes; undoR31h peels r31i first
//   P  the PHP twin php/test/sdk-r31i-signin-errors.php passes (needs php)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { stripTypeScriptTypes } from 'node:module';
import { R31I_BASE, R31I_BASE_TREE, R31I_FILES, R31I_NEW_FILES, R31I_BASE_SHA256, undoR31i, r31iBase } from './lib/r31i-undo.mjs';
import { COPYFIX_BASE, COPYFIX_BASE_TREE } from './lib/copyfix-undo.mjs'; // copyfix (0.6.7): U1 file lists are r31i's own range
import { R38_BASE } from './lib/r38-undo.mjs'; // r38 retarget (0.6.9): V3 copy scan ends at 39fce9b (test/release-069-r38 R3 scans the 0.6.9 text)
import { undoR31h, r31hBase, R31H_FILES } from './lib/r31h-undo.mjs';
import { SDK064DOCS_FILES, undoSdk064docs, sdk064docsBase, sdk064docsTop, SDK064DOCS_BASE_SHA256 } from './lib/sdk064docs-undo.mjs';

const ROOT = new URL('..', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const git = (...a) => execFileSync('git', a, { cwd: ROOT, encoding: 'utf8', maxBuffer: 1 << 26 });
const hasPhp = (() => { try { execFileSync('php', ['-v'], { stdio: 'ignore' }); return true; } catch { return false; } })();
const php = (code, ...args) => execFileSync('php', ['-r', code, ...args], { encoding: 'utf8' });
const SV = new URL('php/tokenlock/self-verify.php', ROOT).pathname;

// copyfix (0.6.7). Was: test('V1 npm 0.6.6 and PHP drop-in 0.6.6', () => {
// r36 retarget (npm 0.6.8). Was: test('V1 npm stays 0.6.6; PHP drop-in is 0.6.7', () => {
// r38 retarget (0.6.9). Was: test('V1 npm is 0.6.8; PHP drop-in is 0.6.7', () => {
test('V1 npm is 0.6.9; PHP drop-in is 0.6.9', () => {
  // r36 retarget (npm 0.6.8). Was: assert.equal(JSON.parse(read('package.json')).version, '0.6.6');
  // r38 retarget (0.6.9). Was: assert.equal(JSON.parse(read('package.json')).version, '0.6.8');
  assert.equal(JSON.parse(read('package.json')).version, '0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // r36 retarget (npm 0.6.8). Was: const lock = JSON.parse(read('package-lock.json')); assert.equal(lock.version, '0.6.6'); assert.equal(lock.packages[''].version, '0.6.6');
  // r38 retarget (0.6.9). Was: const lock = JSON.parse(read('package-lock.json')); assert.equal(lock.version, '0.6.8'); assert.equal(lock.packages[''].version, '0.6.8');
  const lock = JSON.parse(read('package-lock.json')); assert.equal(lock.version, '0.6.14'); assert.equal(lock.packages[''].version, '0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // r36 retarget (npm 0.6.8). Was: assert.match(read('src/core.ts'), /export const VERSION = '0\.6\.6';/);
  // r38 retarget (0.6.9). Was: assert.match(read('src/core.ts'), /export const VERSION = '0\.6\.8';/);
  assert.match(read('src/core.ts'), /export const VERSION = '0\.6\.14';/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // r36 retarget (npm 0.6.8). Was: assert.match(read('examples/cloudflare-worker/worker.js'), /const VERSION = '0\.6\.6';/);
  // r38 retarget (0.6.9). Was: assert.match(read('examples/cloudflare-worker/worker.js'), /const VERSION = '0\.6\.8';/);
  assert.match(read('examples/cloudflare-worker/worker.js'), /const VERSION = '0\.6\.14';/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // copyfix (0.6.7). Was: define TOKENLOCK_PHP 0.6.6
  // r38 retarget (0.6.9). Was: assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.7'\);/);
  assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.14'\);/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // copyfix (0.6.7). Was: version: '0.6.6'
  // r38 retarget (0.6.9). Was: assert.match(read('php/tokenlock/signin.js'), /window\.TokenlockSignIn = \{ version: '0\.6\.7',/);
  assert.match(read('php/tokenlock/signin.js'), /window\.TokenlockSignIn = \{ version: '0\.6\.14',/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // copyfix (0.6.7). Was: TOKENLOCK PHP drop-in 0.6.6:
  // r38 retarget (0.6.9). Was: for (const f of ['verify.php', 'challenge.php', 'signin-ui.php', 'signin.php', 'signin.js']) assert.match(read('php/tokenlock/' + f), /TOKENLOCK PHP drop-in 0\.6\.7:/, f);
  for (const f of ['verify.php', 'challenge.php', 'signin-ui.php', 'signin.php', 'signin.js']) assert.match(read('php/tokenlock/' + f), /TOKENLOCK PHP drop-in 0\.6\.14:/, f); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // only the lock's own two version fields moved
  const d = git('diff', '-U0', R31I_BASE, '--', 'package-lock.json').split('\n').filter((l) => /^[+-] /.test(l));
  // r36 retarget (npm 0.6.8). Was: assert.deepEqual([...d].sort(), ['-  "version": "0.6.5",', '-      "version": "0.6.5",', '+  "version": "0.6.6",', '+      "version": "0.6.6",'].sort());
  // r38 retarget (0.6.9). Was: assert.deepEqual([...d].sort(), ['-  "version": "0.6.5",', '-      "version": "0.6.5",', '+  "version": "0.6.8",', '+      "version": "0.6.8",'].sort());
  assert.deepEqual([...d].sort(), ['-  "version": "0.6.5",', '-      "version": "0.6.5",', '+  "version": "0.6.14",', '+      "version": "0.6.14",'].sort()); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
});

test('V2 reasons twinned (not_registered, policy_required); the signed line unchanged and byte-identical in Node and PHP', { skip: !hasPhp && 'php not on PATH' }, () => {
  const ts = read('src/self-verify/index.ts');
  const nodeNotReg = ts.match(/ {2}not_registered: '([^']+)',/)[1];
  const nodeNeed = ts.match(/const WALLETS_NEED_POLICY = '([^']+)';/)[1];
  assert.equal(nodeNotReg, 'This wallet is not an Approved Wallet for this site.');
  assert.equal(nodeNeed, 'This sign-in is for Approved Wallets, and no access policy is configured to list them.');
  assert.equal(php(`require '${SV}'; echo tokenlock_sv_reasons()['not_registered'];`), nodeNotReg);
  assert.ok(read('php/tokenlock/self-verify.php').includes(`'reason' => '${nodeNeed}'`), 'PHP policy_required reason = Node');
  // every reason PHP and Node both define reads the same (the shared table)
  // 0.6.12 follow-up retarget: the string may hold an escaped quote (pass_policy_changed: 'This site\\'s ...'), so the
  // pattern reads escapes and unescapes them. Was: .matchAll(/ ([a-z_]+): '([^']*)'/g)].map((m) => [m[1], m[2]])
  const nodeR = Object.fromEntries([...ts.slice(ts.indexOf('const REASONS'), ts.indexOf('};', ts.indexOf('const REASONS'))).matchAll(/ ([a-z_]+): '((?:[^'\\]|\\.)*)'/g)].map((m) => [m[1], m[2].replace(/\\(.)/g, '$1')]));
  const phpR = JSON.parse(php(`require '${SV}'; echo json_encode(tokenlock_sv_reasons());`));
  for (const k of Object.keys(nodeR).filter((k) => k in phpR && !/bad_resource|bad_secret|bad_input|policy_required/.test(k))) assert.equal(phpR[k], nodeR[k], k);
  // the signed line: unchanged, and Node and PHP build the same bytes for every mode
  const i = ts.indexOf('export function buildMessage('), j = ts.indexOf('\n}\n', i) + 2;
  const buildMessage = new Function(stripTypeScriptTypes(ts.slice(i, j).replace('export ', '')) + '\nreturn buildMessage;')();
  const REC = { site: 'https://shop.example', nonce: '0'.repeat(32), issued_at: '2026-12-05T15:00:00.000Z', expires_at: '2026-12-05T15:10:00.000Z' };
  assert.equal(buildMessage({ ...REC, assets: [], any_name: false }).split('\n')[2], 'Requires: an approved wallet');
  assert.match(ts, /const req = !r\.assets\.length && !r\.any_name \? 'an approved wallet' :/); assert.match(read('php/tokenlock/self-verify.php'), /\$req = \$wallets \? 'an approved wallet'/);
  for (const [assets, any] of [[[], false], [['GOTPROOF'], false], [['A', 'B'], true], [[], true]]) {
    assert.equal(php(`require '${SV}'; echo tokenlock_sv_build_message(json_decode($argv[1], true));`, JSON.stringify({ ...REC, assets, any_name: any })), buildMessage({ ...REC, assets, any_name: any }));
  }
});

// r36 retarget (npm 0.6.8). Was: test('V3 npm prose says "Approved Wallet(s)"; README names 0.6.6 as current', () => {
// r38 retarget (0.6.9). Was: test('V3 npm prose says "Approved Wallet(s)"; README names 0.6.8 as current', () => {
test('V3 npm prose says "Approved Wallet(s)"; README names 0.6.9 as current', () => {
  for (const f of ['README.md', 'docs/self-verify-spec.md', 'examples/self-verify-enterprise.mjs', 'php/README.md', 'src/self-verify/index.ts']) {
    const lines = read(f).split('\n').filter((l) => /approved wallet|Approved wallet/.test(l));
    const before = new Set((R31I_FILES.includes(f) ? r31iBase(f) : read(f)).split('\n'));
    // left on purpose: an unchanged line that also says registered_keys / registered key(s) (recasing it would put that
    // text into the added lines that the copy scans read, sdk-063 P3 and V3 below; those scans stay as strict as they are)
    for (const l of lines) assert.ok(/an approved wallet/.test(l) || (/registered[ _]keys?/.test(l) && before.has(l)), `${f}: only the quoted signed line (or an unchanged registered_keys line) may be lowercase: ${l.trim()}`);
  }
  // copyfix (0.6.7). Was: PHP drop-in **0.6.6**.
  // r36 retarget (npm 0.6.8). Was: assert.ok(read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.6**, PHP drop-in **0.6.7**.'));
  // r38 retarget (0.6.9). Was: assert.ok(read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.8**, PHP drop-in **0.6.8**.'));
  assert.ok(read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.14**, PHP drop-in **0.6.14**.')); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  assert.ok(!read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.5**, PHP drop-in **0.6.4**.'), 'the stale current-release line is gone');
  // copyfix (0.6.7). Was: /^# Changelog\n\n## 0.6.6 (npm: …)\n[\s\S]*?\n## PHP drop-in 0.6.6 (…)/
  // r38 retarget (0.6.9). Was: assert.match(read('CHANGELOG.md'), /^# Changelog\n\n## PHP drop-in 0\.6\.7 \(copy: Approved Wallets \+ TOKEN heading; Token only footnote\)\n[\s\S]*?\n## 0\.6\.6 \(npm: self-verify reasons in Approved Wallets wording; docs recased\)\n[\s\S]*?\n## PHP drop-in 0\.6\.6 \(sign-in errors that name the cause\)\n/);
  // h0610 retarget (0.6.10 candidate): an Unreleased 0.6.10 section may come first. Was:
  //   assert.match(read('CHANGELOG.md'), /^# Changelog\n\n## 0\.6\.9 \(npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n## PHP drop-in 0\.6\.8 \(local sign-in log[^\n]*\)\n[\s\S]*?\n## PHP drop-in 0\.6\.7 \(copy: Approved Wallets \+ TOKEN heading; Token only footnote\)\n[\s\S]*?\n## 0\.6\.6 \(npm: self-verify reasons in Approved Wallets wording; docs recased\)\n[\s\S]*?\n## PHP drop-in 0\.6\.6 \(sign-in errors that name the cause\)\n/);
  assert.match(read('CHANGELOG.md'), /^# Changelog\n\n(## 0\.6\.14 \(npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n)?(## 0\.6\.12 \(npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n)?(## 0\.6\.11 \(npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n)?(## 0\.6\.10 \(2026-12-09, npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n)?## 0\.6\.9 \(npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n## PHP drop-in 0\.6\.8 \(local sign-in log[^\n]*\)\n[\s\S]*?\n## PHP drop-in 0\.6\.7 \(copy: Approved Wallets \+ TOKEN heading; Token only footnote\)\n[\s\S]*?\n## 0\.6\.6 \(npm: self-verify reasons in Approved Wallets wording; docs recased\)\n[\s\S]*?\n## PHP drop-in 0\.6\.6 \(sign-in errors that name the cause\)\n/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: no 0.6.13 group
  // r38 retarget (0.6.9). Was: const added = git('diff', '-U0', R31I_BASE, '--', 'README.md', 'docs', 'CHANGELOG.md', 'php/README.md', 'php/tokenlock', 'src').split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).join('\n');
  const added = git('diff', '-U0', R31I_BASE, R38_BASE, '--', 'README.md', 'docs', 'CHANGELOG.md', 'php/README.md', 'php/tokenlock', 'src').split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).join('\n');
  assert.doesNotMatch(added, /registered key|Counterparty|Prove It Onchain|we check|we do the token check|2FA/i);
  assert.doesNotMatch(added.replace(/XCP Wallet/g, ''), /\bXCP\b/);
  assert.doesNotMatch(added, /\btoken[- ]only\b/, 'Token only takes a capital T');
});

test('C1 P1: the 0.6.3 → d38d99c docs pack inverts its 9 files to the exact 32693b5 bytes; undoSdk063 runs it', () => {
  assert.deepEqual([...SDK064DOCS_FILES].sort(), ['CHANGELOG.md', 'README.md', 'examples/cloudflare-worker/worker.js', 'package-lock.json', 'package.json', 'php/README.md', 'src/core.ts', 'test/default-origin-051.test.mjs', 'test/sdk-063-review-fixes.test.mjs']);
  for (const f of SDK064DOCS_FILES) {
    const b = sdk064docsBase(f); assert.equal(sha256(b), SDK064DOCS_BASE_SHA256[f], f);
    assert.equal(undoSdk064docs(f, sdk064docsTop(f)), b, f);
    assert.equal(undoSdk064docs(f, b), b, f + ': the 32693b5 text passes through');
  }
  assert.match(git('rev-parse', '32693b5^{tree}').trim(), /^11cc0817/, '32693b5 has the 0.6.3 tree (11cc0817, the same as 8b771757)');
  assert.match(read('test/lib/sdk063-undo.mjs'), /text = undoSdk064\(p, text\);[^\n]*\n {2}text = undoSdk064docs\(p, text\);/);
});

test('C2 O4: the exemption is one exact line in one file, and it is a negative check', () => {
  const t = read('test/default-origin-051.test.mjs');
  assert.match(t, /const NEG_FILE = 'php\/test\/dropin-ui-061\.php';/);
  assert.match(t, /assert\.equal\(negSeen, 1, /);
  const host = ['proveitonchain', '.com'].join('');
  const hits = read('php/test/dropin-ui-061.php').split('\n').filter((l) => l.includes(host));
  assert.equal(hits.length, 1); assert.match(hits[0], /^ok\(!preg_match\(/, 'the exempt line asserts absence');
});

test('U1 r31i undo pack: every r31i-modified file turns back into the exact fb87a7c bytes; new files apart; undoR31h peels r31i first', () => {
  assert.equal(git('rev-parse', R31I_BASE + '^{tree}').trim(), R31I_BASE_TREE);
  for (const f of R31I_FILES) { const b = r31iBase(f); assert.equal(sha256(b), R31I_BASE_SHA256[f], f); assert.equal(undoR31i(f), b, f); assert.notEqual(read(f), b, f + ' changed'); }
  for (const f of R31I_NEW_FILES) { assert.ok(existsSync(new URL(f, ROOT)), f); assert.ok(!R31I_FILES.includes(f), f); }
  // copyfix (0.6.7). Was: git('diff', '--name-only', '--diff-filter=M', R31I_BASE) / --diff-filter=A against the live tree.
  assert.equal(git('rev-parse', COPYFIX_BASE + '^{tree}').trim(), COPYFIX_BASE_TREE, 'copyfix base is v0.6.6 (8664824)');
  assert.deepEqual(git('diff', '--name-only', '--diff-filter=M', R31I_BASE, COPYFIX_BASE).split('\n').filter(Boolean).sort(), [...R31I_FILES].sort());
  assert.deepEqual(git('diff', '--name-only', '--diff-filter=A', R31I_BASE, COPYFIX_BASE).split('\n').filter(Boolean).sort(), [...R31I_NEW_FILES].sort());
  for (const f of R31H_FILES) assert.equal(undoR31h(f), r31hBase(f), 'chain to 530a8095: ' + f);
});

test('P the PHP twin passes', { skip: !hasPhp && 'php not on PATH' }, () => {
  assert.match(execFileSync('php', [new URL('php/test/sdk-r31i-signin-errors.php', ROOT).pathname], { encoding: 'utf8' }), /\n\d+ passed, 0 failed\n$/);
});
