// PHP drop-in 0.6.7 (copyfix, 5 Dec 2026): Approved Wallets + TOKEN card heading, Token only footnote.
// npm stays 0.6.6. Written with the change, so not an independent review. Offline.
//   C1 wallets_token heading is "Approved Wallets + TOKEN"; wallets heading stays "Approved Wallets only".
//   C2 Token only footnote says "held a Token on Bitcoin".
//   C3 npm stays 0.6.6; PHP drop-in is 0.6.7; signed line unchanged and byte-identical in Node and PHP.
//   U1 undo pack: every copyfix-modified file turns back into the exact 8664824 bytes; undoR31i peels copyfix first.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { COPYFIX_BASE, COPYFIX_BASE_TREE, COPYFIX_FILES, COPYFIX_NEW_FILES, COPYFIX_BASE_SHA256, undoCopyfix, copyfixBase } from './lib/copyfix-undo.mjs';
import { undoR31i, r31iBase, R31I_FILES } from './lib/r31i-undo.mjs';
import { R38_BASE } from './lib/r38-undo.mjs'; // r38 retarget (0.6.9): U1 file lists are copyfix's own range (8664824..39fce9b)

const ROOT = new URL('..', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const git = (...a) => execFileSync('git', a, { cwd: ROOT, encoding: 'utf8' });
const hasPhp = (() => { try { execFileSync('php', ['-v'], { stdio: 'ignore' }); return true; } catch { return false; } })();

// r36 retarget (npm 0.6.8). Was: test('C3 npm stays 0.6.6; PHP drop-in is 0.6.7', () => {
// r38 retarget (0.6.9). Was: test('C3 npm is 0.6.8; PHP drop-in is 0.6.7', () => {
test('C3 npm is 0.6.9; PHP drop-in is 0.6.9', () => {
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
  // r38 retarget (0.6.9). Was: assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.7'\);/);
  assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.14'\);/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // r38 retarget (0.6.9). Was: assert.match(read('php/tokenlock/signin.js'), /window\.TokenlockSignIn = \{ version: '0\.6\.7',/);
  assert.match(read('php/tokenlock/signin.js'), /window\.TokenlockSignIn = \{ version: '0\.6\.14',/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  for (const f of ['verify.php', 'challenge.php', 'signin-ui.php', 'signin.php', 'signin.js']) {
    // r38 retarget (0.6.9). Was: assert.match(read('php/tokenlock/' + f), /TOKENLOCK PHP drop-in 0\.6\.7:/, f);
    assert.match(read('php/tokenlock/' + f), /TOKENLOCK PHP drop-in 0\.6\.14:/, f); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  }
  // r36 retarget (npm 0.6.8). Was: assert.ok(read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.6**, PHP drop-in **0.6.7**.'));
  // r38 retarget (0.6.9). Was: assert.ok(read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.8**, PHP drop-in **0.6.8**.'));
  assert.ok(read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.14**, PHP drop-in **0.6.14**.')); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // r38 retarget (0.6.9). Was: assert.ok(read('php/README.md').includes('## Upgrading to 0.6.7 (current)'));
  assert.ok(read('php/README.md').includes('## Upgrading to 0.6.14 (current)')); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
});

test('C1 and C2 the two new strings; wallets heading unchanged', () => {
  const ui = read('php/tokenlock/signin-ui.php');
  assert.match(ui, /if \(\$mode === TOKENLOCK_UI_MODE_WALLETS_TOKEN\) \{[\s\S]*?'heading' => 'Approved Wallets \+ TOKEN'/);
  assert.match(ui, /if \(\$mode === TOKENLOCK_UI_MODE_WALLETS\) \{[\s\S]*?'heading' => 'Approved Wallets only'/);
  assert.equal((ui.match(/'heading' => 'Approved Wallets only'/g) || []).length, 1);
  assert.equal((ui.match(/'heading' => 'Approved Wallets \+ TOKEN'/g) || []).length, 1);
  assert.match(ui, /'note' => 'A pass proves you held a Token on Bitcoin when you signed in\. It does not prove who you are\.'/);
  assert.doesNotMatch(ui, /'note' => 'A pass proves you held a token on Bitcoin when you signed in/);
});

test('C3 signed line unchanged and byte-identical in Node and PHP', () => {
  const line = 'Requires: an approved wallet';
  const ts = read('src/self-verify/index.ts');
  const php = read('php/tokenlock/self-verify.php');
  assert.equal(ts.split(line).length, 2);
  assert.equal(php.split(line).length, 2);
  // the exact quote in both files (the signed protocol text, not a comment paraphrase)
  assert.match(ts, /reads "Requires: an approved wallet"/);
  assert.match(php, /reads "Requires: an approved wallet"/);
});

test('U1 copyfix undo pack: every copyfix-modified file turns back into the exact 8664824 bytes; new files apart; undoR31i peels copyfix first', () => {
  assert.equal(git('rev-parse', COPYFIX_BASE + '^{tree}').trim(), COPYFIX_BASE_TREE);
  for (const f of COPYFIX_FILES) {
    const b = copyfixBase(f);
    assert.equal(sha256(b), COPYFIX_BASE_SHA256[f], f);
    assert.equal(undoCopyfix(f), b, f);
    assert.notEqual(read(f), b, f + ' changed');
  }
  for (const f of COPYFIX_NEW_FILES) { assert.ok(existsSync(new URL(f, ROOT)), f); assert.ok(!COPYFIX_FILES.includes(f), f); }
  // r38 retarget (0.6.9). Was: assert.deepEqual(git('diff', '--name-only', '--diff-filter=M', COPYFIX_BASE).split('\n').filter(Boolean).sort(), [...COPYFIX_FILES].sort());
  assert.deepEqual(git('diff', '--name-only', '--diff-filter=M', COPYFIX_BASE, R38_BASE).split('\n').filter(Boolean).sort(), [...COPYFIX_FILES].sort());
  // r38 retarget (0.6.9). Was: assert.deepEqual(git('diff', '--name-only', '--diff-filter=A', COPYFIX_BASE).split('\n').filter(Boolean).sort(), [...COPYFIX_NEW_FILES].sort());
  assert.deepEqual(git('diff', '--name-only', '--diff-filter=A', COPYFIX_BASE, R38_BASE).split('\n').filter(Boolean).sort(), [...COPYFIX_NEW_FILES].sort());
  for (const f of R31I_FILES) assert.equal(undoR31i(f), r31iBase(f), 'chain to fb87a7c: ' + f);
});

test('P the PHP twin passes', { skip: !hasPhp && 'php not on PATH' }, () => {
  assert.match(execFileSync('php', [new URL('php/test/sdk-copyfix-067.php', ROOT).pathname], { encoding: 'utf8' }), /\n\d+ passed, 0 failed\n$/);
});
