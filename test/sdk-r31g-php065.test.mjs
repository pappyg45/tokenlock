// PHP drop-in 0.6.5 (r31g, item F2): wording only; npm stays 0.6.5. Written with the change by the same author (Claude),
// so not an independent review. Offline.
//   R1 npm unchanged: no JS / TS under src/, no dist input, package.json / lock / core VERSION / worker still 0.6.5; of the
//      npm-packed files only CHANGELOG.md changed (docs). The PHP drop-in is 0.6.5.
//   R2 README.md, php/README.md and examples: no "we check the list" / "we do the Token check"; php/README "Upgrading to
//      0.6.5 (current)"; CHANGELOG entry.
//   R3 undo pack: every r31g-modified file turns back into the exact cada27a9 bytes; undoSdk064 peels r31g first.
//   R4 php -l on every changed PHP file; the PHP test (php/test/sdk-r31g-php065.php) when php is on PATH.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { R31G_BASE, R31G_BASE_TREE, R31G_FILES, R31G_NEW_FILES, R31G_BASE_SHA256, undoR31g, r31gBase } from './lib/r31g-undo.mjs';
import { undoSdk064, SDK064_FILES } from './lib/sdk064-undo.mjs';
import { R31H_FILES, R31H_NEW_FILES } from './lib/r31h-undo.mjs'; // r31h retarget: R3 file lists
import { R31I_BASE, undoR31i } from './lib/r31i-undo.mjs'; // r31i retarget: this round's checks read the tree with r31i peeled (fb87a7c)

const ROOT = new URL('..', import.meta.url);
// r31i retarget: r31g's checks are about r31g's own changes, so they read each file with r31i's hunks peeled (the exact
// fb87a7c bytes, which test/sdk-r31i.test.mjs U1 proves) and diff against the committed r31h tree; the live 0.6.6 values
// are checked in test/sdk-r31i.test.mjs. Was: const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const read = (p) => undoR31i(p, readFileSync(new URL(p, ROOT), 'utf8'));
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const git = (...a) => execFileSync('git', a, { cwd: ROOT, encoding: 'utf8' });
// r31i retarget. Was: const changed = () => git('diff', '--name-only', R31G_BASE).split('\n').filter(Boolean);
const changed = () => git('diff', '--name-only', R31G_BASE, R31I_BASE).split('\n').filter(Boolean);
const hasPhp = (() => { try { execFileSync('php', ['-v'], { stdio: 'ignore' }); return true; } catch { return false; } })();

test('R1 npm stays 0.6.5 (no src/ or dist input changed); the PHP drop-in is 0.6.5', () => {
  const ch = changed();
  assert.deepEqual(ch.filter((f) => /^(src|examples|docs)\//.test(f) || /^(package(-lock)?\.json|tsconfig[^/]*\.json|tsup\.config\.[a-z]+)$/.test(f)), [], 'no JS / TS / build input');
  const packed = JSON.parse(read('package.json')).files;
  assert.deepEqual(ch.filter((f) => packed.some((p) => f === p || f.startsWith(p + '/'))), ['CHANGELOG.md'], 'of the npm-packed files only the changelog (docs)');
  assert.equal(JSON.parse(read('package.json')).version, '0.6.5');
  const lock = JSON.parse(read('package-lock.json')); assert.equal(lock.version, '0.6.5'); assert.equal(lock.packages[''].version, '0.6.5');
  assert.match(read('src/core.ts'), /export const VERSION = '0\.6\.5';/);
  assert.match(read('examples/cloudflare-worker/worker.js'), /const VERSION = '0\.6\.5';/);
  assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.5'\);/);
  assert.match(read('php/tokenlock/signin.js'), /window\.TokenlockSignIn = \{ version: '0\.6\.5',/);
  for (const f of ['verify.php', 'challenge.php', 'signin-ui.php', 'signin.php', 'signin.js']) assert.match(read('php/tokenlock/' + f), /TOKENLOCK PHP drop-in 0\.6\.5:/, f);
  assert.equal(read('README.md'), r31gBase('README.md'), 'README.md (npm-packed) unchanged');
});

test('R2 READMEs and examples: no "we check the list" / "we do the Token check"; php/README and CHANGELOG name PHP 0.6.5', () => {
  const walk = (d) => readdirSync(new URL(d, ROOT)).flatMap((n) => { const p = d + n; return statSync(new URL(p, ROOT)).isDirectory() ? walk(p + '/') : [p]; });
  for (const f of ['README.md', 'php/README.md', ...walk('examples/'), ...walk('php/tokenlock/'), 'php/holders/index.php']) {
    assert.doesNotMatch(read(f), /we check the list|we do the token check/i, f);
  }
  const p = read('php/README.md');
  assert.ok(p.includes('## Upgrading to 0.6.5 (current)\n\nCurrent release: **0.6.5** (PHP drop-in 0.6.5; npm SDK 0.6.5, unchanged).'));
  for (const s of ['"Sign in with your Token to continue. Nothing is paid or sent."', '"This page is only shown to wallets holding the Token."', '"This page is only shown to Approved Wallets."', 'Wallets holding the Token." (Approved Wallets + TOKEN)', '`signin.js?v=0.6.5`']) assert.ok(p.includes(s), s);
  assert.ok(p.includes('\n## Upgrading to 0.6.4\n\nRelease: **0.6.4**'), 'the 0.6.4 section stays, no longer "current"');
  assert.match(read('CHANGELOG.md'), /^# Changelog\n\n## PHP drop-in 0\.6\.5 \(wording: Token only sign-in page and granted pages; npm SDK stays 0\.6\.5\)\n/);
  // copy rules on the new text (README, PHP README, changelog, PHP sources)
  // r31i retarget: the diff ends at fb87a7c (r31h as merged). Was: const added = git('diff', '-U0', R31G_BASE, '--', …)
  const added = git('diff', '-U0', R31G_BASE, R31I_BASE, '--', 'README.md', 'php/README.md', 'CHANGELOG.md', 'php/tokenlock').split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).join('\n');
  assert.doesNotMatch(added, /registered key|Counterparty|Prove It Onchain|we check|we do the token check|2FA/i);
  assert.doesNotMatch(added.replace(/XCP Wallet/g, ''), /\bXCP\b/);
  assert.doesNotMatch(added, /\btoken[- ]only\b/, 'Token only takes a capital T'); assert.doesNotMatch(added, /Approved wallets/, 'Approved Wallets');
});

test('R3 undo pack: every r31g-modified file turns back into the exact cada27a9 bytes; new files listed apart; undoSdk064 peels r31g first', () => {
  assert.equal(git('rev-parse', R31G_BASE + '^{tree}').trim(), R31G_BASE_TREE);
  for (const f of R31G_FILES) { const b = r31gBase(f); assert.equal(sha256(b), R31G_BASE_SHA256[f], f); assert.equal(undoR31g(f), b, f); assert.notEqual(read(f), b, f + ' changed'); }
  for (const f of R31G_NEW_FILES) { assert.ok(existsSync(new URL(f, ROOT)), f); assert.ok(!R31G_FILES.includes(f), f); }
  // r31h retarget: r31h also modifies files r31g did not; they are exactly the r31h pack's other files (undoR31g peels r31h
  // first), and r31h adds its own new files. Was:
  //   assert.deepEqual(git('diff', '--name-only', '--diff-filter=M', R31G_BASE).split('\n').filter(Boolean).sort(), [...R31G_FILES].sort());
  //   assert.deepEqual(git('diff', '--name-only', '--diff-filter=A', R31G_BASE).split('\n').filter(Boolean).sort(), [...R31G_NEW_FILES].sort());
  // r31i retarget: against the committed r31h tree (r31i's own files are covered by its pack). Was:
  //   const mod = git('diff', '--name-only', '--diff-filter=M', R31G_BASE).split('\n').filter(Boolean).sort();
  const mod = git('diff', '--name-only', '--diff-filter=M', R31G_BASE, R31I_BASE).split('\n').filter(Boolean).sort();
  for (const f of R31G_FILES) assert.ok(mod.includes(f), f + ' is modified');
  assert.deepEqual(mod.filter((f) => !R31G_FILES.includes(f)), R31H_FILES.filter((f) => !R31G_FILES.includes(f) && !R31G_NEW_FILES.includes(f)).sort(), 'every other modified file is exactly an r31h-only hunk file');
  // r31i retarget. Was: assert.deepEqual(git('diff', '--name-only', '--diff-filter=A', R31G_BASE).split('\n').filter(Boolean).sort(), [...R31G_NEW_FILES, ...R31H_NEW_FILES].sort());
  assert.deepEqual(git('diff', '--name-only', '--diff-filter=A', R31G_BASE, R31I_BASE).split('\n').filter(Boolean).sort(), [...R31G_NEW_FILES, ...R31H_NEW_FILES].sort());
  // chained: undoSdk064 on a file both rounds changed reaches the same text as undoSdk064 on the cada27a9 file
  // (try / catch: on cada27a9 itself undoSdk064 already throws for test/sdk-063-review-fixes.test.mjs, a pre-existing
  // break of the 0.6.4 pack after the 0.6.5 rebase; peeling r31g first must give the very same outcome there too)
  const out = (fn) => { try { return fn(); } catch (e) { return 'throws: ' + e.message; } };
  for (const f of R31G_FILES.filter((x) => SDK064_FILES.includes(x))) assert.equal(out(() => undoSdk064(f)), out(() => undoSdk064(f, r31gBase(f))), f);
});

test('R4 php -l on every changed PHP file; the PHP test passes (needs php)', { skip: !hasPhp && 'php not on PATH' }, () => {
  for (const f of [...changed(), ...R31G_NEW_FILES].filter((x) => x.endsWith('.php') && existsSync(new URL(x, ROOT)))) {
    assert.match(execFileSync('php', ['-l', new URL(f, ROOT).pathname], { encoding: 'utf8' }), /No syntax errors detected/, f);
  }
  const out = execFileSync('php', [new URL('php/test/sdk-r31g-php065.php', ROOT).pathname], { encoding: 'utf8' });
  assert.match(out, /\n\d+ passed, 0 failed\n$/);
});
