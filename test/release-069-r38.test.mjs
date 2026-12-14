// r38: the 0.6.9 release (npm and PHP drop-in): one version everywhere, the export list, the r38 undo pack (every file
// modified since main 39fce9b turns back into its exact 39fce9b bytes) and the copy rules on all text added since
// 39fce9b. The older copy scans (sdk-063 P3, sdk-r31i V3) end at 39fce9b; R3 scans the rest, as strictly, with one
// documented exception: developer docs and server code may name the balance server options (Counterparty API presets
// and types) factually. User-facing sign-in UI files may not. Offline.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { R38_BASE, R38_BASE_TREE, R38_FILES, R38_NEW_FILES, R38_BASE_SHA256, undoR38, r38Base } from './lib/r38-undo.mjs';
import { H0610_BASE } from './lib/h0610-undo.mjs'; // h0610 retarget (0.6.10 candidate): R2 file lists end at b9eeafd
import { COPYFIX_FILES, undoCopyfix, copyfixBase } from './lib/copyfix-undo.mjs';
import * as core from '../dist/index.js';
import * as L from '../dist/signin-log.js';

const ROOT = new URL('..', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const git = (...a) => execFileSync('git', a, { cwd: ROOT, encoding: 'utf8', maxBuffer: 1 << 26 });

test('R1 one version: npm 0.6.9 and PHP drop-in 0.6.9; exports include the new entries', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.version, '0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  const lock = JSON.parse(read('package-lock.json')); assert.equal(lock.version, '0.6.14'); assert.equal(lock.packages[''].version, '0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  assert.equal(core.VERSION, '0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  assert.equal(L.SIGNIN_LOG_VERSION, '0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  assert.match(read('src/core.ts'), /export const VERSION = '0\.6\.14';/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  assert.match(read('examples/cloudflare-worker/worker.js'), /const VERSION = '0\.6\.14';/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.14'\);/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  assert.match(read('php/tokenlock/signin.js'), /window\.TokenlockSignIn = \{ version: '0\.6\.14',/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  assert.match(read('php/tokenlock/signin-ui.php'), /signin\.js\?v=' \. \$h\(rawurlencode\(TOKENLOCK_PHP\)\)/, 'the page loads signin.js?v=<TOKENLOCK_PHP>');
  for (const f of ['verify.php', 'challenge.php', 'signin-ui.php', 'signin.php', 'signin.js', 'token-check.php']) assert.match(read('php/tokenlock/' + f), /TOKENLOCK PHP drop-in 0\.6\.14:/, f); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  assert.deepEqual(Object.keys(pkg.exports), ['.', './next', './express', './react', './package.json', './self-verify', './qr', './signin-log', './signin-log/node', './token-check']); // 0.6.13 retarget: the new ./qr subpath. Was: no './qr'
  assert.deepEqual(Object.keys(pkg.typesVersions['*']), ['next', 'express', 'react', 'self-verify', 'signin-log', 'signin-log/node', 'token-check', 'qr']); // 0.6.13 retarget: the new qr subpath. Was: no 'qr'
  for (const [k, v] of Object.entries(pkg.exports)) if (typeof v === 'object') for (const c of ['import', 'require']) for (const t of ['types', 'default']) assert.ok(existsSync(new URL(v[c][t], ROOT)), `${k} ${c} ${t} built`);
  assert.deepEqual(Object.keys(pkg.dependencies || {}), [], 'zero runtime dependencies');
  // h0610 retarget (0.6.10 candidate): an Unreleased 0.6.10 section may come first. Was:
  //   assert.match(read('CHANGELOG.md'), /^# Changelog\n\n## 0\.6\.9 \(npm and PHP drop-in\)/);
  assert.match(read('CHANGELOG.md'), /^# Changelog\n\n(## 0\.6\.14 \(npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n)?(## 0\.6\.13 \(npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n)?(## 0\.6\.12 \(npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n)?(## 0\.6\.11 \(npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n)?(## 0\.6\.10 \(2026-12-09, npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n)?## 0\.6\.9 \(npm and PHP drop-in\)/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: no 0.6.13 group
  assert.ok(read('CHANGELOG.md').includes('npm 0.6.7 and 0.6.8 were\n  never published to npm'));
  assert.ok(read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.14**, PHP drop-in **0.6.14**.')); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  assert.ok(read('php/README.md').includes('## Upgrading to 0.6.14 (current)') && !/## Upgrading to 0\.6\.[0-8] \(current\)/.test(read('php/README.md'))); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
});

test('R2 r38 undo pack: every file modified since 39fce9b turns back into the exact 39fce9b bytes; new files apart; the chain runs through copyfix', () => {
  assert.equal(git('rev-parse', R38_BASE + '^{tree}').trim(), R38_BASE_TREE);
  for (const f of R38_FILES) {
    const b = r38Base(f);
    assert.equal(sha256(b), R38_BASE_SHA256[f], f);
    assert.equal(undoR38(f), b, f);
    assert.notEqual(read(f), b, f + ' changed');
  }
  for (const f of R38_NEW_FILES) { assert.ok(existsSync(new URL(f, ROOT)), f); assert.ok(!R38_FILES.includes(f), f); }
  // h0610 retarget (0.6.10 candidate): r38's own range ends at b9eeafd (test/undo-0610 checks the rest). Was:
  //   git('diff', '--name-only', '--diff-filter=M' | 'A' | 'DRTC', R38_BASE) against the working tree
  assert.deepEqual(git('diff', '--name-only', '--diff-filter=M', R38_BASE, H0610_BASE).split('\n').filter(Boolean).sort(), [...R38_FILES].sort());
  assert.deepEqual(git('diff', '--name-only', '--diff-filter=A', R38_BASE, H0610_BASE).split('\n').filter(Boolean).sort(), [...R38_NEW_FILES].sort());
  assert.deepEqual(git('diff', '--name-only', '--diff-filter=DRTC', R38_BASE, H0610_BASE).split('\n').filter(Boolean), [], 'nothing deleted or renamed since 39fce9b');
  for (const f of COPYFIX_FILES) assert.equal(undoCopyfix(f), copyfixBase(f), 'chain to 8664824: ' + f);
  assert.match(read('test/lib/copyfix-undo.mjs'), /export function undoCopyfix\(p, text = [^\n]*\{\n {2}text = undoR38\(p, text\);/);
});

const DEV_NAMES_OK = new Set(['CHANGELOG.md', 'README.md', 'docs/self-verify-spec.md', 'docs/token-check-setup.md', 'php/README.md',
  'php/tokenlock/config.sample.php', 'php/tokenlock/token-check.php', 'src/self-verify/token-check.ts']);
const UI_FILES = ['php/tokenlock/signin-ui.php', 'php/tokenlock/signin.php', 'php/tokenlock/signin.js', 'php/tokenlock/log-viewer.php',
  'php/tokenlock/log.php', 'src/signin-log/index.ts', 'src/react.tsx', 'docs/signin-log-setup.md'];

test('R3 copy rules on everything added since 39fce9b (docs, PHP drop-in, src, examples)', () => {
  const byFile = {};
  let cur = null;
  for (const l of git('diff', '-U0', R38_BASE, '--', 'README.md', 'docs', 'CHANGELOG.md', 'php/README.md', 'php/tokenlock', 'src', 'examples').split('\n')) {
    if (l.startsWith('+++ ')) { cur = l.slice(6); continue; }
    if (l.startsWith('+') && cur) (byFile[cur] ||= []).push(l.slice(1));
  }
  const all = Object.values(byFile).flat().join('\n');
  assert.ok(all.length > 10000, 'the scan sees the 0.6.9 text');
  assert.doesNotMatch(all.replace(/registered_keys/g, ''), /registered.key/i, 'Approved Wallet(s), never "registered key" (the API field registered_keys stays)');
  assert.doesNotMatch(all, /Prove It Onchain|we check the list|we check|we do the token check|2FA|quantum[- ]safe|quantum[- ]resistant/i);
  assert.doesNotMatch(all, /audit(ed)? (is )?complete|independently audited|our customers/i);
  assert.doesNotMatch(all.replace(/XCP Wallet/g, ''), /\bXCP\b/, 'no XCP except the wallet name XCP Wallet');
  assert.doesNotMatch(all, /\btoken[- ]only\b/, 'Token only takes a capital T');
  assert.doesNotMatch(all, /Approved wallets|approved wallet(?!")/, 'Approved Wallet(s) are capitalised');
  for (const [f, lines] of Object.entries(byFile)) {
    if (DEV_NAMES_OK.has(f)) continue;
    assert.doesNotMatch(lines.join('\n'), /Counterparty/i, f + ': balance API names only in developer docs and server code');
  }
  for (const f of UI_FILES) {
    const t = read(f);
    assert.doesNotMatch(t, /Counterparty/i, f);
    assert.doesNotMatch(t.replace(/XCP Wallet/g, ''), /\bXCP\b/, f);
  }
  for (const f of ['docs/token-check-setup.md', 'docs/signin-log-setup.md']) {
    const t = read(f);
    for (const m of ['Approved Wallets', 'Approved Wallets + TOKEN', 'Token only']) assert.ok(t.includes(m), `${f} names ${m}`);
  }
  const guide = read('docs/signin-log-setup.md');
  for (const want of ['token-check.<install>.json', '.pass-key-<install>', 'chmod 600', 'no_token', 'balance_unavailable', 'signinLog']) assert.ok(guide.includes(want), 'setup guide: ' + want);
});

test('R4 public repo: no private material is tracked', () => {
  const files = git('ls-files').split('\n').filter(Boolean);
  const bad = files.filter((f) => /(^|\/)(notes|evidence|secrets|private|outbox|inbox)\//i.test(f) || /(^|\/)NOTES\.md$/i.test(f) || (/(^|\/)\.env(\.|$)/.test(f) && !/(^|\/)\.env\.example$/.test(f))
    || /(^|\/)ftp[^/]*\.(py|zsh|sh)$/i.test(f) || /\.(pem|key|tgz|zip)$/i.test(f) || /(^|\/)config\.php$/.test(f));
  assert.deepEqual(bad, []);
  const added = git('diff', '-U0', R38_BASE).split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).join('\n');
  assert.doesNotMatch(added, /\bsk_(live|test)?_?[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{30,}|gh[pousr]_[A-Za-z0-9]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'no keys or tokens');
  // built from parts so this file does not match itself
  const priv = new RegExp([['/work', 'space/proof', 'ofreal'], ['pepe', 'project'], ['A2 ', 'Hosting'], ['File', 'Zilla']].map((p) => p.join('')).join('|'), 'i');
  assert.doesNotMatch(added, priv, 'no box paths, test-site or host details');
});
