// PHP drop-in 0.6.5 (r31h): "Approved Wallet(s)" casing (item A) and the 0.6.4 undo-pack hunk fix (item C). Written with
// the change by the same author, so not an independent review. Offline; no dist/ needed.
//   A3 the signed line "Requires: an approved wallet" is unchanged on purpose: Node's buildMessage (run from
//      src/self-verify/index.ts with node:module stripTypeScriptTypes, no dist/) and PHP's tokenlock_sv_build_message give
//      byte-identical messages for every mode;
//   A4 node --check signin.js; php -l on every changed PHP file; the PHP twin (php/test/sdk-r31h-recase.php) passes;
//   N1 npm untouched: nothing npm ships changed in r31h (src/, docs/, README.md, package.json, lock, examples; CHANGELOG
//      only gains the casing line inside the PHP drop-in 0.6.5 entry); self-verify.php untouched;
//   C1 the 0.6.4 pack again inverts every file it lists, from the cada27a9 text, to the exact d38d99cc bytes;
//   U1 r31h undo pack: every r31h-modified file turns back into the exact 530a8095 bytes; undoR31g peels r31h first.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { stripTypeScriptTypes } from 'node:module';
import { R31H_BASE, R31H_BASE_TREE, R31H_FILES, R31H_NEW_FILES, R31H_BASE_SHA256, undoR31h, r31hBase } from './lib/r31h-undo.mjs';
import { undoR31g, r31gBase, R31G_FILES } from './lib/r31g-undo.mjs';
import { R31I_BASE, undoR31i } from './lib/r31i-undo.mjs'; // r31i retarget: this round's checks read the tree with r31i peeled (fb87a7c)
import { hunkNew as sdk064HunkNew } from './lib/sdk064-undo.mjs';

const ROOT = new URL('..', import.meta.url);
// r31i retarget: N1 and U1 are about r31h's own changes, so they read with r31i's hunks peeled (the exact fb87a7c bytes,
// proved by test/sdk-r31i.test.mjs U1) and diff against the committed r31h tree; A3 / A4 still run the live code.
// Was: const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');
const read = (p) => undoR31i(p, readFileSync(new URL(p, ROOT), 'utf8'));
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const git = (...a) => execFileSync('git', a, { cwd: ROOT, encoding: 'utf8', maxBuffer: 1 << 26 });
const hasPhp = (() => { try { execFileSync('php', ['-v'], { stdio: 'ignore' }); return true; } catch { return false; } })();
const REC = { site: 'https://shop.example', nonce: '0'.repeat(32), issued_at: '2026-12-04T18:00:00.000Z', expires_at: '2026-12-04T18:10:00.000Z' };

function nodeBuildMessage() {
  const ts = read('src/self-verify/index.ts');
  const i = ts.indexOf('export function buildMessage('), j = ts.indexOf('\n}\n', i) + 2;
  assert.ok(i > 0 && j > i);
  const js = stripTypeScriptTypes(ts.slice(i, j).replace('export ', ''));
  return new Function(js + '\nreturn buildMessage;')();
}

test('A3 the signed line stays exactly "Requires: an approved wallet" in Node and PHP; both build byte-identical messages', { skip: !hasPhp && 'php not on PATH' }, () => {
  const buildMessage = nodeBuildMessage();
  const w = buildMessage({ ...REC, assets: [], any_name: false }).split('\n');
  assert.equal(w[2], 'Requires: an approved wallet', 'Node: signed protocol text, not copy');
  assert.match(read('src/self-verify/index.ts'), /const req = !r\.assets\.length && !r\.any_name \? 'an approved wallet' :/);
  assert.match(read('php/tokenlock/self-verify.php'), /\$req = \$wallets \? 'an approved wallet'/);
  for (const [assets, any] of [[[], false], [['GOTPROOF'], false], [['A', 'B'], true], [[], true]]) {
    const code = `require ${JSON.stringify(new URL('php/tokenlock/self-verify.php', ROOT).pathname)}; echo tokenlock_sv_build_message(json_decode($argv[1], true));`;
    const php = execFileSync('php', ['-r', code, JSON.stringify({ ...REC, assets, any_name: any })], { encoding: 'utf8' });
    assert.equal(php, buildMessage({ ...REC, assets, any_name: any }), JSON.stringify([assets, any]));
  }
});

test('A4 node --check signin.js; php -l on every changed PHP file; the PHP twin passes', { skip: !hasPhp && 'php not on PATH' }, () => {
  execFileSync(process.execPath, ['--check', new URL('php/tokenlock/signin.js', ROOT).pathname]);
  const changed = git('diff', '--name-only', R31H_BASE).split('\n').filter((f) => f.endsWith('.php') && existsSync(new URL(f, ROOT)));
  assert.ok(changed.length >= 5, changed.join(' '));
  for (const f of changed) assert.match(execFileSync('php', ['-l', new URL(f, ROOT).pathname], { encoding: 'utf8' }), /No syntax errors detected/, f);
  assert.match(execFileSync('php', [new URL('php/test/sdk-r31h-recase.php', ROOT).pathname], { encoding: 'utf8' }), /\n\d+ passed, 0 failed\n$/);
});

test('N1 npm untouched: no src/, docs/, examples/, README.md, package.json or lock change; CHANGELOG only gains the casing line; self-verify.php untouched', () => {
  // r31i retarget. Was: const ch = git('diff', '--name-only', R31H_BASE).split('\n').filter(Boolean);
  const ch = git('diff', '--name-only', R31H_BASE, R31I_BASE).split('\n').filter(Boolean);
  const packed = JSON.parse(read('package.json')).files;
  assert.deepEqual(ch.filter((f) => packed.some((p) => f === p || f.startsWith(p + '/'))), ['CHANGELOG.md']);
  assert.deepEqual(ch.filter((f) => /^(src|docs|examples)\//.test(f) || /^(package(-lock)?\.json|README\.md)$/.test(f)), []);
  // r31i retarget. Was: const d = git('diff', '-U0', R31H_BASE, '--', 'CHANGELOG.md')…
  const d = git('diff', '-U0', R31H_BASE, R31I_BASE, '--', 'CHANGELOG.md').split('\n').filter((l) => /^[+-]/.test(l) && !/^(\+\+\+|---)/.test(l));
  assert.ok(d.every((l) => l.startsWith('+')), 'CHANGELOG: lines added only');
  assert.match(d.join('\n'), /Casing:\*\* every visible "approved wallet\(s\)" in the drop-in reads "Approved Wallet\(s\)"/);
  assert.equal(read('php/tokenlock/self-verify.php'), r31hBase('php/tokenlock/self-verify.php'));
  assert.equal(JSON.parse(read('package.json')).version, '0.6.5');
});

test('C1 the 0.6.4 pack inverts every file it lists, from the cada27a9 text, to the exact d38d99cc bytes (hunk 3 of sdk-063-review-fixes was stale)', () => {
  const P = JSON.parse(read('test/lib/sdk064-hunks.json'));
  for (const [f, hs] of Object.entries(P.files)) {
    let t = git('show', `cada27a927f0ef5af3fa15dfd44b076b9a001fc4:${f}`);
    for (const [i, h] of hs.entries()) { const nw = sdk064HunkNew(h); assert.equal(t.split(nw).length, 2, `${f} hunk ${i} occurs once`); t = t.split(nw).join(h.old); }
    assert.equal(sha256(t), P.base_sha256[f], f);
    assert.equal(t, git('show', `${P.base}:${f}`), f);
  }
});

test('U1 r31h undo pack: every r31h-modified file turns back into the exact 530a8095 bytes; new files apart; undoR31g peels r31h first', () => {
  assert.equal(git('rev-parse', R31H_BASE + '^{tree}').trim(), R31H_BASE_TREE);
  for (const f of R31H_FILES) { const b = r31hBase(f); assert.equal(sha256(b), R31H_BASE_SHA256[f], f); assert.equal(undoR31h(f), b, f); assert.notEqual(read(f), b, f + ' changed'); }
  for (const f of R31H_NEW_FILES) { assert.ok(existsSync(new URL(f, ROOT)), f); assert.ok(!R31H_FILES.includes(f), f); }
  // r31i retarget: against the committed r31h tree. Was:
  //   assert.deepEqual(git('diff', '--name-only', '--diff-filter=M', R31H_BASE).split('\n').filter(Boolean).sort(), [...R31H_FILES].sort());
  //   assert.deepEqual(git('diff', '--name-only', '--diff-filter=A', R31H_BASE).split('\n').filter(Boolean).sort(), [...R31H_NEW_FILES].sort());
  assert.deepEqual(git('diff', '--name-only', '--diff-filter=M', R31H_BASE, R31I_BASE).split('\n').filter(Boolean).sort(), [...R31H_FILES].sort());
  assert.deepEqual(git('diff', '--name-only', '--diff-filter=A', R31H_BASE, R31I_BASE).split('\n').filter(Boolean).sort(), [...R31H_NEW_FILES].sort());
  for (const f of R31G_FILES) assert.equal(undoR31g(f), r31gBase(f), 'chain to cada27a9: ' + f);
});
