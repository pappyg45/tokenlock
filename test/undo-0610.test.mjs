// 0.6.10 candidate (hardening): the undo pack test/lib/h0610-hunks.json reverses every file modified
// since b9eeafd (npm and PHP drop-in 0.6.9) back to its exact bytes, so the older release tests (r38 → copyfix → r31i →
// r31h → r31g → 0.6.4) keep checking their own releases. Like test/release-069-r38 R2 for 0.6.9.
// Run: node --test test/undo-0610.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { H0610_BASE, H0610_BASE_TREE, H0610_FILES, H0610_NEW_FILES, H0610_BASE_SHA256, undoH0610, h0610Base } from './lib/h0610-undo.mjs';
import { undoR38, R38_FILES, r38Base } from './lib/r38-undo.mjs';

const ROOT = new URL('..', import.meta.url);
const git = (...a) => execFileSync('git', a, { cwd: ROOT, encoding: 'utf8' });
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');

test('A1 every file modified since b9eeafd turns back into the exact b9eeafd bytes; new files apart; the chain runs on to r38', () => {
  assert.equal(git('rev-parse', H0610_BASE + '^{tree}').trim(), H0610_BASE_TREE);
  for (const f of H0610_FILES) {
    const b = h0610Base(f);
    assert.equal(sha256(b), H0610_BASE_SHA256[f], f);
    assert.equal(undoH0610(f), b, f);
    assert.notEqual(read(f), b, f + ' changed');
  }
  for (const f of H0610_NEW_FILES) { assert.ok(existsSync(new URL(f, ROOT)), f); assert.ok(!H0610_FILES.includes(f), f); }
  assert.deepEqual(git('diff', '--name-only', '--diff-filter=M', H0610_BASE).split('\n').filter(Boolean).sort(), [...H0610_FILES].sort());
  assert.deepEqual(git('ls-files', '--others', '--exclude-standard').split('\n').filter(Boolean).concat(git('diff', '--name-only', '--diff-filter=A', H0610_BASE).split('\n').filter(Boolean)).sort(),
    [...H0610_NEW_FILES].sort());
  assert.deepEqual(git('diff', '--name-only', '--diff-filter=DRTC', H0610_BASE).split('\n').filter(Boolean), [], 'nothing deleted or renamed since b9eeafd');
  for (const f of R38_FILES) assert.equal(undoR38(f), r38Base(f), 'chain to 39fce9b: ' + f);
});

test('A3 the pack stores no old text: only the new text and the base line range of each hunk', () => {
  const raw = read('test/lib/h0610-hunks.json');
  assert.doesNotMatch(raw, /"old"\s*:/, 'no "old" field');
  const pack = JSON.parse(raw);
  assert.equal(pack.format, 'new+base_lines');
  for (const hs of Object.values(pack.files)) for (const h of hs) assert.deepEqual(Object.keys(h).sort(), ['base_lines', 'new']);
});

test('A2 pinned verifier files are untouched (verifier parity)', () => {
  for (const f of ['src/self-verify/btcsig.ts', 'php/tokenlock/btcsig.php']) assert.equal(git('diff', '--name-only', H0610_BASE, '--', f).trim(), '', f);
});
