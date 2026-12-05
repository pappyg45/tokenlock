// SDK / PHP drop-in 0.6.3 undo pack. undoSdk063(path) turns a 0.6.3-modified file back into the exact v0.6.2 bytes
// (tag v0.6.2, commit aa70d11, tree 386f5841) by reversing each 0.6.3 hunk once, then checks the result against git.
// Files that 0.6.3 adds are listed in SDK063_NEW_FILES, not in the hunks. Used by test/sdk-063-review-fixes.test.mjs.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { undoSdk064 } from './sdk064-undo.mjs'; // 0.6.4: peeled first
import { undoSdk064docs } from './sdk064docs-undo.mjs'; // r31i (P1): the 0.6.3 → d38d99c docs commits, peeled second

export const SDK063_BASE = 'aa70d11eeb2e2f551cecd45c8eb8c47b38bf66b7';
export const SDK063_BASE_TREE = '386f5841c65887dd78137777e70b34df0887ae59';
export const SDK063_NEW_FILES = Object.freeze([
  'test/sdk-063-review-fixes.test.mjs',
  'php/test/sdk-063-review-fixes.php',
  'php/test/sdk-063-early.mjs',
  'test/lib/sdk063-undo.mjs',
  'test/lib/sdk063-hunks.json',
]);
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const PACK = JSON.parse(readFileSync(join(HERE, 'sdk063-hunks.json'), 'utf8'));
export const SDK063_FILES = Object.freeze(Object.keys(PACK.files));
export const SDK063_HUNKS = PACK.files;
export const SDK063_BASE_SHA256 = PACK.base_sha256;
export const sha256 = (s) => createHash('sha256').update(s).digest('hex');
/** The file as it is at v0.6.2 (git show aa70d11:path). */
export const sdk063Base = (p) => execFileSync('git', ['show', `${SDK063_BASE}:${p}`], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 1 << 26 });
function once(s, a, b, label) {
  assert.equal(s.split(a).length, 2, `sdk063 undo: ${label} must occur exactly once`);
  return s.split(a).join(b);
}
/** Reverse every 0.6.3 hunk of `p` (each must occur exactly once); the remainder must be the v0.6.2 file, byte for byte. */
export function undoSdk063(p, text = readFileSync(join(ROOT, p), 'utf8')) {
  text = undoSdk064(p, text); // 0.6.4: peel 0.6.4 first (identity for files 0.6.4 did not change)
  text = undoSdk064docs(p, text); // r31i: then the two docs-only commits (undoSdk064 ends at d38d99c, this pack at 0.6.3)
  const pairs = PACK.files[p];
  if (!pairs) return text;
  for (const [i, h] of pairs.entries()) text = once(text, h.new, h.old, `${p} hunk ${i}`);
  assert.equal(sha256(text), PACK.base_sha256[p], `sdk063 undo: ${p} does not hash to the v0.6.2 file`);
  return text;
}
