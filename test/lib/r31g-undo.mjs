// SDK / PHP drop-in r31g undo pack (PHP drop-in 0.6.5, wording). undoR31g(path) turns an r31g-modified file back into the
// exact cada27a9 bytes (tree dc40034d: published npm 0.6.5 / PHP 0.6.4) by reversing each r31g hunk once, then checks the
// result. undoSdk064 peels this first, so the chain is r31g → 0.6.4/0.6.5 → 0.6.3. Files that r31g adds are listed in
// R31G_NEW_FILES. Used by test/sdk-r31g-php065.test.mjs.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { undoR31h } from './r31h-undo.mjs'; // r31h: peeled first

export const R31G_BASE = 'cada27a927f0ef5af3fa15dfd44b076b9a001fc4';
export const R31G_BASE_TREE = 'dc40034ddeed0a46f71fc59f946a781e1fb9eb66';
export const R31G_NEW_FILES = Object.freeze([
  'test/sdk-r31g-php065.test.mjs',
  'php/test/sdk-r31g-php065.php',
  'test/lib/r31g-undo.mjs',
  'test/lib/r31g-hunks.json',
]);
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const PACK = JSON.parse(readFileSync(join(HERE, 'r31g-hunks.json'), 'utf8'));
export const R31G_FILES = Object.freeze(Object.keys(PACK.files));
export const R31G_HUNKS = PACK.files;
export const R31G_BASE_SHA256 = PACK.base_sha256;
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
/** The file as it is at cada27a9 (published npm 0.6.5, PHP drop-in 0.6.4). */
export const r31gBase = (p) => execFileSync('git', ['show', `${R31G_BASE}:${p}`], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 1 << 26 });
function once(s, a, b, label) {
  assert.equal(s.split(a).length, 2, `r31g undo: ${label} must occur exactly once`);
  return s.split(a).join(b);
}
/** Reverse every r31g hunk of `p` (each must occur exactly once); the remainder must be the cada27a9 file, byte for byte. */
export function undoR31g(p, text = readFileSync(join(ROOT, p), 'utf8')) {
  const pairs = PACK.files[p];
  if (!pairs) return undoR31h(p, text); // r31h: a file r31g did not change may still carry r31h hunks
  if (sha256(text) === PACK.base_sha256[p]) return text; // already the cada27a9 file (undoSdk064 passes that in)
  text = undoR31h(p, text); // r31h: peel r31h first (identity for the 530a8095 file itself)
  for (const [i, h] of pairs.entries()) text = once(text, h.new, h.old, `${p} hunk ${i}`);
  assert.equal(sha256(text), PACK.base_sha256[p], `r31g undo: ${p} does not hash to the cada27a9 file`);
  return text;
}
