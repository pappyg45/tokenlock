// SDK / PHP drop-in r31i undo pack (npm and PHP drop-in 0.6.6: sign-in errors that name the cause, reason recase, test debt).
// undoR31i(path) turns an r31i-modified file back into the exact fb87a7c bytes (tree 590dee1a: r31h as merged) by reversing
// each r31i hunk once, then checks the result. undoR31h peels this first, so the chain is r31i → r31h → r31g → 0.6.4/0.6.5
// → (0.6.4 docs) → 0.6.3. Files that r31i adds are listed in R31I_NEW_FILES. Used by test/sdk-r31i.test.mjs.
// copyfix (0.6.7): undoR31i peels copyfix first, so the chain is copyfix → r31i → …
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { undoCopyfix } from './copyfix-undo.mjs'; // copyfix (0.6.7): peel first

export const R31I_BASE = 'fb87a7c6261c329807e39212977a694d62d71731';
export const R31I_BASE_TREE = '590dee1ae6afdb769957cb9ee0aad4d424f82bcb';
export const R31I_NEW_FILES = Object.freeze([
  'test/sdk-r31i.test.mjs',
  'php/test/sdk-r31i-signin-errors.php',
  'test/lib/r31i-undo.mjs',
  'test/lib/r31i-hunks.json',
  'test/lib/sdk064docs-undo.mjs',
  'test/lib/sdk064docs-hunks.json',
]);
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const PACK = JSON.parse(readFileSync(join(HERE, 'r31i-hunks.json'), 'utf8'));
export const R31I_FILES = Object.freeze(Object.keys(PACK.files));
export const R31I_HUNKS = PACK.files;
export const R31I_BASE_SHA256 = PACK.base_sha256;
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
/** The file as it is at fb87a7c (r31h as merged: npm 0.6.5, PHP drop-in 0.6.5). */
export const r31iBase = (p) => execFileSync('git', ['show', `${R31I_BASE}:${p}`], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 1 << 26 });
function once(s, a, b, label) {
  assert.equal(s.split(a).length, 2, `r31i undo: ${label} must occur exactly once`);
  return s.split(a).join(b);
}
/** Reverse every r31i hunk of `p` (each must occur exactly once); the remainder must be the fb87a7c file, byte for byte. */
export function undoR31i(p, text = readFileSync(join(ROOT, p), 'utf8')) {
  text = undoCopyfix(p, text); // copyfix: peel 0.6.7 first (identity for files copyfix did not change)
  const pairs = PACK.files[p];
  if (!pairs) return text;
  if (sha256(text) === PACK.base_sha256[p]) return text;
  for (const [i, h] of pairs.entries()) text = once(text, h.new, h.old, `${p} hunk ${i}`);
  assert.equal(sha256(text), PACK.base_sha256[p], `r31i undo: ${p} does not hash to the fb87a7c file`);
  return text;
}
