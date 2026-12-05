// SDK / PHP drop-in r31h undo pack (PHP drop-in 0.6.5: "Approved Wallet(s)" casing, the 0.6.4 pack's hunk fix).
// undoR31h(path) turns an r31h-modified file back into the exact 530a8095 bytes (tree b4533382: r31g) by reversing each
// r31h hunk once, then checks the result. undoR31g peels this first, so the chain is r31h → r31g → 0.6.4/0.6.5 → 0.6.3.
// Files that r31h adds are listed in R31H_NEW_FILES. Used by test/sdk-r31h-recase.test.mjs.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { undoR31i } from './r31i-undo.mjs'; // r31i: peeled first

export const R31H_BASE = '530a809590ca89ce4cc00c033808cfc7ccf2bea5';
export const R31H_BASE_TREE = 'b45333824caec4d1e15954f3fc0bb839486fc927';
export const R31H_NEW_FILES = Object.freeze([
  'test/sdk-r31h-recase.test.mjs',
  'php/test/sdk-r31h-recase.php',
  'test/lib/r31h-undo.mjs',
  'test/lib/r31h-hunks.json',
]);
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const PACK = JSON.parse(readFileSync(join(HERE, 'r31h-hunks.json'), 'utf8'));
export const R31H_FILES = Object.freeze(Object.keys(PACK.files));
export const R31H_HUNKS = PACK.files;
export const R31H_BASE_SHA256 = PACK.base_sha256;
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
/** The file as it is at 530a8095 (r31g: npm 0.6.5, PHP drop-in 0.6.5 before the recase). */
export const r31hBase = (p) => execFileSync('git', ['show', `${R31H_BASE}:${p}`], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 1 << 26 });
function once(s, a, b, label) {
  assert.equal(s.split(a).length, 2, `r31h undo: ${label} must occur exactly once`);
  return s.split(a).join(b);
}
/** Reverse every r31h hunk of `p` (each must occur exactly once); the remainder must be the 530a8095 file, byte for byte. */
export function undoR31h(p, text = readFileSync(join(ROOT, p), 'utf8')) {
  const pairs = PACK.files[p];
  if (!pairs) return undoR31i(p, text); // r31i: a file r31h did not change may still carry r31i hunks
  if (sha256(text) === PACK.base_sha256[p]) return text; // already the 530a8095 file (undoR31g passes that in)
  text = undoR31i(p, text); // r31i: peel r31i first (identity for the fb87a7c file itself)
  for (const [i, h] of pairs.entries()) text = once(text, h.new, h.old, `${p} hunk ${i}`);
  assert.equal(sha256(text), PACK.base_sha256[p], `r31h undo: ${p} does not hash to the 530a8095 file`);
  return text;
}
