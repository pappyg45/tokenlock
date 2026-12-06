// PHP drop-in 0.6.7 (copyfix, Dec 5 2026): Approved Wallets + TOKEN card heading, Token only footnote. npm stays 0.6.6.
// undoCopyfix(path) returns the exact 8664824c4cf3 bytes (tree b01bc636: v0.6.6 / r31i as merged) of every
// copyfix-modified text file by reversing each copyfix hunk once, then checks the remainder against git.
// undoR31i peels this first, so the chain is copyfix → r31i → r31h → r31g → …
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { undoR38 } from './r38-undo.mjs'; // r38 (0.6.9): the release peels first

export const COPYFIX_BASE = '8664824c4cf30abc49b3fe0876de93a379acf3a8';
export const COPYFIX_BASE_TREE = 'b01bc636e30575a202c04f11e1ce871c2a1c529b';
export const COPYFIX_NEW_FILES = Object.freeze([
  'php/test/sdk-copyfix-067.php',
  'test/sdk-copyfix-067.test.mjs',
  'test/lib/copyfix-undo.mjs',
  'test/lib/copyfix-hunks.json',
]);
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const PACK = JSON.parse(readFileSync(join(HERE, 'copyfix-hunks.json'), 'utf8'));
export const COPYFIX_FILES = Object.freeze(Object.keys(PACK.files));
export const COPYFIX_HUNKS = PACK.files;
export const COPYFIX_BASE_SHA256 = PACK.base_sha256;
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
export const copyfixBase = (p) => execFileSync('git', ['show', `${COPYFIX_BASE}:${p}`], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 1 << 26 });
function once(s, a, b, label) {
  assert.equal(s.split(a).length, 2, `copyfix undo: ${label} must occur exactly once`);
  return s.split(a).join(b);
}
export function undoCopyfix(p, text = readFileSync(join(ROOT, p), 'utf8')) {
  text = undoR38(p, text); // r38 (0.6.9): peel the 0.6.9 release first (identity for files r38 did not change)
  const pairs = PACK.files[p];
  if (!pairs) return text;
  if (sha256(text) === PACK.base_sha256[p]) return text;
  for (const [i, h] of pairs.entries()) text = once(text, h.new, h.old, `${p} hunk ${i}`);
  assert.equal(sha256(text), PACK.base_sha256[p], `copyfix undo: ${p} does not hash to the 8664824 (v0.6.6) file`);
  return text;
}
