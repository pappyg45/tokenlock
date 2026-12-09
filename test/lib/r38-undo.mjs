// npm and PHP drop-in 0.6.9 (r38 release: the 0.6.8 PHP and npm sign-in logs, Token checks on the site's own server,
// version pins). undoR38(path) returns the exact 39fce9b bytes (tree below: PHP drop-in 0.6.7 / copyfix as published
// on main) of every file modified since then, by reversing each r38 hunk once, then checks the remainder against git.
// undoCopyfix peels this first, so the chain is r38 → copyfix → r31i → r31h → r31g → …
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { undoH0610 } from './h0610-undo.mjs'; // 0.6.10 candidate (hardening): peels first

export const R38_BASE = '39fce9b697157b0285d5e2adedc755cb678a14d6';
export const R38_BASE_TREE = '1c4ea7ee5bbdba26e4e1557093f4e223ece07fbe';
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const PACK = JSON.parse(readFileSync(join(HERE, 'r38-hunks.json'), 'utf8'));
export const R38_FILES = Object.freeze(Object.keys(PACK.files));
export const R38_NEW_FILES = Object.freeze([...PACK.new_files]);
export const R38_HUNKS = PACK.files;
export const R38_BASE_SHA256 = PACK.base_sha256;
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
/** The file as it is at 39fce9b (main: npm 0.6.6, PHP drop-in 0.6.7). */
export const r38Base = (p) => execFileSync('git', ['show', `${R38_BASE}:${p}`], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 1 << 26 });
function once(s, a, b, label) {
  assert.equal(s.split(a).length, 2, `r38 undo: ${label} must occur exactly once`);
  return s.split(a).join(b);
}
/** Reverse every r38 hunk of `p` (each must occur exactly once); the remainder must be the 39fce9b file, byte for byte. */
export function undoR38(p, text = readFileSync(join(ROOT, p), 'utf8')) {
  text = undoH0610(p, text);
  const pairs = PACK.files[p];
  if (!pairs) return text;
  if (sha256(text) === PACK.base_sha256[p]) return text;
  for (const [i, h] of pairs.entries()) text = once(text, h.new, h.old, `${p} hunk ${i}`);
  assert.equal(sha256(text), PACK.base_sha256[p], `r38 undo: ${p} does not hash to the 39fce9b file`);
  return text;
}
