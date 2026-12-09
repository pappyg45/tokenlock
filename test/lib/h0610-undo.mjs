// 0.6.10 candidate (hardening). undoH0610(path) returns the exact b9eeafd
// bytes (npm and PHP drop-in 0.6.9 as on main) of every file modified since then, by reversing each hunk once, then
// checks the remainder against git. undoR38 peels this first, so the chain is h0610 → r38 → copyfix → r31i → …
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

export const H0610_BASE = 'b9eeafdc9980c2931ad0e1d454c1091bcf9e01f2';
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const PACK = JSON.parse(readFileSync(join(HERE, 'h0610-hunks.json'), 'utf8'));
assert.equal(PACK.format, 'new+base_lines', 'h0610 pack: new text + base line ranges only');
export const H0610_BASE_TREE = PACK.base_tree;
export const H0610_FILES = Object.freeze(Object.keys(PACK.files));
export const H0610_NEW_FILES = Object.freeze([...PACK.new_files]);
export const H0610_BASE_SHA256 = PACK.base_sha256;
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
/** The file as it is at b9eeafd (npm 0.6.9, PHP drop-in 0.6.9). */
export const h0610Base = (p) => execFileSync('git', ['show', `${H0610_BASE}:${p}`], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 1 << 26 });
function once(s, a, b, label) {
  assert.equal(s.split(a).length, 2, `h0610 undo: ${label} must occur exactly once`);
  return s.split(a).join(b);
}
/** Reverse every h0610 hunk of `p` (each must occur exactly once); the remainder must be the b9eeafd file, byte for byte. */
/** The base file's lines [start, end), each with its line ending (split as the pack builder did). */
const baseLines = (p) => h0610Base(p).match(/[^\n]*\n|[^\n]+$/g) || [];
/**
 * Reverse every h0610 hunk of `p` (each `new` text must occur exactly once). The pack stores only the new text and the
 * hunk's line range in the b9eeafd file; the old text is read from git here, so no base text is copied into the pack.
 * The remainder must be the b9eeafd file, byte for byte.
 */
export function undoH0610(p, text = readFileSync(join(ROOT, p), 'utf8')) {
  const pairs = PACK.files[p];
  if (!pairs) return text;
  if (sha256(text) === PACK.base_sha256[p]) return text;
  const lines = baseLines(p);
  for (const [i, h] of pairs.entries()) {
    const [a, b] = h.base_lines;
    assert.ok(Number.isInteger(a) && Number.isInteger(b) && a >= 0 && b >= a && b <= lines.length, `h0610 undo: ${p} hunk ${i} has a bad line range`);
    text = once(text, h.new, lines.slice(a, b).join(''), `${p} hunk ${i}`);
  }
  assert.equal(sha256(text), PACK.base_sha256[p], `h0610 undo: ${p} does not hash to the b9eeafd file`);
  return text;
}
