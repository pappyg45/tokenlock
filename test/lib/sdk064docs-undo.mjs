// SDK undo pack for the two docs-only commits between 0.6.3 and 0.6.4 (r31i, item C / P1): 3e91731 (README alignment)
// and d38d99c (npm 0.6.4, docs only). undoSdk064docs(path, text) turns the d38d99c bytes of a file those commits changed
// back into the exact 32693b5 bytes (0.6.3; tree 11cc0817, the same tree as 8b771757) by reversing each hunk once, then
// checks the hash. undoSdk063 calls it between undoSdk064 (which ends at d38d99c) and its own hunks (which start at
// 0.6.3), so the chain inverts to v0.6.2 again. Files the two commits did not change pass through unchanged.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

export const SDK064DOCS_BASE = '32693b5dc4f791b7c252c6250874d349df5ae2bd';
export const SDK064DOCS_TOP = 'd38d99cc127e299b405f099e2b4751dcd8ccfcfd';
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const PACK = JSON.parse(readFileSync(join(HERE, 'sdk064docs-hunks.json'), 'utf8'));
export const SDK064DOCS_FILES = Object.freeze(Object.keys(PACK.files));
export const SDK064DOCS_HUNKS = PACK.files;
export const SDK064DOCS_BASE_SHA256 = PACK.base_sha256;
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const show = (rev, p) => execFileSync('git', ['show', `${rev}:${p}`], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 1 << 26 });
/** The file as it is at 32693b5 (0.6.3) and at d38d99c (0.6.4 docs). */
export const sdk064docsBase = (p) => show(SDK064DOCS_BASE, p);
export const sdk064docsTop = (p) => show(SDK064DOCS_TOP, p);
function once(s, a, b, label) {
  assert.equal(s.split(a).length, 2, `sdk064docs undo: ${label} must occur exactly once`);
  return s.split(a).join(b);
}
/** Reverse every docs-commit hunk of `p` (each exactly once); the remainder must be the 32693b5 file, byte for byte. */
export function undoSdk064docs(p, text) {
  const pairs = PACK.files[p];
  if (!pairs) return text;
  if (sha256(text) === PACK.base_sha256[p]) return text;
  for (const [i, h] of pairs.entries()) text = once(text, h.new, h.old, `${p} hunk ${i}`);
  assert.equal(sha256(text), PACK.base_sha256[p], `sdk064docs undo: ${p} does not hash to the 32693b5 file`);
  return text;
}
