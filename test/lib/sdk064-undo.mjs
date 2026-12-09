// SDK / PHP drop-in 0.6.4 undo pack. undoSdk064(path) turns a 0.6.4-modified file back into the exact 0.6.3 bytes
// (base: published main d38d99c; rebased from an earlier 0.6.3 commit 8b771757) by reversing each 0.6.4 hunk once, then checks the result. undoSdk063 peels this first.
// Files that 0.6.4 adds are listed in SDK064_NEW_FILES. Used by test/sdk-064-copy.test.mjs.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { undoR31g } from './r31g-undo.mjs'; // r31g (PHP drop-in 0.6.5): peeled first

export const SDK064_BASE = 'd38d99cc127e299b405f099e2b4751dcd8ccfcfd'; // 0.6.5 rebase: published main (docs-only npm 0.6.4). Was: '8b771757…' (an earlier 0.6.3 sandbox commit, same tree 11cc0817 as 32693b5)
export const SDK064_BASE_TREE = '11cc081778d4d28996da757c2321cd4a9e667ce0';
export const SDK064_NEW_FILES = Object.freeze([
  'test/sdk-064-copy.test.mjs',
  'php/test/sdk-064-copy.php',
  'test/lib/sdk064-undo.mjs',
  'test/lib/sdk064-hunks.json',
]);
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const PACK = JSON.parse(readFileSync(join(HERE, 'sdk064-hunks.json'), 'utf8'));
export const SDK064_FILES = Object.freeze(Object.keys(PACK.files));
export const SDK064_HUNKS = PACK.files;
export const SDK064_BASE_SHA256 = PACK.base_sha256;
export const sha256 = (s) => createHash('sha256').update(s).digest('hex');
/** The file as it is at published main d38d99c (was 0.6.3 8b771757). */
export const sdk064Base = (p) => execFileSync('git', ['show', `${SDK064_BASE}:${p}`], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 1 << 26 });
// A hunk's "new" text is stored in the pack, unless it is split into "new_parts": literal strings plus
// { git, path, lines: [start, end) } pieces read from git history. Used for one piece that names a tool author.
const gitLines = (rev, path) => execFileSync('git', ['show', rev + ':' + path], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 1 << 26 }).split(/(?<=\n)/);
export const hunkNew = (h) => typeof h.new === 'string' ? h.new
  : h.new_parts.map((x) => typeof x === 'string' ? x : gitLines(x.git, x.path).slice(x.lines[0], x.lines[1]).join('')).join('');
function once(s, a, b, label) {
  assert.equal(s.split(a).length, 2, `sdk064 undo: ${label} must occur exactly once`);
  return s.split(a).join(b);
}
/** Reverse every 0.6.4 hunk of `p` (each must occur exactly once); the remainder must be the 0.6.3 file, byte for byte. */
export function undoSdk064(p, text = readFileSync(join(ROOT, p), 'utf8')) {
  text = undoR31g(p, text); // r31g: peel r31g first (identity for files r31g did not change)
  const pairs = PACK.files[p];
  if (!pairs) return text;
  if (sha256(text) === PACK.base_sha256[p]) return text;
  for (const [i, h] of pairs.entries()) text = once(text, hunkNew(h), h.old, `${p} hunk ${i}`);
  assert.equal(sha256(text), PACK.base_sha256[p], `sdk064 undo: ${p} does not hash to the 0.6.3 file`);
  return text;
}
