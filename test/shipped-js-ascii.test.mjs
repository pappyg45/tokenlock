// 0.6.2: shipped JavaScript must not contain raw U+2028 / U+2029 (a RegularExpressionLiteral with those
// characters does not parse; 0.6.1's php/tokenlock/signin.js shipped that bug). Hand-written shipped source
// is also plain ASCII: any other non-ASCII must be an escape (\uXXXX, \xXX, \u{...}) in strings, templates
// and regexes, and comments use ASCII. ASCII whitespace (tab, LF, CR, space) is allowed; every other
// control character is refused in source.
// dist/ is scanned too, once built, but only for raw U+2028 / U+2029. Built files may contain typographic
// characters from JSDoc or bundled libraries, and must keep the Bitcoin Signed Message prefix byte U+0018
// ("\x18Bitcoin Signed Message:\n"). This test never rewrites dist/ or that prefix.
// Shipped = the PHP drop-in's browser scripts (php/**/*.js|mjs except php/test/), and every .js/.mjs that
// npm pack includes (package.json "files": dist/ once built, examples/, docs/), never tests or node_modules.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, dirname, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SKIP_DIR = new Set(['node_modules', 'test', 'tests', '.git']);
function walk(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) { if (!SKIP_DIR.has(name)) walk(p, out); }
    else if (/\.(m?js)$/.test(name)) out.push(p);
  }
  return out;
}
function shippedJs() {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  const roots = ['php', ...(pkg.files || [])];
  const files = new Set();
  for (const r of roots) {
    const p = join(ROOT, r);
    if (!existsSync(p)) continue;
    if (statSync(p).isDirectory()) walk(p).forEach((f) => files.add(f));
    else if (/\.(m?js)$/.test(r)) files.add(p);
  }
  return [...files].sort();
}
function isDist(rel) {
  return rel === 'dist' || rel.startsWith('dist/');
}
/** Every refused character in hand-written source: [line, column, code point]. */
export function nonAscii(src) {
  const bad = [];
  let line = 1, col = 0;
  for (const ch of src) {
    const cp = ch.codePointAt(0);
    col++;
    if (cp === 10) { line++; col = 0; continue; }
    if (cp === 9 || cp === 13 || (cp >= 32 && cp <= 126)) continue;
    bad.push([line, col, 'U+' + cp.toString(16).toUpperCase().padStart(4, '0')]);
  }
  return bad;
}
/** dist/ may be non-ASCII; it must still not contain raw U+2028 / U+2029. */
export function lineSeparators(src) {
  const bad = [];
  let line = 1, col = 0;
  for (const ch of src) {
    const cp = ch.codePointAt(0);
    col++;
    if (cp === 10) { line++; col = 0; continue; }
    if (cp === 0x2028 || cp === 0x2029) bad.push([line, col, 'U+' + cp.toString(16).toUpperCase().padStart(4, '0')]);
  }
  return bad;
}

test('A1 the checker catches what broke 0.6.1 and passes the escaped form', () => {
  const ls = String.fromCodePoint(0x2028), ps = String.fromCodePoint(0x2029);
  const broken = "if (/[\\u0000-\\u001f\\\\" + ls + ps + "]/.test(d)) return f;";
  const fixed = "if (/[\\u0000-\\u001f\\\\\\u2028\\u2029]/.test(d)) return f;";
  assert.deepEqual(nonAscii(broken).map((b) => b[2]), ['U+2028', 'U+2029']);
  assert.deepEqual(nonAscii(fixed), []);
  assert.deepEqual(nonAscii('say("Checking' + String.fromCodePoint(0x2026) + '")').map((b) => b[2]), ['U+2026']);
  assert.deepEqual(nonAscii('// ' + String.fromCodePoint(0x2192) + ' 503').map((b) => b[2]), ['U+2192']);
  assert.deepEqual(nonAscii('a\u000bb').map((b) => b[2]), ['U+000B'], 'other control characters are refused too');
  assert.deepEqual(nonAscii('x\ty\r\nz'), []);
  // dist/ scan: only raw line separators fail. Typographic characters and the BIP-137 prefix byte are allowed.
  assert.deepEqual(lineSeparators(broken).map((b) => b[2]), ['U+2028', 'U+2029']);
  assert.deepEqual(lineSeparators(fixed), []);
  assert.deepEqual(lineSeparators('say("Checking' + String.fromCodePoint(0x2026) + '")'), []);
  assert.deepEqual(lineSeparators('\x18Bitcoin Signed Message:\n'), []);
});

test('A2 hand-written shipped JS is plain ASCII; dist/ has no raw U+2028 / U+2029', (t) => {
  const files = shippedJs();
  const rel = files.map((f) => relative(ROOT, f).split(sep).join('/'));
  assert.ok(rel.includes('php/tokenlock/signin.js'), 'the drop-in sign-in script is scanned');
  assert.ok(rel.some((f) => f.startsWith('examples/')), 'the examples are scanned');
  assert.ok(!rel.some((f) => /(^|\/)(test|tests|node_modules)\//.test(f)), 'tests and node_modules are not scanned');
  if (!rel.some((f) => f.startsWith('dist/'))) t.diagnostic('dist/ not built: run npm run build first to scan the built package too');
  const bad = [];
  files.forEach((f, i) => {
    const src = readFileSync(f, 'utf8');
    const hits = isDist(rel[i]) ? lineSeparators(src) : nonAscii(src);
    for (const [line, col, cp] of hits) bad.push(`${rel[i]}:${line}:${col} ${cp}`);
  });
  assert.deepEqual(bad, [], 'write source as escapes (strings, regexes) or ASCII (comments); dist/ may not contain raw U+2028 / U+2029:\n' + bad.slice(0, 40).join('\n'));
});
