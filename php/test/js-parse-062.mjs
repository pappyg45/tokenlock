// PHP drop-in 0.6.2: every browser script the drop-in ships must parse. 0.6.1 shipped a php/tokenlock/signin.js that did
// not (a raw U+2028 / U+2029 in a regular expression), so the Sign in button did nothing. This runs `node --check` on each
// script (nothing is executed) and refuses raw non-ASCII in it, then confirms the sign-in page loads the script with ?v=.
// Run: node php/test/js-parse-062.mjs
import { spawnSync, execFileSync } from 'node:child_process';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, dirname, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const PHPDIR = join(dirname(fileURLToPath(import.meta.url)), '..');
let passed = 0, failed = 0;
function ok(cond, name, detail = '') { if (cond) { passed++; console.log('  \u2714 ' + name); } else { failed++; process.exitCode = 1; console.log('  \u2716 ' + name + (detail ? ' - ' + detail : '')); } }
function walk(dir, out = []) {
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    if (statSync(p).isDirectory()) { if (n !== 'test' && n !== 'node_modules') walk(p, out); }
    else if (/\.m?js$/.test(n)) out.push(p);
  }
  return out;
}
const scripts = walk(PHPDIR).sort();
const rel = scripts.map((f) => relative(PHPDIR, f));
ok(rel[0] === 'tokenlock/signin.js' || rel.includes('tokenlock/signin.js'), 'php/tokenlock/signin.js is among the shipped scripts (' + rel.join(', ') + ')');
for (const f of scripts) {
  const r = spawnSync(process.execPath, ['--check', f], { encoding: 'utf8' });
  ok(r.status === 0, 'node --check ' + relative(PHPDIR, f), (r.stderr || '').split('\n').slice(0, 5).join(' | '));
  let compiled = true, err = '';
  try { new vm.Script(readFileSync(f, 'utf8'), { filename: f }); } catch (e) { compiled = false; err = e.message; }
  ok(compiled || /\.mjs$/.test(f), 'vm.Script compiles ' + relative(PHPDIR, f) + ' (not run)', err);
  const src = readFileSync(f, 'utf8');
  const bad = [];
  let line = 1;
  for (const ch of src) { const cp = ch.codePointAt(0); if (cp === 10) { line++; continue; } if (cp !== 9 && cp !== 13 && (cp < 32 || cp > 126)) bad.push(line + ':U+' + cp.toString(16).toUpperCase().padStart(4, '0')); }
  ok(bad.length === 0, relative(PHPDIR, f) + ' is plain ASCII', bad.slice(0, 10).join(', '));
}
// the sign-in page asks for this exact version of the script (cache-bust)
const ver = execFileSync('php', ['-r', "require '" + join(PHPDIR, 'tokenlock', 'tokenlock.php').replace(/'/g, "\\'") + "'; echo TOKENLOCK_PHP;"]).toString();
const ui = readFileSync(join(PHPDIR, 'tokenlock', 'signin-ui.php'), 'utf8');
ok(ui.includes("'  <script src=\"/tokenlock/signin.js?v=' . $h(rawurlencode(TOKENLOCK_PHP)) . '\"'"), 'signin-ui.php loads signin.js?v= plus TOKENLOCK_PHP (' + ver + ')');
ok(readFileSync(join(PHPDIR, 'tokenlock', 'signin.js'), 'utf8').includes("version: '" + ver + "'"), 'TokenlockSignIn.version matches TOKENLOCK_PHP');
console.log(`\n${passed} passed, ${failed} failed`);
