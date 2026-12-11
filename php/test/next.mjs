// The browser copy of the next-path check (safePath in signin.js, the sign-in page's script) and the PHP
// tokenlock_safe_next() agree with the shared next vectors. signin.php only renders the page; the browser code is signin.js.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const N = JSON.parse(readFileSync(path.join(root, 'test/fixtures/next-vectors.json'), 'utf8'));
const page = readFileSync(path.join(root, 'tokenlock/signin.php'), 'utf8');
const js = readFileSync(path.join(root, 'tokenlock/signin.js'), 'utf8');
let passed = 0;
const step = (name, f) => { f(); passed++; console.log('  ✔', name); };

step('signin.php and signin.js never assign location.href from ?next= directly', () => {
  assert.doesNotMatch(page, /location\.href\s*=/);
  assert.doesNotMatch(js, /location\.href\s*=/);
  // the browser reads <body data-next>, checks it with safePath, and navigates only to a checked path
  assert.match(js, /signIn\(\{ next: document\.body\.getAttribute\('data-next'\) \}\)/);
  assert.match(js, /var next = safePath\(opts\.next, FALLBACK\);/);
  assert.match(js, /location\.assign\(mode === 'token' \? next : safePath\(r\.next, next\)\);/);
  // 0.6.13 retarget: one more navigation, TOKENLOCK Authenticator on an iPhone opens its universal link (https://<host>/q/<id>),
  // only after create() checked it with LINK_RE; never a page address. Was: ...length, 1, 'signin.js navigates in one place');
  assert.equal((js.match(/location\.(assign|replace)\(|location\s*=|window\.open\(/g) || []).length, 2, 'signin.js navigates in two places');
  assert.equal((js.match(/location\.assign\(s\.link\);/g) || []).length, 1, 'the second is the Authenticator link');
  assert.match(js, /\|\| !LINK_RE\.test\(d\.link \|\| ''\) \|\|/, 'the link is checked when the session is made');
  assert.match(js, /var LINK_RE = \/\^https:\\\/\\\/\[A-Za-z0-9\.-\]\+\(:\\d\{1,5\}\)\?\\\/q\\\/\[A-Za-z0-9_-\]\{16,64\}\$\|/, 'LINK_RE: https://<host>/q/<id> only (loopback http for the dev build)');
  assert.match(page, /\$next = tokenlock_safe_next\(isset\(\$_GET\['next'\]\)/);
});
const start = js.indexOf('function safePath(v, fallback) {');
const end = js.indexOf('\n  }\n', start) + 4;
assert.ok(start > 0 && end > start, 'safePath found in signin.js');
const safeNext = new Function(js.slice(start, end) + '\nreturn safePath;')();
step(`browser safeNext matches the shared vectors (${N.allowed.length + N.rejected.length})`, () => {
  for (const v of N.allowed) assert.equal(safeNext(v, '/'), v, JSON.stringify(v));
  for (const v of N.rejected) assert.equal(safeNext(v, '/'), '/', JSON.stringify(v));
});
step('PHP tokenlock_safe_next matches the browser copy on every vector', () => {
  const all = [...N.allowed, ...N.rejected];
  const php = `require ${JSON.stringify(path.join(root, 'tokenlock/tokenlock.php'))}; $in = json_decode(stream_get_contents(STDIN), true); echo json_encode(array_map(function ($v) { return tokenlock_safe_next($v); }, $in), JSON_UNESCAPED_UNICODE);`;
  const out = JSON.parse(execFileSync('php', ['-r', php], { input: JSON.stringify(all) }).toString());
  all.forEach((v, i) => assert.equal(out[i], safeNext(v, '/'), JSON.stringify(v)));
});
console.log(`\n${passed} passed, 0 failed`);
