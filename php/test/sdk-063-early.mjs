// PHP drop-in 0.6.3: the early block with a sign-in page at the site root, over real HTTP (php -S with auto_prepend_file,
// a mock TOKENLOCK API, a test app). In 0.6.2 the built-in exclusion was dirname(sign_in_page) . '/*', so
// 'sign_in_page' => '/signin' excluded '/*' and every protected path booted the app without a pass.
// Also: a Token only site with the disk cache on and off, and a revocation (item 3 through tokenlock_require()).
import http from 'node:http';
import { spawn } from 'node:child_process';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { writeFileSync, rmSync, mkdtempSync, symlinkSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';

const freePort = () => new Promise((ok, no) => { const s = net.createServer(); s.on('error', no); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => ok(p)); }); });
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PHP = process.env.PHP || 'php';
const SK = 'sk_' + 'a'.repeat(43), PK = 'pk_' + 'b'.repeat(43);
const GOOD = 'pp1.' + 'Z'.repeat(40) + '.' + 'Q'.repeat(43);
let pass = 0, fail = 0;
async function step(name, fn) { try { await fn(); pass++; console.log('  ✔', name); } catch (e) { fail++; console.log('  ✖', name, '-', e.message); } }

const st = { revoked: false, hint: 5 }; let calls = 0;
const mock = http.createServer((req, res) => {
  const chunks = []; req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    calls++;
    const j = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {};
    const send = (o, s = 200) => { res.writeHead(s, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
    if (!req.url.endsWith('/api/v1/gate/verify')) return send({ error: 'no' }, 404);
    if (req.headers.authorization !== 'Bearer ' + SK) return send({ valid: false, code: 'bad_secret_key' }, 401);
    if (j.pass !== GOOD) return send({ valid: false, code: 'bad_pass', reason: 'Not a valid pass.' });
    if (st.revoked) return send({ valid: false, allowed: false, code: 'pass_revoked', reason: 'This pass was revoked.', cache_max_s: 0 });
    return send({ valid: true, address: 'bc1qtest', assets_held: ['TOKENLOCK'], site_id: 's1', origin: 'http://localhost', expires_at: new Date(Date.now() + 3600e3).toISOString(), ...(st.hint === undefined ? {} : { cache_max_s: st.hint }) });
  });
});
await new Promise((r) => mock.listen(0, '127.0.0.1', r));
const API = `http://127.0.0.1:${mock.address().port}`;

const DOC = mkdtempSync(path.join(os.tmpdir(), 'tokenlock-063-early-'));
// Test-only prepend (in the temp folder, not in the drop-in): the shared fixture's settings, plus 'cache' from the
// test-only variable TOKENLOCK_TEST_CACHE ('false' turns the disk cache off, as 'cache' => false in config.php would).
const PREPEND = path.join(DOC, '_prepend.php');
writeFileSync(PREPEND, `<?php
require_once ${JSON.stringify(path.join(root, 'tokenlock/tokenlock.php'))};
$c = tokenlock_config();
$c['early'] = json_decode((string) getenv('TOKENLOCK_TEST_EARLY'), true) ?: array();
if (getenv('TOKENLOCK_TEST_CACHE') === 'false') { $c['cache'] = false; }
tokenlock_configure($c);
require ${JSON.stringify(path.join(root, 'tokenlock/early.php'))};
`);
const APP = `<?php header('Content-Type: text/plain'); echo 'APP BOOTED ' . parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);\n`;
writeFileSync(path.join(DOC, 'index.php'), APP);
writeFileSync(path.join(DOC, 'signin.php'), APP); // the site's own sign-in page at the root
symlinkSync(path.join(root, 'tokenlock'), path.join(DOC, 'tokenlock'));
const servers = [], caches = [];
async function server(early, env = {}) {
  const port = await freePort();
  const cache = mkdtempSync(path.join(os.tmpdir(), 'tokenlock-063-cache-')); caches.push(cache); // one cache per server
  const p = spawn(PHP, ['-d', 'display_errors=0', '-d', 'log_errors=0', '-d', 'auto_prepend_file=' + PREPEND, '-S', `127.0.0.1:${port}`, '-t', DOC], {
    cwd: root, stdio: 'ignore',
    env: { ...process.env, TOKENLOCK_API: API, TOKENLOCK_SITE_KEY: PK, TOKENLOCK_SECRET_KEY: SK, TOKENLOCK_CACHE_DIR: cache, TOKENLOCK_TEST_EARLY: JSON.stringify(early), TOKENLOCK_TOKEN_ONLY: '1', ...env },
  });
  servers.push(p);
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 80; i++) { if (p.exitCode !== null) break; try { await fetch(base + '/tokenlock/signin.js'); return base; } catch { await new Promise((r) => setTimeout(r, 50)); } }
  throw new Error('php -S did not start');
}
const get = (base, p, headers = {}) => fetch(base + p, { redirect: 'manual', headers });
const ck = { cookie: 'tokenlock_pass=' + GOOD };

try {
  console.log("item 2: 'sign_in_page' => '/signin' (a page at the site root), early protect '/*'");
  const A = await server({ protect: ['/*'] }, { TOKENLOCK_SIGN_IN_PAGE: '/signin' });
  await step('the sign-in page itself opens without a pass', async () => { const r = await get(A, '/signin'); assert.equal(r.status, 200); assert.match(await r.text(), /APP BOOTED \/signin/); });
  await step('the TOKENLOCK folder stays reachable (session, sign-in script)', async () => {
    for (const p of ['/tokenlock/signin.js', '/tokenlock/session.php']) { const r = await get(A, p); assert.notEqual(r.status, 302, p); assert.doesNotMatch(await r.text(), /APP BOOTED/, p); }
  });
  await step('every other path needs a pass: 302 to /signin, the app never boots (0.6.2: APP BOOTED, the exclusion was /*)', async () => {
    for (const p of ['/members/a', '/', '/anything', '/signin/child', '/signin-x']) {
      const r = await get(A, p); assert.equal(r.status, 302, p); assert.match(r.headers.get('location'), /^\/signin\?next=/, p); assert.doesNotMatch(await r.text(), /APP BOOTED/, p);
    }
  });
  await step('with a valid pass the protected page boots', async () => { const r = await get(A, '/members/a', ck); assert.equal(r.status, 200); assert.match(await r.text(), /APP BOOTED \/members\/a/); });

  console.log("item 2: an unusable 'sign_in_page' never opens anything");
  const B = await server({ protect: ['/members/*'] }, { TOKENLOCK_SIGN_IN_PAGE: '/members/*' });
  await step("'sign_in_page' => '/members/*': protected paths answer 500 bad_config, with or without a pass", async () => {
    for (const h of [{}, ck]) { const r = await get(B, '/members/a', h); assert.equal(r.status, 500); assert.doesNotMatch(await r.text(), /APP BOOTED/); }
  });

  console.log("item 3: Token only, cache_max_s 5, a revocation");
  const C = await server({ protect: ['/members/*'] });
  await step("'cache' on (default): inside cache_max_s the cached allow is served, then the API is asked and denies", async () => {
    st.revoked = false; st.hint = 5; calls = 0;
    assert.equal((await get(C, '/members/a', ck)).status, 200); st.revoked = true;
    assert.equal((await get(C, '/members/a', ck)).status, 200, 'inside the 5 s'); assert.equal(calls, 1);
    await new Promise((r) => setTimeout(r, 5200));
    const r = await get(C, '/members/a', ck); assert.equal(r.status, 302, 'after 5 s'); assert.equal(calls, 2);
  });
  const D = await server({ protect: ['/members/*'] }, { TOKENLOCK_TEST_CACHE: 'false' });
  await step("'cache' => false: the very next request after a revocation is refused", async () => {
    st.revoked = false; st.hint = 5; calls = 0;
    assert.equal((await get(D, '/members/a', ck)).status, 200); st.revoked = true;
    assert.equal((await get(D, '/members/a', ck)).status, 302); assert.equal(calls, 2);
  });
  await step('no cache_max_s: not cached (every request asks the API)', async () => {
    st.revoked = false; st.hint = undefined; calls = 0;
    for (let i = 0; i < 3; i++) assert.equal((await get(C, '/members/b', ck)).status, 200);
    assert.equal(calls, 3);
  });
} finally {
  for (const p of servers) p.kill();
  mock.close();
  rmSync(DOC, { recursive: true, force: true }); for (const c of caches) rmSync(c, { recursive: true, force: true });
}
console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
