// PHP drop-in 0.6.1 sign-in UI over HTTP: a local `php -S` on a temporary copy of php/, with a mock TOKENLOCK API.
// No production, no real keys: every key and wallet is a throwaway made at run time.
//   H1 Token only sign-in page (card copy, local signin.js, no gate.js, no secret); H2 signin.js served;
//   H3 local endpoints fail closed in Token only (409/405/400, never a cookie); H4 granted page, with and without the slot;
//   H5 self-verify configured but the signed policy is unavailable (or GMP is off): no button, 503, no cookie;
//   H6/H7 Approved wallets and Approved wallets + TOKEN end to end (need PHP with GMP; reported NOT RUN otherwise,
//   or failed when TL_REQUIRE_GMP=1).
import http from 'node:http';
import { spawn, execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import net from 'node:net';
import { createHash } from 'node:crypto';

const SRC = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PHP = process.env.PHP || 'php';
const SIGN = path.join(SRC, 'test', 'fixtures', 'dropin-ui-061', 'sign.php');
const SK = 'sk_' + 'a'.repeat(43);
const SK_W = 'sk_' + 'w'.repeat(43);
const SK_WT = 'sk_' + 't'.repeat(43);
const SK_DOWN = 'sk_' + 'd'.repeat(43);
const PK = 'pk_' + 'b'.repeat(43);
const GOOD = 'pp1.' + 'Z'.repeat(40) + '.' + 'Q'.repeat(43);
const future = (s = 3600) => new Date(Date.now() + s * 1000).toISOString();
const freePort = () => new Promise((ok, no) => { const s = net.createServer(); s.on('error', no); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => ok(p)); }); });

const results = [];
async function step(name, fn) {
  try { const r = await fn(); if (r === 'NOT RUN') { results.push(['NOT RUN', name]); console.log('  -', name, '- NOT RUN (needs PHP with GMP)'); return; } results.push(['PASS', name]); console.log('  ✔', name); }
  catch (e) { results.push(['FAIL', name, e.message]); console.log('  ✖', name, '-', e.message); }
}
// 0.6.10: each copy has its own default cookie name, tokenlock_pass_<first 8 hex of sha256(install key)>; the install key is
// the copy's folder under the web root plus 6 hex of sha256 of that folder. Every test server here serves a copy of php/,
// so the copy is /tokenlock. setCookies() counts a pass set under that name or the old (0.6.9) name 'tokenlock_pass'.
const sha256 = (s) => createHash('sha256').update(s).digest('hex');
const COOKIE = 'tokenlock_pass_' + sha256('tokenlock-' + sha256('tokenlock').slice(0, 6)).slice(0, 8);
const setCookies = (res) => (res.headers.getSetCookie ? res.headers.getSetCookie() : []).filter((c) => (c.startsWith(COOKIE + '=') || c.startsWith('tokenlock_pass=')) && !/^tokenlock_pass(_[0-9a-f]{8})?=;|Max-Age=0/.test(c));
const text = (html) => html.replace(/<[^>]+>/g, ' ').replace(/&mdash;/g, '—').replace(/&rsquo;/g, '’').replace(/&#039;|&#39;/g, "'").replace(/&amp;/g, '&').replace(/\s+/g, ' ');

// ------------------------------------------------------------------ mock TOKENLOCK API
const bundles = {}; // secret key → policy bundle (or null = 503)
const held = new Set(); // addresses that hold TOKENLOCK
const mock = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks).toString();
    const send = (o, s = 200) => { res.writeHead(s, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
    const auth = (req.headers.authorization || '').replace(/^Bearer /, '');
    if (req.url.endsWith('/api/v1/gate/verify')) {
      const j = body ? JSON.parse(body) : {};
      if (auth !== SK) return send({ valid: false, code: 'bad_secret_key' });
      if (j.pass === GOOD) return send({ valid: true, address: 'bc1qtest', assets_held: ['TOKENLOCK'], site_id: 's1', expires_at: future(), ...(j.path ? { allowed: true, resource: { path: j.path, method: j.method ?? null, environment: j.environment ?? null } } : {}) });
      return send({ valid: false, code: 'bad_pass', reason: 'Not a valid pass.' });
    }
    if (req.url.startsWith('/api/v1/tokenlock/access/policy')) {
      if (!(auth in bundles) || bundles[auth] === null) return send({ error: 'busy' }, 503);
      return send(bundles[auth]);
    }
    if (req.url.startsWith('/api/v1/tokenlock/holdings')) {
      const u = new URL(req.url, 'http://x');
      const a = u.searchParams.get('address');
      return send({ holdings: { TOKENLOCK: { held: held.has(a), how: held.has(a) ? 'balance' : null } } });
    }
    return send({ error: 'no' }, 404);
  });
});
await new Promise((r) => mock.listen(0, '127.0.0.1', r));
const API = `http://127.0.0.1:${mock.address().port}`;

// ------------------------------------------------------------------ php -S on a temporary copy of php/
const procs = [];
const tmps = [];
function copyTree(from, to) { fs.cpSync(from, to, { recursive: true, filter: (p) => !/[\\/]test([\\/]|$)/.test(path.relative(from, p)) && !/config\.php$/.test(p) }); }
async function server(env, configPhp) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tl061-'));
  tmps.push(dir);
  const docroot = path.join(dir, 'site');
  copyTree(SRC, docroot);
  const cache = path.join(dir, 'cache');
  fs.mkdirSync(cache);
  const port = await freePort();
  if (configPhp) fs.writeFileSync(path.join(docroot, 'tokenlock', 'config.php'), configPhp.replace('__CACHE__', cache).replace('__ORIGIN__', `http://127.0.0.1:${port}`));
  const p = spawn(PHP, ['-S', `127.0.0.1:${port}`, '-t', docroot], { cwd: docroot, env: { ...process.env, TOKENLOCK_API: API, TOKENLOCK_SITE_KEY: PK, TOKENLOCK_CACHE_DIR: cache, ...env }, stdio: 'ignore' });
  procs.push(p);
  await new Promise((r) => setTimeout(r, 250));
  if (p.exitCode !== null) throw new Error('php -S exited at startup');
  return { url: `http://127.0.0.1:${port}`, docroot };
}
// 0.6.10: a local sign-in needs 'public_origin' (or the Host in 'allowed_hosts'); this is the address the test server listens on.
const svConfig = (sk, pub, extra = '') => `<?php return array('secret_key' => '${sk}', 'cache_dir' => '__CACHE__', 'environment' => 'production', 'public_origin' => '__ORIGIN__',
  'self_verify' => array('site_id' => 'site_test061', 'public_keys' => array('kid_test' => '${pub}'), 'pass_secret' => '${'p'.repeat(40)}'${extra}));`;

let gmp = false;
try { gmp = execFileSync(PHP, ['-r', 'echo extension_loaded("gmp") ? "1" : "0";']).toString() === '1'; } catch { /* no php */ }
const needGmp = () => { if (gmp) return false; if (process.env.TL_REQUIRE_GMP === '1') throw new Error('PHP with GMP is required (TL_REQUIRE_GMP=1)'); return true; };
const sign = (...args) => execFileSync(PHP, [SIGN, ...args]).toString();

try {
  // ---------------------------------------------------------------- Token only (env config, no self_verify)
  const T = await server({ TOKENLOCK_SECRET_KEY: SK, TOKENLOCK_TOKEN_ONLY: '1' }); // a token-only site, as in http.mjs
  await step('H1 Token only sign-in page: Token card copy, the local signin.js, no gate.js, no secret key, data-next kept', async () => {
    const r = await fetch(T.url + '/tokenlock/signin.php?next=' + encodeURIComponent('/holders/area?x=1'));
    assert.equal(r.status, 200);
    const h = await r.text(); const t = text(h);
    assert.match(h, /<h1>Holders only<\/h1>/);
    // r31g: was assert.ok(t.includes('Sign in with your Token to continue. We do the Token check — nothing is paid or sent.'));
    assert.ok(t.includes('Sign in with your Token to continue. Nothing is paid or sent.')); assert.doesNotMatch(t, /we do the token check|we check the list/i);
    assert.match(h, /<button type="button" id="tokenlock-go">Sign in with your Token<\/button>/);
    // copyfix (0.6.7). Was: assert.ok(t.includes('A pass proves you held a token on Bitcoin when you signed in. It does not prove who you are.'));
    assert.ok(t.includes('A pass proves you held a Token on Bitcoin when you signed in. It does not prove who you are.'));
    // r31g retarget (version only). Was: ?v=0\.6\.4 (0.6.4 retarget, was ?v=0\.6\.3; 0.6.3 retarget, was ?v=0\.6\.2)
    // r31i retarget (0.6.6). Was: assert.match(h, /<script src="\/tokenlock\/signin\.js\?v=0\.6\.5" data-tokenlock-signin data-mode="token" data-fallback="\/holders\/" data-site-key="pk_b{43}" data-api="http:\/\/127\.0\.0\.1:\d+"><\/script>/);
    // copyfix (0.6.7). Was: assert.match(h, /...signin.js?v=0.6.6.../);
    // r38 retarget (0.6.9). Was: assert.match(h, /<script src="\/tokenlock\/signin\.js\?v=0\.6\.7" data-tokenlock-signin data-mode="token" data-fallback="\/holders\/" data-site-key="pk_b{43}" data-api="http:\/\/127\.0\.0\.1:\d+"><\/script>/);
    assert.match(h, /<script src="\/tokenlock\/signin\.js\?v=0\.6\.15" data-tokenlock-signin data-mode="token" data-fallback="\/holders\/" data-site-key="pk_b{43}" data-api="http:\/\/127\.0\.0\.1:\d+" data-qr="site" data-qr-url="\/tokenlock\/qr\.php"><\/script>/); // 0.6.13 retarget: v=0.6.13, and the TOKENLOCK Authenticator attributes (Token only: TOKENLOCK's own QR sessions). Was: v=0.6.12, no data-qr
    assert.doesNotMatch(h, /gate\.js/);
    assert.doesNotMatch(h, /tokenlock\.ai\/gate|proveitonchain/);
    assert.doesNotMatch(h, /sk_/);
    assert.match(h, /data-next="\/holders\/area\?x=1"/);
    const evil = await (await fetch(T.url + '/tokenlock/signin.php?next=' + encodeURIComponent('//evil.example/x'))).text();
    assert.match(evil, /data-next="\/holders\/"/);
  });
  await step('H2 signin.js is served from the drop-in and holds the wallet modal (Bitcoin wallet / xcpwallet, Unisat, Xverse, Leather, Horizon Wallet, paste fallback)', async () => {
    // r31g retarget. Was: const r = await fetch(T.url + '/tokenlock/signin.js?v=0.6.4'); (0.6.4 retarget. Was: ?v=0.6.3; 0.6.3 retarget, was ?v=0.6.2)
    // r31i retarget (0.6.6). Was: const r = await fetch(T.url + '/tokenlock/signin.js?v=0.6.5');
    // copyfix (0.6.7). Was: const r = await fetch(T.url + '/tokenlock/signin.js?v=0.6.6');
    // r38 retarget (0.6.9). Was: const r = await fetch(T.url + '/tokenlock/signin.js?v=0.6.7');
    const r = await fetch(T.url + '/tokenlock/signin.js?v=0.6.15'); // 0.6.15 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
    assert.equal(r.status, 200);
    const js = await r.text();
    // 0.6.2: the served file must parse (0.6.1 shipped one that did not). node --check on a temp copy, then vm.Script
    // compiles it without running the IIFE.
    const tmpJs = path.join(os.tmpdir(), `tl061-signin-${process.pid}.js`);
    fs.writeFileSync(tmpJs, js);
    try { execFileSync(process.execPath, ['--check', tmpJs], { stdio: ['ignore', 'ignore', 'pipe'] }); } finally { fs.unlinkSync(tmpJs); }
    const { default: vm } = await import('node:vm');
    assert.doesNotThrow(() => new vm.Script(js, { filename: 'signin.js' }), 'signin.js compiles');
    // 0.6.4 retarget: was "label: 'Bitcoin wallet'"
    for (const s of ["label: 'XCP Wallet'", 'window.xcpwallet', "label: 'Unisat'", "label: 'Xverse'", "label: 'Leather'", "label: 'Horizon Wallet'", 'Paste a signature instead', 'Check signature', 'xcp-wallet#discover'])
      assert.ok(js.includes(s), s);
    assert.doesNotMatch(js, /https?:\/\/[^\s'"]*gate\.js/);
    assert.doesNotMatch(js, /proveitonchain\.com/);
  });
  await step('H3 Token only: challenge.php and verify.php refuse (409 / 405 / 400) and never set a cookie; session.php refuses a forged pass', async () => {
    const c = await fetch(T.url + '/tokenlock/challenge.php?mode=wallets', { headers: { accept: 'application/json' } });
    assert.equal(c.status, 409); assert.equal((await c.json()).code, 'hosted_sign_in'); assert.deepEqual(setCookies(c), []);
    const g = await fetch(T.url + '/tokenlock/verify.php');
    assert.equal(g.status, 405); assert.deepEqual(setCookies(g), []);
    const empty = await fetch(T.url + '/tokenlock/verify.php', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challenge_id: 'a'.repeat(32), address: 'bc1qtest', mode: 'wallets' }) });
    assert.equal(empty.status, 400, 'no signature'); assert.deepEqual(setCookies(empty), []);
    const bad = await fetch(T.url + '/tokenlock/verify.php', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{not json' });
    assert.equal(bad.status, 400); assert.deepEqual(setCookies(bad), []);
    const tok = await fetch(T.url + '/tokenlock/verify.php', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challenge_id: 'a'.repeat(32), address: 'bc1qtest', signature: 'AAAA', mode: 'wallets' }) });
    assert.equal(tok.status, 409, 'a client-supplied mode is ignored'); assert.deepEqual(setCookies(tok), []);
    const forged = await fetch(T.url + '/tokenlock/session.php', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ pass: 'pp1.' + 'Y'.repeat(40) + '.' + 'Q'.repeat(43) }) });
    assert.equal(forged.status, 401); assert.deepEqual(setCookies(forged), []);
  });
  await step('H4 granted page (Token only): You’re in, the Token lead, Signed in as, Held, Sign out; no slot without content.php; slot after the lead when it exists', async () => {
    const out = await fetch(T.url + '/holders/', { redirect: 'manual' });
    assert.equal(out.status, 302); assert.match(out.headers.get('location'), /^\/tokenlock\/signin\.php\?next=/);
    const r = await fetch(T.url + '/holders/', { headers: { cookie: COOKIE + '=' + GOOD } });
    assert.equal(r.status, 200);
    const h = await r.text(); const t = text(h);
    // r31g: was for (const s of ['You’re in', 'This page is only shown after we do the Token check.', 'Signed in as', …
    for (const s of ['You’re in', 'This page is only shown to wallets holding the Token.', 'Signed in as', 'bc1qtest', 'Held: TOKENLOCK', 'Sign out']) assert.ok(t.includes(s), s);
    assert.doesNotMatch(t, /we do the token check|we check/i);
    // r31h: was assert.doesNotMatch(h, /Access: Approved wallet|tokenlock-slot/); (it would stop matching anything after the recase)
    assert.doesNotMatch(h, /Access: Approved Wallet|tokenlock-slot/i);
    fs.writeFileSync(path.join(T.docroot, 'holders', 'content.php'), '<video controls src="/members/video.php"></video>');
    const v = await (await fetch(T.url + '/holders/', { headers: { cookie: COOKIE + '=' + GOOD } })).text();
    // r31g retarget (the lead text). Was: const iLead = v.indexOf('This page is only shown after'), …
    const iLead = v.indexOf('This page is only shown to wallets holding the Token.'), iSlot = v.indexOf('<div class="tokenlock-slot"><video'), iSigned = v.indexOf('Signed in as');
    assert.ok(iLead > 0 && iLead < iSlot && iSlot < iSigned, 'slot between the lead and Signed in as');
    assert.match(v, /\.card \{ max-width: 720px; \}/); assert.match(v, /border: 1px solid #F7931A/);
    assert.ok(text(v).includes('You’re in') && text(v).includes('Sign out'));
    const noSlot = await fetch(T.url + '/holders/', { redirect: 'manual' });
    assert.equal(noSlot.status, 302, 'signed out: the slot never renders');
    assert.doesNotMatch(await noSlot.text(), /<video/);
    fs.unlinkSync(path.join(T.docroot, 'holders', 'content.php'));
    // the documented gated passthrough: the same pass, JSON refusals (never a redirect)
    fs.writeFileSync(path.join(T.docroot, 'holders', 'video.php'), "<?php require_once dirname(__DIR__) . '/tokenlock/signin-ui.php'; tokenlock_ui_require_json(); header('Content-Type: video/mp4'); echo 'MEDIA';");
    const vOut = await fetch(T.url + '/holders/video.php', { redirect: 'manual' });
    assert.equal(vOut.status, 401, 'signed out: 401'); assert.match(vOut.headers.get('content-type') || '', /application\/json/); assert.equal(vOut.headers.get('location'), null);
    const vIn = await fetch(T.url + '/holders/video.php', { headers: { cookie: COOKIE + '=' + GOOD } });
    assert.equal(vIn.status, 200); assert.equal(await vIn.text(), 'MEDIA');
    fs.unlinkSync(path.join(T.docroot, 'holders', 'video.php'));
  });

  // ---------------------------------------------------------------- self-verify configured, policy unavailable
  bundles[SK_DOWN] = null;
  const D = await server({}, svConfig(SK_DOWN, 'a'.repeat(64)));
  await step('H5 self-verify configured but the signed policy is unavailable (or GMP is off): sign-in 503 without a button; challenge/verify 503; granted page 503; no cookie', async () => {
    const s = await fetch(D.url + '/tokenlock/signin.php');
    assert.equal(s.status, 503);
    const h = await s.text();
    assert.doesNotMatch(h, /id="tokenlock-go"|signin\.js|gate\.js/);
    // r31i: was assert.match(h, /Sign-in is not available right now/);
    // 0.6.6: a mode-neutral card and the cause by name (the policy endpoint is unreachable here: policy_unavailable).
    const UNAV = 'This site’s access policy could not be loaded from TOKENLOCK, so sign-in is paused. If you run this site, check its mode in the TOKENLOCK dashboard (Approved Wallets, Approved Wallets + TOKEN or Token only), then reload this page.';
    assert.ok(h.includes('<title>Sign in</title>') && h.includes('<h1>Sign-in unavailable</h1>') && h.includes('<p class="status err">' + UNAV + '</p>'), 'neutral card and the named cause');
    // copyfix (0.6.7): also no wallets_token heading. Was: assert.doesNotMatch(h, /Approved Wallets only|Sign-in is not available right now/);
    // copyfix (0.6.7): no mode H1 (the cause line names the three modes, including Approved Wallets + TOKEN). Was: assert.doesNotMatch(h, /Approved Wallets only|Sign-in is not available right now/);
    assert.doesNotMatch(h, /<h1>Approved Wallets only<\/h1>|<h1>Approved Wallets \+ TOKEN<\/h1>|Sign-in is not available right now/);
    assert.equal(s.headers.get('retry-after'), '15');
    const c = await fetch(D.url + '/tokenlock/challenge.php', { headers: { accept: 'application/json' } });
    assert.equal(c.status, 503); assert.deepEqual(setCookies(c), []);
    const cj = await c.json(); assert.equal(cj.code, 'policy_unavailable'); assert.equal(cj.error, UNAV, 'challenge JSON error = the page line'); // r31i
    const v = await fetch(D.url + '/tokenlock/verify.php', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ challenge_id: 'a'.repeat(32), address: 'bc1qtest', signature: 'AAAA' }) });
    assert.equal(v.status, 503); assert.deepEqual(setCookies(v), []);
    const vj = await v.json(); assert.equal(vj.code, 'policy_unavailable'); assert.equal(vj.error, UNAV, 'verify JSON error = the page line'); // r31i
    const g = await fetch(D.url + '/holders/', { redirect: 'manual', headers: { cookie: COOKIE + '=tl3.' + 'A'.repeat(20) + '.' + 'B'.repeat(43) } });
    assert.equal(g.status, 503); assert.doesNotMatch(await g.text(), /You(?:'|&rsquo;)re in/);
  });

  // ---------------------------------------------------------------- Approved wallets / Approved wallets + TOKEN (GMP)
  async function localFlow(label, v2, assets) {
    if (needGmp()) return 'NOT RUN';
    const key = JSON.parse(sign('keygen'));
    const listed = JSON.parse(sign('wallet')), stranger = JSON.parse(sign('wallet'));
    const sk = v2 ? SK_W : SK_WT;
    const port = await freePort();
    // the origin is known after start; the policy only needs to be valid and signed
    const now = Date.now();
    const k = { id: 'key_listed', address: listed.address, status: 'active', owner_type: 'agent', org_id: null, assets: [],
      permissions: { routes: ['/holders/', '/holders/*'], methods: ['GET'], environments: ['production'] }, expires_at: null, pass_ttl_s: null };
    const payload = v2
      ? { v: 2, typ: 'tokenlock.policy', site_id: 'site_test061', seq: 1, state_version: 1, change_seq: 1, issued_at: new Date(now - 60e3).toISOString(), expires_at: future(), mode: 'registered_keys', token_required: false, assets: [], any_name: false, origins: [], settings: { require_org: false }, orgs: [], revoked_assets: [], keys: [k] }
      : { v: 1, typ: 'tokenlock.policy', site_id: 'site_test061', seq: 1, state_version: 1, issued_at: new Date(now - 60e3).toISOString(), expires_at: future(), mode: 'registered_keys', assets, any_name: false, origins: [], settings: { require_org: false }, orgs: [], revoked_assets: [], keys: [k] };
    const pf = path.join(os.tmpdir(), `tl061-payload-${process.pid}-${port}.json`);
    fs.writeFileSync(pf, JSON.stringify(payload));
    bundles[sk] = JSON.parse(sign('bundle', key.sk, pf));
    fs.unlinkSync(pf);
    const S = await server({}, svConfig(sk, key.pub));
    const signin = await (await fetch(S.url + '/tokenlock/signin.php')).text();
    const st = text(signin);
    if (v2) {
      // r31h: was st.includes('Approved wallets only') && st.includes('… Only approved wallets get in — nothing is paid or sent.') && st.includes('A pass proves you controlled an approved wallet when you signed in. …')
      assert.ok(st.includes('Approved Wallets only') && st.includes('Sign in with your wallet to continue. Only Approved Wallets get in — nothing is paid or sent.') && st.includes('A pass proves you controlled an Approved Wallet when you signed in. It does not prove who you are.'), label + ': Approved wallets card copy');
      assert.doesNotMatch(st, /\bapproved wallets?\b/, label + ': no lowercase approved wallet(s)');
      assert.match(signin, /data-mode="wallets"/);
    } else {
      // r31h: was st.includes('Approved wallets only') && st.includes('… Only approved wallets that also hold the Token get in — …') && st.includes('A pass proves you controlled an approved wallet and held a Token …')
      // copyfix (0.6.7). Was: st.includes('Approved Wallets only') && …combined card copy
      assert.ok(st.includes('Approved Wallets + TOKEN') && st.includes('Sign in with your wallet to continue. Only Approved Wallets that also hold the Token get in — nothing is paid or sent.') && st.includes('A pass proves you controlled an Approved Wallet and held a Token on Bitcoin when you signed in. It does not prove who you are.'), label + ': combined card copy');
      assert.doesNotMatch(st, /\bapproved wallets?\b/, label + ': no lowercase approved wallet(s)');
      assert.match(signin, /data-mode="wallets_token"/);
    }
    assert.doesNotMatch(signin, /gate\.js|data-site-key|sk_/);
    const challenge = async () => { const r = await fetch(S.url + '/tokenlock/challenge.php?mode=token', { headers: { accept: 'application/json' } }); assert.equal(r.status, 200); return r.json(); };
    const verify = async (body) => fetch(S.url + '/tokenlock/verify.php', { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json' }, body: JSON.stringify(body) });
    const signed = (w, msg) => { const mf = path.join(os.tmpdir(), `tl061-msg-${process.pid}-${Math.random().toString(36).slice(2)}`); fs.writeFileSync(mf, msg); try { return sign('signmsg', w.d, mf); } finally { fs.unlinkSync(mf); } };
    let c = await challenge();
    assert.equal(c.message.split('\n')[2], v2 ? 'Requires: an approved wallet' : 'Requires: ' + assets.join(' or '), label + ': challenge decided by the server (the ?mode= flag is ignored)');
    let r = await verify({ challenge_id: c.challenge_id, address: listed.address, signature: 'H' + 'A'.repeat(87) });
    assert.equal(r.status, 403, 'bad signature'); assert.deepEqual(setCookies(r), []);
    c = await challenge();
    r = await verify({ challenge_id: c.challenge_id, address: stranger.address, signature: signed(stranger, c.message) });
    assert.equal(r.status, 403, 'not on the list'); assert.equal((await r.json()).code, v2 ? 'not_registered' : 'not_holder'); assert.deepEqual(setCookies(r), []);
    if (!v2) {
      held.delete(listed.address);
      c = await challenge();
      r = await verify({ challenge_id: c.challenge_id, address: listed.address, signature: signed(listed, c.message) });
      assert.equal(r.status, 403, 'listed but holds no Token'); assert.equal((await r.json()).code, 'not_holder'); assert.deepEqual(setCookies(r), []);
      held.add(listed.address);
    }
    c = await challenge();
    const sig = signed(listed, c.message);
    r = await verify({ challenge_id: c.challenge_id, address: listed.address, signature: sig, next: '//evil.example/' });
    assert.equal(r.status, 200, 'listed wallet signs in');
    const j = await r.json();
    assert.equal(j.next, '/holders/', 'next stays on this site');
    const ck = setCookies(r);
    assert.equal(ck.length, 1); assert.match(ck[0], new RegExp('^' + COOKIE + '=tl3\\.')); assert.match(ck[0], /HttpOnly/);
    const again = await verify({ challenge_id: c.challenge_id, address: listed.address, signature: sig });
    assert.equal(again.status, 403, 'a challenge is used once'); assert.deepEqual(setCookies(again), []);
    const pass = ck[0].split(';')[0];
    const g = await fetch(S.url + '/holders/', { headers: { cookie: pass } });
    assert.equal(g.status, 200);
    const gt = text(await g.text());
    // r31h: was assert.ok(gt.includes('You’re in') && gt.includes('Signed in as') && gt.includes(listed.address) && gt.includes('Access: Approved wallet') && gt.includes('Sign out'), label + ': granted page');
    assert.ok(gt.includes('You’re in') && gt.includes('Signed in as') && gt.includes(listed.address) && gt.includes('Access: Approved Wallet') && gt.includes('Sign out'), label + ': granted page');
    assert.doesNotMatch(gt, /\bapproved wallets?\b|Approved wallet/, label + ': granted page casing');
    // r31g: was assert.ok(gt.includes(v2 ? 'This page is only shown after we check your wallet is approved.' : 'This page is only shown after we check your wallet is approved and we do the Token check.'));
    assert.ok(gt.includes(v2 ? 'This page is only shown to Approved Wallets.' : 'This page is only shown to Approved Wallets holding the Token.')); assert.doesNotMatch(gt, /we check|we do the token check/i);
    assert.equal(gt.includes('Held: '), !v2, label + ': Held line only with the Token');
    // Tamper a character in the MIDDLE of the MAC (the part after the last '.'). The last base64url character of a
    // 32-byte HMAC carries only 4 data bits, so changing it can decode to the same bytes and the pass stays valid.
    const macAt = pass.lastIndexOf('.') + 1;
    const mid = macAt + Math.floor((pass.length - macAt) / 2);
    const tampered = pass.slice(0, mid) + (pass[mid] === 'A' ? 'B' : 'A') + pass.slice(mid + 1);
    const forged = await fetch(S.url + '/holders/', { redirect: 'manual', headers: { cookie: tampered } });
    assert.equal(forged.status, 302, 'a tampered pass goes to sign-in');
    return undefined;
  }
  await step('H6 Approved wallets (signed policy v2): server-decided copy, challenge, refusals without a cookie, listed wallet signs in, granted page', () => localFlow('Approved wallets', true, []));
  await step('H7 Approved wallets + TOKEN (signed policy v1, registered keys): combined copy, Token challenge, not_holder and not_registered refused, listed holder signs in', () => localFlow('Approved wallets + TOKEN', false, ['TOKENLOCK']));
} finally {
  for (const p of procs) p.kill();
  mock.close();
  for (const d of tmps) fs.rmSync(d, { recursive: true, force: true });
}

const pass = results.filter((r) => r[0] === 'PASS').length, failN = results.filter((r) => r[0] === 'FAIL').length, notRun = results.filter((r) => r[0] === 'NOT RUN').length;
console.log(`\n${pass} passed, ${failN} failed${notRun ? `, ${notRun} not run (need PHP with GMP)` : ''}`);
process.exit(failN ? 1 : 0);
