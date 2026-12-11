// 0.6.13: signin.js with TOKENLOCK Authenticator in a real browser (headless Chrome through puppeteer). Runs the same
// in-page scenarios as sdk-0613-signin-js-dom.mjs (lib/signin-qr-scenarios.js: a fake backend inside the page, nothing
// leaves it) against the page markup signin.php renders, with the real qrcode.js. SHOTS=<folder> also saves a PNG of each
// state. Chrome runs with no proxy and a resolver that knows only 127.0.0.1, so no request can reach a real host.
// Needs puppeteer and a Chrome (PUPPETEER_EXECUTABLE_PATH or /usr/bin/google-chrome); prints NOT RUN otherwise.
// Run: node php/test/sdk-0613-signin-chrome.mjs
import http from 'node:http';
import { readFileSync, mkdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const PHPDIR = join(dirname(fileURLToPath(import.meta.url)), '..');
let passed = 0, failed = 0;
function ok(cond, name, detail = '') { if (cond) { passed++; console.log('  ✔ ' + name); } else { failed++; process.exitCode = 1; console.log('  ✖ ' + name + (detail ? ' - ' + detail : '')); } }
let puppeteer;
for (const m of ['puppeteer', process.env.PUPPETEER_MODULE || '/opt/npm-tools/node_modules/puppeteer/lib/puppeteer/puppeteer.js']) {
  try { puppeteer = (await import(m)).default; break; } catch { /* next */ }
}
if (!puppeteer) { console.log('  NOT RUN: puppeteer is not installed'); console.log('\n0 passed, 0 failed'); process.exit(0); }

const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1';
const DESKTOP = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
// Authenticator off: the popup must be the v0.6.12 one. TL_BASE_REF (default v0.6.12) is read with git show.
const REF = process.env.TL_BASE_REF || 'v0.6.12';
let OLD = null;
try { OLD = execFileSync('git', ['show', REF + ':php/tokenlock/signin.js'], { cwd: PHPDIR, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }); } catch { /* NOT RUN below */ }
const files = { '/tokenlock/signin.js': 'signin.js', '/tokenlock/qrcode.js': 'qrcode.js', '/tokenlock/page.css': 'page.css' };
const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  if (files[u.pathname]) { res.writeHead(200, { 'content-type': u.pathname.endsWith('.css') ? 'text/css' : 'text/javascript' }); res.end(readFileSync(join(PHPDIR, 'tokenlock', files[u.pathname]))); return; }
  if (u.pathname === '/tokenlock/signin-0612.js' && OLD) { res.writeHead(200, { 'content-type': 'text/javascript' }); res.end(OLD); return; }
  if (u.pathname === '/scenarios.js') { res.writeHead(200, { 'content-type': 'text/javascript' }); res.end(readFileSync(join(PHPDIR, 'test', 'lib', 'signin-qr-scenarios.js'))); return; }
  if (u.pathname === '/tokenlock/signin.php') {
    const mode = u.searchParams.get('mode'), qr = u.searchParams.get('qr'), js = u.searchParams.get('old') ? 'signin-0612.js' : 'signin.js';
    const qrAttrs = qr === 'none' ? '' : ' data-qr="' + qr + '" data-qr-url="/tokenlock/qr.php"';
    const title = mode === 'token' || mode === 'token_self' ? 'Sign in with your Token' : 'Sign in with your wallet';
    const extra = mode === 'token' ? ' data-site-key="pk_test" data-api="https://api.test.invalid"' : '';
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>' + title + '</title>' +
      '<link rel="stylesheet" href="/tokenlock/page.css"><script src="/scenarios.js"></script></head><body data-next="/holders/area"><main><div class="card"><h1>' + title + '</h1>' +
      '<p class="lead">Members only.</p><button type="button" id="tokenlock-go">Sign in</button><p class="status" id="tokenlock-status" role="status"></p></div></main>' +
      '<script src="/tokenlock/' + js + '?v=0.6.13" data-tokenlock-signin data-mode="' + mode + '" data-fallback="/holders/"' + extra + qrAttrs + '></script></body></html>');
    return;
  }
  res.writeHead(404); res.end('not found');
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const ORIGIN = 'http://127.0.0.1:' + server.address().port;
const browser = await puppeteer.launch({ headless: true, executablePath: process.env.PUPPETEER_EXECUTABLE_PATH || '/usr/bin/google-chrome', args: ['--no-sandbox', '--disable-gpu', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1',
  '--disable-background-networking', '--disable-component-update', '--disable-domain-reliability', '--no-pings', '--disable-features=NetworkPrediction,OptimizationHints,Translate,MediaRouter'] });
const SHOTS = process.env.SHOTS || '';
if (SHOTS) mkdirSync(SHOTS, { recursive: true });

async function run(name, { mode = 'wallets', qr = 'hosted', ua = DESKTOP, plan = {}, shot = null, width = 520 } = {}) {
  const page = await browser.newPage();
  await page.setUserAgent(ua);
  await page.setViewport(ua === IPHONE ? { width: 390, height: 844, deviceScaleFactor: 2, isMobile: true, hasTouch: true } : { width, height: 900, deviceScaleFactor: 2 });
  const outside = [];
  await page.setRequestInterception(true);
  page.on('request', (r) => {
    if (r.url().startsWith(ORIGIN) && !/\/holders\//.test(r.url())) return r.continue();
    // The universal link, the end-of-sign-in redirect, anything else: never leaves. A 204 keeps the page (as when the
    // app takes the link on a phone), so the checks can go on.
    outside.push(r.url()); r.respond({ status: 204, body: '' });
  });
  const errors = [];
  page.on('pageerror', (e) => errors.push(String(e)));
  await page.goto(ORIGIN + '/tokenlock/signin.php?mode=' + mode + '&qr=' + qr, { waitUntil: 'load' });
  await page.evaluate((p) => Object.assign(window.__qr.plan, p), plan);
  const checks = await page.evaluate((n) => window.__qr.run(n), name);
  for (const [c, n, d] of checks) ok(c, `[${mode}/${qr}] ${n}`, d);
  if (name === 'reuse') ok(outside.filter((u) => u === 'https://tokenlock.ai/q/AbCdEfGhIjKlMnOpQrStUvWxYz012345').length === 1, `[${mode}] reuse: the tap opens the reused session's link`, JSON.stringify(outside));
  if (name === 'iphone') ok(outside.includes('https://tokenlock.ai/q/AbCdEfGhIjKlMnOpQrStUvWxYz012345'), `[${mode}] iphone: the tap opens https://tokenlock.ai/q/<id> (the universal link)`, JSON.stringify(outside));
  ok(errors.length === 0, `[${mode}/${qr}] ${name}: no page errors`, errors.join(' | '));
  if (shot && SHOTS) {
    const box = await page.$('.pig-box');
    await (box || page).screenshot({ path: join(SHOTS, shot + '.png') });
  }
  await page.close();
}

console.log('signin.js 0.6.13 in headless Chrome');
await run('picker', { shot: '1-picker' });
await run('off', { qr: 'off' });
await run('desktop', { shot: '2-desktop-qr-waiting' });
await run('iphone', { ua: IPHONE, shot: '3-iphone-open-waiting' });
await run('verified', { shot: '4-verified' });
await run('denied', { plan: { status: ['pending', 'denied'], deny: 'not_on_approved_list' }, shot: '5-denied' });
await run('noToken', { mode: 'wallets_token', plan: { status: ['pending', 'denied'], deny: 'not_token_holder' } });
await run('lookup', { mode: 'token_self', plan: { status: ['denied'], deny: 'lookup_failed' } });
await run('expired', { plan: { status: ['pending', 'expired'] }, shot: '6-expired' });
await run('unsupported', { plan: { create: 400 }, shot: '7-not-available' });
await run('anyname', { mode: 'token', qr: 'site', plan: { anyName: true } });
await run('qrfail', { plan: { qrFail: true }, shot: '8-qr-failed' });
await run('ratelimit', { plan: { create: 429 } });
await run('refused', { plan: { status: ['pending', 'denied'], deny: 'captcha_required' } });
await run('refused', { mode: 'token_self', plan: { status: ['denied'], deny: 'refused' } });
await run('badlink', { plan: { link: 'https://evil.example/q/AbCdEfGhIjKlMnOpQrStUvWxYz012345' } });
await run('reuse', { ua: IPHONE });
await run('reuse', { mode: 'token', qr: 'site', ua: IPHONE });
await run('skip', { ua: IPHONE });
await run('startfail', { plan: { create: 503 } });
await run('cancel', {});
await run('close', {});
await run('visible', {});
// Token only (hosted): TOKENLOCK's own QR sessions with the site key, then session.php, as the wallet path
await run('picker', { mode: 'token', qr: 'site' });
await run('verified', { mode: 'token', qr: 'site' });
await run('denied', { mode: 'token', qr: 'site', plan: { status: ['pending', 'denied'], deny: 'not_on_approved_list' } });
await run('verified', { mode: 'wallets_token', qr: 'own' });
// Authenticator off (data-qr="off", or a signin.php from before 0.6.13 with no data-qr): the v0.6.12 popup, node for
// node, and pixel for pixel.
if (!OLD) console.log('  NOT RUN: off is the v0.6.12 popup (git show ' + REF + ' failed; set TL_BASE_REF)');
else {
  async function box(old, mode, qr) {
    const page = await browser.newPage();
    await page.setViewport({ width: 520, height: 900, deviceScaleFactor: 1 });
    await page.goto(ORIGIN + '/tokenlock/signin.php?mode=' + mode + '&qr=' + qr + (old ? '&old=1' : ''), { waitUntil: 'load' });
    await page.click('#tokenlock-go');
    await page.waitForSelector('.pig-box textarea', { timeout: 4000 });
    await page.evaluate(() => new Promise((r) => setTimeout(r, 300)));
    const html = await page.$eval('.pig-box', (b) => b.outerHTML);
    const png = Buffer.from(await (await page.$('.pig-box')).screenshot());
    await page.close();
    return { html, png };
  }
  for (const mode of ['wallets', 'wallets_token', 'token_self']) {
    for (const qr of ['off', 'none']) {
      const a = await box(true, mode, qr), b = await box(false, mode, qr);
      ok(a.html === b.html, `off is the v0.6.12 popup, node for node (${mode}, data-qr ${qr === 'none' ? 'absent' : '"off"'})`);
      ok(a.png.equals(b.png), `off is the v0.6.12 popup, pixel for pixel (${mode}, data-qr ${qr === 'none' ? 'absent' : '"off"'})`);
    }
  }
}
await browser.close();
server.close();
console.log(`\n${passed} passed, ${failed} failed`);
