// 0.6.13: signin.js with TOKENLOCK Authenticator under jsdom. Runs the in-page scenarios in lib/signin-qr-scenarios.js
// (a fake backend inside the page: nothing leaves it) against the markup signin.php renders, with an iPhone or a desktop
// user agent. Also checks that with the Authenticator off the popup's DOM is the v0.6.12 one, node for node
// (TL_BASE_REF, default v0.6.12, read with git show). Prints NOT RUN when jsdom is not installed.
// The same scenarios run in headless Chrome in sdk-0613-signin-chrome.mjs.
// Run: node php/test/sdk-0613-signin-js-dom.mjs
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const PHPDIR = join(dirname(fileURLToPath(import.meta.url)), '..');
let passed = 0, failed = 0;
function ok(cond, name, detail = '') { if (cond) { passed++; console.log('  ✔ ' + name); } else { failed++; process.exitCode = 1; console.log('  ✖ ' + name + (detail ? ' - ' + detail : '')); } }
let jsdom;
try { jsdom = await import('jsdom'); } catch { console.log('  NOT RUN: jsdom is not installed'); console.log('\n0 passed, 0 failed'); process.exit(0); }
const { JSDOM, VirtualConsole } = jsdom;

const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1';
const DESKTOP = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
const SIGNIN = readFileSync(join(PHPDIR, 'tokenlock', 'signin.js'), 'utf8');
const QRCODE = readFileSync(join(PHPDIR, 'tokenlock', 'qrcode.js'), 'utf8');
const SCEN = readFileSync(join(PHPDIR, 'test', 'lib', 'signin-qr-scenarios.js'), 'utf8');
const ORIGIN = 'https://members.example.test';

function page(mode, qr) {
  const title = mode === 'token' || mode === 'token_self' ? 'Sign in with your Token' : 'Sign in with your wallet';
  const extra = mode === 'token' ? ' data-site-key="pk_test" data-api="https://api.test.invalid"' : '';
  const qrAttrs = qr == null ? '' : ' data-qr="' + qr + '" data-qr-url="/tokenlock/qr.php"';
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>' + title + '</title></head><body data-next="/holders/area"><main><div class="card"><h1>' + title + '</h1>' +
    '<p class="lead">Members only.</p><button type="button" id="tokenlock-go">Sign in</button><p class="status" id="tokenlock-status" role="status"></p></div></main>' +
    '<script data-tokenlock-signin data-mode="' + mode + '" data-fallback="/holders/"' + extra + qrAttrs + '></script></body></html>';
}
function open({ mode = 'wallets', qr = 'hosted', ua = DESKTOP, src = SIGNIN, qrcode = true, scen = true } = {}) {
  const vc = new VirtualConsole(), errors = [], navs = [];
  vc.on('jsdomError', (e) => { const m = String(e && e.message || e); if (/navigation/i.test(m)) navs.push(m); else errors.push(m); });
  const dom = new JSDOM(page(mode, qr), { url: ORIGIN + '/tokenlock/signin.php', runScripts: 'outside-only', pretendToBeVisual: true, userAgent: ua, virtualConsole: vc });
  const w = dom.window;
  // jsdom ignores the userAgent constructor option for navigator.userAgent, so set it here (signin.js reads navigator.userAgent).
  Object.defineProperty(w.navigator, 'userAgent', { get: () => ua, configurable: true });
  // As the script tag would run it: document.currentScript is null under eval, so signin.js finds its tag by the attribute.
  if (scen) w.eval(SCEN);
  if (qrcode) w.eval(QRCODE);
  w.eval(src);
  return { dom, w, errors, navs };
}

async function run(name, { mode = 'wallets', qr = 'hosted', ua = DESKTOP, plan = {} } = {}) {
  const { dom, w, errors, navs } = open({ mode, qr, ua, qrcode: !plan.qrFail });
  Object.assign(w.__qr.plan, plan);
  const checks = await w.__qr.run(name);
  for (const [c, n, d] of checks) ok(c, `[${mode}/${qr}] ${n}`, d);
  if (name === 'iphone') ok(navs.length > 0, `[${mode}] iphone: the tap navigates (to https://tokenlock.ai/q/<id>; jsdom reports navigation as not implemented)`, JSON.stringify(navs));
  ok(errors.length === 0, `[${mode}/${qr}] ${name}: no errors`, errors.join(' | '));
  w.close(); dom.window.close();
}

console.log('signin.js 0.6.13 under jsdom');
await run('picker');
await run('off', { qr: 'off' });
await run('desktop');
await run('iphone', { ua: IPHONE });
await run('verified');
await run('denied', { plan: { status: ['pending', 'denied'], deny: 'not_on_approved_list' } });
await run('noToken', { mode: 'wallets_token', plan: { status: ['pending', 'denied'], deny: 'not_token_holder' } });
await run('lookup', { mode: 'token_self', plan: { status: ['denied'], deny: 'lookup_failed' } });
await run('expired', { plan: { status: ['pending', 'expired'] } });
await run('unsupported', { plan: { create: 400 } });
await run('anyname', { mode: 'token', qr: 'site', plan: { anyName: true } });
await run('qrfail', { plan: { qrFail: true } });
await run('ratelimit', { plan: { create: 429 } });
await run('refused', { plan: { status: ['pending', 'denied'], deny: 'captcha_required' } });
await run('refused', { mode: 'token_self', plan: { status: ['denied'], deny: 'refused' } });
await run('badlink', { plan: { link: 'https://evil.example/q/AbCdEfGhIjKlMnOpQrStUvWxYz012345' } });
await run('reuse', { ua: IPHONE });
await run('reuse', { mode: 'token', qr: 'site', ua: IPHONE });
await run('skip', { ua: IPHONE });
await run('startfail', { plan: { create: 503 } });
await run('cancel');
await run('close');
await run('visible');
await run('picker', { mode: 'token', qr: 'site' });
await run('verified', { mode: 'token', qr: 'site' });
await run('denied', { mode: 'token', qr: 'site', plan: { status: ['pending', 'denied'], deny: 'not_on_approved_list' } });
await run('verified', { mode: 'wallets_token', qr: 'own' });

// Authenticator off (data-qr="off", or a signin.php from before 0.6.13 with no data-qr): the popup is the v0.6.12 one.
const ref = process.env.TL_BASE_REF || 'v0.6.12';
let old = null;
try { old = execFileSync('git', ['show', ref + ':php/tokenlock/signin.js'], { cwd: PHPDIR, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }); } catch { /* below */ }
if (!old) console.log('  NOT RUN: off is the v0.6.12 popup (git show ' + ref + ' failed; set TL_BASE_REF)');
else {
  async function box(src, mode, qr) {
    const { w } = open({ mode, qr, src }); // the scenario file's fake backend answers the challenge
    w.document.getElementById('tokenlock-go').click();
    for (let i = 0; i < 100 && !w.document.querySelector('.pig-box textarea'); i++) await new Promise((r) => setTimeout(r, 20));
    const b = w.document.querySelector('.pig-box'); const html = b ? b.outerHTML : ''; w.close(); return html;
  }
  for (const mode of ['wallets', 'wallets_token', 'token_self']) {
    for (const qr of ['off', null]) {
      const a = await box(old, mode, qr), b = await box(SIGNIN, mode, qr);
      ok(a && a === b, `off is the v0.6.12 popup, node for node (${mode}, data-qr ${qr == null ? 'absent' : '"off"'})`, a === b ? '' : 'differs');
    }
  }
}
console.log(`\n${passed} passed, ${failed} failed`);
