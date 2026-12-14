// PHP drop-in 0.6.2: signin.js in a DOM (jsdom). Loads the script against the sign-in page markup, then checks that the
// card button binds (data-bound="1") and that a click opens the wallet modal (.pig-overlay). No network: fetch is a stub
// that records the URL and fails, so the modal shows its error line. No wallet extension, no keys.
// Needs the devDependency jsdom (npm install --save-dev jsdom). Run: node php/test/signin-js-dom-062.mjs
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const PHPDIR = join(dirname(fileURLToPath(import.meta.url)), '..');
let passed = 0, failed = 0;
function ok(cond, name, detail = '') { if (cond) { passed++; console.log('  \u2714 ' + name); } else { failed++; process.exitCode = 1; console.log('  \u2716 ' + name + (detail ? ' - ' + detail : '')); } }
let JSDOM;
try { ({ JSDOM } = await import('jsdom')); }
catch (e) {
  console.log('  \u2716 jsdom is not installed: run `npm install --save-dev jsdom` (devDependency) - ' + e.message);
  console.log('\n0 passed, 1 failed');
  process.exit(1);
}
const SRC = readFileSync(join(PHPDIR, 'tokenlock', 'signin.js'), 'utf8');
const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));

async function page(mode, extra = '') {
  const html = '<!doctype html><html><head></head><body data-next="/holders/area"><main><div class="card"><h1>x</h1>' +
    '<button type="button" id="tokenlock-go">Sign in</button><p class="status" id="tokenlock-status" role="status"></p></div></main>' +
    // r31g retarget (version only). Was: ?v=0.6.4
    // r31i retarget (0.6.6). Was: '<script src="/tokenlock/signin.js?v=0.6.5" data-tokenlock-signin data-mode="' + mode + '" data-fallback="/holders/"' + extra + '></script></body></html>';
    // copyfix (0.6.7). Was: …signin.js?v=0.6.6…
    // r38 retarget (0.6.9). Was: '<script src="/tokenlock/signin.js?v=0.6.7" data-tokenlock-signin data-mode="' + mode + '" data-fallback="/holders/"' + extra + '></script></body></html>';
    '<script src="/tokenlock/signin.js?v=0.6.14" data-tokenlock-signin data-mode="' + mode + '" data-fallback="/holders/"' + extra + '></script></body></html>'; // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  const dom = new JSDOM(html, { url: 'https://shop.example/tokenlock/signin.php', runScripts: 'outside-only', pretendToBeVisual: true });
  const w = dom.window;
  const calls = [];
  w.fetch = (url) => { calls.push(String(url)); return Promise.reject(new Error('no network in this test')); };
  w.eval(SRC);
  if (w.document.getElementById('tokenlock-go').getAttribute('data-bound') !== '1') w.document.dispatchEvent(new w.Event('DOMContentLoaded'));
  return { w, d: w.document, calls, close: () => w.close() };
}

for (const [mode, extra, title, firstUrl] of [
  ['wallets', '', 'Sign in with your wallet', '/tokenlock/challenge.php'],
  ['wallets_token', '', 'Sign in with your wallet', '/tokenlock/challenge.php'],
  ['token', ' data-site-key="pk_test" data-api="https://api.invalid"', 'Sign in with your Token', 'https://api.invalid/api/v1/gate/challenge'],
]) {
  const p = await page(mode, extra);
  // 0.6.4 retarget (version only; was '0.6.3' here and in ?v= above; 0.6.3 retarget, was '0.6.2').
  // r31i retarget (0.6.6). Was: ok(typeof p.w.TokenlockSignIn === 'object' && p.w.TokenlockSignIn.version === '0.6.5' /* r31g retarget. Was: === '0.6.4' */ && p.w.TokenlockSignIn.mode === mode, `${mode}: the script ran (TokenlockSignIn ${p.w.TokenlockSignIn && p.w.TokenlockSignIn.version})`);
  // copyfix (0.6.7). Was: === '0.6.6'
  // r38 retarget (0.6.9). Was: ok(typeof p.w.TokenlockSignIn === 'object' && p.w.TokenlockSignIn.version === '0.6.7' /* r31g retarget. Was: === '0.6.4' */ && p.w.TokenlockSignIn.mode === mode, `${mode}: the script ran (TokenlockSignIn ${p.w.TokenlockSignIn && p.w.TokenlockSignIn.version})`);
  ok(typeof p.w.TokenlockSignIn === 'object' && p.w.TokenlockSignIn.version === '0.6.14' /* 0.6.14 retarget. Was: === '0.6.12' (r31g retarget. Was: === '0.6.4') */ && p.w.TokenlockSignIn.mode === mode, `${mode}: the script ran (TokenlockSignIn ${p.w.TokenlockSignIn && p.w.TokenlockSignIn.version})`);
  const go = p.d.getElementById('tokenlock-go');
  ok(go.getAttribute('data-bound') === '1', `${mode}: #tokenlock-go is bound (data-bound="1")`);
  go.click();
  await tick(700); // the wallet wait (xcp-wallet#discover) is at most 600 ms
  const ov = p.d.querySelector('.pig-overlay');
  ok(!!ov, `${mode}: a click opens .pig-overlay`);
  ok(!!ov && ov.querySelector('h2') && ov.querySelector('h2').textContent === title, `${mode}: modal title "${title}"`);
  ok(!!ov && /Signing proves you control the address\. It moves no funds and costs nothing\./.test(ov.textContent), `${mode}: modal footnote`);
  ok(go.disabled === true && p.d.getElementById('tokenlock-status').textContent === 'Opening your wallet\u2026', `${mode}: button disabled while the modal is open`);
  ok(p.calls.length === 1 && p.calls[0] === firstUrl, `${mode}: one request, to ${firstUrl} (no other site, no gate.js)`, JSON.stringify(p.calls));
  ok(!!ov && !!ov.querySelector('.pig-err'), `${mode}: the failed challenge shows an error in the modal (fail closed)`);
  ok(!p.d.querySelector('script[src*="gate.js"]'), `${mode}: no gate.js script added`);
  ov.querySelector('.pig-close').click();
  await tick(10);
  ok(!p.d.querySelector('.pig-overlay') && go.disabled === false, `${mode}: X closes the modal and re-enables the button`);
  p.close();
}
console.log(`\n${passed} passed, ${failed} failed`);
