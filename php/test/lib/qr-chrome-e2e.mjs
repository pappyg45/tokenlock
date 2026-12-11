// 0.6.13: the real PHP popup end to end in headless Chrome, driven by php/test/sdk-0613-qr.php. The browser opens
// https://good.example/tokenlock/signin.php; every request to good.example is answered by forwarding it to the copy's
// local `php -S` (so the page has its real origin and a secure context), every other host is refused. The visitor clicks
// TOKENLOCK Authenticator; the mock app (qr-mock-app.mjs) signs the link with a throwaway key; the popup polls, claims,
// shows "Verified" and goes to the protected page with the cookie the claim set.
// Usage: node qr-chrome-e2e.mjs '{"port":N,"seed":"<64 hex>","kind":"legacy|bip322","next":"/members/","iphone":false}'
// Prints one JSON line per check: [ok, name, detail]; or NOT RUN when puppeteer or Chrome is missing.
import { appSignIn } from '../../../test/lib/qr-mock-app.mjs';
import { key } from '../../../test/lib/btc-sign.mjs';

const o = JSON.parse(process.argv[2]);
let puppeteer;
for (const m of ['puppeteer', process.env.PUPPETEER_MODULE || '/opt/npm-tools/node_modules/puppeteer/lib/puppeteer/puppeteer.js']) {
  try { puppeteer = (await import(m)).default; break; } catch { /* next */ }
}
const out = (c, n, d = '') => console.log(JSON.stringify([!!c, n, String(d)]));
if (!puppeteer) { console.log('NOT RUN: puppeteer is not installed'); process.exit(0); }
const SITE = 'https://good.example';
const LOCAL = 'http://127.0.0.1:' + o.port;
let browser;
try {
  browser = await puppeteer.launch({ headless: true, executablePath: process.env.PUPPETEER_EXECUTABLE_PATH || '/usr/bin/google-chrome',
    args: ['--no-sandbox', '--disable-gpu', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND', '--disable-background-networking',
      '--disable-component-update', '--disable-domain-reliability', '--no-pings', '--disable-features=NetworkPrediction,OptimizationHints,Translate,MediaRouter'] });
} catch (e) { console.log('NOT RUN: Chrome did not start (' + String(e.message).split('\n')[0] + ')'); process.exit(0); }
const page = await browser.newPage();
if (o.iphone) await page.setUserAgent('Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1');
const outside = [], created = [], errors = [];
let jar = '';
page.on('pageerror', (e) => errors.push(String(e)));
await page.setRequestInterception(true);
page.on('request', async (r) => {
  const u = new URL(r.url());
  if (u.origin !== SITE) { outside.push(r.url()); return r.respond({ status: 204, body: '' }); } // the universal link, anything else
  try {
    const h = { ...r.headers() }; delete h.host;
    if (jar) h.cookie = jar;
    const res = await fetch(LOCAL + u.pathname + u.search, { method: r.method(), headers: h, body: ['GET', 'HEAD'].includes(r.method()) ? undefined : r.postData(), redirect: 'manual' });
    const body = Buffer.from(await res.arrayBuffer());
    const headers = {}; res.headers.forEach((v, k) => { if (k !== 'set-cookie' && k !== 'content-encoding' && k !== 'transfer-encoding') headers[k] = v; });
    const sc = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    if (sc.length) { headers['set-cookie'] = sc.join('\n'); jar = sc.map((c) => c.split(';')[0]).join('; '); }
    if (u.search.includes('op=create')) created.push(JSON.parse(body.toString() || 'null'));
    r.respond({ status: res.status, headers, body });
  } catch (e) { r.respond({ status: 502, body: String(e) }); }
});
try {
  await page.goto(SITE + '/tokenlock/signin.php?next=' + encodeURIComponent(o.next), { waitUntil: 'load' });
  await page.click('#tokenlock-go');
  await page.waitForSelector('.pig-wallets .tl-auth-btn', { timeout: 8000 });
  const labels = await page.$$eval('.pig-wallets button.pig-w', (bs) => bs.map((b) => b.childNodes[0].textContent));
  out(labels[0] === 'TOKENLOCK Authenticator' && labels.length === 6, 'the picker: TOKENLOCK Authenticator first, six buttons', JSON.stringify(labels));
  if (!o.iphone) await page.click('.tl-auth-btn');
  else await new Promise((r) => setTimeout(r, 800)); // the iPhone path makes its session when the grid is drawn
  if (o.iphone) await page.click('.tl-auth-btn');
  for (let i = 0; i < 100 && !created.length; i++) await new Promise((r) => setTimeout(r, 50));
  const c = created[created.length - 1];
  out(c && c.ok && /^http:\/\/127\.0\.0\.1:\d+\/q\/[A-Za-z0-9_-]{32}$/.test(c.link), 'qr.php made a session through the mock mailbox', JSON.stringify(c));
  if (o.iphone) out(outside.includes(c.link), 'iPhone: the tap opens the link', JSON.stringify(outside));
  else {
    await page.waitForSelector('.tl-auth-qr svg', { timeout: 8000 });
    out(await page.$eval('.tl-auth-match b', (b) => b.textContent) === c.match_code, 'the match code is the session\'s');
  }
  const app = await appSignIn(c.link, { kind: o.kind, key: key(o.seed) });
  out(app.ack && app.session.origin === SITE && app.session.match_code === c.match_code, 'the mock app checked every line, showed the same match code and signed', app.session.mode);
  await page.waitForFunction(() => { const s = document.querySelector('.tl-auth-status'); return s && s.textContent === 'Verified'; }, { timeout: 15000 });
  out(true, '"Verified"');
  await page.waitForFunction((n) => location.pathname === n, { timeout: 15000 }, o.next);
  const text = await page.evaluate(() => document.body.textContent);
  out(/granted|members|signed in/i.test(text) && !/sign in with/i.test(text), 'then the protected page opens with the claim\'s cookie', text.slice(0, 80));
  out(/^tokenlock_pass_[0-9a-f]{8}=/.test(jar), 'the cookie is the drop-in\'s pass cookie', jar.split('=')[0]);
} catch (e) {
  out(false, 'the whole path', String(e && e.message || e).split('\n')[0]);
}
out(outside.every((x) => /^http:\/\/127\.0\.0\.1:\d+\/q\//.test(x)), 'nothing but the link went outside good.example', JSON.stringify(outside));
out(errors.length === 0, 'no page errors', errors.join(' | '));
await browser.close();
