// npm 0.6.8: sign-in log for self-verify installs (@tokenlock/sdk/signin-log and /signin-log/node), matching the PHP
// drop-in 0.6.8 records. Written with the change by the same author, so not an independent review. Offline: no network
// (fetch is faked), no prod, temp folders only.
//   S1 records: schema 1 fields and order, mode names, codes, pass id (never the pass), sign_ms, cleaning
//   S2 chain: genesis is the PHP formula; an edit breaks it; PHP's own reader accepts a file written here (when php runs)
//   S3 fileLog: 0700 folder, 0600 files, .ip-key, refused inside public/, retention prune, maxBytes -> one log_full
//   S4 kvLog + memoryKvStore: concurrent appends keep one chain; expire set; Upstash-style objects read back
//   S5 webhookLog: https only, signed (verifyWebhookSignature), redirects not followed, bounded by timeoutMs
//   S6 IP: raw + hash by default, ip:'hash', trusted proxies only, Vercel / Cloudflare headers for Web requests, CIDR
//   S7 never blocks: a throwing / hanging sink or a bad option leaves the sign-in answer unchanged; one warning, no address
//   S8 self-verify: createChallenge / verifySignIn / verifyLocalPass log challenge, signin pass + fail, pass_rejected
//   S9 hosted: Express session exchange (via 'hosted'), sign-out, guard refusal; Next.js tokenlockRoutes; hosted:false
//   S10 viewer: 405, 503 (off / no admins), 401, 403, 200 escaped, CSV formula cells, no-store + noindex headers
//   S11 build + pins: version 0.6.8 everywhere, edge entry has no node: import, CSV columns equal PHP's, docs copy rules
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync, statSync, readdirSync, existsSync, chmodSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import * as L from '../dist/signin-log.js';
import * as N from '../dist/signin-log/node.js';
import * as SV from '../dist/self-verify.js';
import * as EX from '../dist/express.js';
import * as NX from '../dist/next.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => readFileSync(join(ROOT, f), 'utf8');
const sha = (b) => createHash('sha256').update(b).digest();
const shaHex = (s) => createHash('sha256').update(s).digest('hex');
const TMP = mkdtempSync(join(tmpdir(), 'tl-signin-log-068-'));
test.after(() => rmSync(TMP, { recursive: true, force: true }));
const tdir = (n) => join(TMP, n, 'tokenlock-data', 'signin-log');
// Clearly fake values: documentation ranges for IPs (RFC 5737 / 3849), made-up wallets.
const FAKE_A = 'bc1qfakeadmin0000000000000000000000000000';
const FAKE_B = 'bc1qfakeother000000000000000000000000000x';
const SITE = 'https://shop.example';
const SECRET = 's'.repeat(40);
const nodeReq = (o = {}) => ({ method: o.method || 'POST', url: o.url || '/api/signin?x=1', headers: { host: 'shop.example', 'user-agent': o.ua ?? 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', 'accept-language': 'en-US', ...(o.headers || {}) }, socket: { remoteAddress: o.remote ?? '203.0.113.7' } });
const warns = () => { const seen = []; const orig = console.warn; console.warn = (...a) => seen.push(a.join(' ')); return { seen, restore: () => { console.warn = orig; } }; };
const wallet = () => { const priv = secp256k1.utils.randomSecretKey(); return { priv, address: SV._addr.p2wpkh(secp256k1.getPublicKey(priv, true)) }; };
function signLegacy(priv, message) {
  const m = Buffer.from(message, 'utf8');
  const len = m.length < 253 ? Buffer.from([m.length]) : Buffer.from([253, m.length & 255, m.length >> 8]);
  const h = sha(sha(Buffer.concat([Buffer.from('\x18Bitcoin Signed Message:\n'), len, m])));
  const s = secp256k1.sign(h, priv, { prehash: false, format: 'recovered' });
  return Buffer.concat([Buffer.from([39 + s[0]]), Buffer.from(s.slice(1))]).toString('base64');
}
const memLog = (o = {}) => { const store = L.memoryKvStore(); return { store, log: L.createSigninLog({ sink: L.kvLog(store), ...o }) }; };
const rows = async (log) => (await log.read({})).rows;
const PHP_ORDER = ['schema', 't', 'event', 'result', 'code', 'mode', 'via', 'address', 'address_type', 'sig_type', 'site', 'method', 'path', 'rid', 'ip', 'ip_hash', 'ip_source', 'forwarded', 'ua', 'lang', 'referer', 'policy', 'tokens_required', 'tokens_held', 'holder_check', 'nonce', 'nonce_issued', 'nonce_expires', 'sign_ms', 'pass_id', 'pass_expires'];

test('S1 records: schema 1 fields in the PHP order, mode names, codes, pass id only, sign_ms, cleaning', async () => {
  const { log } = memLog({ site: SITE });
  const now = Date.parse('2026-12-06T16:00:05.000Z');
  assert.equal(await log.record({ event: 'signin', via: 'self-verify', mode: 'wallets_token', result: 'pass', code: 'ok', address: FAKE_A, signature: Buffer.alloc(65, 1).toString('base64'), pass: 'tl3.fake.pass', nonce: 'a'.repeat(32), nonce_issued: '2026-12-06T16:00:00.250Z', nonce_expires: '2026-12-06T16:10:00.000Z', tokens_required: ['TOKENLOCK'], tokens_held: ['TOKENLOCK'], holder_check: 'held', policy: { v: 1, seq: 7, state_version: 3 }, now }, nodeReq()), true);
  const [r] = await rows(log);
  assert.deepEqual(Object.keys(r), [...PHP_ORDER, 'prev']);
  assert.equal(r.schema, 1); assert.equal(r.t, '2026-12-06T16:00:05Z'); assert.equal(r.mode, 'Approved Wallets + TOKEN'); assert.equal(r.via, 'self-verify');
  assert.equal(r.sig_type, 'legacy'); assert.equal(r.address_type, null, 'fake address shape is not a real p2wpkh length');
  assert.equal(r.pass_id, shaHex('tl3.fake.pass').slice(0, 16)); assert.ok(!JSON.stringify(r).includes('tl3.fake.pass'), 'the pass itself is never stored');
  assert.equal(r.sign_ms, 4750); assert.equal(r.path, '/api/signin'); assert.equal(r.method, 'POST'); assert.equal(r.site, SITE);
  assert.deepEqual(r.policy, { v: 1, seq: 7, state_version: 3 });
  for (const [m, name] of [['wallets', 'Approved Wallets'], ['wallets_token', 'Approved Wallets + TOKEN'], ['token', 'Token only'], ['nope', null]]) assert.equal(L.modeName(m), name);
  await log.record({ event: 'signin', code: 'Bad Code!', address: 'x', ua: 'ignored' }, nodeReq({ ua: 'a\u0000b\nc' + 'z'.repeat(600) }));
  const [r2] = await rows(log);
  assert.equal(r2.code, 'other'); assert.equal(r2.address, null); assert.equal(r2.ua.length, 512); assert.ok(r2.ua.startsWith('a b c'));
  assert.equal(L.addressType('bc1q' + 'q'.repeat(38)), 'p2wpkh'); assert.equal(L.addressType('bc1p' + 'q'.repeat(58)), 'p2tr'); assert.equal(L.addressType('1BoatSLRHtKNngkdXEeobR76b53LETtpyT'), 'p2pkh'); assert.equal(L.addressType('3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy'), 'p2sh');
  assert.equal(L.sigType('zz-not-base64'), 'unreadable'); assert.equal(L.sigType(Buffer.alloc(100).toString('base64')), 'bip322'); assert.equal(L.sigType(''), null);
});

test('S2 chain: PHP genesis formula, edit detection; PHP reads a file written here', async () => {
  assert.equal(L.genesis('signins-2026-12.jsonl'), shaHex('tokenlock-signin-log:1:signins-2026-12.jsonl'));
  const dir = tdir('s2');
  const log = N.createSigninLog({ sink: N.fileLog({ dir }), site: SITE });
  for (let i = 0; i < 5; i++) await log.record({ event: 'signin', result: i % 2 ? 'fail' : 'pass', code: i % 2 ? 'bad_signature' : 'ok', address: FAKE_A }, nodeReq());
  const name = readdirSync(dir).find((f) => f.endsWith('.jsonl'));
  const lines = readFileSync(join(dir, name), 'utf8').trim().split('\n');
  assert.equal(JSON.parse(lines[0]).prev, L.genesis(name));
  for (let i = 1; i < lines.length; i++) assert.equal(JSON.parse(lines[i]).prev, shaHex(lines[i - 1]));
  assert.deepEqual(L.verifyChain(name, lines), { ok: true, lines: 5, broken_at: null });
  const edited = [...lines];
  edited[1] = edited[1].replace('bad_signature', 'ok');
  assert.deepEqual(L.verifyChain(name, edited), { ok: false, lines: 5, broken_at: 3 });
  let php = null; try { php = execFileSync('php', ['-r', 'echo PHP_VERSION;'], { encoding: 'utf8', timeout: 10000 }); } catch { php = null; }
  if (!php) return;
  const out = execFileSync('php', ['-r', `require '${join(ROOT, 'php/tokenlock/signin-log.php')}'; $r = tokenlock_log_read($argv[1], 3650); echo json_encode(array('n' => count($r['rows']), 'chains' => $r['chains']));`, dir], { encoding: 'utf8', timeout: 20000 });
  const j = JSON.parse(out);
  assert.equal(j.n, 5); assert.deepEqual(j.chains[name], { ok: true, lines: 5, broken_at: null }, 'PHP 0.6.8 verifies the chain written by npm 0.6.8');
});

test('S3 fileLog: 0700 folder, 0600 files, ip key, refused inside public/, prune, maxBytes', async () => {
  const dir = tdir('s3');
  const log = N.createSigninLog({ sink: N.fileLog({ dir }) });
  assert.equal(await log.record({ event: 'challenge', result: 'pass', code: 'issued' }, nodeReq()), true);
  assert.equal(statSync(dir).mode & 0o777, 0o700);
  for (const f of readdirSync(dir)) assert.equal(statSync(join(dir, f)).mode & 0o777, 0o600, f);
  assert.match(readFileSync(join(dir, '.ip-key'), 'utf8'), /^[0-9a-f]{64}$/);
  // refused inside a served folder
  const pub = join(TMP, 's3pub', 'public');
  mkdirSync(pub, { recursive: true });
  const w = warns();
  try {
    const bad = N.createSigninLog({ sink: N.fileLog({ dir: join(pub, 'logs'), refuseInside: [pub] }) });
    assert.equal(await bad.record({ event: 'signin' }, nodeReq()), false);
    assert.equal(existsSync(join(pub, 'logs')), false, 'nothing is created inside the web folder');
    const rel = N.createSigninLog({ sink: N.fileLog({ dir: 'relative/path' }) });
    assert.equal(await rel.record({ event: 'signin' }, nodeReq()), false);
  } finally { w.restore(); }
  assert.ok(w.seen.some((m) => /inside a folder you serve/.test(m)) && w.seen.some((m) => /absolute path/.test(m)));
  // retention: a month whose last day is older than retentionDays goes on the next new month file
  const dir2 = tdir('s3b');
  const sink = N.fileLog({ dir: dir2 });
  const lg = N.createSigninLog({ sink, retentionDays: 30 });
  await lg.record({ event: 'signin', now: Date.parse('2026-09-15T00:00:00Z') }, nodeReq());
  await lg.record({ event: 'signin', now: Date.parse('2026-10-15T00:00:00Z') }, nodeReq());
  await lg.record({ event: 'signin', now: Date.parse('2026-12-06T00:00:00Z') }, nodeReq());
  const left = readdirSync(dir2).filter((f) => f.endsWith('.jsonl')).sort();
  assert.deepEqual(left, ['signins-2026-12.jsonl'], 'September and October removed (older than 30 days at the end of their month)');
  // maxBytes: one log_full line, then nothing
  const dir3 = tdir('s3c');
  const full = N.createSigninLog({ sink: N.fileLog({ dir: dir3 }), maxBytes: 65536 });
  const w2 = warns();
  try { for (let i = 0; i < 80; i++) await full.record({ event: 'signin', address: FAKE_A, extra: { pad: 'p'.repeat(190) } }, nodeReq({ ua: 'u'.repeat(500) })); } finally { w2.restore(); }
  const f3 = readdirSync(dir3).find((f) => f.endsWith('.jsonl'));
  const ls = readFileSync(join(dir3, f3), 'utf8').trim().split('\n');
  assert.equal(JSON.parse(ls.at(-1)).event, 'log_full'); assert.equal(ls.filter((l) => l.includes('"log_full"')).length, 1);
  assert.equal(L.verifyChain(f3, ls).ok, true);
  // admins.txt
  writeFileSync(join(dir, 'admins.txt'), `# owner\n${FAKE_A}  # me\n\nnot an address!\n`);
  assert.deepEqual(await log.admins(), [FAKE_A]);
});

test('S4 kvLog + memoryKvStore: concurrent appends keep one chain; expire; Upstash-style objects', async () => {
  const { store, log } = memLog();
  await Promise.all(Array.from({ length: 25 }, (_, i) => log.record({ event: 'signin', result: 'pass', code: 'ok', extra: { i } }, nodeReq())));
  const d = await log.read({});
  const name = Object.keys(d.chains)[0];
  assert.equal(d.rows.length, 25); assert.deepEqual(d.chains[name], { ok: true, lines: 25, broken_at: null });
  const keys = Object.keys(store.dump());
  assert.ok(keys.includes('tokenlock:signin-log:' + name) && keys.includes('tokenlock:signin-log:ip-key'));
  assert.ok(!keys.some((k) => k.endsWith(':lock')), 'lock released');
  // Upstash deserialises JSON list items into objects: the chain still checks
  const upstashLike = { ...store, lrange: async (k, a, b) => (await store.lrange(k, a, b)).map((s) => { try { return JSON.parse(s); } catch { return s; } }) };
  const again = L.createSigninLog({ sink: L.kvLog(upstashLike) });
  await again.record({ event: 'signout', code: 'cleared' }, nodeReq());
  const d2 = await again.read({});
  assert.equal(d2.chains[name].ok, true); assert.equal(d2.chains[name].lines, 26);
  // expire is set to the end of the month + retention
  let exp = null;
  const spy = L.memoryKvStore(); const orig = spy.expire; spy.expire = async (k, s) => { exp = s; return orig(k, s); };
  await L.createSigninLog({ sink: L.kvLog(spy), retentionDays: 10 }).record({ event: 'signin', now: Date.parse('2026-12-31T23:00:00Z') }, nodeReq());
  assert.ok(exp >= 10 * 86400 && exp <= 10 * 86400 + 3700, String(exp));
  // a store missing methods is refused with one warning, never a throw
  const w = warns();
  try { assert.equal(await L.createSigninLog({ sink: L.kvLog({}) }).record({ event: 'signin' }), false); } finally { w.restore(); }
  assert.ok(w.seen.some((m) => /kvLog needs a store/.test(m)));
});

test('S5 webhookLog: https only, signed, redirects not followed, bounded', async () => {
  const calls = [];
  const fakeFetch = async (url, init) => { calls.push({ url, init }); return { status: 204, ok: true }; };
  const secret = 'w'.repeat(40);
  const log = L.createSigninLog({ sink: L.webhookLog({ url: 'https://logs.example/hook', secret, fetch: fakeFetch }) });
  assert.equal(await log.record({ event: 'signin', result: 'pass', code: 'ok', address: FAKE_A }, nodeReq()), true);
  assert.equal(await log.record({ event: 'signin', result: 'fail', code: 'bad_signature' }, nodeReq()), true);
  const [c1, c2] = calls;
  assert.equal(c1.init.redirect, 'manual'); assert.equal(c1.init.method, 'POST');
  assert.equal(L.verifyWebhookSignature({ body: c1.init.body, timestamp: c1.init.headers['x-tokenlock-timestamp'], signature: c1.init.headers['x-tokenlock-signature'], secret }), true);
  assert.equal(L.verifyWebhookSignature({ body: c1.init.body + ' ', timestamp: c1.init.headers['x-tokenlock-timestamp'], signature: c1.init.headers['x-tokenlock-signature'], secret }), false);
  assert.equal(L.verifyWebhookSignature({ body: c1.init.body, timestamp: '1', signature: c1.init.headers['x-tokenlock-signature'], secret }), false, 'stale timestamp');
  assert.equal(JSON.parse(c2.init.body).prev, shaHex(c1.init.body), 'chained in this process');
  const w = warns();
  try {
    for (const url of ['http://logs.example/hook', 'https://u:p@logs.example/hook', 'not a url']) assert.equal(await L.createSigninLog({ sink: L.webhookLog({ url, secret, fetch: fakeFetch }) }).record({ event: 'signin' }), false, url);
    assert.equal(await L.createSigninLog({ sink: L.webhookLog({ url: 'https://logs.example/hook', secret: 'short', fetch: fakeFetch }) }).record({ event: 'signin' }), false);
    const redir = L.createSigninLog({ sink: L.webhookLog({ url: 'https://logs.example/hook', secret, fetch: async () => ({ status: 302, ok: false }) }) });
    assert.equal(await redir.record({ event: 'signin' }), false);
    const hang = L.createSigninLog({ sink: L.webhookLog({ url: 'https://logs.example/hook', secret, timeoutMs: 50, fetch: (u, init) => new Promise((_, no) => init.signal.addEventListener('abort', () => no(Object.assign(new Error('aborted'), { name: 'AbortError' })))) }) });
    const t = Date.now(); assert.equal(await hang.record({ event: 'signin' }), false); assert.ok(Date.now() - t < 1000);
  } finally { w.restore(); }
  assert.ok(w.seen.some((m) => /redirect/.test(m)) && w.seen.some((m) => /https/.test(m)));
  assert.equal(calls.length, 2, 'refused URLs never fetched');
});

test('S6 IP: hash default (0.6.10), raw opt-in, trusted proxies, platform headers, CIDR', async () => {
  // 0.6.10: the default is the keyed hash only; the raw IP is opt-in (ip: 'raw'). Was: memLog() kept the raw IP.
  const d = memLog();
  await d.log.record({ event: 'signin' }, nodeReq({ remote: '::ffff:203.0.113.9', headers: { 'x-forwarded-for': '198.51.100.1' } }));
  let [r] = await rows(d.log);
  assert.equal(r.ip, null); assert.match(r.ip_hash, /^[0-9a-f]{16}$/); assert.equal(r.forwarded, 'present', 'default: hash only');
  const { log } = memLog({ ip: 'raw' });
  await log.record({ event: 'signin' }, nodeReq({ remote: '::ffff:203.0.113.9', headers: { 'x-forwarded-for': '198.51.100.1' } }));
  [r] = await rows(log);
  assert.equal(r.ip, '203.0.113.9'); assert.equal(r.ip_source, 'remote_addr'); assert.match(r.ip_hash, /^[0-9a-f]{16}$/); assert.equal(r.forwarded, 'x-forwarded-for=198.51.100.1', 'untrusted XFF is recorded, never used');
  const t = memLog({ trustedProxies: ['10.0.0.0/8'], ip: 'raw' });
  await t.log.record({ event: 'signin' }, nodeReq({ remote: '10.1.2.3', headers: { 'x-forwarded-for': '198.51.100.1, 10.9.9.9' } }));
  [r] = await rows(t.log); assert.equal(r.ip, '198.51.100.1'); assert.equal(r.ip_source, 'x-forwarded-for');
  const h = memLog({ ip: 'hash' });
  await h.log.record({ event: 'signin' }, nodeReq({ headers: { 'x-forwarded-for': '198.51.100.1' } }));
  [r] = await rows(h.log); assert.equal(r.ip, null); assert.match(r.ip_hash, /^[0-9a-f]{16}$/); assert.equal(r.forwarded, 'present');
  assert.ok(!JSON.stringify(await rows(h.log)).includes('203.0.113.7') && !JSON.stringify(await rows(h.log)).includes('198.51.100.1'));
  // hash = HMAC-SHA256(key, "tokenlock:ip:<ip>"), first 16 hex, the PHP formula
  const key = 'k'.repeat(64);
  assert.equal(L.ipHash('203.0.113.7', key), createHmac('sha256', key).update('tokenlock:ip:203.0.113.7').digest('hex').slice(0, 16));
  // Web Requests: Vercel and Cloudflare headers only when that platform is chosen (or detected)
  const web = (hdrs) => new Request('https://shop.example/api/signin?q=1', { method: 'POST', headers: hdrs });
  assert.deepEqual(L.clientIp(web({ 'x-real-ip': '198.51.100.20', 'x-forwarded-for': '198.51.100.20' }), [], 'vercel').slice(0, 2), ['198.51.100.20', 'x-real-ip']);
  assert.deepEqual(L.clientIp(web({ 'cf-connecting-ip': '2001:db8::5' }), [], 'cloudflare').slice(0, 2), ['2001:db8::5', 'cf-connecting-ip']);
  assert.deepEqual(L.clientIp(web({ 'x-real-ip': '198.51.100.20' }), [], 'none').slice(0, 2), [null, 'unknown']);
  for (const [ip, c, want] of [['10.1.2.3', '10.0.0.0/8', true], ['11.1.2.3', '10.0.0.0/8', false], ['2001:db8::1', '2001:db8::/32', true], ['2001:db9::1', '2001:db8::/32', false], ['::1', '::1', true], ['::ffff:1.2.3.4', '::ffff:0:0/96', true], ['1.2.3.4', 'bad', false], ['1.2.3.4', '1.2.3.0/33', false]]) assert.equal(L.ipIn(ip, c), want, `${ip} in ${c}`);
});

test('S7 never blocks or changes a sign-in: throwing / hanging sinks, bad options; one warning, no address', async () => {
  const w = warns();
  try {
    const boom = { name: 'boom', append: async () => { throw Object.assign(new Error('disk full ' + FAKE_A), { code: 'ENOSPC' }); } };
    const slow = { name: 'slow', append: () => new Promise(() => {}) };
    const store = SV.memoryNonceStore();
    for (const sink of [boom, slow]) {
      const log = L.createSigninLog({ sink, timeoutMs: 80 });
      const c = await SV.createChallenge({ site: SITE, assets: ['TOKENLOCK'], store, signinLog: log, request: nodeReq() });
      const t = Date.now();
      const r = await SV.verifySignIn({ challenge_id: c.challenge_id, address: FAKE_A, signature: 'AAAA' }, { store, passSecret: SECRET, signinLog: log, request: nodeReq() });
      assert.ok(Date.now() - t < 1500); assert.equal(r.valid, false); assert.equal(r.code, 'bad_address');
    }
    // a function that throws, and a non-logger, never surface
    const store2 = SV.memoryNonceStore();
    const c2 = await SV.createChallenge({ site: SITE, assets: ['TOKENLOCK'], store: store2, signinLog: () => { throw new Error('x'); } });
    assert.match(c2.challenge_id, /^[0-9a-f]{32}$/);
    const c3 = await SV.createChallenge({ site: SITE, assets: ['TOKENLOCK'], store: store2, signinLog: 42 });
    assert.match(c3.challenge_id, /^[0-9a-f]{32}$/);
    // bad options: logging off, never a throw
    for (const bad of [{ sink: null }, { sink: L.kvLog(L.memoryKvStore()), ip: 'full' }, { sink: L.kvLog(L.memoryKvStore()), retentionDays: 0 }, { sink: L.kvLog(L.memoryKvStore()), typo: 1 }, null]) {
      const lg = L.createSigninLog(bad);
      assert.equal(lg.enabled, false); assert.equal(await lg.record({ event: 'signin' }), false);
    }
  } finally { w.restore(); }
  assert.ok(w.seen.length >= 1);
  for (const m of w.seen) { assert.ok(!m.includes(FAKE_A), 'no address in warnings: ' + m); assert.ok(!/203\.0\.113/.test(m)); }
  const writeFails = w.seen.filter((m) => /could not write a line to boom \(ENOSPC\)/.test(m));
  assert.equal(writeFails.length, 1, 'one warning per reason');
});

test('S8 self-verify: challenge, signin pass + fail, pass_rejected; answers identical with and without the log', async () => {
  const { log } = memLog({ site: SITE, ip: 'raw' }) /* 0.6.10: raw is opt-in (asserted below) */;
  const w = wallet();
  const holdings = SV.staticProvider({ [w.address]: ['TOKENLOCK'] });
  const run = async (withLog, wrongSig = false) => {
    const store = SV.memoryNonceStore();
    const extra = withLog ? { signinLog: log, request: nodeReq() } : {};
    const c = await SV.createChallenge({ site: SITE, assets: ['TOKENLOCK'], store, now: 1_800_000_000_000, ...extra });
    const sig = signLegacy(w.priv, wrongSig ? c.message + 'x' : c.message);
    const r = await SV.verifySignIn({ challenge_id: c.challenge_id, address: w.address, signature: sig }, { store, holdings, passSecret: SECRET, ...extra }, 1_800_000_001_000);
    return { c, r };
  };
  const a = await run(false), b = await run(true);
  const strip = (x) => ({ ...x, pass: x.pass ? 'p' : undefined, correlation_id: 'c' });
  assert.deepEqual(strip(b.r), strip(a.r)); assert.equal(b.r.valid, true);
  const bad = await run(true, true);
  assert.equal(bad.r.code, 'bad_signature');
  const rs = await rows(log);
  const ev = rs.map((r) => `${r.event}:${r.result}:${r.code}`).sort();
  assert.deepEqual(ev, ['challenge:pass:issued', 'challenge:pass:issued', 'signin:fail:bad_signature', 'signin:pass:ok'].sort());
  const ok = rs.find((r) => r.event === 'signin' && r.result === 'pass');
  assert.equal(ok.mode, 'Token only'); assert.equal(ok.address, w.address); assert.equal(ok.address_type, 'p2wpkh'); assert.equal(ok.sig_type, 'legacy');
  assert.deepEqual(ok.tokens_required, ['TOKENLOCK']); assert.deepEqual(ok.tokens_held, ['TOKENLOCK']); assert.equal(ok.holder_check, 'held');
  assert.equal(ok.nonce, b.c.challenge_id); assert.equal(ok.pass_id, shaHex(b.r.pass).slice(0, 16)); assert.equal(ok.ip, '203.0.113.7');
  // verifyLocalPass: a refused pass is logged; an allowed one is not; signinLog/request never change the answer
  const before = (await rows(log)).length;
  const plain = await SV.verifyLocalPass(b.r.pass, { passSecret: SECRET, identityOnly: true });
  const logged = await SV.verifyLocalPass(b.r.pass, { passSecret: SECRET, identityOnly: true, signinLog: log, request: nodeReq() });
  assert.deepEqual(logged, plain); assert.equal(plain.valid, true);
  assert.equal((await rows(log)).length, before, 'allowed pass: no line');
  const refused = await SV.verifyLocalPass(b.r.pass + 'x', { passSecret: SECRET, identityOnly: true, signinLog: log, request: nodeReq() });
  assert.equal(refused.code, 'bad_pass');
  const [last] = await rows(log);
  assert.equal(last.event, 'pass_rejected'); assert.equal(last.code, 'bad_pass');
  // unknown keys are still refused as before
  assert.equal((await SV.verifyLocalPass(b.r.pass, { passSecret: SECRET, identityOnly: true, signinLg: log })).code, 'bad_resource');
});

test('S9 hosted: Express session + sign-out + guard refusal, Next.js routes; hosted:false skips them', async () => {
  const SK = 'sk_' + 'f'.repeat(40);
  const fakeFetch = async (url, init) => {
    const body = JSON.parse(init.body || '{}');
    const good = body.pass === 'pp1.good.sig';
    return new Response(JSON.stringify(good ? { valid: true, allowed: true, address: FAKE_A, site_id: 'site_fake', assets_held: ['TOKENLOCK'], expires_at: new Date(Date.now() + 3600e3).toISOString() } : { valid: false, allowed: false, code: 'bad_pass', reason: 'Not a valid pass.' }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const { log } = memLog();
  const mw = EX.tokenlock({ protect: ['/members/:path*'], signInPage: '/signin', secretKey: SK, fetch: fakeFetch, signinLog: log });
  const res = () => { const h = {}; return { statusCode: 0, headers: h, setHeader(k, v) { h[k.toLowerCase()] = v; }, getHeader(k) { return h[k.toLowerCase()]; }, end(b) { this.body = b; } }; };
  const run = async (req) => { const r = res(); await mw(req, r, () => { r.nexted = true; }); return r; };
  const s1 = await run({ ...nodeReq({ url: '/api/tokenlock/session' }), body: { pass: 'pp1.good.sig' } });
  assert.equal(s1.statusCode, 200);
  const s2 = await run({ ...nodeReq({ url: '/api/tokenlock/session' }), body: { pass: 'pp1.bad.sig' } });
  assert.equal(s2.statusCode, 401);
  const g = await run({ ...nodeReq({ method: 'GET', url: '/members/x', headers: { cookie: 'tokenlock_pass=pp1.bad.sig' } }) });
  assert.equal(g.statusCode, 302);
  const so = await run({ ...nodeReq({ method: 'POST', url: '/api/tokenlock/signout', headers: { cookie: 'tokenlock_pass=pp1.good.sig' } }) });
  assert.equal(so.statusCode, 303);
  const rs = (await rows(log)).map((r) => `${r.event}:${r.via}:${r.result}:${r.code}`).sort();
  assert.deepEqual(rs, ['pass_rejected:hosted:fail:signin_required', 'signin:hosted:fail:bad_pass', 'signin:hosted:pass:ok', 'signout:hosted:null:cleared'].sort());
  const ok = (await rows(log)).find((r) => r.result === 'pass');
  assert.equal(ok.mode, 'Token only'); assert.equal(ok.address, FAKE_A); assert.equal(ok.pass_id, shaHex('pp1.good.sig').slice(0, 16));
  // Next.js tokenlockRoutes: session + signout
  const nx = memLog();
  const { POST } = NX.tokenlockRoutes({ secretKey: SK, fetch: fakeFetch, signinLog: nx.log });
  const r1 = await POST(new Request('https://shop.example/api/tokenlock/session', { method: 'POST', headers: { 'content-type': 'application/json', 'x-real-ip': '198.51.100.30' }, body: JSON.stringify({ pass: 'pp1.good.sig' }) }));
  assert.equal(r1.status, 200);
  const r2 = await POST(new Request('https://shop.example/api/tokenlock/signout', { method: 'POST', headers: { cookie: 'tokenlock_pass=pp1.good.sig' } }));
  assert.equal(r2.status, 303);
  assert.deepEqual((await rows(nx.log)).map((r) => r.event).sort(), ['signin', 'signout']);
  // hosted: false keeps hosted lines out
  const off = memLog({ hosted: false });
  const mw2 = EX.tokenlock({ protect: ['/members/:path*'], signInPage: '/signin', secretKey: SK, fetch: fakeFetch, signinLog: off.log });
  const r3 = res(); await mw2({ ...nodeReq({ url: '/api/tokenlock/session' }), body: { pass: 'pp1.good.sig' } }, r3, () => {});
  assert.equal(r3.statusCode, 200); assert.equal((await rows(off.log)).length, 0);
  // without signinLog the adapters behave as before; a non-logger is ignored with one warning, not a config error
  const w = warns();
  try { EX.tokenlock({ protect: ['/m'], signInPage: '/signin', secretKey: SK, fetch: fakeFetch, signinLog: 'yes' }); } finally { w.restore(); }
  assert.ok(w.seen.some((m) => /signinLog is not a sign-in log/.test(m)));
  assert.throws(() => EX.tokenlock({ protect: ['/m'], signInPage: '/signin', secretKey: SK, signinlog: log }), /unknown option "signinlog"/);
});

test('S10 viewer: 405, 503, 401, 403, 200 escaped, CSV formula cells, no-store + noindex', async () => {
  const { log, store } = memLog({ site: SITE });
  const identify = async (pass) => ({ 'pass-admin': FAKE_A, 'pass-other': FAKE_B }[pass] ?? null);
  const v = L.signinLogViewer({ log, identify });
  const get = (pass, qs = '') => new Request('https://shop.example/admin/signin-log' + qs, { headers: pass ? { cookie: 'tokenlock_pass=' + pass } : {} });
  assert.equal((await v.GET(new Request('https://shop.example/admin/signin-log', { method: 'POST' }))).status, 405);
  let r = await v.GET(get('pass-admin'));
  assert.equal(r.status, 503); assert.match(await r.text(), /No admin wallets are set/);
  const v2 = L.signinLogViewer({ log: L.createSigninLog({ sink: L.kvLog(store), admins: [FAKE_A.toUpperCase()] }), identify });
  await log.record({ event: 'signin', result: 'fail', code: 'bad_signature', address: FAKE_B }, nodeReq({ ua: '<script>alert(1)</script>', url: '/x/<b>' }));
  await log.record({ event: 'signin', result: 'pass', code: 'ok', address: FAKE_A, extra: { note: '=HYPERLINK("http://evil")' } }, nodeReq({ ua: '=cmd|calc', headers: { referer: '+1' } }));
  r = await v2.GET(get(null));
  assert.equal(r.status, 401); assert.match(await r.text(), /href="\/signin\?next=%2Fadmin%2Fsignin-log"/);
  r = await v2.GET(get('pass-other'));
  assert.equal(r.status, 403);
  r = await v2.GET(get('pass-admin'));
  assert.equal(r.status, 200);
  const html = await r.text();
  for (const [k, val] of [['cache-control', 'no-store, private'], ['x-robots-tag', 'noindex, nofollow, noarchive'], ['x-frame-options', 'DENY']]) assert.equal(r.headers.get(k), val);
  assert.match(r.headers.get('content-security-policy'), /default-src 'none'/);
  assert.ok(!html.includes('<script>alert(1)</script>') && html.includes('&lt;script&gt;'));
  assert.ok(html.includes('<meta name="robots" content="noindex,nofollow,noarchive">'));
  assert.ok(html.includes('bc1qfake\u2026000000') && html.includes(`title="${FAKE_A}"`), 'short wallet with the full value in title');
  assert.ok(html.includes('badge-pass') && html.includes('badge-fail') && html.includes('#22c55e') && html.includes('#F7931A') && html.includes('#9b2c2c'));
  const csv = await v2.GET(get('pass-admin', '?format=csv'));
  assert.equal(csv.status, 200); assert.match(csv.headers.get('content-type'), /text\/csv/); assert.match(csv.headers.get('content-disposition'), /attachment; filename="signins-\d{4}-\d{2}-\d{2}\.csv"/);
  const body = await csv.text();
  assert.ok(body.startsWith(L.CSV_COLUMNS.map((c) => `"${c}"`).join(',') + '\r\n'));
  assert.ok(body.includes(`"'=cmd|calc"`) && body.includes(`"'+1"`) && !/,"=/.test(body));
  assert.equal(L.csvCell('=1+1'), `"'=1+1"`); assert.equal(L.csvCell('-2'), `"'-2"`); assert.equal(L.csvCell('@x'), `"'@x"`); assert.equal(L.csvCell('\tx'), `"'\tx"`); assert.equal(L.csvCell('a"b'), '"a""b"'); assert.equal(L.csvCell(['A', 'B']), '"A B"');
  const filtered = await (await v2.GET(get('pass-admin', '?result=fail'))).text();
  assert.ok(filtered.includes('bad_signature') && !filtered.includes('>ok<'));
  const events = (await rows(log)).map((x) => x.event);
  assert.ok(events.includes('viewer_open') && events.includes('viewer_csv') && events.includes('viewer_denied'));
  // identify() failing answers 503; express adapter sends the same answer
  const v3 = L.signinLogViewer({ log: L.createSigninLog({ sink: L.kvLog(store), admins: [FAKE_A] }), identify: async () => { throw new Error('down'); } });
  assert.equal((await v3.GET(get('pass-admin'))).status, 503);
  const out = { headers: {}, setHeader(k, val) { this.headers[k] = val; }, end(b) { this.body = b; } };
  await v2.express({ method: 'GET', url: '/admin/signin-log', headers: { cookie: 'tokenlock_pass=pass-admin' } }, out);
  assert.equal(out.statusCode, 200); assert.equal(out.headers['cache-control'], 'no-store, private'); assert.match(out.body, /Sign-in log/);
  assert.equal(L.browserLabel('Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1'), 'Safari 17 \u00b7 iOS');
  assert.equal(L.browserLabel('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0'), 'Edge 131 \u00b7 Windows');
});

// r38 retarget (0.6.9). Was: test('S11 pins: 0.6.8 everywhere, edge entry has no node: import, CSV columns equal PHP, docs copy rules', () => {
test('S11 pins: 0.6.9 everywhere, edge entry has no node: import, CSV columns equal PHP, docs copy rules', () => {
  // r38 retarget (0.6.9). Was: assert.equal(JSON.parse(read('package.json')).version, '0.6.8');
  assert.equal(JSON.parse(read('package.json')).version, '0.6.15'); // 0.6.15 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // r38 retarget (0.6.9). Was: const lock = JSON.parse(read('package-lock.json')); assert.equal(lock.version, '0.6.8'); assert.equal(lock.packages[''].version, '0.6.8');
  const lock = JSON.parse(read('package-lock.json')); assert.equal(lock.version, '0.6.15'); assert.equal(lock.packages[''].version, '0.6.15'); // 0.6.15 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // r38 retarget (0.6.9). Was: assert.match(read('src/core.ts'), /export const VERSION = '0\.6\.8';/);
  assert.match(read('src/core.ts'), /export const VERSION = '0\.6\.15';/); // 0.6.15 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // r38 retarget (0.6.9). Was: assert.match(read('examples/cloudflare-worker/worker.js'), /const VERSION = '0\.6\.8';/);
  assert.match(read('examples/cloudflare-worker/worker.js'), /const VERSION = '0\.6\.15';/); // 0.6.15 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // r38 retarget (0.6.9). Was: assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.8'\);/);
  assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.15'\);/); // 0.6.15 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // r38 retarget (0.6.9). Was: assert.equal(L.SIGNIN_LOG_VERSION, '0.6.8');
  assert.equal(L.SIGNIN_LOG_VERSION, '0.6.15'); // 0.6.15 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  const pkg = JSON.parse(read('package.json'));
  assert.ok(pkg.exports['./signin-log'] && pkg.exports['./signin-log/node']);
  assert.deepEqual(Object.keys(pkg.dependencies || {}), [], 'still zero runtime dependencies');
  for (const f of ['dist/signin-log.js', 'dist/signin-log.cjs']) assert.doesNotMatch(read(f), /from\s*["'](node:)?(fs|crypto|path|os|child_process)["']|require\(["'](node:)?(fs|crypto|path)["']\)/, f + ' must run on the edge');
  const php = read('php/tokenlock/signin-log.php');
  const cols = /function tokenlock_log_csv_columns\(\)\s*\{\s*return array\(([\s\S]*?)\);/.exec(php)[1].match(/'([a-z_]+)'/g).map((s) => s.slice(1, -1));
  assert.deepEqual(L.CSV_COLUMNS, cols);
  const phpCss = /return <<<'CSS'\n([\s\S]*?)\nCSS;/.exec(read('php/tokenlock/log-viewer.php'))[1];
  const norm = (s) => s.replace(/\s+/g, '');
  assert.equal(norm(L.VIEWER_CSS), norm(phpCss), 'the npm viewer uses the PHP viewer CSS');
  const doc = read('docs/signin-log-setup.md');
  for (const want of ['Approved Wallets', 'Approved Wallets + TOKEN', 'Token only', 'admins.txt', '/tokenlock/log.php', 'tokenlock-data/signin-log', 'fileLog', 'kvLog', 'webhookLog', "ip: 'hash'", '503', '403', 'privacy']) assert.ok(doc.includes(want), 'guide mentions ' + want);
  const newText = [doc, read('src/signin-log/index.ts'), read('src/signin-log/node.ts'), read('src/signin-log/emit.ts')].join('\n');
  assert.doesNotMatch(newText, /registered key|Counterparty|Prove It Onchain|we check|we do the token check|2FA|quantum|audited|customers/i);
  assert.doesNotMatch(newText.replace(/XCP Wallet/g, ''), /\bXCP\b/);
  assert.doesNotMatch(newText, /\btoken[- ]only\b|approved wallet/, 'Token only and Approved Wallet(s) are capitalised');
  assert.ok(read('README.md').includes('docs/signin-log-setup.md') && read('php/README.md').includes('docs/signin-log-setup.md'));
});
