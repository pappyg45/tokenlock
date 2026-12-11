// Test-only stand-in for TOKENLOCK Authenticator (0.6.13 QR tests). A plain-JS port of the app's protocol checks
// (src/protocol/qr.ts parseSignInQr with the development-build loopback rule, and src/protocol/session.ts
// validateSession / validateAck): parse the link, GET the session, check every key and every line of the message, sign
// it with a throwaway key (legacy or BIP-322), POST the signature, and accept only {ok:true, code:"accepted"}.
//   node test/lib/qr-mock-app.mjs <link> [legacy|bip322] [seedHex]   prints the JSON outcome (PHP tests)
import { key as keyOf, freshKey, signLegacy, signBip322 } from './btc-sign.mjs';

const SESSION_RE = /^[A-Za-z0-9_-]{16,64}$/;
const HOSTS = ['tokenlock.ai', 'authtest.tokenlock.ai'];
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const KEYS = ['session_id', 'status', 'site_name', 'origin', 'server_origin', 'match_code', 'mode', 'message', 'challenge_id', 'issued_at', 'expires_at', 'assets', 'any_name'];
const MODES = ['Approved Wallets', 'Approved Wallets + TOKEN', 'Token only'];
const DEV = true; // loopback links (a local mock) are allowed only in development builds of the app

export class AppRefusal extends Error { constructor(code) { super(code); this.code = code; } }

/** parseSignInQr: https://tokenlock.ai|authtest.tokenlock.ai/q/<id>, tokenlock://q/<id>[?host=...], loopback http in dev. */
export function parseLink(input) {
  if (typeof input !== 'string') return null;
  const raw = input.trim();
  if (!raw || raw.length > 2048 || /[\\\u0000-\u001f\u007f]/.test(raw)) return null;
  const sch = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(raw);
  if (!sch) return null;
  let cand = raw;
  const proto = sch[1].toLowerCase();
  if (proto === 'tokenlock') {
    const rest = raw.slice(sch[0].length).replace(/^\/\//, '').split('#')[0];
    const [path, query = ''] = rest.split('?');
    const hosts = query.split('&').filter((x) => x.startsWith('host=')).map((x) => decodeURIComponent(x.slice(5)));
    let origin = 'https://tokenlock.ai';
    if (hosts.length) { if (hosts.length !== 1 || !HOSTS.includes(hosts[0])) return { error: 'host_not_allowed' }; origin = 'https://' + hosts[0]; }
    cand = origin + '/' + path;
  } else if (proto !== 'https' && proto !== 'http') return null;
  let u; try { u = new URL(cand); } catch { return null; }
  if (u.username || u.password) return null;
  const host = u.hostname.toLowerCase();
  const loop = host === 'localhost' || host === '127.0.0.1';
  if (u.protocol === 'http:' && !(loop && DEV)) return null;
  if (u.protocol === 'https:' && (!HOSTS.includes(host) || u.port !== '')) return { error: 'host_not_allowed' };
  const id = u.pathname.startsWith('/q/') ? u.pathname.slice(3) : '';
  if (!SESSION_RE.test(id) || u.pathname !== '/q/' + id) return null;
  return { serverOrigin: u.origin, sessionId: id };
}

function exactOrigin(v) {
  if (typeof v !== 'string' || v.length < 8 || v.length > 200) return null;
  let u; try { u = new URL(v); } catch { return null; }
  if (u.origin !== v || u.username || u.password || (u.protocol !== 'https:' && u.protocol !== 'http:')) return null;
  return u.origin;
}

/** validateSession: exactly the 13 keys, status pending, every field and every message line as the app checks them. */
export function validateSession(serverOrigin, sessionId, r, now = Date.now()) {
  const bad = (c = 'bad_session') => { throw new AppRefusal(c); };
  if (!r || typeof r !== 'object' || Array.isArray(r) || 'pass' in r) bad();
  const keys = Object.keys(r);
  if (keys.length !== KEYS.length || KEYS.some((k) => !keys.includes(k))) bad();
  if (r.status === 'expired') bad('expired');
  if (r.status !== 'pending' || r.session_id !== sessionId) bad();
  if (r.server_origin !== serverOrigin || exactOrigin(r.server_origin) !== serverOrigin) bad('origin_mismatch');
  const origin = exactOrigin(r.origin); if (!origin) bad('origin_mismatch');
  if (typeof r.site_name !== 'string' || r.site_name.length < 1 || r.site_name.length > 60 || /[\u0000-\u001f\u007f]/.test(r.site_name)) bad();
  if (typeof r.match_code !== 'string' || !/^[A-HJ-NP-Z2-9]{4,8}$/.test(r.match_code)) bad();
  if (!MODES.includes(r.mode) || r.any_name !== false) bad();
  if (!Array.isArray(r.assets) || r.assets.length > 10 || r.assets.some((a) => typeof a !== 'string' || !/^[A-Z0-9.]{1,64}$/.test(a))) bad();
  if (typeof r.challenge_id !== 'string' || !/^[0-9a-f]{32}$/.test(r.challenge_id)) bad();
  if (!ISO.test(r.issued_at) || !ISO.test(r.expires_at)) bad();
  const i = Date.parse(r.issued_at), e = Date.parse(r.expires_at);
  if (e <= now) bad('expired');
  if (e - i < 60000 || e - i > 1800000 || i > now + 120000) bad();
  if (typeof r.message !== 'string' || r.message.length < 40 || r.message.length > 2000 || r.message.endsWith('\n') || r.message.includes('\r')) bad();
  const l = r.message.split('\n');
  if (l.length !== 8) bad();
  const wallets = r.mode === 'Approved Wallets';
  if (l[0] !== (wallets ? 'Sign in with your wallet' : 'Sign in with your Token')) bad('origin_mismatch');
  if (l[1] !== 'Site: ' + origin) bad('origin_mismatch');
  if (!wallets && r.assets.length === 0) bad();
  if (wallets && r.assets.length !== 0) bad();
  if (l[2] !== 'Requires: ' + (wallets ? 'an approved wallet' : r.assets.join(' or '))) bad('origin_mismatch');
  const host = new URL(serverOrigin).hostname.toLowerCase();
  if (l[3] !== 'Via: self-verify' && l[3] !== 'Via: ' + host) bad('origin_mismatch');
  if (l[4] !== 'Nonce: ' + r.challenge_id || l[5] !== 'Issued: ' + r.issued_at || l[6] !== 'Expires: ' + r.expires_at) bad();
  if (l[7] !== 'Signing proves you control this address. It moves no funds.') bad();
  return r;
}

export function validateAck(b) {
  if (!b || typeof b !== 'object' || Array.isArray(b) || 'pass' in b) throw new AppRefusal('rejected');
  const k = Object.keys(b);
  if (k.length !== 2 || !k.includes('ok') || !k.includes('code') || b.ok !== true || b.code !== 'accepted') throw new AppRefusal('rejected');
  return b;
}

/**
 * Scan the link and sign in, as the app does. Returns { session, address, ack } or throws AppRefusal (code: the app's
 * refusal, or the site's reason not_on_approved_list | not_token_holder | lookup_failed | other).
 */
export async function appSignIn(link, { kind = 'legacy', key = freshKey(), fetchImpl = fetch, now = Date.now(), tamper } = {}) {
  const parsed = parseLink(link);
  if (!parsed || parsed.error) throw new AppRefusal(parsed?.error || 'invalid');
  const url = parsed.serverOrigin + '/api/v1/gate/qr-session/' + parsed.sessionId;
  const res = await fetchImpl(url, { method: 'GET', redirect: 'error', headers: { accept: 'application/json' } });
  if (res.status !== 200) throw new AppRefusal(res.status === 410 ? 'expired' : 'unavailable');
  const session = validateSession(parsed.serverOrigin, parsed.sessionId, JSON.parse(await res.text()), now);
  const message = tamper ? tamper(session.message) : session.message;
  const address = kind === 'bip322' ? key.p2wpkh : kind === 'legacy-p2pkh' ? key.p2pkh : key.p2wpkh;
  const signature = kind === 'bip322' ? signBip322(key, message) : signLegacy(key, message, kind === 'legacy-p2pkh' ? 31 : 39);
  const r = await fetchImpl(url + '/signin', { method: 'POST', redirect: 'error', headers: { accept: 'application/json', 'content-type': 'application/json' },
    body: JSON.stringify({ address, signature, challenge_id: session.challenge_id }) });
  if (r.status === 410) throw new AppRefusal('expired');
  if (r.status !== 200) {
    let b = null; try { b = JSON.parse(await r.text()); } catch { b = null; }
    const c = b && ['not_on_approved_list', 'not_token_holder', 'lookup_failed'].includes(b.code) ? b.code : r.status === 503 ? 'lookup_failed' : 'other';
    throw new AppRefusal(c);
  }
  return { session, address, ack: validateAck(JSON.parse(await r.text())) };
}

if (process.argv[1] && process.argv[1].endsWith('qr-mock-app.mjs')) {
  const [link, kind = 'legacy', seed] = process.argv.slice(2);
  const k = seed ? keyOf(seed) : freshKey();
  appSignIn(link, { kind, key: k }).then((r) => process.stdout.write(JSON.stringify({ ok: true, address: r.address, mode: r.session.mode, origin: r.session.origin, site_name: r.session.site_name }) + '\n'),
    (e) => process.stdout.write(JSON.stringify({ ok: false, code: e.code || String(e.message) }) + '\n'));
}
