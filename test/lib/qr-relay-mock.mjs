// Test-only stand-in for TOKENLOCK's hosted QR mailbox (kind "relay", 0.6.13), on 127.0.0.1 only. It follows the
// relay contract the SDK talks to:
//   POST /api/v1/gate/qr-session                  {kind:"relay", origin, site_name, mode, assets, challenge_id, issued_at, expires_at, message}
//   GET  /api/v1/gate/qr-session/:id              the 13 keys the app checks (app route; no CORS)
//   POST /api/v1/gate/qr-session/:id/signin       the app's signature: checked over the exact message, nonce single use, state "signed"
//   GET  /api/v1/gate/qr-session/:id/status       X-Poll-Key: pending | signed | expired
//   POST /api/v1/gate/qr-session/:id/claim        {poll_key}: the signature, once
//   POST /api/v1/gate/qr-session/:id/verdict      {poll_key, verdict: granted|denied, code?}: the site's decision, once (0.6.14)
//   GET  /api/v1/gate/qr-session/:id/verdict      what the app reads: {verdict: pending} | {verdict: granted} | {verdict: denied, code}
// The mailbox only checks "a valid signature over this exact message"; it never evaluates a list and never mints a pass.
// Faults (tests): claimFault 'other-signature' | 'other-nonce' | 'garbage' | 'http-500'; statusFault 'down'.
// faults.verdict = 'off' makes both verdict routes 404, like a relay older than 0.6.14.
//   node test/lib/qr-relay-mock.mjs        prints "mock <origin>" and serves until killed (PHP tests)
import http from 'node:http';
import { randomBytes, randomInt, createHash } from 'node:crypto';
import { verifyMessageSignature } from '../../dist/self-verify.js';

const MODES = ['Approved Wallets', 'Approved Wallets + TOKEN', 'Token only'];
const ALPH = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const sha = (s) => createHash('sha256').update(s).digest('hex');
const KEYS = ['assets', 'challenge_id', 'expires_at', 'issued_at', 'kind', 'message', 'mode', 'origin', 'site_name'];

/** The 8 lines with the app's rules and Via: self-verify (the relay rebuilds them and compares byte for byte). */
export function relayMessage(b) {
  const wallets = b.mode === 'Approved Wallets';
  return [wallets ? 'Sign in with your wallet' : 'Sign in with your Token', 'Site: ' + b.origin, 'Requires: ' + (wallets ? 'an approved wallet' : b.assets.join(' or ')),
    'Via: self-verify', 'Nonce: ' + b.challenge_id, 'Issued: ' + b.issued_at, 'Expires: ' + b.expires_at, 'Signing proves you control this address. It moves no funds.'].join('\n');
}

export function startRelayMock({ now = () => Date.now(), port = 0 } = {}) {
  const sessions = new Map();
  const used = new Set();
  const hits = [];
  const faults = { claim: null, status: null, verdict: null };
  let origin = '';
  const json = (res, st, body, extra = {}) => { const t = JSON.stringify(body); res.writeHead(st, { 'content-type': 'application/json', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(t), ...extra }); res.end(t); };
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; if (raw.length > 16384) req.destroy(); });
    req.on('end', () => {
      const url = new URL(req.url, origin);
      hits.push({ method: req.method, path: url.pathname });
      let body = null; try { body = raw ? JSON.parse(raw) : null; } catch { body = undefined; }
      const p = url.pathname.split('/').filter(Boolean);
      if (p.slice(0, 4).join('/') !== 'api/v1/gate/qr-session') return json(res, 404, { ok: false, code: 'not_found' });
      if (p.length === 4 && req.method === 'POST') {
        const b = body;
        if (!b || typeof b !== 'object' || Object.keys(b).sort().join(',') !== KEYS.join(',') || b.kind !== 'relay') return json(res, 400, { ok: false, code: 'bad_request' });
        let o; try { o = new URL(b.origin); } catch { return json(res, 400, { ok: false, code: 'bad_request' }); }
        if (o.origin !== b.origin || o.username || o.password) return json(res, 400, { ok: false, code: 'bad_request' });
        if (b.origin === 'https://tokenlock.ai' || b.origin === origin) return json(res, 403, { ok: false, code: 'wrong_site' });
        if (typeof b.site_name !== 'string' || b.site_name.length < 1 || b.site_name.length > 60 || /[\u0000-\u001f\u007f]/.test(b.site_name)) return json(res, 400, { ok: false, code: 'bad_request' });
        if (!MODES.includes(b.mode) || !Array.isArray(b.assets) || b.assets.length > 10 || b.assets.some((a) => !/^[A-Z0-9.]{1,64}$/.test(a))) return json(res, 400, { ok: false, code: 'bad_request' });
        if ((b.mode === 'Approved Wallets') !== (b.assets.length === 0)) return json(res, 400, { ok: false, code: 'bad_request' });
        if (!/^[0-9a-f]{32}$/.test(b.challenge_id) || !ISO.test(b.issued_at) || !ISO.test(b.expires_at)) return json(res, 400, { ok: false, code: 'bad_request' });
        const i = Date.parse(b.issued_at), e = Date.parse(b.expires_at);
        if (!(e - i >= 60000 && e - i <= 600000) || i > now() + 120000 || e <= now()) return json(res, 400, { ok: false, code: 'bad_request' });
        if (b.message !== relayMessage(b)) return json(res, 400, { ok: false, code: 'bad_message' });
        const id = randomBytes(24).toString('base64url'), poll = randomBytes(24).toString('base64url');
        let m = ''; for (let k = 0; k < 6; k++) m += ALPH[randomInt(ALPH.length)];
        sessions.set(id, { id, poll: sha(poll), ...b, match: m, state: 'pending' });
        const host = new URL(origin).host;
        return json(res, 200, { ok: true, kind: 'relay', session_id: id, poll_key: poll, link: origin + '/q/' + id, deep_link: 'tokenlock://q/' + id + '?host=' + encodeURIComponent(host),
          match_code: m, expires_at: b.expires_at, mode: b.mode });
      }
      const s = sessions.get(p[4]);
      if (p.length === 5 && req.method === 'GET') {
        if (!s) return json(res, 404, { code: 'not_found' });
        if (s.state !== 'pending' || now() >= Date.parse(s.expires_at)) return json(res, 410, { code: 'expired' });
        return json(res, 200, { session_id: s.id, status: 'pending', site_name: s.site_name, origin: s.origin, server_origin: origin, match_code: s.match, mode: s.mode,
          message: s.message, challenge_id: s.challenge_id, issued_at: s.issued_at, expires_at: s.expires_at, assets: s.assets, any_name: false });
      }
      if (p.length === 6 && p[5] === 'signin' && req.method === 'POST') {
        if (!s) return json(res, 404, { ok: false, code: 'not_found' });
        if (s.state !== 'pending' || now() >= Date.parse(s.expires_at)) return json(res, 410, { ok: false, code: 'expired' });
        const b = body;
        if (!b || typeof b !== 'object' || b.challenge_id !== s.challenge_id) return json(res, 400, { ok: false, code: 'bad_challenge' });
        if (typeof b.signature !== 'string' || b.signature.length > 4096 || typeof b.address !== 'string') return json(res, 400, { ok: false, code: 'bad_request' });
        if (!verifyMessageSignature(b.address, s.message, b.signature)) return json(res, 401, { ok: false, code: 'bad_signature' });
        if (used.has(s.challenge_id)) return json(res, 410, { ok: false, code: 'expired' });
        used.add(s.challenge_id);
        Object.assign(s, { state: 'signed', address: b.address, signature: b.signature });
        return json(res, 200, { ok: true, code: 'accepted' });
      }
      const pollOk = s && (req.headers['x-poll-key'] || (body && body.poll_key)) && sha(String(req.headers['x-poll-key'] || body.poll_key)) === s.poll;
      if (p.length === 6 && p[5] === 'status' && req.method === 'GET') {
        if (faults.status === 'down') return json(res, 503, { ok: false, code: 'unavailable' });
        if (!pollOk) return json(res, 404, { status: 'not_found' });
        const st = s.state === 'signed' ? 'signed' : now() >= Date.parse(s.expires_at) ? 'expired' : s.state;
        return json(res, 200, { status: st, kind: 'relay', match_code: s.match, expires_at: s.expires_at });
      }
      if (p.length === 6 && p[5] === 'claim' && req.method === 'POST') {
        if (!pollOk) return json(res, 404, { ok: false, code: 'not_found' });
        if (s.claimed) return json(res, 410, { ok: false, code: 'already_used' });
        if (s.state !== 'signed') return json(res, 409, { ok: false, code: 'not_approved' });
        s.claimed = true;
        if (faults.claim === 'http-500') return json(res, 500, { ok: false });
        if (faults.claim === 'garbage') return json(res, 200, { ok: true });
        const out = { ok: true, address: s.address, signature: s.signature, challenge_id: s.challenge_id };
        if (faults.claim === 'other-nonce') out.challenge_id = 'f'.repeat(32);
        if (faults.claim === 'other-signature') out.signature = faults.signature;
        return json(res, 200, out);
      }
      if (p.length === 6 && p[5] === 'verdict' && faults.verdict !== 'off') {
        const CODES = ['not_on_approved_list', 'not_token_holder', 'lookup_failed', 'expired', 'refused', 'captcha_required'];
        if (req.method === 'GET') {
          if (!s) return json(res, 404, { ok: false, code: 'not_found' });
          return json(res, 200, s.verdict ? s.verdict : { verdict: 'pending' });
        }
        if (req.method === 'POST') {
          if (!pollOk) return json(res, 404, { ok: false, code: 'not_found' });
          const b = body;
          const keys = b && typeof b === 'object' && !Array.isArray(b) ? Object.keys(b).filter((k) => k !== 'poll_key').sort().join(',') : '?';
          const good = b && ((b.verdict === 'granted' && keys === 'verdict') || (b.verdict === 'denied' && keys === 'code,verdict' && CODES.includes(b.code)));
          if (!good) return json(res, 400, { ok: false, code: 'bad_request' });
          if (s.state !== 'signed') return json(res, 409, { ok: false, code: 'not_signed' });
          if (s.verdict) return json(res, 409, { ok: false, code: 'already_set' });
          s.verdict = b.verdict === 'granted' ? { verdict: 'granted' } : { verdict: 'denied', code: b.code };
          return json(res, 200, { ok: true });
        }
      }
      return json(res, 404, { ok: false, code: 'not_found' });
    });
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => {
    origin = 'http://127.0.0.1:' + server.address().port;
    resolve({ origin, hits, sessions, faults, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(() => r()); }) });
  }));
}

if (process.argv[1] && process.argv[1].endsWith('qr-relay-mock.mjs')) {
  startRelayMock({ port: Number(process.argv[2] || 0) }).then((m) => process.stdout.write('mock ' + m.origin + '\n'));
}
