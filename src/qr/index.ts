/**
 * @tokenlock/sdk/qr (0.6.13): TOKENLOCK Authenticator sign-in (QR on a desktop, the universal link on an iPhone) for a
 * site that checks sign-ins on its own server with tokenSelfVerify().
 *
 * qrRelay 'hosted' (default): the 12-minute QR hand-off goes through TOKENLOCK's hosted mailbox (tokenlock.ai). Your
 *   server makes the challenge, posts it to the mailbox, reads the signature back and checks EVERYTHING itself
 *   (signature, Approved Wallets list, Token balances, its own single-use nonce) with the verifier you already use. The
 *   mailbox never decides and never mints a pass. What leaves your server: the site's address, the one-time sign-in
 *   message and the visitor's signature, for up to 12 minutes.
 * qrRelay false: no Authenticator; every route answers 404 qr_off.
 * qrRelay 'https://relay.example.com' (experimental): your server answers the two app routes itself (appRoutes(),
 *   appExpress()). Needs a TOKENLOCK Authenticator build that allows your host; today's app only opens tokenlock.ai.
 *
 * Browser routes (same origin only, relative to where you mount handle()/express()):
 *   POST /create            -> { ok, session_id, poll_key, link, deep_link, match_code, expires_at, mode }
 *   GET  /<id>/status       -> { status: pending|approved|denied|expired, match_code, expires_at, code? }   (X-Poll-Key)
 *   POST /<id>/claim        -> what verifier.verify() answers on success ({ ok, address, assets_held, pass, expires_at, key_id }), once
 * Zero dependencies: node:crypto and the global fetch.
 */
import { createHash, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import { verifyMessageSignature } from '../self-verify/btcsig.js';

export type QrRelay = 'hosted' | false | string;
export type QrMode = 'Approved Wallets' | 'Approved Wallets + TOKEN' | 'Token only';
export type QrState = 'pending' | 'resolving' | 'approved' | 'denied' | 'claimed' | 'expired';
export interface QrRecord {
  v: 1; id: string; poll: string /* sha256 hex of the local poll key */; challenge_id: string; message: string;
  origin: string; mode: QrMode; assets: string[];
  relay?: { base: string; session_id: string; poll_key: string };
  state: QrState;
  result?: unknown /* verify() answer incl. pass; server side only */; code?: string; expires_at: string;
  /** Own-relay mode and the browser answer. */
  match_code?: string; issued_at?: string; site_name?: string;
}
export interface QrStore {
  create(rec: QrRecord, expiresAtMs: number): Promise<boolean>;
  get(id: string): Promise<QrRecord | null>;
  swap(id: string, from: QrState, to: Partial<QrRecord> & { state: QrState }): Promise<boolean>;
  del(id: string): Promise<void>;
}

export class QrError extends Error {
  code: string; status: number;
  constructor(code: string, message: string, status = 500) { super(message); this.code = code; this.status = status; }
}
const badConfig = (msg: string): never => { throw new QrError('bad_config', 'qrSessions: ' + msg, 500); };

const ID_RE = /^[A-Za-z0-9_-]{16,64}$/;
const POLL_RE = /^[A-Za-z0-9_-]{32}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const MATCH_RE = /^[A-HJ-NP-Z2-9]{4,8}$/;
const ASSET_RE = /^[A-Z0-9.]{1,64}$/;
const MATCH_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const MODES: QrMode[] = ['Approved Wallets', 'Approved Wallets + TOKEN', 'Token only'];
const MODE_OF = { token: 'Token only', wallets: 'Approved Wallets', wallets_token: 'Approved Wallets + TOKEN' } as const;
const FOOT = 'Signing proves you control this address. It moves no funds.';
const KEEP_MS = 120_000; // a record outlives its challenge so a late answer reads "expired", not "not found"
const MAX_BODY = 65_536;
const sha = (s: string) => createHash('sha256').update(s).digest('hex');
const b64id = () => randomBytes(24).toString('base64url'); // 32 characters

// ------------------------------------------------------------------ stores

const live = (exp: number) => exp > Date.now();
const ok = (id: unknown): id is string => typeof id === 'string' && ID_RE.test(id);

/** In-memory store (one process; tests, single-instance servers). At most `max` sessions (default 10000). */
export function memoryQrStore(max = 10_000): QrStore {
  const m = new Map<string, { rec: QrRecord; exp: number }>();
  const sweep = () => { for (const [k, v] of m) if (!live(v.exp)) m.delete(k); };
  return {
    async create(rec, exp) {
      if (!ok(rec?.id)) return false;
      const cur = m.get(rec.id);
      if (cur && live(cur.exp)) return false;
      if (m.size >= max) { sweep(); if (m.size >= max) return false; }
      m.set(rec.id, { rec: structuredClone(rec), exp });
      return true;
    },
    async get(id) { if (!ok(id)) return null; const v = m.get(id); if (!v) return null; if (!live(v.exp)) { m.delete(id); return null; } return structuredClone(v.rec); },
    async swap(id, from, to) {
      if (!ok(id)) return false;
      const v = m.get(id);
      if (!v || !live(v.exp) || v.rec.state !== from) return false;
      v.rec = { ...v.rec, ...structuredClone(to) } as QrRecord;
      for (const k of Object.keys(to) as (keyof QrRecord)[]) if ((to as any)[k] === undefined) delete (v.rec as any)[k];
      return true;
    },
    async del(id) { if (ok(id)) m.delete(id); },
  };
}

/**
 * One file per session in `dir` (0700; files 0600). Create is atomic (link, fails if it exists); state changes take a
 * per-session lock file (O_EXCL, stale after 10 s) and replace the file with a rename, so parallel processes never both
 * win a compare-and-set. Expired files are removed when read.
 */
export function fileQrStore(dir: string): QrStore {
  if (typeof dir !== 'string' || !dir) badConfig('fileQrStore needs a folder');
  const fsP = import('node:fs/promises'); const pathP = import('node:path');
  const ready = (async () => { const fs = await fsP; await fs.mkdir(dir, { recursive: true, mode: 0o700 }); await fs.chmod(dir, 0o700); })();
  const file = async (id: string) => (await pathP).join(dir, id + '.json');
  async function read(id: string): Promise<{ rec: QrRecord; exp: number } | null> {
    const fs = await fsP;
    try {
      const v = JSON.parse(await fs.readFile(await file(id), 'utf8'));
      if (!v || typeof v.exp !== 'number' || !v.rec || v.rec.id !== id) return null;
      if (!live(v.exp)) { await fs.unlink(await file(id)).catch(() => {}); return null; }
      return v;
    } catch { return null; }
  }
  async function write(path: string, body: string): Promise<string> {
    const fs = await fsP;
    const tmp = path + '.' + randomBytes(6).toString('hex') + '.tmp';
    await fs.writeFile(tmp, body, { mode: 0o600, flag: 'wx' });
    return tmp;
  }
  async function lock(id: string): Promise<() => Promise<void>> {
    const fs = await fsP;
    const lk = (await file(id)) + '.lock';
    for (let i = 0; i < 200; i++) {
      try { const h = await fs.open(lk, 'wx', 0o600); await h.close(); return () => fs.unlink(lk).catch(() => {}); }
      catch (e: any) {
        if (e?.code !== 'EEXIST') throw e;
        try { const st = await fs.stat(lk); if (Date.now() - st.mtimeMs > 10_000) await fs.unlink(lk).catch(() => {}); } catch { /* gone */ }
        await new Promise((r) => setTimeout(r, 10));
      }
    }
    throw new QrError('unavailable', 'The QR session is busy.', 503);
  }
  return {
    async create(rec, exp) {
      if (!ok(rec?.id)) return false;
      await ready;
      const fs = await fsP;
      const path = await file(rec.id);
      const tmp = await write(path, JSON.stringify({ rec, exp }));
      try { await fs.link(tmp, path); return true; }
      catch (e: any) {
        if (e?.code === 'EEXIST' && !(await read(rec.id))) { try { await fs.link(tmp, path); return true; } catch { return false; } }
        if (e?.code === 'EEXIST') return false;
        throw e;
      } finally { await fs.unlink(tmp).catch(() => {}); }
    },
    async get(id) { if (!ok(id)) return null; await ready; const v = await read(id); return v ? v.rec : null; },
    async swap(id, from, to) {
      if (!ok(id)) return false;
      await ready;
      const unlock = await lock(id);
      try {
        const v = await read(id);
        if (!v || v.rec.state !== from) return false;
        const rec = { ...v.rec, ...to } as QrRecord;
        for (const k of Object.keys(to)) if ((to as any)[k] === undefined) delete (rec as any)[k];
        const fs = await fsP;
        const path = await file(id);
        const tmp = await write(path, JSON.stringify({ rec, exp: v.exp }));
        await fs.rename(tmp, path);
        return true;
      } finally { await unlock(); }
    },
    async del(id) { if (!ok(id)) return; const fs = await fsP; await fs.unlink(await file(id)).catch(() => {}); },
  };
}

/**
 * Redis store for an ioredis-style client: set(key, value, 'PX', ms, 'NX'), get(key), del(key), and eval(script,
 * numkeys, ...keys, ...args) for the atomic compare-and-set (a node-redis v4 client needs a small adapter). Without eval
 * the store refuses to start: a compare-and-set must be atomic across instances.
 */
export function redisQrStore(client: { set: (...a: any[]) => Promise<any>; get: (k: string) => Promise<string | null>; del: (k: string) => Promise<any>; eval?: (...a: any[]) => Promise<any> }, prefix = 'tokenlock:qr:'): QrStore {
  if (!client || typeof client.set !== 'function' || typeof client.get !== 'function' || typeof client.del !== 'function') badConfig('redisQrStore needs a client with set, get and del');
  if (typeof client.eval !== 'function') badConfig('redisQrStore needs client.eval (an atomic compare-and-set)');
  if (typeof prefix !== 'string' || !/^[A-Za-z0-9:_.-]{1,64}$/.test(prefix)) badConfig('redisQrStore prefix must be 1-64 of A-Z a-z 0-9 : _ . -');
  // KEYS[1] = session key; ARGV[1] = expected state; ARGV[2] = JSON of the fields to set ("null" removes one).
  const SWAP = "local v = redis.call('GET', KEYS[1]) if not v then return 0 end local r = cjson.decode(v) if r.state ~= ARGV[1] then return 0 end " +
    "local t = cjson.decode(ARGV[2]) for k, x in pairs(t) do if x == cjson.null then r[k] = nil else r[k] = x end end " +
    "redis.call('SET', KEYS[1], cjson.encode(r), 'KEEPTTL') return 1";
  return {
    async create(rec, exp) { if (!ok(rec?.id)) return false; return !!(await client.set(prefix + rec.id, JSON.stringify(rec), 'PX', Math.max(1, Math.ceil(exp - Date.now())), 'NX')); },
    async get(id) {
      if (!ok(id)) return null;
      const v = await client.get(prefix + id);
      if (v == null) return null;
      const r = JSON.parse(v);
      return r && r.id === id ? r : null;
    },
    async swap(id, from, to) {
      if (!ok(id)) return false;
      const patch: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(to)) patch[k] = x === undefined ? null : x;
      return Number(await client.eval!(SWAP, 1, prefix + id, from, JSON.stringify(patch))) === 1;
    },
    async del(id) { if (ok(id)) await client.del(prefix + id); },
  };
}

// ------------------------------------------------------------------ options

export interface QrSessionsOptions {
  verifier: { mode: 'token' | 'wallets' | 'wallets_token'; challenge: (request?: unknown) => Promise<any>; verify: (input: any, request?: unknown) => Promise<any>; checkPass?: unknown; settings?: unknown };
  site: string;
  siteName?: string;
  store: QrStore;
  qrRelay?: QrRelay;
  hostedRelay?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
  now?: () => number;
}
const KNOWN = ['verifier', 'site', 'siteName', 'store', 'qrRelay', 'hostedRelay', 'fetch', 'timeoutMs', 'now'];

/** An origin the SDK may call: https (http only for localhost / 127.0.0.1), no userinfo, no path, query or fragment. */
export function relayOrigin(raw: unknown): string | null {
  if (typeof raw !== 'string' || raw.length > 200) return null;
  let u: URL; try { u = new URL(raw); } catch { return null; }
  if (u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) return null;
  if (raw.replace(/\/$/, '') !== u.origin) return null;
  const loop = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
  if (u.protocol === 'https:') return u.origin;
  if (u.protocol === 'http:' && loop) return u.origin;
  return null;
}
/** The site origin exactly as the app checks it (new URL(x).origin === x, no userinfo); https, or http on localhost. */
function siteOriginOf(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  let u: URL; try { u = new URL(raw); } catch { return null; }
  if (u.origin !== raw || u.username || u.password) return null;
  if (u.protocol === 'https:') return raw;
  return u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1') ? raw : null;
}
const nameOk = (s: unknown): s is string => typeof s === 'string' && s.length >= 1 && s.length <= 60 && !/[\u0000-\u001f\u007f]/.test(s);

/** The 8 lines the app checks (its assertMessage). Returns the issued/expires/nonce lines, or null when it is not that. */
export function parseQrMessage(message: unknown, mode: QrMode, origin: string, assets: string[], viaHost: string | null): { nonce: string; issued: string; expires: string } | null {
  if (typeof message !== 'string' || message.length < 40 || message.length > 2000 || message.endsWith('\n') || message.includes('\r')) return null;
  const l = message.split('\n');
  if (l.length !== 8) return null;
  const wallets = mode === 'Approved Wallets';
  if (wallets ? assets.length !== 0 : assets.length === 0) return null;
  if (l[0] !== (wallets ? 'Sign in with your wallet' : 'Sign in with your Token')) return null;
  if (l[1] !== 'Site: ' + origin) return null;
  if (l[2] !== 'Requires: ' + (wallets ? "an approved wallet" : assets.join(' or '))) return null;
  if (l[3] !== 'Via: self-verify' && !(viaHost && l[3] === 'Via: ' + viaHost)) return null;
  const n = /^Nonce: ([0-9a-f]{32})$/.exec(l[4]); const i = /^Issued: (.+)$/.exec(l[5]); const e = /^Expires: (.+)$/.exec(l[6]);
  if (!n || !i || !e || !ISO.test(i[1]) || !ISO.test(e[1]) || l[7] !== FOOT) return null;
  return { nonce: n[1], issued: i[1], expires: e[1] };
}

// ------------------------------------------------------------------ sessions

type Ans = [number, Record<string, unknown>];
const J = (status: number, body: Record<string, unknown>): Ans => [status, body];
const fail = (status: number, code: string, error?: string): Ans => J(status, { ok: false, code, ...(error ? { error } : {}) });

/** Maps a verify() refusal to the app's three codes (and the browser's copy). */
function denyCode(code: unknown): string {
  if (code === 'not_approved' || code === 'not_registered' || code === 'key_revoked' || code === 'not_allowed') return 'not_on_approved_list';
  if (code === 'no_token' || code === 'not_holder') return 'not_token_holder';
  if (code === 'balance_unavailable' || code === 'unavailable' || code === 'lookup_failed') return 'lookup_failed';
  if (code === 'expired' || code === 'unknown_challenge' || code === 'bad_challenge') return 'expired';
  return 'refused';
}

export function qrSessions(o: QrSessionsOptions) {
  if (!o || typeof o !== 'object' || Array.isArray(o)) badConfig('options must be an object');
  for (const k of Object.keys(o)) if (!KNOWN.includes(k)) badConfig(`unknown option '${k}'`);
  const v = o.verifier as any;
  if (!v || typeof v !== 'object' || typeof v.challenge !== 'function' || typeof v.verify !== 'function' || !(v.mode in MODE_OF) || typeof v.checkPass !== 'function' || !v.settings) {
    badConfig("'verifier' must be what tokenSelfVerify() returns");
  }
  const site = siteOriginOf(o.site);
  if (!site) badConfig("'site' must be your origin, e.g. https://shop.example (the same value as tokenSelfVerify({ site }))");
  const siteHost = new URL(site as string).hostname;
  if (o.siteName !== undefined && !nameOk(o.siteName)) badConfig("'siteName' must be 1-60 characters with no control characters");
  const siteName = o.siteName ?? siteHost.slice(0, 60);
  const store = o.store as QrStore;
  if (!store || ['create', 'get', 'swap', 'del'].some((k) => typeof (store as any)[k] !== 'function')) badConfig("'store' must be a QrStore (memoryQrStore(), fileQrStore(dir) or redisQrStore(client))");
  const relayMode: 'hosted' | 'off' | 'own' = o.qrRelay === undefined || o.qrRelay === 'hosted' ? 'hosted' : o.qrRelay === false ? 'off' : 'own';
  let own: string | null = null;
  if (relayMode === 'own') { own = relayOrigin(o.qrRelay); if (!own) badConfig("'qrRelay' must be 'hosted', false, or an https origin (http only for localhost)"); }
  const envApi = typeof process !== 'undefined' && process.env ? process.env.TOKENLOCK_API : undefined;
  const hostedRaw = o.hostedRelay ?? (envApi || 'https://tokenlock.ai');
  const hosted = relayOrigin(hostedRaw);
  if (!hosted) badConfig("'hostedRelay' (or TOKENLOCK_API) must be an https origin (http only for localhost)");
  if (o.fetch !== undefined && typeof o.fetch !== 'function') badConfig("'fetch' must be a function");
  const doFetch: typeof fetch | undefined = o.fetch ?? (typeof fetch === 'function' ? fetch : undefined);
  if (relayMode === 'hosted' && !doFetch) badConfig('no fetch: pass `fetch`');
  if (o.timeoutMs !== undefined && (!Number.isInteger(o.timeoutMs) || o.timeoutMs < 1000 || o.timeoutMs > 30_000)) badConfig("'timeoutMs' must be a whole number from 1000 to 30000");
  const timeoutMs = o.timeoutMs ?? 8000;
  if (o.now !== undefined && typeof o.now !== 'function') badConfig("'now' must be a function");
  const now = o.now ?? (() => Date.now());
  const mode: QrMode = MODE_OF[v.mode as keyof typeof MODE_OF];
  const viaHost = own ? new URL(own).hostname : null;

  // Per-IP creates: 90 per 10 minutes, a bucket of their own (an iPhone popup makes its session when the picker opens;
  // wallet sign-in keeps its own limits). Unknown IP: one shared bucket of 600. Own relay sign-ins: 10 per session.
  const hits = new Map<string, number[]>();
  let swept = now();
  function limited(ip: string | undefined, bucket?: string): number | null {
    const t = now(); const key = bucket ?? (ip ? 'ip:' + ip : 'all'); const cap = bucket ? 10 : ip ? 90 : 600;
    const list = (hits.get(key) ?? []).filter((x) => x > t - 600_000);
    if (list.length >= cap) { hits.set(key, list); return Math.max(1, Math.ceil((list[0] + 600_000 - t) / 1000)); }
    list.push(t); hits.set(key, list);
    // Drop keys with nothing in the window: every 10 minutes (the per-session 'signin:<id>' keys of ended sessions go
    // within one window), and at once if the map grows large.
    if (hits.size > 50_000 || t - swept > 600_000) { swept = t; for (const [k, l] of hits) if (!l.some((x) => x > t - 600_000)) hits.delete(k); }
    return null;
  }

  /** One call to the hosted mailbox: https only, no redirects, 64 KiB cap, timeout. Throws on any doubt. */
  async function relay(method: 'GET' | 'POST', path: string, body?: unknown, pollKey?: string): Promise<[number, any]> {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    try {
      const headers: Record<string, string> = { accept: 'application/json' };
      if (body !== undefined) headers['content-type'] = 'application/json';
      if (pollKey) headers['x-poll-key'] = pollKey;
      const url = hosted + path;
      const res = await doFetch!(url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'error', signal: ctl.signal, cache: 'no-store' } as RequestInit);
      if (res.url && res.url !== url) throw new QrError('unavailable', 'redirected', 503);
      const len = Number(res.headers.get('content-length') || 0);
      if (len > MAX_BODY) throw new QrError('unavailable', 'too large', 503);
      const text = await res.text();
      if (text.length > MAX_BODY) throw new QrError('unavailable', 'too large', 503);
      let j: any = null; try { j = JSON.parse(text); } catch { j = null; }
      return [res.status, j];
    } finally { clearTimeout(timer); }
  }

  const pollOk = (rec: QrRecord, key: unknown) => {
    if (typeof key !== 'string' || !POLL_RE.test(key)) return false;
    const a = Buffer.from(sha(key)), b = Buffer.from(String(rec.poll || ''));
    return a.length === b.length && timingSafeEqual(a, b);
  };
  const expired = (rec: QrRecord) => now() >= Date.parse(rec.expires_at);

  async function create(request?: unknown, ip?: string): Promise<Ans> {
    if (relayMode === 'off') return fail(404, 'qr_off');
    const wait = limited(ip);
    if (wait !== null) return J(429, { ok: false, code: 'rate_limited', error: `Too many tries. Wait ${wait} seconds and try again.`, retry_after: wait });
    const ch = await v.challenge(request);
    if (!ch || !ch.ok) return J(ch && Number.isInteger(ch.status) ? ch.status : 503, { ok: false, code: ch?.code ?? 'unavailable', ...(ch?.error ? { error: ch.error } : {}) });
    if (ch.any_name) return fail(400, 'qr_not_supported', 'TOKENLOCK Authenticator cannot sign in to a site that accepts any name on Bitcoin.');
    const assets: string[] = Array.isArray(ch.assets) ? ch.assets : [];
    if (assets.length > 10 || assets.some((a) => typeof a !== 'string' || !ASSET_RE.test(a))) return fail(400, 'qr_not_supported');
    const lines = parseQrMessage(ch.message, mode, site as string, assets, null);
    if (!lines || lines.nonce !== ch.challenge_id || !HEX32.test(ch.challenge_id)) return fail(400, 'qr_not_supported');
    const ttl = Date.parse(lines.expires) - Date.parse(lines.issued);
    if (!(ttl >= 60_000 && ttl <= 600_000)) return fail(400, 'qr_not_supported', 'The sign-in must last 60 s to 10 minutes for TOKENLOCK Authenticator.');
    const id = b64id(), poll = b64id();
    const rec: QrRecord = { v: 1, id, poll: sha(poll), challenge_id: ch.challenge_id, message: ch.message, origin: site as string, mode, assets, state: 'pending',
      expires_at: lines.expires, issued_at: lines.issued, site_name: siteName };
    let link: string, deep: string;
    if (relayMode === 'hosted') {
      let st: number, r: any;
      try {
        [st, r] = await relay('POST', '/api/v1/gate/qr-session', { kind: 'relay', origin: site, site_name: siteName, mode, assets, challenge_id: ch.challenge_id,
          issued_at: lines.issued, expires_at: lines.expires, message: ch.message });
      } catch { return fail(503, 'unavailable', 'Could not start the sign-in. Try again in a moment.'); }
      if (st === 429) return J(429, { ok: false, code: 'rate_limited', error: 'Too many tries. Wait a few seconds and try again.' });
      const host = new URL(hosted as string).host;
      if (st !== 200 || !r || r.ok !== true || !ID_RE.test(r.session_id) || !POLL_RE.test(r.poll_key) || r.link !== hosted + '/q/' + r.session_id
        || r.deep_link !== 'tokenlock://q/' + r.session_id + '?host=' + encodeURIComponent(host) || !MATCH_RE.test(r.match_code) || r.mode !== mode) {
        return fail(503, 'unavailable', 'Could not start the sign-in. Try again in a moment.');
      }
      rec.relay = { base: hosted as string, session_id: r.session_id, poll_key: r.poll_key };
      rec.match_code = r.match_code;
      link = r.link; deep = r.deep_link;
    } else {
      let m = ''; for (let k = 0; k < 6; k++) m += MATCH_ALPHABET[randomInt(MATCH_ALPHABET.length)];
      rec.match_code = m;
      link = own + '/q/' + id;
      deep = 'tokenlock://q/' + id + '?host=' + encodeURIComponent(new URL(own as string).host);
    }
    let made = false;
    try { made = await store.create(rec, Date.parse(lines.expires) + KEEP_MS); } catch { made = false; }
    if (!made) return fail(503, 'unavailable', 'Could not start the sign-in. Try again in a moment.');
    return J(200, { ok: true, session_id: id, poll_key: poll, link, deep_link: deep, match_code: rec.match_code, expires_at: lines.expires, mode });
  }

  /** Check the signature locally (the verifier: its own nonce store, list and Token check) and store the outcome. */
  async function decide(rec: QrRecord, sig: { address: string; signature: string; challenge_id: string }): Promise<QrRecord> {
    let r: any;
    if (sig.challenge_id !== rec.challenge_id) r = { ok: false, code: 'bad_challenge' };
    else { try { r = await v.verify({ challenge_id: rec.challenge_id, address: sig.address, signature: sig.signature }, { via: 'qr' }); } catch { r = { ok: false, code: 'unavailable' }; } }
    const to: Partial<QrRecord> & { state: QrState } = r && r.ok && typeof r.pass === 'string'
      ? { state: 'approved', result: { ok: true, status: 200, code: 'ok', address: r.address, assets_held: r.assets_held ?? [], pass: r.pass, expires_at: r.expires_at, key_id: r.key_id ?? null } }
      : { state: 'denied', code: denyCode(r?.code) };
    await store.swap(rec.id, 'resolving', to);
    return { ...rec, ...to } as QrRecord;
  }

  /**
   * 0.6.14: tell the TOKENLOCK relay what this server decided (granted, or denied with a refusal code) so the phone shows it.
   * Best effort and nothing else leaves: no address, no signature, no pass. If it fails the phone says "Signed" / "Check the site".
   */
  async function reportVerdict(rec: QrRecord, to: { state: QrState; code?: string }): Promise<void> {
    if (!rec.relay) return;
    const body: Record<string, string> = to.state === 'approved' ? { poll_key: rec.relay.poll_key, verdict: 'granted' }
      : to.state === 'denied' ? { poll_key: rec.relay.poll_key, verdict: 'denied', code: to.code ?? 'refused' } : {};
    if (!body.verdict) return;
    try { await relay('POST', '/api/v1/gate/qr-session/' + rec.relay.session_id + '/verdict', body); } catch { /* the phone says "Signed" instead */ }
  }

  /** Hosted mailbox: when the relay says "signed", fetch the signature once (compare-and-set to resolving first). */
  async function resolveHosted(rec: QrRecord): Promise<QrRecord> {
    if (!rec.relay) return rec;
    let st: number, s: any;
    try { [st, s] = await relay('GET', '/api/v1/gate/qr-session/' + rec.relay.session_id + '/status', undefined, rec.relay.poll_key); }
    catch { return rec; } // the relay is unreachable: still pending (never an approval)
    if (st === 404 || (st === 200 && s && (s.status === 'expired' || s.status === 'not_found'))) {
      if (await store.swap(rec.id, 'pending', { state: 'expired' })) return { ...rec, state: 'expired' };
      return rec;
    }
    if (st !== 200 || !s || s.status !== 'signed') return rec;
    if (!(await store.swap(rec.id, 'pending', { state: 'resolving' }))) return { ...rec, state: 'resolving' };
    let cs: number, c: any;
    try { [cs, c] = await relay('POST', '/api/v1/gate/qr-session/' + rec.relay.session_id + '/claim', { poll_key: rec.relay.poll_key }); }
    catch { cs = 0; c = null; }
    if (cs !== 200 || !c || c.ok !== true || typeof c.address !== 'string' || typeof c.signature !== 'string' || typeof c.challenge_id !== 'string') {
      const to = { state: 'denied' as QrState, code: cs === 410 ? 'expired' : 'refused' };
      await store.swap(rec.id, 'resolving', to);
      await reportVerdict(rec, to);
      return { ...rec, ...to };
    }
    const out = await decide(rec, c);
    await reportVerdict(rec, out);
    return out;
  }

  async function status(id: string, pollKey: unknown): Promise<Ans> {
    if (relayMode === 'off') return fail(404, 'qr_off');
    let rec: QrRecord | null;
    try { rec = await store.get(id); } catch { return fail(503, 'unavailable'); }
    if (!rec || !pollOk(rec, pollKey)) return J(404, { status: 'not_found' });
    if (rec.state === 'pending' && !expired(rec) && relayMode === 'hosted') {
      try { rec = await resolveHosted(rec); } catch { return fail(503, 'unavailable'); }
    }
    const base = { match_code: rec.match_code, expires_at: rec.expires_at };
    if (rec.state === 'approved') return J(200, { status: 'approved', ...base });
    if (rec.state === 'denied') return J(200, { status: 'denied', code: rec.code ?? 'refused', ...base });
    if (rec.state === 'claimed' || rec.state === 'expired' || expired(rec)) return J(200, { status: 'expired', ...base });
    return J(200, { status: 'pending', ...base });
  }

  async function claim(id: string, pollKey: unknown): Promise<Ans> {
    if (relayMode === 'off') return fail(404, 'qr_off');
    let rec: QrRecord | null;
    try { rec = await store.get(id); } catch { return fail(503, 'unavailable'); }
    if (!rec || !pollOk(rec, pollKey)) return fail(404, 'not_found');
    if (rec.state === 'claimed') return fail(410, 'already_used');
    if (rec.state === 'denied') return J(409, { ok: false, code: 'denied', reason: rec.code ?? 'refused' });
    if (rec.state !== 'approved') return expired(rec) || rec.state === 'expired' ? fail(410, 'expired') : fail(409, 'not_approved');
    let won = false;
    try { won = await store.swap(id, 'approved', { state: 'claimed', result: undefined }); } catch { return fail(503, 'unavailable'); }
    if (!won) return fail(410, 'already_used');
    const res = rec.result as Record<string, unknown>;
    return J(200, { ...res });
  }

  // ---- the two app routes (own relay only)
  function appRoutes() {
    if (relayMode !== 'own') throw new QrError('bad_config', "appRoutes() is only for qrRelay: '<your https origin>'", 500);
    return {
      async get(id: string): Promise<[number, object]> {
        let rec: QrRecord | null;
        try { rec = await store.get(id); } catch { return fail(503, 'unavailable'); }
        if (!rec) return fail(404, 'not_found');
        if (rec.state !== 'pending' || expired(rec)) return fail(410, 'expired');
        return [200, { session_id: rec.id, status: 'pending', site_name: rec.site_name ?? siteName, origin: rec.origin, server_origin: own, match_code: rec.match_code,
          mode: rec.mode, message: rec.message, challenge_id: rec.challenge_id, issued_at: rec.issued_at, expires_at: rec.expires_at, assets: rec.assets, any_name: false }];
      },
      async signin(id: string, body: unknown): Promise<[number, object]> {
        let rec: QrRecord | null;
        try { rec = await store.get(id); } catch { return fail(503, 'unavailable'); }
        if (!rec) return fail(404, 'not_found');
        if (rec.state !== 'pending' || expired(rec)) return fail(410, 'expired');
        if (limited(undefined, 'signin:' + id) !== null) return fail(429, 'rate_limited'); // a few tries per session, then refused
        const b = body as Record<string, unknown>;
        if (!b || typeof b !== 'object' || Array.isArray(b) || Object.keys(b).sort().join(',') !== 'address,challenge_id,signature') return fail(400, 'bad_request');
        if (b.challenge_id !== rec.challenge_id) return fail(400, 'bad_challenge');
        const address = typeof b.address === 'string' ? b.address.trim() : '';
        const signature = typeof b.signature === 'string' ? b.signature.trim() : '';
        if (!address || address.length > 100 || !signature || signature.length > 4096) return fail(400, 'bad_request');
        if (!verifyMessageSignature(address, rec.message, signature)) return fail(401, 'bad_signature');
        if (!(await store.swap(id, 'pending', { state: 'resolving' }))) return fail(410, 'expired');
        const out = await decide(rec, { address, signature, challenge_id: rec.challenge_id });
        if (out.state === 'approved') return [200, { ok: true, code: 'accepted' }];
        if (out.code === 'not_on_approved_list' || out.code === 'not_token_holder') return fail(403, out.code);
        if (out.code === 'lookup_failed') return fail(503, 'lookup_failed');
        if (out.code === 'expired') return fail(410, 'expired');
        return fail(403, 'refused');
      },
    };
  }

  /** Same origin only: a browser Origin header must be the site; a browser request with no Origin must be same-origin. */
  function sameOrigin(h: (n: string) => string | null): boolean {
    const origin = h('origin');
    if (origin) return origin === site;
    const sfs = h('sec-fetch-site');
    return !sfs || sfs === 'same-origin';
  }
  const ROUTE = /\/([A-Za-z0-9_-]{16,64})\/(status|claim)$/;
  async function route(method: string, path: string, h: (n: string) => string | null, readBody: () => Promise<unknown>, request: unknown, ip?: string): Promise<Ans> {
    const p = path.replace(/\/+$/, '');
    if (relayMode === 'off') return fail(404, 'qr_off');
    if (!sameOrigin(h)) return fail(403, 'bad_origin', 'Wrong site.');
    if (/(^|\/)create$/.test(p)) {
      if (method !== 'POST') return fail(405, 'method');
      return create(request, ip);
    }
    const m = ROUTE.exec(p);
    if (!m) return fail(404, 'not_found');
    if (m[2] === 'status') {
      if (method !== 'GET') return fail(405, 'method');
      return status(m[1], h('x-poll-key'));
    }
    if (method !== 'POST') return fail(405, 'method');
    let b: any = null; try { b = await readBody(); } catch { b = null; }
    return claim(m[1], (b && typeof b === 'object' && typeof b.poll_key === 'string' ? b.poll_key : null) ?? h('x-poll-key'));
  }
  const HEADERS = { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'x-robots-tag': 'noindex' };
  const answer = ([st, body]: Ans): Response => {
    const extra: Record<string, string> = typeof body.retry_after === 'number' ? { 'retry-after': String(body.retry_after) } : {};
    const { retry_after: _r, ...rest } = body as any;
    return new Response(JSON.stringify(rest), { status: st, headers: { ...HEADERS, ...extra } });
  };

  return {
    /** Web-standard handler for POST /create, GET /:id/status, POST /:id/claim (relative to your mount path). Returns a Response. */
    async handle(req: Request, path?: string, info?: { ip?: string }): Promise<Response> {
      const p = path ?? new URL(req.url).pathname;
      const read = async () => { const t = await req.text(); if (t.length > 16_384) throw new Error('too large'); return t ? JSON.parse(t) : null; };
      return answer(await route(req.method, p, (n) => req.headers.get(n), read, req, info?.ip));
    },
    /** Express / Connect middleware: app.use('/api/tokenlock/qr', qr.express()) (mount it before express.json() or after; both work). */
    express() {
      return (req: any, res: any, next: (e?: any) => void) => {
        const h = (n: string) => { const x = req.headers?.[n]; return x == null ? null : Array.isArray(x) ? String(x[0]) : String(x); };
        const read = async () => {
          if (req.body !== undefined && typeof req.body === 'object') return req.body;
          return await new Promise((ok2, bad) => { let s = ''; req.setEncoding?.('utf8'); req.on('data', (c: string) => { s += c; if (s.length > 16_384) bad(new Error('too large')); }); req.on('end', () => { try { ok2(s ? JSON.parse(s) : null); } catch (e) { bad(e); } }); req.on('error', bad); });
        };
        const p = String(req.path ?? req.url ?? '/').split('?')[0];
        route(String(req.method || 'GET'), p, h, read, req, req.ip || req.socket?.remoteAddress).then(([st, body]) => {
          const { retry_after, ...rest } = body as any;
          for (const [k, x] of Object.entries(HEADERS)) res.setHeader(k, x);
          if (typeof retry_after === 'number') res.setHeader('retry-after', String(retry_after));
          res.statusCode = st; res.end(JSON.stringify(rest));
        }, next);
      };
    },
    /** Only for qrRelay = <url>: the two app routes. */
    appRoutes,
    /** Only for qrRelay = <url>: Express mount for GET /api/v1/gate/qr-session/:id, POST .../:id/signin and GET /q/:id. app.use(qr.appExpress()) */
    appExpress() {
      const app = appRoutes();
      return (req: any, res: any, next: (e?: any) => void) => {
        const p = String(req.path ?? req.url ?? '/').split('?')[0];
        const send = ([st, body]: [number, object]) => { for (const [k, x] of Object.entries(HEADERS)) res.setHeader(k, x); res.statusCode = st; res.end(JSON.stringify(body)); };
        let m = /^\/api\/v1\/gate\/qr-session\/([A-Za-z0-9_-]{16,64})$/.exec(p);
        if (m && req.method === 'GET') { app.get(m[1]).then(send, next); return; }
        m = /^\/api\/v1\/gate\/qr-session\/([A-Za-z0-9_-]{16,64})\/signin$/.exec(p);
        if (m && req.method === 'POST') {
          const go = (b: unknown) => app.signin(m![1], b).then(send, next);
          if (req.body !== undefined && typeof req.body === 'object') { go(req.body); return; }
          let s = ''; req.setEncoding?.('utf8');
          req.on('data', (c: string) => { s += c; if (s.length > 16_384) req.destroy(); });
          req.on('end', () => { let b: unknown = null; try { b = JSON.parse(s); } catch { b = null; } go(b); });
          return;
        }
        m = /^\/q\/([A-Za-z0-9_-]{16,64})$/.exec(p);
        if (m && req.method === 'GET') {
          const deep = 'tokenlock://q/' + m[1] + '?host=' + encodeURIComponent(new URL(own as string).host);
          res.setHeader('content-type', 'text/html; charset=utf-8'); res.setHeader('cache-control', 'no-store'); res.setHeader('x-robots-tag', 'noindex');
          res.statusCode = 200;
          res.end('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>TOKENLOCK Authenticator</title>' +
            '<body style="background:#000;color:#fff;font-family:-apple-system,sans-serif;text-align:center;padding:48px 16px">' +
            '<a href="' + deep + '" style="display:inline-block;padding:14px 18px;border-radius:12px;background:#F7931A;color:#000;font-weight:700;text-decoration:none">Open TOKENLOCK Authenticator</a></body>');
          return;
        }
        next();
      };
    },
    /** For tests and custom servers: the three browser operations without HTTP. */
    create, status, claim,
  };
}
