// TOKENLOCK 0.6.15: helpers for self-verify sites on serverless hosts (Vercel, Astro, Next.js).
//
//   requestOrigin(request, opts)        the site's public origin behind a proxy (never "https://localhost" in production)
//   passCookiePath(path)                a pass cookie Path that trailing-slash redirects cannot drop (default '/')
//   passCookieHeader / clearPassCookieHeader
//   policyAccessMode(policy)            the access mode a signed policy sets ('token' | 'wallets' | 'wallets_token')
//   liveSelfVerify(opts)                tokenSelfVerify that follows the live signed policy (dashboard mode toggles)
//   NO_STORE_HEADERS, noStore(response), ASTRO_DYNAMIC, NEXT_DYNAMIC
//   adminLogSignIn(opts)                admin sign-in for the sign-in log viewer, checked against the admin list only
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { buildMessage, verifyMessageSignature, decodeAddress, addressNetwork, memoryNonceStore,
  type NonceStore, type PolicySource, type Policy, type ChallengeRecord } from './index.js';
import { tokenSelfVerify, type TokenSelfVerifyOptions, type TokenSelfVerifyMode, type TokenSignInAnswer } from './token-signin.js';

// ------------------------------------------------------------------ 1. origin behind a proxy
const LOOPBACK = /^(localhost|127(?:\.\d{1,3}){3}|\[::1\])$/i;
const HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?::\d{1,5})?$|^\[[0-9a-f:.]{2,45}\](?::\d{1,5})?$/i;

function headerOf(req: any, name: string): string | null {
  const h = req?.headers;
  if (!h) return null;
  let v: unknown = null;
  if (typeof h.get === 'function') v = h.get(name);
  else if (typeof h === 'object') { const k = Object.keys(h).find((x) => x.toLowerCase() === name); v = k ? (h as any)[k] : null; }
  if (Array.isArray(v)) v = v[0];
  return typeof v === 'string' && v.trim() !== '' ? v : null;
}
const first = (v: string | null) => (v === null ? null : v.split(',')[0].trim() || null);
const isLoopback = (host: string) => LOOPBACK.test(host.replace(/:\d+$/, ''));

/** "scheme://host[:port]" from a host and scheme, or null when either is not clean. */
function originOf(scheme: string | null, host: string | null): string | null {
  if (!host || !HOST_RE.test(host)) return null;
  const s = (scheme || '').toLowerCase();
  if (s !== 'http' && s !== 'https') return null;
  try { const u = new URL(s + '://' + host.toLowerCase()); return u.host && !u.username && u.origin !== 'null' ? u.origin : null; } catch { return null; }
}
function urlParts(req: any): { origin: string | null; scheme: string | null; host: string | null } {
  const raw = typeof req === 'string' ? req : typeof req?.url === 'string' ? req.url : null;
  const none = { origin: null, scheme: null, host: null };
  if (!raw || !/^https?:\/\//i.test(raw)) return none;
  try { const u = new URL(raw); if (u.protocol !== 'http:' && u.protocol !== 'https:') return none; return { origin: u.origin, scheme: u.protocol.slice(0, -1), host: u.host }; }
  catch { return none; }
}

export interface RequestOriginOptions {
  /** Your public origin, e.g. https://shop.example (or TOKENLOCK_SITE_ORIGIN). Always wins when set. */
  site?: string;
  /**
   * Hosts (host[:port]) this site answers on. When given, a forwarded or Host header is used only if it is listed
   * (case-insensitive), so a forged X-Forwarded-Host can never put another site in the "Site:" line.
   */
  allowedHosts?: string[];
  /**
   * Read X-Forwarded-Host / X-Forwarded-Proto / Forwarded. Default true: on Vercel and similar hosts these are set by
   * the platform. Set false when your server is reachable directly and clients can send these headers.
   */
  trustForwarded?: boolean;
}

/**
 * The public origin of a request on a serverless host. Order:
 *   1. `site` (your configured origin), when given;
 *   2. X-Forwarded-Host (first value) with X-Forwarded-Proto (first value), or the Forwarded header;
 *   3. the Host header with X-Forwarded-Proto, or with https unless the host is local;
 *   4. request.url.
 * A loopback answer (localhost, 127.x, [::1]) is only returned when nothing else names a real host, so genuine local
 * development still gets http://localhost:PORT. Returns null when no origin can be read.
 * Accepts a Request (fetch / Astro / Next route handlers) or a Node request ({ url, headers }).
 */
export function requestOrigin(req: unknown, o: RequestOriginOptions = {}): string | null {
  if (o.site !== undefined && o.site !== null && String(o.site).trim() !== '') {
    try { const u = new URL(String(o.site).trim()); if ((u.protocol === 'https:' || u.protocol === 'http:') && u.origin !== 'null') return u.origin; } catch { /* not an origin */ }
    return null;
  }
  const allowed = Array.isArray(o.allowedHosts) ? o.allowedHosts.filter((h) => typeof h === 'string').map((h) => h.trim().toLowerCase()) : null;
  const okHost = (host: string | null) => host !== null && HOST_RE.test(host) && (!allowed || allowed.includes(host.toLowerCase()));
  const url = urlParts(req);
  const trust = o.trustForwarded !== false;
  let fHost = trust ? first(headerOf(req, 'x-forwarded-host')) : null;
  let fProto = trust ? first(headerOf(req, 'x-forwarded-proto')) : null;
  const fwd = trust ? headerOf(req, 'forwarded') : null;
  if (fwd) {
    const part = fwd.split(',')[0];
    const h = /(?:^|;)\s*host\s*=\s*"?([^;"]+)"?/i.exec(part), p = /(?:^|;)\s*proto\s*=\s*"?([^;"]+)"?/i.exec(part);
    if (!fHost && h) fHost = h[1].trim();
    if (!fProto && p) fProto = p[1].trim();
  }
  if (fProto && !/^https?$/i.test(fProto)) fProto = null;
  const hostHdr = first(headerOf(req, 'host'));
  const candidates: (string | null)[] = [];
  if (okHost(fHost)) candidates.push(originOf(fProto || (isLoopback(fHost!) ? url.scheme || 'http' : 'https'), fHost));
  if (okHost(hostHdr)) candidates.push(originOf(fProto || (isLoopback(hostHdr!) ? url.scheme || 'http' : 'https'), hostHdr));
  if (url.origin && (!allowed || (url.host !== null && allowed.includes(url.host.toLowerCase())))) candidates.push(url.origin);
  const real = candidates.find((c) => c && !isLoopback(new URL(c).host));
  return real ?? candidates.find((c) => !!c) ?? null;
}

// ------------------------------------------------------------------ 2. pass cookie Path
/**
 * The Path for a pass cookie. Default '/'. A path with a trailing slash ('/wallets/') is shortened to '/wallets',
 * because a host that redirects /wallets/ to /wallets (308) would answer the redirected request without a cookie whose
 * Path is '/wallets/'. Anything that is not a clean absolute path answers '/'.
 */
export function passCookiePath(path?: unknown): string {
  if (typeof path !== 'string' || !/^\/[A-Za-z0-9._~\-\/%]*$/.test(path) || path.startsWith('//')) return '/';
  const p = path.replace(/\/+$/, '');
  return p === '' ? '/' : p;
}
export interface PassCookieOptions { name?: string; path?: string; maxAgeSeconds?: number; secure?: boolean; sameSite?: 'Lax' | 'Strict' }
const cookieName = (n: unknown, d = 'tokenlock_pass') => (typeof n === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(n) ? n : d);
/** Set-Cookie for a self-verify pass: HttpOnly, Secure (unless secure: false), SameSite=Lax, Path from passCookiePath(). */
export function passCookieHeader(pass: string, o: PassCookieOptions = {}): string {
  const age = Number.isInteger(o.maxAgeSeconds) && (o.maxAgeSeconds as number) >= 0 ? Math.min(o.maxAgeSeconds as number, 86400) : 86400;
  return `${cookieName(o.name)}=${encodeURIComponent(String(pass))}; Path=${passCookiePath(o.path)}; Max-Age=${age}; HttpOnly;${o.secure === false ? '' : ' Secure;'} SameSite=${o.sameSite === 'Strict' ? 'Strict' : 'Lax'}`;
}
/** Set-Cookie that clears the pass cookie (same name and Path as passCookieHeader). */
export function clearPassCookieHeader(o: PassCookieOptions = {}): string {
  return `${cookieName(o.name)}=; Path=${passCookiePath(o.path)}; Max-Age=0; HttpOnly;${o.secure === false ? '' : ' Secure;'} SameSite=${o.sameSite === 'Strict' ? 'Strict' : 'Lax'}`;
}

// ------------------------------------------------------------------ 4. no caching on sign-in routes
/** Headers for challenge, verify, qr, session and log routes: never cached, never prerendered. */
export const NO_STORE_HEADERS: Readonly<Record<string, string>> = Object.freeze({ 'cache-control': 'no-store, max-age=0', pragma: 'no-cache' });
/** Astro: `export const prerender = false;` in every sign-in route (ASTRO_DYNAMIC.prerender is false). */
export const ASTRO_DYNAMIC = Object.freeze({ prerender: false as const });
/** Next.js App Router: `export const dynamic = 'force-dynamic';` in every sign-in route. */
export const NEXT_DYNAMIC = Object.freeze({ dynamic: 'force-dynamic' as const, revalidate: 0 as const });
/** Copy a Response with the no-store headers added. */
export function noStore(res: Response): Response {
  const r = new Response(res.body, res);
  for (const [k, v] of Object.entries(NO_STORE_HEADERS)) r.headers.set(k, v);
  return r;
}
/** JSON Response with the no-store headers. */
export function jsonNoStore(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json; charset=utf-8', ...NO_STORE_HEADERS, ...headers } });
}

// ------------------------------------------------------------------ 3. live policy sync
export const MODE_NAMES: Record<TokenSelfVerifyMode, 'Token only' | 'Approved Wallets' | 'Approved Wallets + TOKEN'> = { token: 'Token only', wallets: 'Approved Wallets', wallets_token: 'Approved Wallets + TOKEN' };
/**
 * The access mode a signed policy sets, the same rule as the PHP drop-in (signin-ui.php):
 *   mode 'token' without token_required                    -> 'token'   (Token only)
 *   v2, 'registered_keys', token_required: false           -> 'wallets' (Approved Wallets)
 *   v1, 'registered_keys', no token_required               -> 'wallets_token' (Approved Wallets + TOKEN)
 * Anything else is null (policy_invalid).
 */
export function policyAccessMode(p: unknown): TokenSelfVerifyMode | null {
  if (!p || typeof p !== 'object') return null;
  const q = p as any, has = (k: string) => Object.prototype.hasOwnProperty.call(q, k);
  if (q.mode === 'token' && !has('token_required')) return 'token';
  if (q.v === 2 && q.mode === 'registered_keys' && has('token_required') && q.token_required === false) return 'wallets';
  if (q.v === 1 && q.mode === 'registered_keys' && !has('token_required')) return 'wallets_token';
  return null;
}

export interface LiveSelfVerifyOptions extends Omit<TokenSelfVerifyOptions, 'mode' | 'policy'> {
  /** The live signed policy: signedPolicy({ siteId, secretKey, publicKeys }) from '@tokenlock/sdk/self-verify'. */
  policy: PolicySource;
}
export interface LiveModeAnswer { ok: boolean; status: number; code: string; mode: TokenSelfVerifyMode | null; mode_name: string | null; assets: string[]; error?: string }

/**
 * tokenSelfVerify() that follows the live signed policy from tokenlock.ai, like the PHP drop-in's signin-ui.php: each
 * challenge and verify reads the policy (cached by signedPolicy, refreshed every refreshSeconds) and uses the mode the
 * dashboard sets now. Toggling between Token only, Approved Wallets and Approved Wallets + TOKEN needs no redeploy, and
 * an Approved Wallets sign-in always gets the policy that lists them.
 *   current()   -> { ok, mode, mode_name, assets } for the page copy
 *   challenge() / verify() / checkPass(): as tokenSelfVerify, plus `mode` and `mode_name` in the answer
 */
export function liveSelfVerify(o: LiveSelfVerifyOptions) {
  if (!o || !o.policy || typeof o.policy.get !== 'function') throw new Error('liveSelfVerify needs `policy` (signedPolicy()).');
  const { policy, ...rest } = o;
  const instances = new Map<string, ReturnType<typeof tokenSelfVerify>>();
  async function resolve(): Promise<{ mode: TokenSelfVerifyMode; policy: Policy } | { code: string }> {
    let p: Policy;
    try { p = await policy.get(); } catch (e: any) { return { code: typeof e?.code === 'string' ? e.code : 'policy_unavailable' }; }
    const mode = policyAccessMode(p);
    return mode ? { mode, policy: p } : { code: 'policy_invalid' };
  }
  function forMode(mode: TokenSelfVerifyMode): ReturnType<typeof tokenSelfVerify> {
    let sv = instances.get(mode);
    if (!sv) {
      const opts: any = { ...rest, mode };
      if (mode === 'token') { delete opts.policy; if (!opts.assets || !opts.assets.length) opts.policy = policy; }
      else { opts.policy = policy; if (mode === 'wallets') delete opts.assets; }
      sv = tokenSelfVerify(opts);
      instances.set(mode, sv);
    }
    return sv;
  }
  const refused = (code: string) => ({ ok: false as const, status: 503, code, error: code === 'policy_invalid' ? 'This site\u2019s access settings could not be read, so sign-in is refused.' : 'This site\u2019s access settings could not be loaded right now, so sign-in is refused. Try again in a minute.' });

  async function current(): Promise<LiveModeAnswer> {
    const r = await resolve();
    if ('code' in r) return { ...refused(r.code), mode: null, mode_name: null, assets: [] };
    const assets = r.mode === 'wallets' ? [] : (o.assets && o.assets.length ? o.assets : Array.isArray((r.policy as any).assets) ? (r.policy as any).assets : []);
    return { ok: true, status: 200, code: 'ok', mode: r.mode, mode_name: MODE_NAMES[r.mode], assets };
  }
  async function challenge(request?: unknown) {
    const r = await resolve();
    if ('code' in r) return { ...refused(r.code), mode: null, mode_name: null };
    return { ...(await forMode(r.mode).challenge(request)), mode: r.mode, mode_name: MODE_NAMES[r.mode] };
  }
  async function verify(input: { challenge_id: string; address: string; signature: string }, request?: unknown) {
    const r = await resolve();
    if ('code' in r) return { ...refused(r.code), mode: null, mode_name: null };
    return { ...(await forMode(r.mode).verify(input, request)), mode: r.mode, mode_name: MODE_NAMES[r.mode] };
  }
  async function checkPass(pass: string, now?: number) {
    const r = await resolve();
    if ('code' in r) return { ok: false, status: 503 as const, code: r.code, reason: refused(r.code).error, clearCookie: false };
    if (r.mode === 'token') return forMode('token').checkPass(pass, now);
    return { ok: false, status: 503 as const, code: 'mode_changed', reason: 'This site now uses ' + MODE_NAMES[r.mode] + '; check passes with verifyLocalPass and the policy.', clearCookie: false };
  }
  return { current, challenge, verify, checkPass, policy };
}

// ------------------------------------------------------------------ 7. admin sign-in for the log viewer
const ADMIN_PURPOSE = 'admin-log';
const te = new TextEncoder();
const b64url = (b: Uint8Array) => Buffer.from(b).toString('base64url');

/** The admin list as clean addresses (lower-cased bech32), from an array or admins.txt text. */
export function adminAddressList(v: unknown): string[] {
  const items: unknown[] = Array.isArray(v) ? v : typeof v === 'string' ? v.split(/\r\n|\r|\n/).map((l) => l.replace(/#.*$/, '')) : [];
  const out: string[] = [];
  for (const x of items) { if (typeof x !== 'string') continue; const a = x.trim(); if (a && decodeAddress(a)) out.push(/^(bc|tb|bcrt)1/i.test(a) ? a.toLowerCase() : a); }
  return [...new Set(out)];
}
const inList = (list: string[], a: string) => list.includes(/^(bc|tb|bcrt)1/i.test(a) ? a.toLowerCase() : a);

function adminMac(secret: string, body: string): string { return b64url(createHmac('sha256', secret).update('tokenlock-admin-log.' + body).digest()); }
/**
 * Issue an admin-log pass ("tla1."). It has its own prefix and MAC label, so it is never a site pass ("tl3."), and a
 * site pass is never an admin-log pass.
 */
export function issueAdminPass(p: { sub: string; s: string; i: number; e: number }, secret: string): string {
  const body = b64url(te.encode(JSON.stringify({ v: 1, p: ADMIN_PURPOSE, ...p })));
  return `tla1.${body}.${adminMac(secret, body)}`;
}
/** The admin address of a valid, unexpired admin-log pass for this site, or null. */
export function readAdminPass(pass: unknown, o: { passSecret: string; site?: string; now?: number }): string | null {
  if (typeof pass !== 'string' || typeof o?.passSecret !== 'string' || o.passSecret.length < 32) return null;
  const m = /^tla1\.([A-Za-z0-9_-]{1,2000})\.([A-Za-z0-9_-]{43})$/.exec(pass);
  if (!m) return null;
  const want = Buffer.from(adminMac(o.passSecret, m[1])), got = Buffer.from(m[2]);
  if (want.length !== got.length || !timingSafeEqual(want, got)) return null;
  let p: any; try { p = JSON.parse(Buffer.from(m[1], 'base64url').toString('utf8')); } catch { return null; }
  if (!p || p.v !== 1 || p.p !== ADMIN_PURPOSE || typeof p.sub !== 'string' || !Number.isInteger(p.e)) return null;
  if (o.site !== undefined && p.s !== o.site) return null;
  if (!(p.e > (o.now ?? Date.now()))) return null;
  return p.sub;
}
export const ADMIN_COOKIE = 'tokenlock_admin';

export interface AdminLogSignInOptions {
  /** Your origin, e.g. https://shop.example */
  site: string;
  /** 32+ characters. May be the site's passSecret: admin passes use their own prefix and MAC label. */
  passSecret: string;
  /** The admin wallets: array, admins.txt text, or a function (for example the log's admins()). */
  admins: string[] | string | (() => string[] | string | Promise<string[] | string>);
  /** Where one-time admin challenges live. Default: in memory (one instance; use a shared store on serverless). */
  store?: NonceStore;
  /** Admin session length, default 3600 s (60-86400). */
  ttlSeconds?: number;
  network?: 'mainnet' | 'testnet';
  cookieName?: string;
}

/**
 * Sign-in for the admin sign-in log, checked against the admin wallet list ONLY. It never reads the site's access
 * policy, so switching the site between Token only, Approved Wallets and Approved Wallets + TOKEN, or having no
 * Approved Wallets policy, can never lock an admin out.
 *   challenge()         -> { ok, challenge_id, message }  ("Sign in to the TOKENLOCK sign-in log")
 *   verify(input)       -> { ok, address, pass }          admin pass, only for an address on the admin list
 *   identify(request)   -> address | null                 viewer identify(): the admin cookie, if still an admin
 *   cookie(pass) / clearCookie()
 *   handle(request)     -> Response   POST ?action=challenge | verify | signout
 *   routes()            -> { GET, POST }  a small admin sign-in page (GET) and the actions (POST)
 */
export function adminLogSignIn(o: AdminLogSignInOptions) {
  if (!o || typeof o.site !== 'string' || !/^https?:\/\/[^/]+$/.test(o.site)) throw new Error('adminLogSignIn: `site` must be your origin, e.g. https://shop.example.');
  if (typeof o.passSecret !== 'string' || o.passSecret.length < 32) throw new Error('adminLogSignIn: `passSecret` must be at least 32 characters.');
  const store = o.store ?? memoryNonceStore();
  const ttl = Number.isInteger(o.ttlSeconds) && (o.ttlSeconds as number) >= 60 && (o.ttlSeconds as number) <= 86400 ? (o.ttlSeconds as number) : 3600;
  const name = cookieName(o.cookieName, ADMIN_COOKIE);
  const net = o.network ?? 'mainnet';
  const admins = async () => { try { return adminAddressList(typeof o.admins === 'function' ? await o.admins() : o.admins); } catch { return []; } };

  async function challenge() {
    if (!(await admins()).length) return { ok: false, status: 503, code: 'no_admins', error: 'No admin wallets are set, so this page is closed.' };
    const now = Date.now();
    const rec: ChallengeRecord & { admin_log?: true } = { v: 1, nonce: randomBytes(16).toString('hex'), site: o.site, assets: [], any_name: false,
      issued_at: new Date(now).toISOString(), expires_at: new Date(now + 600_000).toISOString(), pass_ttl_s: ttl, admin_log: true };
    await store.put(rec.nonce, rec, now + 600_000);
    return { ok: true, status: 200, code: 'issued', challenge_id: rec.nonce, message: adminMessage(rec), expires_at: rec.expires_at };
  }
  async function verify(input: { challenge_id?: unknown; address?: unknown; signature?: unknown }) {
    const cid = String(input?.challenge_id ?? '');
    if (!/^[0-9a-f]{32}$/.test(cid)) return { ok: false, status: 400, code: 'unknown_challenge', error: 'Start the sign-in again.' };
    const rec: any = await store.take(cid);
    // Only challenges this admin sign-in issued: a site challenge can never be answered here, or the reverse.
    if (!rec || rec.admin_log !== true || rec.site !== o.site) return { ok: false, status: 400, code: 'unknown_challenge', error: 'Start the sign-in again.' };
    if (Date.now() > Date.parse(rec.expires_at)) return { ok: false, status: 400, code: 'expired', error: 'This sign-in expired. Start again.' };
    const address = String(input?.address ?? '').trim();
    if (!decodeAddress(address) || addressNetwork(address) !== net) return { ok: false, status: 403, code: 'bad_address', error: 'This address cannot be used here.' };
    if (!verifyMessageSignature(address, adminMessage(rec), String(input?.signature ?? ''))) return { ok: false, status: 403, code: 'bad_signature', error: 'The signature did not match.' };
    if (!inList(await admins(), address)) return { ok: false, status: 403, code: 'not_admin', error: 'This wallet is not an admin for this log.' };
    const now = Date.now();
    return { ok: true, status: 200, code: 'ok', address, pass: issueAdminPass({ sub: address, s: o.site, i: now, e: now + ttl * 1000 }, o.passSecret), expires_at: new Date(now + ttl * 1000).toISOString() };
  }
  function cookieOf(req: any): string | null {
    const c = headerOf(req, 'cookie'); if (!c) return null;
    for (const part of c.split(';')) { const i = part.indexOf('='); if (i > 0 && part.slice(0, i).trim() === name) { try { return decodeURIComponent(part.slice(i + 1).trim()); } catch { return null; } } }
    return null;
  }
  /** identify() for signinLogViewer: the admin cookie names an address that is still on the admin list. */
  async function identify(request?: unknown): Promise<string | null> {
    const addr = readAdminPass(cookieOf(request), { passSecret: o.passSecret, site: o.site });
    if (!addr) return null;
    return inList(await admins(), addr) ? addr : null;
  }
  const cookie = (pass: string) => `${name}=${encodeURIComponent(pass)}; Path=/; Max-Age=${ttl}; HttpOnly; Secure; SameSite=Strict`;
  const clearCookie = () => `${name}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict`;

  async function handle(request: Request): Promise<Response> {
    const url = new URL(request.url, o.site);
    const origin = request.headers.get('origin');
    if (origin && origin !== o.site) return jsonNoStore({ ok: false, code: 'bad_origin', error: 'Wrong site.' }, 403);
    let body: any = {}; try { body = await request.json(); } catch { body = {}; }
    const action = url.searchParams.get('action') || body?.action;
    if (action === 'challenge') { const r = await challenge(); return jsonNoStore(r, r.status); }
    if (action === 'verify') {
      const r: any = await verify(body && typeof body === 'object' ? body : {});
      const { pass, ...shown } = r;
      return jsonNoStore(shown, r.status, r.ok ? { 'set-cookie': cookie(pass) } : {});
    }
    if (action === 'signout') return jsonNoStore({ ok: true }, 200, { 'set-cookie': clearCookie() });
    return jsonNoStore({ ok: false, code: 'not_found' }, 404);
  }
  function routes(ro: { afterSignOut?: string } = {}) {
    const back = typeof ro.afterSignOut === 'string' && /^\/(?!\/)[^\s]*$/.test(ro.afterSignOut) ? ro.afterSignOut : '/';
    return {
      // GET ?action=signout clears the admin cookie and returns to the site (the viewer's Sign out button).
      GET: async (request?: Request) => {
        if (request && new URL(request.url, o.site).searchParams.get('action') === 'signout') return new Response(null, { status: 303, headers: { ...NO_STORE_HEADERS, location: back, 'set-cookie': clearCookie() } });
        return new Response(ADMIN_PAGE, { status: 200, headers: { ...NO_STORE_HEADERS, 'content-type': 'text/html; charset=utf-8', 'x-robots-tag': 'noindex, nofollow', 'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'" } });
      },
      POST: (request: Request) => handle(request),
    };
  }
  return { challenge, verify, identify, cookie, clearCookie, handle, routes, cookieName: name };
}

function adminMessage(r: ChallengeRecord): string {
  return ['Sign in to the TOKENLOCK sign-in log', `Site: ${r.site}`, 'Role: admin', `Nonce: ${r.nonce}`, `Issued: ${r.issued_at}`, `Expires: ${r.expires_at}`,
    'Signing proves you control this address. It moves no funds.'].join('\n');
}
const ADMIN_PAGE = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>Admin sign-in</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0a0a0a;color:#f5f5f7;font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}.card{background:#111;border:1px solid rgba(255,255,255,.12);border-radius:18px;max-width:420px;width:calc(100% - 32px);padding:32px;box-sizing:border-box}h1{font-size:1.4rem;margin:0 0 10px}p{color:#a1a1a6}button{background:#F7931A;color:#000;border:0;border-radius:999px;padding:12px 20px;font:inherit;font-weight:700;cursor:pointer}textarea,input{width:100%;box-sizing:border-box;background:#000;color:#f5f5f7;border:1px solid rgba(255,255,255,.16);border-radius:10px;padding:9px;font:12px ui-monospace,Menlo,monospace;margin:4px 0}</style></head>
<body><main class="card"><h1>Sign-in log</h1><p>Sign a one-time message with an admin wallet.</p><button id="go">Sign in</button><div id="manual" hidden><p>Copy this message, sign it in your wallet, and paste the address and signature.</p><textarea id="msg" rows="8" readonly></textarea><input id="addr" placeholder="Address"><textarea id="sig" rows="3" placeholder="Signature"></textarea><button id="send">Continue</button></div><p id="st"></p></main>
<script>
(function(){var q=location.pathname.replace(/\\/$/,''),st=document.getElementById('st'),ch=null;
function post(a,b){return fetch(q+'?action='+a,{method:'POST',headers:{'content-type':'application/json'},credentials:'same-origin',body:JSON.stringify(b||{})}).then(function(r){return r.json();});}
function done(r){if(r.ok){var n=new URLSearchParams(location.search).get('next');location.href=(n&&n[0]==='/'&&n[1]!=='/'&&n[1]!=='\\\\')?n:'../signin-log';}else{st.textContent=r.error||'Sign-in refused.';}}
document.getElementById('go').onclick=async function(){ch=await post('challenge');if(!ch.ok){st.textContent=ch.error;return;}
var p=window.unisat||window.btc;if(p&&p.requestAccounts&&p.signMessage){try{var a=await p.requestAccounts();var s=await p.signMessage(ch.message);done(await post('verify',{challenge_id:ch.challenge_id,address:a[0],signature:s}));return;}catch(e){st.textContent='Sign-in cancelled.';return;}}
document.getElementById('manual').hidden=false;document.getElementById('msg').value=ch.message;};
document.getElementById('send').onclick=async function(){if(!ch)return;done(await post('verify',{challenge_id:ch.challenge_id,address:document.getElementById('addr').value.trim(),signature:document.getElementById('sig').value.trim()}));};
})();
</script></body></html>`;
void buildMessage;
