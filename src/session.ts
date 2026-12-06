import { TokenlockClient, passCookie, clearPassCookie, wantsSecure, safeNext, DEFAULT_COOKIE, type ClientOptions, type PassInfo } from './core.js';
import { emitSignin, isSigninLog, type SigninLogLike } from './signin-log/emit.js';

export interface SessionOptions extends ClientOptions {
  /** Cookie name. Default tokenlock_pass */
  cookieName?: string;
  /** Cookie path. Default '/' so every protected path sees it. */
  cookiePath?: string;
  /** Longest a sign-in lasts, in seconds (also capped by the pass). Default 86400. */
  maxAgeSeconds?: number;
  /** Where sign-out sends people. Default '/' */
  afterSignOut?: string;
  /**
   * 0.6.8: a sign-in log (createSigninLog() from '@tokenlock/sdk/signin-log', or your own function). Logs the pass
   * exchange after a hosted sign-in (`signin`, via 'hosted'), sign-out and refused passes on protected paths. Optional;
   * logging never changes an answer and is bounded in time.
   */
  signinLog?: SigninLogLike;
}

/** Shared pass → cookie exchange. Returns status, JSON body and Set-Cookie. */
export async function exchangePass(client: TokenlockClient, o: SessionOptions, input: { pass: unknown; requestUrl: string; originHeader?: string | null; request?: unknown }) {
  const r = await exchangePassCore(client, o, input);
  if (o && o.signinLog !== undefined) {
    const pass = typeof input.pass === 'string' && input.pass ? input.pass : undefined;
    const b: any = r.body;
    if (b.code === 'bad_origin') await emitSignin(o.signinLog, { event: 'bad_origin', via: 'hosted', result: 'fail', code: 'bad_origin' }, input.request);
    else await emitSignin(o.signinLog, { event: 'signin', via: 'hosted', mode: 'token', result: b.ok ? 'pass' : 'fail', code: b.ok ? 'ok' : b.code, address: b.address, pass, tokens_held: b.assets_held, pass_expires: b.ok ? b.expires_at : undefined, holder_check: b.ok ? 'held' : undefined }, input.request);
  }
  return r;
}
/** 0.6.8: log a sign-out (the pass id only, never the pass). */
export async function logSignOut(o: SessionOptions, pass: string | null | undefined, request?: unknown) {
  if (o && o.signinLog !== undefined) await emitSignin(o.signinLog, { event: 'signout', via: 'hosted', result: null, code: pass ? 'cleared' : 'no_pass', pass: pass || undefined }, request);
}
/** 0.6.8: log a pass refused by the guard on a protected path (the decision itself is unchanged). */
export async function logGuardRefusal(o: SessionOptions, d: GuardDecision, pass: string | null | undefined, request?: unknown) {
  if (!o || o.signinLog === undefined || !pass || (d.action !== 'json' && d.action !== 'redirect')) return;
  const code = d.action === 'json' && typeof (d.body as any)?.code === 'string' ? (d.body as any).code : 'signin_required';
  await emitSignin(o.signinLog, { event: 'pass_rejected', via: 'hosted', result: 'fail', code, pass }, request);
}
async function exchangePassCore(client: TokenlockClient, o: SessionOptions, input: { pass: unknown; requestUrl: string; originHeader?: string | null }) {
  // Only accept the exchange from your own pages (stops other sites from planting a pass).
  const self = new URL(input.requestUrl).origin;
  if (input.originHeader && input.originHeader !== self) return { status: 403, body: { ok: false, code: 'bad_origin', error: 'Wrong site.' } };
  const pass = typeof input.pass === 'string' ? input.pass : '';
  let info: PassInfo;
  try { info = await client.verifyPass(pass, { identityOnly: true }); }
  catch (e: any) { return { status: 503, body: { ok: false, code: e?.code || 'unavailable', error: 'Could not check the pass right now. Try again.' } }; }
  if (!info.valid) return { status: 401, body: { ok: false, code: info.code || 'bad_pass', error: info.reason || 'Not signed in.' } };
  const cookie = passCookie(pass, info, { name: o.cookieName || DEFAULT_COOKIE, path: o.cookiePath, maxAgeSeconds: o.maxAgeSeconds, secure: wantsSecure(input.requestUrl) });
  return { status: 200, body: { ok: true, address: info.address, assets_held: info.assets_held, expires_at: info.expires_at }, cookie };
}

export function signOutCookie(o: SessionOptions, requestUrl: string) {
  return clearPassCookie({ name: o.cookieName || DEFAULT_COOKIE, path: o.cookiePath, secure: wantsSecure(requestUrl) });
}

export function signInRedirect(signInPage: string, requestUrl: string, path: string, search = '') {
  const u = new URL(signInPage, requestUrl);
  u.searchParams.set('next', safeNext(path + search));
  return u;
}

// ---------------------------------------------------------------- one decision for every adapter
import { ENVIRONMENT_RE, createMatcher, canonicalPath, checkClientOptions, isApiRequest, isUnavailable, denialStatus, FORBIDDEN_CODES, SECRET_KEY_RE, badConfig, type Matcher } from './core.js';

export interface GuardOptions extends SessionOptions {
  /** Paths to lock: '/members/:path*', '/admin', RegExp or a function. Matched in canonical form, case-insensitive. */
  protect: Matcher | Matcher[];
  /**
   * Your public sign-in page: one literal path such as '/signin' (0.6.3: no wildcards, ':params', query, fragment or
   * host). Only that exact page (in canonical form) is left open, even if `protect` covers it.
   */
  signInPage: string;
  /** Paths that are never locked (besides signInPage). */
  publicPaths?: Matcher | Matcher[];
  /** Sent with each pass check so registered keys are checked against this environment, e.g. 'production'. */
  environment?: string;
  /**
   * Token-only sites (registered keys off): set `true` to state that every holder of your site's token may open every
   * protected path. Passes are then checked for identity and token only. If the site has registered keys, the route,
   * method and environment are still checked. Without it, 0.4.0 denies protected paths on token-only sites with
   * `policy_required` (403), because no route policy explicitly permits them.
   */
  tokenOnly?: boolean;
  /** Match paths case-sensitively (default false: '/ADMIN' is the same as '/admin'). */
  caseSensitive?: boolean;
  /** Paths that always get JSON 401/403 instead of a redirect, e.g. ['/api/:path*']. Accept: application/json also does. */
  apiPaths?: Matcher | Matcher[];
}
export type GuardDecision =
  | { action: 'skip' }
  | { action: 'allow'; info: PassInfo }
  | { action: 'json'; status: number; body: Record<string, unknown>; clearCookie: boolean; headers?: Record<string, string> }
  | { action: 'redirect'; location: URL; clearCookie: boolean };

/**
 * The shared protection decision used by the Express and Next.js adapters (and mirrored by the Cloudflare example and
 * PHP drop-in), so every adapter answers the same request the same way.
 */
const GUARD_KEYS = ['protect', 'signInPage', 'publicPaths', 'environment', 'tokenOnly', 'caseSensitive', 'apiPaths', 'cookieName', 'cookiePath', 'maxAgeSeconds', 'afterSignOut',
  'secretKey', 'siteKey', 'apiBase', 'fetch', 'timeoutMs', 'strict', 'cache', 'signinLog']; // 0.6.8: signinLog
// 0.4.3: a string pattern must be a path ('/api/:path*', '/members', or '*'); 'api/*' matched nothing and silently left paths unprotected.
// 0.6.3: a RegExp with the g or y flag keeps lastIndex between tests and is refused below (statefulFlag).
const statefulFlag = (m: unknown) => (m instanceof RegExp ? (m.flags.includes('g') ? 'g' : m.flags.includes('y') ? 'y' : null) : null);
/**
 * 0.6.3: signInPage must be one literal canonical path: starts with '/', not '//', no '*', ':', '?', '#', '%', '\\' or
 * whitespace, and canonicalPath() leaves it unchanged (no trailing slash, '//' or dot segments). 0.6.2 compiled it as a
 * route pattern and exempted it before `protect`, so '/members/:path*' or '*' opened a protected section.
 */
function literalSignInPage(v: unknown): string | null {
  if (typeof v !== 'string' || !v.startsWith('/') || v.startsWith('//') || /[*:?#%\\\s]/.test(v)) return null;
  return canonicalPath(v) === v ? v : null;
}
const isMatcher = (m: unknown) => (typeof m === 'string' && (m === '*' || m.startsWith('/'))) || m instanceof RegExp || typeof m === 'function';
/**
 * Config-time validation for the middleware (0.4.2). Throws TokenlockError code 'bad_config' for: removed options
 * (failOpen, checkResource), strict:false, unknown options (typos such as `tokenonly`), wrong types (e.g. tokenOnly:'false'),
 * a missing or malformed secret key, an empty protect list or a missing sign-in page. Nothing is silently ignored.
 */
export function validateGuardOptions(opts: Record<string, any>, adapter: string, extraKeys: string[] = []) {
  if (!opts || typeof opts !== 'object') throw badConfig(`${adapter}: options are required.`);
  checkClientOptions(opts, adapter);
  const known = new Set([...GUARD_KEYS, ...extraKeys]);
  for (const k of Object.keys(opts)) if (!known.has(k)) throw badConfig(`${adapter}: unknown option "${k}". Check the spelling; unknown options are refused so a typo can't weaken protection.`);
  const list = (v: unknown, name: string, required: boolean) => {
    if (v === undefined && !required) return;
    const a = Array.isArray(v) ? v : [v];
    for (const m of a) { const f = statefulFlag(m); if (f) throw badConfig(`${adapter}: ${name} contains the RegExp ${String(m)} with the ${f === 'g' ? 'global (g)' : 'sticky (y)'} flag, which remembers where its last match ended, so a protected path could go unmatched on a later request. Remove the ${f} flag (other flags such as i, m, u and s are fine), or use a string pattern such as '/members/:path*' or a function.`); }
    if ((required && !a.length) || !a.every(isMatcher)) throw badConfig(`${adapter}: ${name} must be a path pattern starting with '/' (or '*'), a RegExp or a function, or a non-empty list of them.`);
  };
  list(opts.protect, 'protect', true);
  list(opts.publicPaths, 'publicPaths', false);
  list(opts.apiPaths, 'apiPaths', false);
  if (typeof opts.signInPage !== 'string' || !opts.signInPage.trim()) throw badConfig(`${adapter}: signInPage must be your sign-in page path, e.g. '/signin'.`);
  if (literalSignInPage(opts.signInPage) === null) throw badConfig(`${adapter}: signInPage must be one literal path such as '/signin': it must start with '/' and have no wildcards ('*'), ':params', query ('?'), fragment ('#'), percent-escapes, host or trailing slash. Only that exact page is left open; lock or open other paths with protect and publicPaths.`);
  for (const k of ['tokenOnly', 'caseSensitive']) if (opts[k] !== undefined && typeof opts[k] !== 'boolean') throw badConfig(`${adapter}: ${k} must be true or false.`);
  for (const k of ['environment', 'cookieName', 'cookiePath', 'afterSignOut', ...extraKeys.filter((x) => x !== 'maxAgeSeconds')]) if (opts[k] !== undefined && typeof opts[k] !== 'string') throw badConfig(`${adapter}: ${k} must be a string.`);
  if (opts.environment !== undefined && !ENVIRONMENT_RE.test(opts.environment)) throw badConfig(`${adapter}: environment must be 1–30 letters, digits, '_', '.' or '-' (no spaces, not empty).`);
  if (opts.maxAgeSeconds !== undefined && !(typeof opts.maxAgeSeconds === 'number' && Number.isFinite(opts.maxAgeSeconds) && opts.maxAgeSeconds >= 0)) throw badConfig(`${adapter}: maxAgeSeconds must be a number of seconds.`);
  // 0.6.8: a signinLog that is not a logger is ignored with one warning (logging must never stop the site from starting).
  if (opts.signinLog !== undefined && !isSigninLog(opts.signinLog)) { try { console.warn(`[TOKENLOCK] ${adapter}: signinLog is not a sign-in log (createSigninLog() or a function); nothing is logged.`); } catch { /* no console */ } }
  const sk = opts.secretKey ?? (typeof process !== 'undefined' && process.env ? process.env.TOKENLOCK_SECRET_KEY : undefined);
  if (typeof sk !== 'string' || !SECRET_KEY_RE.test(sk)) throw badConfig(`${adapter}: a secret key is required (sk_… from your dashboard): set TOKENLOCK_SECRET_KEY or pass { secretKey }.`);
}

export function createGuard(opts: GuardOptions, adapter = 'tokenlock', extraKeys: string[] = []) {
  validateGuardOptions(opts as any, adapter, extraKeys);
  const strict = true as const;
  const cs = { caseSensitive: !!opts.caseSensitive };
  const isLocked = createMatcher(opts.protect, cs);
  const isPublic = opts.publicPaths ? createMatcher(opts.publicPaths, cs) : () => false;
  // 0.6.3: exact canonical comparison (same case rule as protect), never a pattern. Was: createMatcher(opts.signInPage, cs).
  const signIn = cs.caseSensitive ? opts.signInPage : opts.signInPage.toLowerCase();
  const isSignIn = (p: string) => (cs.caseSensitive ? p : p.toLowerCase()) === signIn;
  const isApiPath = opts.apiPaths ? createMatcher(opts.apiPaths, cs) : undefined;
  const name = opts.cookieName || DEFAULT_COOKIE;
  const client = new TokenlockClient({ secretKey: opts.secretKey, siteKey: opts.siteKey, apiBase: opts.apiBase, fetch: opts.fetch, timeoutMs: opts.timeoutMs, cache: opts.cache });
  let warnedNoPolicy = false;
  return {
    strict, client, cookieName: name,
    async decide(r: { rawPath: string; appPath?: string | null; search?: string; method?: string; accept?: string | null; pass: string | null; url: string }): Promise<GuardDecision> {
      const canon = canonicalPath(r.rawPath || '/');
      if (canon === null) return { action: 'json', status: 400, body: { error: 'Not a valid path.', code: 'bad_path', reason: 'Not a valid path.' }, clearCookie: false };
      // 0.4.5 RC5: `appPath` is the path the framework routes on (Next.js: without basePath and locale prefix). Patterns are
      // matched against it, as the framework's own matcher is; the full path is still checked too, so a pattern written with
      // the prefix keeps locking (fail closed). publicPaths are judged on the app path. RC4 matched the full path only, so
      // protect: ['/members/:path*'] did not lock /fr/members or /docs/members on a Next.js app with i18n or basePath.
      const app = r.appPath != null ? canonicalPath(r.appPath) : canon;
      if (app === null) return { action: 'json', status: 400, body: { error: 'Not a valid path.', code: 'bad_path', reason: 'Not a valid path.' }, clearCookie: false };
      if (isSignIn(app) || isSignIn(canon)) return { action: 'skip' };
      if (app === canon ? (!isLocked(canon) || isPublic(canon)) : (isPublic(app) || (!isLocked(app) && !isLocked(canon)))) return { action: 'skip' };
      const path = isLocked(app) ? app : canon;
      const api = isApiRequest(r.accept, path, isApiPath) || (path !== canon && isApiRequest(r.accept, canon, isApiPath));
      const method = (r.method || 'GET').toUpperCase();
      const resource = { path, method, ...(opts.environment !== undefined ? { environment: opts.environment } : {}) };
      let info: PassInfo | null = null;
      if (r.pass) {
        try {
          if (opts.tokenOnly) {
            // Identity + token check; if the site turns out to have a route policy (registered keys), enforce it.
            info = await client.verifyPass(r.pass, { identityOnly: true }, { strict });
            if (info.valid && info.access !== undefined) info = await client.verifyPass(r.pass, resource, { strict });
          } else {
            info = await client.verifyPass(r.pass, resource, { strict });
            if (info.code === 'policy_required' && info.identity_valid && !warnedNoPolicy) { warnedNoPolicy = true; if (typeof console !== 'undefined') console.warn(`[TOKENLOCK] ${adapter}: this site has no route policy (registered keys are off), so protected paths are denied with policy_required. If every token holder may open them, set tokenOnly: true. See https://tokenlock.ai/security/advisories/2026-11-18`); }
          }
        }
        catch (e) {
          if (!isUnavailable(e)) throw e;
          return { action: 'json', status: 503, body: { error: 'Could not check your sign-in right now. Try again in a moment.', code: 'tokenlock_unavailable', reason: 'The verification service did not answer; protected access is denied until it does.' }, clearCookie: false, headers: { 'retry-after': '15' } };
        }
        if (info.valid) return { action: 'allow', info };
      }
      const code = info ? info.code || 'bad_pass' : 'signin_required';
      const reason = info?.reason || (info ? 'Not allowed.' : 'Sign in first.');
      const body = { error: reason, code, reason, correlation_id: info?.correlation_id ?? null };
      if (api) { const status = denialStatus(code); return { action: 'json', status, body, clearCookie: !!r.pass && status === 401 }; }
      if (FORBIDDEN_CODES.includes(code)) return { action: 'json', status: 403, body, clearCookie: false };
      return { action: 'redirect', location: signInRedirect(opts.signInPage, r.url, canon, r.search || ''), clearCookie: !!r.pass };
    },
  };
}
