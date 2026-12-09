// TOKENLOCK: Token only (and Approved Wallets + TOKEN) sign-in on your own server, with your own Token balance servers.
// Same flow and codes as the PHP drop-in 0.6.9 ('token_check' source 'self'): a local one-time challenge, a local
// signature check, the Token balance read from the servers you chose (token-check.ts), then a local pass.
// onSignin(event) receives every attempt (challenge and sign-in, pass and fail) in the PHP sign-in log's field names, so
// any log sink (file, database, KV, webhook) can store it. The hook never changes the answer.
// 0.6.9: `signinLog` (a logger from createSigninLog() in '@tokenlock/sdk/signin-log' or '/signin-log/node') writes the
// same events into the npm sign-in log sinks (fileLog, kvLog, webhookLog); pass the incoming request to challenge() /
// verify() for the visitor's IP, browser and path. toSigninLogEvent() does the conversion for your own onSignin.
import { sha256 } from '@noble/hashes/sha2.js';
import { createChallenge, verifySignIn, verifyLocalPass, issuePass, normalizeAsset, passFingerprint, type NonceStore, type PolicySource, type SignInResult, type ChallengeRecord } from './index.js';
import { tokenCheckSettings, tokenCheckProvider, checkBalances, type TokenCheckOptions, type TokenCheckSettings, type CheckMeta } from './token-check.js';
import { emitSignin, type SigninLogLike } from '../signin-log/emit.js';

export type TokenSelfVerifyMode = 'token' | 'wallets' | 'wallets_token'; // 0.6.11: 'wallets' = Approved Wallets
export interface SigninEvent {
  t: string;
  event: 'challenge' | 'signin';
  via: 'self-verify';
  mode: 'Token only' | 'Approved Wallets' | 'Approved Wallets + TOKEN';
  result: 'pass' | 'fail';
  code: string;
  address: string | null;
  tokens_required: string[];
  tokens_held: string[] | null;
  holder_check: 'held' | 'not_held' | 'lookup_failed' | 'not_checked' | null;
  nonce: string | null;
  nonce_issued: string | null;
  nonce_expires: string | null;
  /** First 16 hex of SHA-256(pass), as in the PHP log. The pass itself is never in an event. */
  pass_id: string | null;
  pass_expires: string | null;
  extra: { balance_servers?: string | null; balance_failed?: string; balance_cached?: true; balance_result?: string; signature_format?: string | null; key_id?: string | null; policy_source?: 'local' | 'tokenlock' | null };
}
export interface TokenSelfVerifyOptions {
  /** Your origin, e.g. https://shop.example */
  site: string;
  store: NonceStore;
  /** 32+ characters, used only by this site. */
  passSecret: string;
  /** The Token(s) that unlock the site (any one is enough). Approved Wallets + TOKEN may take them from the policy. */
  assets?: string[];
  mode?: TokenSelfVerifyMode;
  /** Approved Wallets and Approved Wallets + TOKEN: the list of Approved Wallets (localApprovedWallets(), localPolicy() or signedPolicy()). Optional for Token only. */
  policy?: PolicySource;
  tokenCheck?: TokenCheckOptions;
  passTtlSeconds?: number;
  /** Every attempt; `request` is what you passed to challenge() / verify() (undefined if nothing). */
  onSignin?: (event: SigninEvent, request?: unknown) => void | Promise<void>;
  /** 0.6.9: a sign-in log from createSigninLog() (or your own `(event, request) => ...`). Gets every attempt as a schema 1 record. */
  signinLog?: SigninLogLike;
  /** Longest wait for onSignin before answering anyway (default 2000 ms). */
  hookTimeoutMs?: number;
  /**
   * 0.6.10: checkPass() re-runs the Token check for a pass this often (seconds since it was issued or last re-checked).
   * Default 300 (as hosted Token only), 0 = off, else 60-3600.
   */
  recheckHoldingsSeconds?: number;
  /** 0.6.10: 'mainnet' (default) or 'testnet' (testnet, signet and regtest addresses, for development). */
  network?: 'mainnet' | 'testnet';
  /** 0.6.10: checkPass() refuses passes issued before this ISO time (or ms): signs everyone out without a new passSecret. */
  revokedBefore?: string | number;
}
export interface TokenSignInAnswer { ok: boolean; status: number; code: string; error?: string; address?: string; assets_held?: string[]; pass?: string; expires_at?: string; key_id?: string | null }

const MODE_NAME = { token: 'Token only', wallets: 'Approved Wallets', wallets_token: 'Approved Wallets + TOKEN' } as const;
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const passId = (p: string) => hex(sha256(new TextEncoder().encode(p))).slice(0, 16);
const MODE_KEY = { 'Token only': 'token', 'Approved Wallets': 'wallets', 'Approved Wallets + TOKEN': 'wallets_token' } as const;

/**
 * 0.6.9: a tokenSelfVerify event in the shape createSigninLog().record() takes (mode key, time in ms, the same fields).
 * `signature` (optional) only sets the record's sig_type; the signature itself is never stored.
 */
export function toSigninLogEvent(e: SigninEvent, signature?: string | null): Record<string, unknown> {
  const now = Date.parse(e.t);
  const extra: Record<string, string | boolean | null> = {};
  for (const [k, v] of Object.entries(e.extra || {})) if (v !== undefined) extra[k] = v as any;
  return {
    event: e.event, result: e.result, code: e.code, mode: MODE_KEY[e.mode] ?? null, via: 'self-verify',
    address: e.address, signature: typeof signature === 'string' && signature !== '' ? signature : undefined,
    tokens_required: e.tokens_required, tokens_held: e.tokens_held, holder_check: e.holder_check,
    nonce: e.nonce, nonce_issued: e.nonce_issued, nonce_expires: e.nonce_expires, pass_id: e.pass_id, pass_expires: e.pass_expires,
    extra: Object.keys(extra).length ? extra : null, ...(Number.isFinite(now) ? { now } : {}),
  };
}

/** Plain codes and reasons (same as PHP 0.6.9): not_approved, no_token, balance_unavailable. */
export function tokenCheckCodes(r: SignInResult, assets: string[]): SignInResult {
  if (r.valid) return r;
  const list = assets.length ? assets.join(' or ') : 'the Token';
  if (r.code === 'not_registered') return { ...r, code: 'not_approved', reason: 'This wallet is not an Approved Wallet for this site.' };
  if (r.code === 'not_holder') return { ...r, code: 'no_token', reason: `This address does not hold ${list}.` };
  if (r.code === 'lookup_failed' || r.code === 'lookup_disagreement') return { ...r, code: 'balance_unavailable', reason: 'Could not check Token balances right now, so sign-in was refused. Try again in a minute.' };
  return r;
}
function balanceExtra(meta: CheckMeta | null): SigninEvent['extra'] {
  if (!meta) return {};
  const x: SigninEvent['extra'] = { balance_servers: meta.servers.length ? meta.servers.slice(0, 8).join(',') : null };
  if (meta.cached) x.balance_cached = true;
  const f = Object.entries(meta.failed).slice(0, 8).map(([h, w]) => `${h}=${String(w).replace(/[^a-z0-9_]/g, '')}`);
  if (f.length) x.balance_failed = f.join(',');
  if (meta.code) x.balance_result = meta.code;
  return x;
}

/** 0.6.10: options for tokenRecheck(). */
export interface TokenRecheckOptions {
  /** The same passSecret the pass was issued with. */
  passSecret: string;
  /** Your origin, e.g. https://shop.example (the pass must have been issued for it). */
  site: string;
  /** The Token(s) this site names now; the pass must name at least one of them. */
  assets: string[];
  /** The balance servers (as for tokenSelfVerify's tokenCheck), or settings from tokenCheckSettings(). */
  tokenCheck?: TokenCheckOptions | TokenCheckSettings;
  /** Default 300 (as hosted Token only); 0 = off; else 60-3600 seconds. */
  recheckHoldingsSeconds?: number;
  /** 0.6.10: passes issued before this ISO time (or ms) are refused (pass_revoked). */
  revokedBefore?: string | number;
  /** Time in ms (tests). */
  now?: number;
}
/**
 * What tokenRecheck() decided. `ok` = open the page. `pass`, when set, is the same pass re-issued with the time of this
 * re-check (same issue time and expiry, never longer): set it as the cookie. `clearCookie` = clear the cookie (signed
 * out, forged, expired, or no longer holds the Token). status: 200, 401 (sign in again) or 503 (no balance server
 * answered: refused, the cookie is kept).
 */
export interface TokenRecheckAnswer { ok: boolean; status: 200 | 401 | 503; code: string; reason: string; address?: string; assets_held?: string[]; expires_at?: string; pass?: string; clearCookie: boolean }

const RECHECK_DEFAULT_S = 300;
function recheckSeconds(v: unknown): number {
  if (v === undefined) return RECHECK_DEFAULT_S;
  if (typeof v !== 'number' || !Number.isInteger(v) || !(v === 0 || (v >= 60 && v <= 3600))) throw new Error('recheckHoldingsSeconds must be 0 (off) or 60-3600.');
  return v;
}
function passPayload(pass: string): any | null {
  const m = /^tl3\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]{43}$/.exec(pass);
  if (!m) return null;
  try { const p = JSON.parse(Buffer.from(m[1], 'base64url').toString('utf8')); return p && typeof p === 'object' ? p : null; } catch { return null; }
}

/**
 * 0.6.10: the Token only pass check for Express / Next / any Node server, the same as the PHP drop-in 0.6.10:
 *   1. verifyLocalPass(pass, { passSecret, identityOnly: true, site });
 *      0.6.12: and the pass carries the fingerprint of this Token only rule (`assets`): another Token set, or a pass from
 *      0.6.11 or older, is pass_policy_changed (sign in again);
 *   2. the pass names one of `assets` (a pass minted for no Token, or for a Token the site no longer names, is bad_pass);
 *   3. its lifetime (e - i) is at most 24 h;
 *   4. every `recheckHoldingsSeconds` (default 300) since it was issued or last re-checked, the Token balance is read
 *      again (the cached check of sign-in): no longer held = no_token (clear the cookie); no server answered =
 *      balance_unavailable (503, fails closed, keep the cookie); held = `pass` is the re-issued pass to set.
 * Throws only on bad options (a configuration error).
 */
export async function tokenRecheck(pass: string, cfg: TokenRecheckOptions): Promise<TokenRecheckAnswer> {
  const every = recheckSeconds(cfg?.recheckHoldingsSeconds);
  const assets: string[] = [];
  for (const a of Array.isArray(cfg?.assets) ? cfg.assets : []) { try { if (typeof a === 'string' && a !== '') assets.push(normalizeAsset(a)); } catch { /* not a Token name */ } }
  if (!assets.length) throw new Error('tokenRecheck needs `assets`: the Token(s) that unlock this site.');
  const n: TokenCheckSettings = isTokenCheckSettings(cfg.tokenCheck) ? cfg.tokenCheck : tokenCheckSettings((cfg.tokenCheck ?? {}) as TokenCheckOptions);
  const now = cfg.now ?? Date.now();
  const no = (status: 401 | 503, code: string, reason: string, clearCookie: boolean, extra: Partial<TokenRecheckAnswer> = {}): TokenRecheckAnswer => ({ ok: false, status, code, reason, clearCookie, ...extra });
  const v = await verifyLocalPass(String(pass ?? ''), { passSecret: cfg.passSecret, identityOnly: true, site: cfg.site, now, ...(cfg.revokedBefore !== undefined ? { revokedBefore: cfg.revokedBefore } : {}),
    fingerprint: passFingerprint(null, { mode: 'token', tokens: assets }) }); // 0.6.12
  if (!(v.valid && v.allowed)) return no(401, v.code, v.reason, true);
  const p = passPayload(String(pass));
  if (!p || typeof p.sub !== 'string' || !Number.isInteger(p.i) || !Number.isInteger(p.e)) return no(401, 'bad_pass', 'Not a valid pass.', true);
  const held: string[] = Array.isArray(p.h) ? p.h.filter((x: unknown) => typeof x === 'string') : [];
  const match = held.filter((a) => assets.includes(a));
  if (!match.length) return no(401, 'bad_pass', 'Not a valid pass.', true);
  if (p.e - p.i > 86_400_000 || p.e <= p.i) return no(401, 'bad_pass', 'Not a valid pass.', true);
  const base = { address: p.sub as string, assets_held: held, expires_at: v.expires_at };
  const last = Math.max(p.i, Number.isInteger(p.r) && p.r <= now ? p.r : 0);
  if (every === 0 || now - last <= every * 1000) return { ok: true, status: 200, code: 'ok', reason: 'Allowed.', clearCookie: false, ...base };
  let still = false;
  try {
    const r = await checkBalances(n, p.sub, match);
    still = Object.values(r.holdings).some((h) => !!h && h.held);
  } catch {
    return no(503, 'balance_unavailable', 'Could not check the Token balance right now. Try again in a minute.', false, base);
  }
  if (!still) return no(401, 'no_token', 'This wallet no longer holds the Token. Sign in again.', true, base);
  const { v: _v, ...rest } = p;
  return { ok: true, status: 200, code: 'ok', reason: 'Allowed.', clearCookie: false, ...base, pass: issuePass({ ...rest, r: now }, cfg.passSecret) };
}
function isTokenCheckSettings(o: any): o is TokenCheckSettings { return !!o && Array.isArray(o.servers) && typeof o.agree === 'number' && typeof o.fetch === 'function' && !!o.cache && typeof o.cache.get === 'function'; }

export function tokenSelfVerify(o: TokenSelfVerifyOptions) {
  const mode: TokenSelfVerifyMode = o.mode ?? 'token';
  if (mode !== 'token' && mode !== 'wallets' && mode !== 'wallets_token') throw new Error("mode must be 'token', 'wallets' or 'wallets_token'.");
  if (mode === 'wallets_token' && !o.policy) throw new Error('Approved Wallets + TOKEN needs `policy` (the list of Approved Wallets).');
  if (mode === 'wallets' && !o.policy) throw new Error('Approved Wallets needs `policy` (the list of Approved Wallets, e.g. localApprovedWallets()).');
  if (mode === 'wallets' && o.assets && o.assets.length) throw new Error('Approved Wallets names no Token: leave `assets` out (or use mode wallets_token).');
  const policySource = o.policy ? (o.policy.source ?? null) : null; // 0.6.11: for the log
  const psExtra: { policy_source?: 'local' | 'tokenlock' } = policySource ? { policy_source: policySource } : {};
  if (typeof o.passSecret !== 'string' || o.passSecret.length < 32) throw new Error('passSecret must be at least 32 characters.');
  const settings = tokenCheckSettings(o.tokenCheck ?? {});
  const recheckEvery = recheckSeconds(o.recheckHoldingsSeconds); // 0.6.10: bad values fail at setup
  const hookWait = o.hookTimeoutMs ?? 2000;
  const emit = async (e: Omit<SigninEvent, 't' | 'via' | 'mode'>, request?: unknown, signature?: string) => {
    if (!o.onSignin && !o.signinLog) return;
    const ev: SigninEvent = { t: new Date().toISOString(), via: 'self-verify', mode: MODE_NAME[mode], ...e };
    let timer: any;
    try {
      const jobs: Promise<unknown>[] = [];
      if (o.onSignin) jobs.push(Promise.resolve().then(() => o.onSignin!(ev, request)).catch(() => undefined));
      // emitSignin never rejects and bounds itself (the logger's timeoutMs).
      if (o.signinLog) jobs.push(emitSignin(o.signinLog, toSigninLogEvent(ev, signature), request));
      await Promise.race([Promise.all(jobs), new Promise((res) => { timer = setTimeout(res, hookWait); })]);
    } catch { /* the log never changes the answer */ } finally { clearTimeout(timer); }
  };
  const assetsFor = async (): Promise<string[]> => {
    if (o.assets && o.assets.length) return o.assets;
    if (o.policy) { try { const p: any = await o.policy.get(); if (Array.isArray(p?.assets) && p.assets.length) return p.assets; } catch { /* below */ } }
    return [];
  };

  async function challenge(request?: unknown): Promise<TokenSignInAnswer & { challenge_id?: string; message?: string; assets?: string[]; any_name?: boolean }> {
    if (mode === 'wallets') {
      // 0.6.11 Approved Wallets: a challenge with no Token ("Requires: an approved wallet"); the list must be readable now.
      try { await o.policy!.get(); } catch (e: any) {
        const code = typeof e?.code === 'string' ? e.code : 'policy_unavailable';
        await emit({ event: 'challenge', result: 'fail', code, address: null, tokens_required: [], tokens_held: null, holder_check: null, nonce: null, nonce_issued: null, nonce_expires: null, pass_id: null, pass_expires: null, extra: psExtra }, request);
        return { ok: false, status: 503, code, error: 'This site\u2019s list of Approved Wallets could not be used, so sign-in is refused.' };
      }
      try {
        const c = await createChallenge({ site: o.site, approvedWallets: true, store: o.store, passTtlSeconds: o.passTtlSeconds });
        await emit({ event: 'challenge', result: 'pass', code: 'issued', address: null, tokens_required: [], tokens_held: null, holder_check: null, nonce: c.challenge_id, nonce_issued: c.issued_at, nonce_expires: c.expires_at, pass_id: null, pass_expires: null, extra: psExtra }, request);
        return { ok: true, status: 200, code: 'issued', challenge_id: c.challenge_id, message: c.message, assets: c.assets, any_name: c.any_name, expires_at: c.expires_at };
      } catch (e: any) {
        const code = typeof e?.code === 'string' ? e.code : 'store_unavailable';
        await emit({ event: 'challenge', result: 'fail', code, address: null, tokens_required: [], tokens_held: null, holder_check: null, nonce: null, nonce_issued: null, nonce_expires: null, pass_id: null, pass_expires: null, extra: psExtra }, request);
        return { ok: false, status: 503, code, error: 'This server could not start a sign-in right now. Try again in a minute.' };
      }
    }
    const assets = await assetsFor();
    if (!assets.length) {
      await emit({ event: 'challenge', result: 'fail', code: 'asset_required', address: null, tokens_required: [], tokens_held: null, holder_check: null, nonce: null, nonce_issued: null, nonce_expires: null, pass_id: null, pass_expires: null, extra: {} }, request);
      return { ok: false, status: 503, code: 'asset_required', error: 'No Token is named for this site, so sign-in is refused.' };
    }
    try {
      const c = await createChallenge({ site: o.site, assets, store: o.store, passTtlSeconds: o.passTtlSeconds });
      await emit({ event: 'challenge', result: 'pass', code: 'issued', address: null, tokens_required: c.assets, tokens_held: null, holder_check: null, nonce: c.challenge_id, nonce_issued: c.issued_at, nonce_expires: c.expires_at, pass_id: null, pass_expires: null, extra: {} }, request);
      return { ok: true, status: 200, code: 'issued', challenge_id: c.challenge_id, message: c.message, assets: c.assets, any_name: c.any_name, expires_at: c.expires_at };
    } catch (e: any) {
      const code = typeof e?.code === 'string' ? e.code : 'store_unavailable';
      await emit({ event: 'challenge', result: 'fail', code, address: null, tokens_required: assets, tokens_held: null, holder_check: null, nonce: null, nonce_issued: null, nonce_expires: null, pass_id: null, pass_expires: null, extra: {} }, request);
      return { ok: false, status: 503, code, error: 'This server could not start a sign-in right now. Try again in a minute.' };
    }
  }

  async function verify(input: { challenge_id: string; address: string; signature: string }, request?: unknown): Promise<TokenSignInAnswer> {
    const sig = typeof input?.signature === 'string' ? input.signature : undefined;
    let taken: ChallengeRecord | null = null;
    const store: NonceStore = { ...o.store, take: async (id: string) => { const r = await o.store.take(id); taken = r; return r; } };
    let meta: CheckMeta | null = null;
    const holdings = tokenCheckProvider(settings, (m) => { meta = m; });
    let r: SignInResult;
    try {
      r = await verifySignIn({ challenge_id: String(input?.challenge_id ?? ''), address: String(input?.address ?? ''), signature: String(input?.signature ?? '') },
        { store, passSecret: o.passSecret, holdings: mode === 'wallets' ? undefined : holdings as any, policy: o.policy, network: o.network, // 0.6.11: Approved Wallets reads no balance
          // 0.6.12: Token only binds the pass to this site's Token(s) (as checkPass / tokenRecheck expects); the Approved
          // Wallets modes bind it to their policy (verifyLocalPass with that policy expects the same).
          ...(mode === 'token' ? { fingerprint: passFingerprint(null, { mode: 'token', tokens: await assetsFor() }) } : {}) });
    } catch {
      await emit({ event: 'signin', result: 'fail', code: 'unavailable', address: input?.address ?? null, tokens_required: [], tokens_held: null, holder_check: null, nonce: input?.challenge_id ?? null, nonce_issued: null, nonce_expires: null, pass_id: null, pass_expires: null, extra: balanceExtra(meta) }, request, sig);
      return { ok: false, status: 503, code: 'unavailable', error: 'Could not check the signature right now. Try again.' };
    }
    const rec = taken as ChallengeRecord | null;
    const required = rec?.assets ?? [];
    r = tokenCheckCodes(r, required);
    const pass = r.valid && typeof r.pass === 'string';
    const hc: SigninEvent['holder_check'] = mode === 'wallets' ? 'not_checked' : r.code === 'balance_unavailable' ? 'lookup_failed' : r.code === 'no_token' ? 'not_held' : r.assets_held && r.assets_held.length ? 'held' : 'not_checked';
    await emit({
      event: 'signin', result: pass ? 'pass' : 'fail', code: pass ? 'ok' : r.code, address: r.address ?? (input?.address || null),
      tokens_required: required, tokens_held: r.assets_held ?? null, holder_check: hc, nonce: input?.challenge_id ?? null,
      nonce_issued: rec?.issued_at ?? null, nonce_expires: rec?.expires_at ?? null, pass_id: pass ? passId(r.pass!) : null, pass_expires: pass ? r.expires_at ?? null : null,
      extra: { ...balanceExtra(meta), signature_format: r.signature_format ?? null, key_id: r.key_id ?? null, ...psExtra },
    }, request, sig);
    if (!pass) return { ok: false, status: 403, code: r.code, error: r.reason, address: r.address };
    return { ok: true, status: 200, code: 'ok', address: r.address, assets_held: r.assets_held, pass: r.pass, expires_at: r.expires_at, key_id: r.key_id ?? null };
  }

  /**
   * 0.6.10: the Token only pass check for this setup (tokenRecheck with its site, passSecret, assets, servers and
   * recheckHoldingsSeconds). Token only mode; Approved Wallets + TOKEN checks passes with verifyLocalPass and its policy.
   */
  async function checkPass(pass: string, now?: number): Promise<TokenRecheckAnswer> {
    if (mode !== 'token') throw new Error('checkPass is for Token only; Approved Wallets and Approved Wallets + TOKEN use verifyLocalPass with their policy.');
    return tokenRecheck(pass, { passSecret: o.passSecret, site: o.site, assets: await assetsFor(), tokenCheck: settings, recheckHoldingsSeconds: recheckEvery, now,
      ...(o.revokedBefore !== undefined ? { revokedBefore: o.revokedBefore } : {}) });
  }

  return { mode, challenge, verify, checkPass, settings };
}
