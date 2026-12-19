// TOKENLOCK self-verify (Enterprise), spec v1: https://tokenlock.ai/docs/self-verify
// Your server issues the challenge, stores the nonce, verifies the wallet signature locally and reads holdings from
// a source you choose. Our API is optional: only if you pick our holdings provider or pull a signed policy bundle.
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { schnorr } from '@noble/curves/secp256k1.js';
import { verifyMessageSignature, decodeAddress, taggedHash, signatureFormatProblem, FORMAT_PROBLEMS } from './btcsig.js';
import { canonicalPath, validateResource } from '../core.js';
import { emitSignin, type SigninLogLike } from '../signin-log/emit.js';
export { verifyMessageSignature, decodeAddress, _addr, signatureFormatProblem, FORMAT_PROBLEMS } from './btcsig.js';

export const SPEC_VERSION = 1;
const iso = (ms: number) => new Date(ms).toISOString();
const te = new TextEncoder();

// ------------------------------------------------------------------ errors
export class SelfVerifyError extends Error {
  code: string; status: number;
  constructor(code: string, message: string, status = 400) { super(message); this.code = code; this.status = status; }
}
const fail = (code: string, message: string, status = 400): never => { throw new SelfVerifyError(code, message, status); };

// ------------------------------------------------------------------ assets
const NAMED = /^[B-Z][A-Z]{3,11}$/, NUMERIC = /^A\d{12,21}$/, SUB = /^([B-Z][A-Z]{3,11}|A\d{12,21})\.[a-zA-Z0-9.\-_@!]{1,200}$/;
// 0.4.5 RC5 (deep review, parity with PHP and hosted): a string only; ASCII whitespace trimmed and ASCII letters uppercased
// (String.prototype.trim/toUpperCase are Unicode-aware: pepeca\u017fh became PEPECASH, true became TRUE).
const asciiTrim = (s: string) => s.replace(/^[ \t\n\r\v]+|[ \t\n\r\v]+$/g, '');
const asciiUpper = (s: string) => s.replace(/[a-z]+/g, (m) => m.toUpperCase());
export function normalizeAsset(raw: string): string {
  let a = typeof raw === 'string' ? asciiTrim(raw) : '';
  const dot = a.indexOf('.');
  a = dot > 0 ? asciiUpper(a.slice(0, dot)) + a.slice(dot) : asciiUpper(a);
  if (NAMED.test(a) || NUMERIC.test(a) || SUB.test(a)) return a;
  return fail('bad_asset', `"${String(raw).slice(0, 60)}" is not a valid Bitcoin asset name.`);
}

// ------------------------------------------------------------------ challenge message (spec §2)
export interface ChallengeRecord { v: 1; nonce: string; site: string; assets: string[]; any_name: boolean; issued_at: string; expires_at: string; pass_ttl_s: number; approved_wallets?: true }
export function buildMessage(r: Pick<ChallengeRecord, 'site' | 'assets' | 'any_name' | 'nonce' | 'issued_at' | 'expires_at'>): string {
  // 0.6.0: a challenge with no assets and no "any name" (Approved Wallets) reads "Requires: an approved wallet" (signed
  // protocol text, the same in PHP: unchanged in 0.6.6).
  const req = !r.assets.length && !r.any_name ? 'an approved wallet' : `${r.assets.length ? r.assets.join(' or ') : ''}${r.assets.length && r.any_name ? ' or ' : ''}${r.any_name ? 'any name on Bitcoin' : ''}`;
  // 0.6.4: that challenge asks for no Token, so its first line is "Sign in with your wallet" (same as PHP and the hosted
  // Approved Wallets challenge). Token modes keep "Sign in with your Token"; the other lines and their order are unchanged.
  return [!r.assets.length && !r.any_name ? 'Sign in with your wallet' : 'Sign in with your Token', `Site: ${r.site}`, `Requires: ${req}`, 'Via: self-verify', `Nonce: ${r.nonce}`, `Issued: ${r.issued_at}`, `Expires: ${r.expires_at}`,
    'Signing proves you control this address. It moves no funds.'].join('\n');
}

// ------------------------------------------------------------------ nonce store (spec §3: replay protection is yours)
export interface NonceStore {
  /** Save a new challenge until `expiresAtMs`. */
  put(nonce: string, record: ChallengeRecord, expiresAtMs: number): Promise<void>;
  /** Atomically fetch AND delete. Must return null if the nonce is unknown or was already taken. */
  take(nonce: string): Promise<ChallengeRecord | null>;
}
export function memoryNonceStore(max = 100_000): NonceStore {
  const m = new Map<string, { r: ChallengeRecord; e: number }>();
  return {
    async put(n, r, e) { if (m.size >= max) { const now = Date.now(); for (const [k, v] of m) if (v.e < now) m.delete(k); if (m.size >= max) fail('busy', 'Too many open challenges.', 503); } m.set(n, { r, e }); },
    async take(n) { const v = m.get(n); if (!v) return null; m.delete(n); return v.r; },
  };
}
/** One file per challenge; `take` is an atomic rename, so two servers sharing the folder can't both accept a nonce. */
export function fileNonceStore(dir: string): NonceStore {
  const fsP = import('node:fs/promises'); const pathP = import('node:path');
  return {
    async put(n, r, e) { const [fs, path] = await Promise.all([fsP, pathP]); await fs.mkdir(dir, { recursive: true, mode: 0o700 }); await fs.writeFile(path.join(dir, n + '.json'), JSON.stringify({ r, e }), { flag: 'wx', mode: 0o600 }); },
    async take(n) {
      if (!/^[0-9a-f]{32}$/.test(n)) return null;
      const [fs, path] = await Promise.all([fsP, pathP]);
      const src = path.join(dir, n + '.json'), dst = src + '.taken.' + randomBytes(4).toString('hex');
      try { await fs.rename(src, dst); } catch { return null; }
      try { const { r, e } = JSON.parse(await fs.readFile(dst, 'utf8')); return e >= Date.now() - 60_000 ? r : null; } catch { return null; } finally { fs.unlink(dst).catch(() => {}); }
    },
  };
}
/** Redis-style store: anything with set(key, val, 'PX', ms, 'NX') and getdel(key) (ioredis, node-redis via adapter). */
export function redisNonceStore(client: { set: (...a: any[]) => Promise<any>; getdel: (k: string) => Promise<string | null> }, prefix = 'tokenlock:nonce:'): NonceStore {
  return {
    async put(n, r, e) { const ok = await client.set(prefix + n, JSON.stringify(r), 'PX', Math.max(1000, e - Date.now()), 'NX'); if (!ok) fail('nonce_collision', 'Nonce already exists.', 500); },
    async take(n) { const v = await client.getdel(prefix + n); return v ? JSON.parse(v) : null; },
  };
}

/**
 * `approvedWallets: true` (0.6.0) creates a challenge for an Approved Wallets site: no Token is named and the signed policy
 * decides who may sign in. Only the boolean true is accepted, and it cannot be combined with `assets` or `anyName`.
 */
/**
 * 0.6.8: `signinLog` (a logger from createSigninLog() in '@tokenlock/sdk/signin-log', or your own function) gets one
 * event per call; `request` (the incoming Request or Node/Express req) adds the visitor's IP, browser and path. Both are
 * optional. Logging never changes an answer, never throws and is bounded in time.
 */
export interface SigninLogContext { signinLog?: SigninLogLike; request?: unknown }
export interface ChallengeOptions extends SigninLogContext { site: string; assets?: string[]; anyName?: boolean; approvedWallets?: boolean; ttlSeconds?: number; passTtlSeconds?: number; store: NonceStore; now?: number }
/** The origin of a site URL (http or https only, as PHP's tokenlock_sv_site_origin), or null. */
function siteOrigin(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  let u: URL; try { u = new URL(raw); } catch { return null; }
  return (u.protocol === 'https:' || u.protocol === 'http:') && u.hostname ? u.origin : null;
}
/** Create a one-time challenge for the visitor's wallet to sign. Default lifetime 10 minutes (60 s to 30 min). */
export async function createChallenge(o: ChallengeOptions) {
  if (!o || !o.signinLog) return createChallengeCore(o);
  const mode = o.approvedWallets === true ? 'wallets' : undefined;
  let c: Awaited<ReturnType<typeof createChallengeCore>>;
  try { c = await createChallengeCore(o); }
  catch (e: any) { await emitSignin(o.signinLog, { event: 'challenge', via: 'self-verify', mode, result: 'fail', code: e instanceof SelfVerifyError ? e.code : 'store_unavailable' }, o.request); throw e; }
  await emitSignin(o.signinLog, { event: 'challenge', via: 'self-verify', mode, result: 'pass', code: 'issued', nonce: c.challenge_id, nonce_issued: c.issued_at, nonce_expires: c.expires_at, tokens_required: c.assets }, o.request);
  return c;
}
async function createChallengeCore(o: ChallengeOptions) {
  const site = siteOrigin(o.site); if (!site) return fail('bad_site', '`site` must be your origin, e.g. https://shop.example');
  const wallets = o.approvedWallets !== undefined;
  if (wallets) {
    if (o.approvedWallets !== true) fail('bad_options', '`approvedWallets` must be true when given.');
    if ((Array.isArray(o.assets) ? o.assets.length > 0 : o.assets != null) || o.anyName) fail('bad_options', '`approvedWallets` cannot be combined with `assets` or `anyName`.');
  }
  const assets = wallets ? [] : [...new Set((o.assets || []).map(normalizeAsset))];
  if (assets.length > 10) fail('too_many_assets', 'At most 10 assets.');
  if (!wallets && !assets.length && !o.anyName) fail('asset_required', 'Give `assets` (any one is enough) or set `anyName: true`.');
  const ttl = Math.min(1800, Math.max(60, Math.round(o.ttlSeconds ?? 600)));
  const now = o.now ?? Date.now();
  const r: ChallengeRecord = { v: 1, nonce: randomBytes(16).toString('hex'), site, assets, any_name: !!o.anyName, issued_at: iso(now), expires_at: iso(now + ttl * 1000), pass_ttl_s: Math.min(86400, Math.max(60, Math.round(o.passTtlSeconds ?? 900))) };
  if (wallets) r.approved_wallets = true;
  await o.store.put(r.nonce, r, now + ttl * 1000);
  return { challenge_id: r.nonce, message: buildMessage(r), assets, any_name: r.any_name, origin: site, issued_at: r.issued_at, expires_at: r.expires_at, mode: 'self-verify' as const, ...(wallets ? { approved_wallets: true as const } : {}) };
}

// ------------------------------------------------------------------ holdings providers (spec §4)
export interface Holding { held: boolean; how?: 'owner' | 'balance' | null; quantity?: string; exists?: boolean }
export interface HoldingsProvider { name: string; holdings(address: string, assets: string[]): Promise<Record<string, Holding>> }
type FetchLike = (url: string, init?: any) => Promise<{ ok: boolean; status: number; json(): Promise<any> }>;
async function getJson(f: FetchLike, url: string, timeoutMs: number, headers: Record<string, string> = {}) {
  const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const r = await f(url, { headers: { accept: 'application/json', ...headers }, signal: ctl.signal });
    const body = await r.json().catch(() => null);
    return { status: r.status, ok: r.ok, body };
  } finally { clearTimeout(t); }
}
const lookupFailed = (who: string, why: string) => new SelfVerifyError('lookup_failed', `${who}: could not read holdings (${why}).`, 502);

/** Our hosted lookup (optional): GET /api/v1/tokenlock/holdings. You then trust our reading of the chain. */
export function proveitonchainProvider(o: { api?: string; fetch?: FetchLike; timeoutMs?: number } = {}): HoldingsProvider {
  const api = (o.api || 'https://tokenlock.ai').replace(/\/$/, ''); const f = o.fetch || (globalThis.fetch as any);
  return { name: 'proveitonchain', async holdings(address, assets) {
    let r; try { r = await getJson(f, `${api}/api/v1/tokenlock/holdings?address=${encodeURIComponent(address)}&assets=${encodeURIComponent(assets.join(','))}`, o.timeoutMs ?? 8000); } catch (e: any) { throw lookupFailed('proveitonchain', e?.name === 'AbortError' ? 'timeout' : 'network'); }
    if (!r.ok || !r.body?.holdings || typeof r.body.holdings !== 'object' || Array.isArray(r.body.holdings)) throw lookupFailed('proveitonchain', 'status ' + r.status);
    const out: Record<string, Holding> = {};
    for (const a of assets) {
      const x = r.body.holdings[a];
      if (x === undefined || x === null) { out[a] = { held: false, how: null }; continue; }
      // 0.4.2: an entry must be an object whose `held` is a boolean; "false", 1 or "yes" are unreadable, not "held".
      if (typeof x !== 'object' || Array.isArray(x) || typeof x.held !== 'boolean') throw lookupFailed('proveitonchain', 'unreadable answer');
      out[a] = { held: x.held, how: x.how ?? null, quantity: x.quantity, exists: x.exists };
    }
    return out;
  } };
}
/** Public explorer tokenscan.io (no key). Reads the asset's owner and the address balances. */
export function tokenscanProvider(o: { base?: string; fetch?: FetchLike; timeoutMs?: number } = {}): HoldingsProvider {
  const base = (o.base || 'https://tokenscan.io/api').replace(/\/$/, ''); const f = o.fetch || (globalThis.fetch as any); const to = o.timeoutMs ?? 8000;
  return { name: 'tokenscan', async holdings(address, assets) {
    const out: Record<string, Holding> = {}; let balances: Map<string, number> | null = null;
    for (const a of assets) {
      let info; try { info = await getJson(f, `${base}/asset/${encodeURIComponent(a)}`, to); } catch { throw lookupFailed('tokenscan', 'network'); }
      if (/not found/i.test(String(info.body?.error || ''))) { out[a] = { held: false, how: null, exists: false }; continue; }
      if (!info.ok || !info.body?.asset) throw lookupFailed('tokenscan', 'status ' + info.status);
      if ((info.body.owner || info.body.issuer) === address) { out[a] = { held: true, how: 'owner', exists: true }; continue; }
      if (!balances) {
        balances = new Map();
        for (let page = 1; page <= 4; page++) {
          let r; try { r = await getJson(f, `${base}/balances/${encodeURIComponent(address)}/${page}/500`, to); } catch { throw lookupFailed('tokenscan', 'network'); }
          if (!r.ok) throw lookupFailed('tokenscan', 'status ' + r.status);
          const list = Array.isArray(r.body?.data) ? r.body.data : [];
          for (const b of list) { const q = Number(b.quantity); if (q > 0) { if (b.asset) balances.set(String(b.asset), q); if (b.asset_longname) balances.set(String(b.asset_longname), q); } }
          if (list.length < 500) break;
        }
      }
      const q = balances.get(a);
      out[a] = q && q > 0 ? { held: true, how: 'balance', quantity: String(q), exists: true } : { held: false, how: null, exists: true };
    }
    return out;
  } };
}
/**
 * Any HTTP JSON source: your own node, your own indexer, or another explorer. `url` has {address} and {asset}.
 * `quantity(body)` returns the balance (number/string) and optional `owner(body)` the asset owner address.
 */
export function httpJsonProvider(o: { name?: string; url: string; quantity: (body: any) => number | string | null | undefined; owner?: (body: any) => string | null | undefined; notFound?: (status: number, body: any) => boolean; headers?: Record<string, string>; fetch?: FetchLike; timeoutMs?: number }): HoldingsProvider {
  const f = o.fetch || (globalThis.fetch as any); const name = o.name || 'http-json';
  if (!/\{address\}/.test(o.url)) fail('bad_provider', '`url` must contain {address}.');
  return { name, async holdings(address, assets) {
    const out: Record<string, Holding> = {};
    for (const a of assets) {
      const url = o.url.replace(/\{address\}/g, encodeURIComponent(address)).replace(/\{asset\}/g, encodeURIComponent(a));
      let r; try { r = await getJson(f, url, o.timeoutMs ?? 8000, o.headers); } catch { throw lookupFailed(name, 'network'); }
      if (o.notFound && o.notFound(r.status, r.body)) { out[a] = { held: false, how: null, exists: false }; continue; }
      if (!r.ok) throw lookupFailed(name, 'status ' + r.status);
      const owner = o.owner ? o.owner(r.body) : null;
      if (owner && owner === address) { out[a] = { held: true, how: 'owner' }; continue; }
      const q = Number(o.quantity(r.body));
      if (!Number.isFinite(q)) throw lookupFailed(name, 'unreadable answer');
      out[a] = q > 0 ? { held: true, how: 'balance', quantity: String(q) } : { held: false, how: null };
    }
    return out;
  } };
}
/** Fixed answers (tests, allowlists, or holdings you already know). */
/** Fixed holdings (tests, demos). `owners` lists, per address, the names it OWNS (how: 'owner'); everything else in `map` is a balance. */
export function staticProvider(map: Record<string, string[]>, owners: Record<string, string[]> = {}): HoldingsProvider {
  return { name: 'static', async holdings(address, assets) { const have = map[address] || [], own = owners[address] || []; const out: Record<string, Holding> = {}; for (const a of assets) out[a] = own.includes(a) ? { held: true, how: 'owner' } : { held: have.includes(a), how: have.includes(a) ? 'balance' : null }; return out; } };
}
/** Try providers in order; the first that answers wins. Fails closed if none answers. */
export function firstAvailable(providers: HoldingsProvider[]): HoldingsProvider {
  return { name: 'first(' + providers.map((p) => p.name).join(',') + ')', async holdings(a, s) {
    for (const p of providers) { try { return await p.holdings(a, s); } catch { /* next */ } }
    throw new SelfVerifyError('lookup_failed', 'No holdings source answered.', 502);
  } };
}
/** Ask every provider; all must answer and agree on `held`, else fail closed. Use two independent sources. */
export function requireAgreement(providers: HoldingsProvider[]): HoldingsProvider {
  return { name: 'agree(' + providers.map((p) => p.name).join(',') + ')', async holdings(a, s) {
    const all = await Promise.all(providers.map((p) => p.holdings(a, s)));
    for (const x of s) {
      const vals = all.map((h) => h?.[x]?.held);
      if (vals.some((v) => v !== undefined && typeof v !== 'boolean')) throw new SelfVerifyError('lookup_failed', `A holdings source gave an unreadable answer for ${x}.`, 502);
      if (new Set(vals.map((v) => v === true)).size !== 1) throw new SelfVerifyError('lookup_disagreement', `Holdings sources disagree on ${x}.`, 502);
    }
    return all[0];
  } };
}

// ------------------------------------------------------------------ policy (spec §5)
export interface PolicyKey { id: string; address: string; status: string; owner_type?: string; org_id?: string | null; assets?: string[]; permissions?: { routes?: string[]; methods?: string[]; environments?: string[] }; expires_at?: string | null; pass_ttl_s?: number | null }
/**
 * v 1: Token only, or Approved wallets + TOKEN. v 2 (0.6.0): Approved wallets, mode "registered_keys" with
 * token_required: false; the held-Token step is skipped and the key list alone decides.
 */
export interface Policy { v: 1 | 2; typ: 'tokenlock.policy'; site_id: string; seq: number; state_version?: number; change_seq?: number; token_required?: false; issued_at: string; expires_at: string; mode: 'token' | 'registered_keys'; assets?: string[]; any_name?: boolean; origins?: string[]; settings?: { require_org?: boolean; default_pass_ttl_s?: number; agent_pass_ttl_s?: number }; orgs: { id: string; status: string }[]; revoked_assets: string[]; keys: PolicyKey[] }
export interface PolicyBundle { v: 1; typ: 'tokenlock.policy-bundle'; alg: 'BIP340'; kid: string; payload: string; sig: string }
const b64url = (s: string) => { const b = s.replace(/-/g, '+').replace(/_/g, '/'); return Uint8Array.from(Buffer.from(b + '='.repeat((4 - (b.length % 4)) % 4), 'base64')); };
const hexb = (h: string) => { if (!/^([0-9a-f]{2})+$/i.test(h)) return null; return Uint8Array.from(Buffer.from(h, 'hex')); };

/** Check a policy bundle offline: signature by a pinned key, site, freshness and no rollback. Throws SelfVerifyError. */
export function verifyPolicyBundle(bundle: PolicyBundle, o: { publicKeys: Record<string, string> | string[]; siteId: string; now?: number; minSeq?: number; maxAgeSeconds?: number; previous?: Policy | null }): Policy {
  if (!bundle || bundle.v !== 1 || bundle.alg !== 'BIP340' || typeof bundle.payload !== 'string' || typeof bundle.sig !== 'string') fail('policy_invalid', 'Not a policy bundle.', 502);
  const candidates = Array.isArray(o.publicKeys) ? o.publicKeys : [o.publicKeys[bundle.kid]].filter(Boolean);
  if (!candidates.length) fail('policy_untrusted_key', `Policy signed by unknown key ${String(bundle.kid).slice(0, 20)}.`, 502);
  const bytes = b64url(bundle.payload);
  if (bytes.length > MAX_POLICY_BYTES) fail('policy_invalid', 'Policy bundle is too large.', 502);
  const sig = hexb(bundle.sig);
  const msg = taggedHash('TOKENLOCK/policy/v1', bytes);
  const ok = !!sig && sig.length === 64 && candidates.some((pk) => { const p = hexb(pk); try { return !!p && p.length === 32 && schnorr.verify(sig, msg, p); } catch { return false; } });
  if (!ok) fail('policy_bad_signature', 'Policy bundle signature does not verify.', 502);
  let p: Policy; try { p = JSON.parse(new TextDecoder().decode(bytes)); } catch { return fail('policy_invalid', 'Policy payload is not JSON.', 502); }
  if (!p || typeof p !== 'object' || Array.isArray(p) || p.typ !== 'tokenlock.policy' || (p.v !== 1 && p.v !== 2)) fail('policy_invalid', 'Unknown policy version.', 502);
  if (p.site_id !== o.siteId) fail('policy_wrong_site', 'Policy is for another site.', 502);
  const now = o.now ?? Date.now();
  validatePolicy(p, now, true);
  if (!(Date.parse(p.expires_at) > now)) fail('policy_expired', 'Policy bundle expired. Fetch a fresh one.', 503);
  if (o.maxAgeSeconds && now - Date.parse(p.issued_at) > o.maxAgeSeconds * 1000) fail('policy_stale', 'Policy bundle is older than allowed.', 503);
  if (o.minSeq != null && p.seq < o.minSeq) fail('policy_rollback', 'Policy bundle is older than one already seen.', 502);
  // 0.4.5 RC5 (H1, client side): a bundle that drops registered-keys mode is accepted only when its state_version is
  // higher than the bundle it replaces, i.e. it reflects a newer recorded change (an admin turning registered keys off).
  // A hosted store loss used to produce exactly such a bundle at state_version 0 (mode token, no keys), and seq (a time)
  // alone accepted it as newer.
  if (o.previous && o.previous.mode === 'registered_keys' && p.mode !== 'registered_keys' && !(stateVersion(p) > stateVersion(o.previous))) fail('policy_downgrade', 'Policy bundle drops registered-keys mode without a newer state version.', 502);
  // 0.6.0: a v2 policy (no Token required) replacing a policy that required one is accepted only with a strictly higher
  // state_version (a missing one counts as -1), i.e. a newer recorded change. Going from v2 back to v1 is always accepted.
  // There is nothing to compare on the first load (no previous policy): that bundle is accepted on its signature alone.
  if (o.previous && o.previous.v !== 2 && p.v === 2 && !(stateVersion(p) > stateVersion(o.previous))) fail('policy_relaxation', 'Policy bundle removes the Token requirement without a newer state version.', 502);
  return p;
}
/** Largest decoded policy payload accepted (2 MiB). Larger bundles are policy_invalid. */
export const MAX_POLICY_BYTES = 2 * 1024 * 1024;
const stateVersion = (p: any): number => (Number.isSafeInteger(p?.state_version) && p.state_version >= 0 ? p.state_version : -1);

const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
const isoMs = (v: unknown): number | null => (typeof v === 'string' && ISO_TIME.test(v) && Number.isFinite(Date.parse(v)) ? Date.parse(v) : null);
const strList = (v: unknown) => Array.isArray(v) && v.every((x) => typeof x === 'string');
export const KEY_STATUSES = ['active', 'revoked', 'pending_approval'];
/** Most clock skew accepted on a policy's issued_at (a policy "issued" further in the future is invalid). */
export const POLICY_FUTURE_SKEW_MS = 5 * 60e3;
/**
 * 0.4.2: shape check for a policy (signed or local). Anything malformed is policy_invalid and access is denied: a typo in
 * `mode`, a string where a list belongs ('GET,POST' would match by substring), an unparseable date (an unparseable key
 * expiry would never expire), a non-integer seq (breaks rollback protection) or an unknown key status.
 */
// 0.4.4: the validity window is part of validity. expires_at <= now is policy_expired and issued_at more than
// POLICY_FUTURE_SKEW_MS ahead is policy_invalid, for EVERY policy (signed bundle, localPolicy, custom source, a policy
// handed straight to evaluate()), checked against the `now` of the decision. 0.4.3 checked expiry only on the signed-bundle
// path and the future check only when `signed`, so an explicitly expired local policy still authorized (external review).
// `signed` is kept for compatibility and no longer changes the rules.
export function validatePolicy(p: any, now = Date.now(), signed = false): void {
  void signed;
  const bad = (why: string): never => fail('policy_invalid', 'Policy is malformed: ' + why + '.', 502);
  if (!p || typeof p !== 'object' || Array.isArray(p)) bad('not an object');
  if ((p.v !== 1 && p.v !== 2) || p.typ !== 'tokenlock.policy') bad('unknown version');
  // 0.6.0: v 2 is Approved wallets (mode registered_keys, token_required exactly false). A v 1 policy never carries
  // token_required, so a v 1 policy cannot switch the Token step off.
  if (p.v === 1 && own(p, 'token_required')) bad('token_required is only valid in a v2 policy');
  if (p.v === 2 && (p.mode !== 'registered_keys' || p.token_required !== false)) bad('a v2 policy needs mode "registered_keys" and token_required false');
  if (typeof p.site_id !== 'string' || !p.site_id) bad('site_id');
  if (!Number.isSafeInteger(p.seq) || p.seq < 0) bad('seq must be a whole number >= 0');
  const iss = isoMs(p.issued_at), exp = isoMs(p.expires_at);
  if (iss === null) bad('issued_at'); if (exp === null) bad('expires_at');
  if ((exp as number) < (iss as number)) bad('expires_at is before issued_at');
  if (typeof now !== 'number' || !Number.isFinite(now)) bad('no valid current time to check it against');
  if ((iss as number) > now + POLICY_FUTURE_SKEW_MS) bad('issued_at is in the future');
  if ((exp as number) <= now) fail('policy_expired', 'Access policy expired at ' + p.expires_at + '. Fetch or write a fresh one.', 503);
  if (p.mode !== 'token' && p.mode !== 'registered_keys') bad('mode must be "token" or "registered_keys"');
  if (!Array.isArray(p.orgs) || !p.orgs.every((x: any) => x && typeof x === 'object' && typeof x.id === 'string' && typeof x.status === 'string')) bad('orgs');
  if (!strList(p.revoked_assets)) bad('revoked_assets');
  if (p.assets !== undefined && !strList(p.assets)) bad('assets');
  if (p.origins !== undefined && !strList(p.origins)) bad('origins');
  if (p.any_name !== undefined && typeof p.any_name !== 'boolean') bad('any_name');
  if (p.settings !== undefined && (!p.settings || typeof p.settings !== 'object' || Array.isArray(p.settings))) bad('settings');
  if (p.state_version !== undefined && !(Number.isSafeInteger(p.state_version) && p.state_version >= 0)) bad('state_version must be a whole number >= 0');
  // change_seq (0.6.0) is informational only and never used for a decision; it is shape-checked like seq.
  if (p.change_seq !== undefined && !(Number.isSafeInteger(p.change_seq) && p.change_seq >= 0)) bad('change_seq must be a whole number >= 0');
  if (!Array.isArray(p.keys)) bad('keys must be a list');
  for (const k of p.keys) {
    if (!k || typeof k !== 'object' || Array.isArray(k)) bad('key');
    if (typeof k.id !== 'string' || !k.id || typeof k.address !== 'string' || !k.address) bad('key id/address');
    if (!KEY_STATUSES.includes(k.status)) bad('key status');
    if (k.org_id != null && typeof k.org_id !== 'string') bad('key org_id');
    if (k.assets != null && !strList(k.assets)) bad('key assets');
    if (k.expires_at != null && isoMs(k.expires_at) === null) bad('key expires_at');
    if (k.pass_ttl_s != null && !(typeof k.pass_ttl_s === 'number' && k.pass_ttl_s > 0)) bad('key pass_ttl_s');
    if (k.permissions != null) {
      const pm = k.permissions;
      if (typeof pm !== 'object' || Array.isArray(pm)) bad('key permissions');
      for (const f of ['routes', 'methods', 'environments']) if (pm[f] != null && !strList(pm[f])) bad(`key permissions.${f} must be a list`);
      // 0.4.5 RC3 (contract 1.1 §5): permissions is a closed object. A field other than routes / methods / environments
      // (a misspelling, or a restriction this version does not know) makes the policy invalid rather than being ignored.
      for (const f of Object.keys(pm)) if (!['routes', 'methods', 'environments'].includes(f)) bad(`key permissions.${f} is not a known field`);
    }
  }
  // 0.4.5 RC5 (S2): one entry per address and per id. Two entries for one address (bech32 addresses compare case-insensitively)
  // are ambiguous: RC3 used the first one, so a later revoked entry was ignored. Ambiguous data never increases access.
  const ids = new Set<string>(), addrs = new Set<string>();
  for (const k of p.keys) {
    const a = k.address.toLowerCase();
    if (ids.has(k.id)) bad('duplicate key id ' + String(k.id).slice(0, 40));
    if (addrs.has(a)) bad('duplicate key address');
    ids.add(k.id); addrs.add(a);
  }
}

export interface PolicySource { get(): Promise<Policy>; /** 0.6.11: where the list comes from, for the sign-in log ('local' or 'tokenlock'); optional. */ source?: 'local' | 'tokenlock' }
/** Load state of a `signedPolicy` source (for health checks and logs). Times are ms since epoch. */
export interface SignedPolicyStatus { seq: number | null; fetched_at: number | null; expires_at: string | null; failures: number; last_error: string | null; next_retry_at: number | null; loads: number }
/**
 * Pull the signed bundle from our API with your secret key and cache it. Refreshes every `refreshSeconds` (default 60).
 * Concurrent calls share one in-flight load. After a failed load, no new load starts until a backoff window has passed:
 * `retryMinSeconds` (default 5), doubling on each consecutive failure up to `retryMaxSeconds` (default `refreshSeconds`).
 * During that window `get()` answers at once without a network call: the cached bundle while it is unexpired, otherwise
 * the last error (`policy_unavailable`, or the bundle's own error code). When the cached bundle expires and no refresh has
 * succeeded, access fails closed (`policy_expired`).
 */
export function signedPolicy(o: { siteId: string; secretKey: string; publicKeys: Record<string, string> | string[]; api?: string; refreshSeconds?: number; retryMinSeconds?: number; retryMaxSeconds?: number; ttlSeconds?: number; fetch?: FetchLike; timeoutMs?: number; load?: () => Promise<PolicyBundle> }): PolicySource & { status(): SignedPolicyStatus } {
  const api = (o.api || 'https://tokenlock.ai').replace(/\/$/, ''); const f = o.fetch || (globalThis.fetch as any);
  const refreshMs = Math.max(0, o.refreshSeconds ?? 60) * 1000;
  const retryMinMs = Math.max(0.1, o.retryMinSeconds ?? 5) * 1000;
  const retryMaxMs = Math.max(retryMinMs, (o.retryMaxSeconds ?? Math.max(1, o.refreshSeconds ?? 60)) * 1000);
  let cur: Policy | null = null, fetchedAt = 0, seq = -1, inflight: Promise<void> | null = null;
  let failures = 0, retryAt = 0, lastErr: SelfVerifyError | null = null, loads = 0;
  const load = o.load || (async () => {
    const r = await getJson(f, `${api}/api/v1/tokenlock/access/policy${o.ttlSeconds ? '?ttl=' + o.ttlSeconds : ''}`, o.timeoutMs ?? 8000, { authorization: 'Bearer ' + o.secretKey });
    if (!r.ok) throw new SelfVerifyError('policy_unavailable', 'Policy endpoint answered ' + r.status, 503);
    return r.body as PolicyBundle;
  });
  const asErr = (e: any) => e instanceof SelfVerifyError ? e : new SelfVerifyError('policy_unavailable', 'Could not load the policy bundle.', 503);
  async function refresh() {
    loads++;
    try {
      const b = await load();
      const p = verifyPolicyBundle(b, { publicKeys: o.publicKeys, siteId: o.siteId, minSeq: seq < 0 ? undefined : seq, previous: cur });
      cur = p; seq = p.seq; fetchedAt = Date.now(); failures = 0; retryAt = 0; lastErr = null;
    } catch (e: any) {
      failures++; lastErr = asErr(e);
      retryAt = Date.now() + Math.min(retryMaxMs, retryMinMs * 2 ** Math.min(failures - 1, 30));
      throw lastErr;
    }
  }
  return {
    source: 'tokenlock', // 0.6.11: for the sign-in log
    async get() {
      const due = !cur || Date.now() - fetchedAt > refreshMs;
      if (due && (inflight || Date.now() >= retryAt)) {
        inflight ||= refresh().finally(() => { inflight = null; });
        try { await inflight; } catch (e) { if (!cur) throw asErr(e); }
      } else if (!cur) {
        throw lastErr || new SelfVerifyError('policy_unavailable', 'Could not load the policy bundle.', 503); // backing off
      }
      if (!cur || !(Date.parse(cur.expires_at) > Date.now())) throw new SelfVerifyError('policy_expired', 'Policy bundle expired and could not be refreshed.', 503);
      return cur;
    },
    status() {
      const c = cur as Policy | null;
      return { seq: c ? c.seq : null, fetched_at: c ? fetchedAt : null, expires_at: c ? c.expires_at : null, failures, last_error: lastErr ? lastErr.code : null, next_retry_at: failures ? retryAt : null, loads };
    },
  };
}
/**
 * Your own policy (file, database, config): same shape, no signature needed because you are the source. A policy that
 * leaves out issued_at/expires_at gets 1970 / 9999 (no expiry). One that SETS expires_at is enforced on every get()
 * (0.4.4): past it, get() throws policy_expired and every decision that uses the policy is denied.
 */
export function localPolicy(get: Partial<Policy> | (() => Partial<Policy> | Promise<Partial<Policy>>)): PolicySource {
  const defaults = { v: 1, typ: 'tokenlock.policy', site_id: 'local', seq: 0, issued_at: iso(0), expires_at: '9999-12-31T23:59:59.000Z', orgs: [], revoked_assets: [], keys: [], mode: 'registered_keys' };
  return { async get() { const p = typeof get === 'function' ? await get() : get; const out = Object.assign({}, defaults, p) as Policy; validatePolicy(out); return out; } };
}

// access rule, same as hosted TOKENLOCK (access.evaluate)
/** Canonical path (TOKENLOCK path rules v1.1, same as the hosted API and every adapter). null = reject. */
export function normalizePath(raw: string): string | null { return canonicalPath(raw); }
/** Case-insensitive route match on a canonical path, same as the hosted API. */
export function routeMatches(pattern: string, path: string) {
  const p = String(pattern || '').trim().toLowerCase();
  const q = String(path || '').toLowerCase();
  if (p === '*' || p === '/*') return true;
  if (p.endsWith('/*')) { const base = p.slice(0, -2).replace(/\/+$/, ''); return q === base || q.startsWith(base + '/') || (base === '' && q.startsWith('/')); }
  // 0.4.5 RC2 (contract v1): only a trailing "/*" is a prefix. "/api/" is the exact route /api; RC1 and earlier read it as
  // the prefix /api/* (a broader grant than written).
  return q === p.replace(/\/+$/, '') || (p === '/' && q === '/');
}
export interface Resource { path?: string; method?: string; environment?: string }
const EVALUATE_KEYS = ['address', 'held', 'resource', 'identityOnly', 'now'];
const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);
/**
 * The access rule (same as hosted TOKENLOCK). Exactly one of `resource` ({ path, method, environment? }) or
 * `identityOnly: true`. 0.4.4 order, every step before any mode branch: (1) the authorization request (missing, null,
 * malformed, unknown option → bad_resource / bad_path); (2) `held` must be a list of asset names (bad_input); (3) the
 * policy: shape and validity window against `now` (policy_invalid / policy_expired); (4) a token-mode policy has no route
 * rules, so a resource is policy_required; (5) keys, holdings, routes. 0.4.3 returned allowed from the token-mode branch
 * before looking at the resource (external review).
 */
export function evaluate(policy: Policy, o: { address: string; held: string[]; resource?: Resource; identityOnly?: true; now?: number }): { allowed: boolean; reason: string; key?: PolicyKey } {
  const deny = (reason: string) => ({ allowed: false, reason });
  if (!o || typeof o !== 'object' || Array.isArray(o)) return deny('bad_resource');
  for (const k of Object.keys(o)) if (!EVALUATE_KEYS.includes(k)) return deny('bad_resource');
  let r: Resource | null = null;
  if (own(o, 'identityOnly')) { if (o.identityOnly !== true || o.resource !== undefined) return deny('bad_resource'); }
  else {
    try { r = validateResource(o.resource, 'evaluate'); } catch (e: any) { return deny(e?.code === 'bad_path' ? 'bad_path' : 'bad_resource'); }
    // 0.4.5 RC4 (contract §2 step 1): identity-only is selected ONLY by the top-level identityOnly: true. validateResource()
    // returns null for { identityOnly: true } (the client APIs' identity form), so RC3 took { resource: { identityOnly: true } }
    // as an identity-only check and allowed a key with no grants. A resource must validate to a real { path, method }.
    if (!r) return deny('bad_resource');
  }
  if (!strList(o.held)) return deny('bad_input');
  const now = o.now === undefined ? Date.now() : o.now;
  if (typeof now !== 'number' || !Number.isFinite(now)) return deny('bad_input');
  try { validatePolicy(policy, now); } catch (e: any) { return deny(e?.code === 'policy_expired' ? 'policy_expired' : 'policy_invalid'); }
  const held = o.held as string[];
  const revoked = policy.revoked_assets || [];
  if (policy.mode !== 'registered_keys') {
    if (r) return deny('policy_required');
    if (!held.filter((a) => !revoked.includes(a)).length) return deny(held.length ? 'entitlement_revoked' : 'not_holder');
    return { allowed: true, reason: 'ok' };
  }
  const key = (policy.keys || []).find((k) => k.address === o.address);
  const no = (reason: string) => ({ allowed: false, reason, key });
  if (!key) return no('not_registered');
  if (key.status === 'revoked') return no('key_revoked');
  if (key.status === 'pending_approval') return no('pending_approval');
  if (key.status !== 'active') return no('not_registered');
  if (key.expires_at != null && key.expires_at !== '') { const e = isoMs(key.expires_at); if (e === null || e <= now) return no('key_expired'); }
  if (key.org_id) { const org = (policy.orgs || []).find((x) => x.id === key.org_id); if (!org || org.status !== 'approved') return no('org_not_approved'); }
  else if (policy.settings?.require_org) return no('org_required');
  // 0.6.0: a validated v2 policy (Approved Wallets) skips only this step: no Token is required, so revoked_assets and
  // key.assets have no effect. Every other check above and below still runs.
  if (policy.v !== 2) { const ok = held.filter((a) => !revoked.includes(a) && (!key.assets?.length || key.assets.includes(a))); if (!ok.length) return no(held.length ? 'entitlement_revoked' : 'not_holder'); }
  if (r) {
    // 0.4.5: a grant must be explicit. permissions missing, null or not an object, or routes / methods missing, null or not
    // a list of strings: the key is refused (policy_invalid). 0.4.4 read a missing or null routes / methods as ['*'], so a
    // key with no permissions could call any route with any method. [] grants nothing; only an explicit '*' is a wildcard.
    const perm: any = key.permissions;
    if (perm === null || typeof perm !== 'object' || Array.isArray(perm)) return no('policy_invalid');
    // 0.4.5 RC2 (contract v1): environments is required too (missing or null is policy_invalid; RC1 read it as []). ['*'] is
    // any environment. A restricted list denies a request whose environment is omitted or not listed (RC1 skipped the check
    // when the request had no environment). [] grants no environment (contract 1.1 §5; RC2 read it as any).
    const routes = perm.routes, methods = perm.methods, envs = perm.environments;
    if (!strList(routes) || !strList(methods) || !strList(envs)) return no('policy_invalid');
    // 0.4.5 RC3 (contract 1.1, U1): an empty environments list grants no environment (RC2 read [] as any).
    if (!envs.includes('*') && !(r.environment && envs.includes(r.environment))) return no('environment_not_allowed');
    if (r.path) { const p = normalizePath(r.path); if (!p) return no('bad_path'); if (!routes.some((x) => routeMatches(x, p))) return no('route_not_allowed'); }
    if (r.method && !methods.includes('*') && !methods.includes(String(r.method).toUpperCase())) return no('method_not_allowed');
  }
  return { allowed: true, reason: 'ok', key };
}

// ------------------------------------------------------------------ sign-in + local pass (spec §6)
export interface SignInResult { valid: boolean; code: string; reason: string; address?: string; assets_held?: string[]; pass?: string; expires_at?: string; key_id?: string | null; correlation_id: string; signature_format?: string }
const REASONS: Record<string, string> = {
  ok: 'Signed in.', bad_pass: 'Not a valid pass.', route_not_allowed: 'This key is not allowed on this route.', method_not_allowed: 'This key is not allowed to use this method here.', environment_not_allowed: 'This key is not allowed in this environment.', bad_path: 'Not a valid path.', bad_resource: 'Malformed authorization request: pass a valid { path, method } or { identityOnly: true }.', unknown_challenge: 'This sign-in request is unknown or was already used. Start again.', expired: 'This sign-in request expired. Start again.',
  bad_signature: 'The signature does not match this address and message.', bad_address: 'Not a Bitcoin address we support.', not_holder: 'This wallet does not hold the token.',
  lookup_failed: 'Could not read holdings right now. Try again in a minute.', lookup_disagreement: 'Holdings sources disagree. Try again in a minute.', name_required: 'Give the name you hold.', bad_asset: 'Not a valid Bitcoin asset name.', bad_name: 'Names are 4–12 letters A–Z and do not start with A.', wrong_site: 'This pass was issued for another site.', pass_revoked: 'This pass was revoked. Sign in again.', pass_policy_changed: 'This site\'s access rules changed since you signed in. Sign in again.', bad_site: '`site` must be your origin, e.g. https://shop.example.',
  not_registered: 'This wallet is not an Approved Wallet for this site.', key_revoked: 'This key was revoked.', key_expired: 'This key has expired.', pending_approval: 'Waiting for the site admin to approve this wallet.',
  org_not_approved: 'The organization for this key is not approved.', org_required: 'This site requires keys to belong to an organization.', entitlement_revoked: 'This token no longer unlocks this site.',
  policy_expired: 'Access policy is out of date. Try again in a minute.', policy_invalid: 'Access policy is malformed, so access is denied. Fix the policy.', policy_unavailable: 'Access policy is unavailable. Try again in a minute.',
  policy_required: 'No route policy applies: a resource (path, method or environment) was given but there is no policy, or the policy has no route rules (token mode), so it cannot be explicitly permitted. Use a registered-keys policy that grants the route, or, for an identity-only check, pass { identityOnly: true } instead of a resource.',
  bad_secret: '`passSecret` must be a string of at least 32 characters.', bad_input: 'Malformed input: held must be a list of asset names.',
  policy_relaxation: 'An access policy update removes the Token requirement without a newer state version, so it was refused.',
};
const WALLETS_NEED_POLICY = 'This sign-in is for Approved Wallets, and no access policy is configured to list them.';
/** `holdings` is optional since 0.6.0: an Approved Wallets (v2) policy never reads holdings. A Token sign-in without it is lookup_failed. */
/**
 * 0.6.10: `network` = which addresses sign-in accepts: 'mainnet' (default; bc1…, 1…, 3…) or 'testnet' (testnet, signet
 * and regtest: tb1…, bcrt1…, m…, n…, 2…). Others answer bad_address. Sign-in policy only; the verifier is unchanged.
 */
export type SignInNetwork = 'mainnet' | 'testnet';
export interface SelfVerifyConfig extends SigninLogContext { store: NonceStore; holdings?: HoldingsProvider; passSecret: string; policy?: PolicySource; clockSkewSeconds?: number; network?: SignInNetwork; /** 0.6.12: the policy fingerprint for the pass (passFingerprint()); default: from `policy`. */ fingerprint?: string }
/** 0.6.10: the network of an address the decoder accepts, from its prefix; null for anything else. */
export function addressNetwork(address: string): SignInNetwork | null {
  const a = String(address ?? '').trim();
  if (/^bc1/i.test(a)) return 'mainnet';
  if (/^(tb|bcrt)1/i.test(a)) return 'testnet';
  const d = decodeAddress(a);
  if (!d) return null;
  // base58: 1… (P2PKH) and 3… (P2SH) are mainnet; m… / n… / 2… are testnet, signet and regtest.
  return /^[13]/.test(a) ? 'mainnet' : /^[mn2]/.test(a) ? 'testnet' : null;
}
/** Verify a sign-in with no call to our API (except providers/policy you chose). Fails closed on any lookup error. */
export async function verifySignIn(input: { challenge_id: string; address: string; signature: string; name?: string }, cfg: SelfVerifyConfig, now = Date.now()): Promise<SignInResult> {
  if (!cfg || !cfg.signinLog) return verifySignInCore(input, cfg, now, null);
  const ctx: SignInLogCtx = {};
  let r: SignInResult;
  try { r = await verifySignInCore(input, cfg, now, ctx); }
  catch (e: any) { await emitSignin(cfg.signinLog, { ...signInEvent(input, ctx, null), result: 'fail', code: e instanceof SelfVerifyError ? e.code : 'store_unavailable' }, cfg.request); throw e; }
  await emitSignin(cfg.signinLog, signInEvent(input, ctx, r), cfg.request);
  return r;
}
type SignInLogCtx = { rec?: ChallengeRecord; policy?: Policy | null; want?: string[] };
/** 0.6.8: the sign-in log event for one verifySignIn() answer (mode names as in the PHP drop-in). */
function signInEvent(input: any, ctx: SignInLogCtx, r: SignInResult | null): Record<string, unknown> {
  const rec = ctx.rec, pol: any = ctx.policy;
  const mode = !rec ? undefined : pol && pol.v === 2 ? 'wallets' : rec.approved_wallets ? 'wallets' : pol && pol.mode === 'registered_keys' ? 'wallets_token' : 'token';
  const code = r?.code;
  const holder = !r || !rec ? undefined : mode === 'wallets' ? 'not_checked' : code === 'ok' ? 'held' : code === 'not_holder' ? 'not_held' : code === 'lookup_failed' || code === 'lookup_disagreement' ? 'lookup_failed' : undefined;
  return {
    event: 'signin', via: 'self-verify', mode, result: r ? (r.valid ? 'pass' : 'fail') : 'fail', code,
    address: r?.address ?? (typeof input?.address === 'string' ? input.address : undefined), signature: typeof input?.signature === 'string' ? input.signature : undefined,
    pass: r?.pass, pass_expires: r?.pass ? r.expires_at : undefined,
    policy: pol ? { v: pol.v, seq: pol.seq, state_version: pol.state_version } : undefined,
    tokens_required: rec && mode !== 'wallets' ? (ctx.want || rec.assets) : undefined, tokens_held: r?.assets_held, holder_check: holder,
    nonce: rec?.nonce, nonce_issued: rec?.issued_at, nonce_expires: rec?.expires_at,
    extra: r && (r.key_id || r.signature_format) ? { key_id: r.key_id ?? null, signature_format: r.signature_format ?? null } : undefined,
  };
}
async function verifySignInCore(input: { challenge_id: string; address: string; signature: string; name?: string }, cfg: SelfVerifyConfig, now: number, ctx: SignInLogCtx | null): Promise<SignInResult> {
  const cid = String(input?.challenge_id || '');
  const out = (code: string, extra: Partial<SignInResult> = {}): SignInResult => ({ valid: code === 'ok', code, reason: REASONS[code] || code, correlation_id: cid, ...extra });
  if (!/^[0-9a-f]{32}$/.test(cid)) return out('unknown_challenge');
  const rec = await cfg.store.take(cid);                    // single use: taken even if what follows fails
  if (!rec) return out('unknown_challenge');
  if (ctx) ctx.rec = rec;
  if (now > Date.parse(rec.expires_at) + (cfg.clockSkewSeconds ?? 0) * 1000) return out('expired');
  const address = String(input.address || '').trim();
  if (!decodeAddress(address)) return out('bad_address');
  // 0.6.10: mainnet only unless network: 'testnet' (as the hosted sign-in). The verifier is unchanged.
  const net = cfg.network ?? 'mainnet';
  if (net !== 'mainnet' && net !== 'testnet') fail('bad_options', "network must be 'mainnet' or 'testnet'.", 500);
  if (addressNetwork(address) !== net) return out('bad_address');
  if (!verifyMessageSignature(address, buildMessage(rec), String(input.signature || ''))) {
    // 0.5.4: a signature refused for its format says so (a wallet sending an unsupported variant shows up at once)
    const f = signatureFormatProblem(address, String(input.signature || ''));
    return out('bad_signature', f ? { address, signature_format: f, reason: `Unsupported signature format: ${FORMAT_PROBLEMS[f]}` } : { address });
  }
  // 0.6.0: an Approved Wallets challenge needs a policy that lists the wallets.
  if (rec.approved_wallets === true && !cfg.policy) return out('policy_required', { address, reason: WALLETS_NEED_POLICY });
  let policy: Policy | null = null;
  if (cfg.policy) { try { policy = await cfg.policy.get(); } catch (e: any) { return out(e?.code === 'policy_expired' || e?.code === 'policy_invalid' ? e.code : 'policy_unavailable', { address }); } }
  if (ctx) ctx.policy = policy;
  // 0.6.0: a v2 policy (Approved Wallets) decides on its key list alone: holdings are never read, the challenge's assets
  // and name are ignored and the pass carries no assets. The policy is validated before anything relies on v 2.
  if (policy && (policy as any).v === 2) {
    try { validatePolicy(policy, now); } catch (e: any) { return out(e?.code === 'policy_expired' ? 'policy_expired' : 'policy_invalid', { address }); }
    const ev = evaluate(policy, { address, held: [], identityOnly: true, now });
    if (!ev.allowed) return out(ev.reason, { address, assets_held: [] });
    if (!ev.key || typeof ev.key.id !== 'string' || !ev.key.id) return out('not_registered', { address, assets_held: [] });
    const ttl = passTtl(rec.pass_ttl_s, ev.key, policy, now);
    const exp = now + ttl * 1000;
    const pass = issuePass({ sub: address, h: [], k: ev.key.id, n: cid, s: rec.site, i: now, e: exp, f: signInFingerprint(cfg, policy) }, cfg.passSecret); // 0.6.12
    return out('ok', { address, assets_held: [], pass, expires_at: iso(exp), key_id: ev.key.id });
  }
  // An Approved Wallets challenge under a policy that requires a Token: there is no Token to check.
  if (rec.approved_wallets === true) return out('not_holder', { address, assets_held: [] });
  const want = [...rec.assets];
  // 0.5.0 RC6 (S1, option A): "any name on Bitcoin" means a registered name (4-12 letters A-Z, not starting with A) that
  // this address OWNS, as on hosted sign-in. RC5 accepted any asset name (numeric A… assets included, which anyone can issue
  // for the network fee) with any positive balance. A name that is not a registered name answers bad_name, like hosted
  // (RC5 S3 answered bad_asset for malformed ones; it still never throws).
  let anyName: string | null = null;
  if (rec.any_name) {
    if (input.name === undefined || input.name === null || input.name === '') { if (!want.length) return out('name_required', { address }); }
    else { const n = typeof input.name === 'string' ? asciiUpper(asciiTrim(input.name)) : ''; if (!NAMED.test(n)) return out('bad_name', { address }); anyName = n; if (!want.includes(n)) want.push(n); }
  }
  let h: Record<string, Holding>;
  if (ctx) ctx.want = [...want];
  if (!cfg.holdings) return out('lookup_failed', { address });
  try { h = await cfg.holdings.holdings(address, want); } catch (e: any) { return out(e?.code === 'lookup_disagreement' ? 'lookup_disagreement' : 'lookup_failed', { address }); }
  // The site's listed assets count with any positive balance; the "any name" only when owned.
  const held = want.filter((a) => h?.[a]?.held === true && (rec.assets.includes(a) || (a === anyName && h[a].how === 'owner')));
  if (!held.length) return out('not_holder', { address, assets_held: [] });
  let keyId: string | null = null, ttl = rec.pass_ttl_s;
  if (policy) {
    const ev = evaluate(policy, { address, held, identityOnly: true, now });
    if (!ev.allowed) return out(ev.reason, { address, assets_held: held });
    if (ev.key) { keyId = ev.key.id; ttl = passTtl(ttl, ev.key, policy, now); }
  }
  const exp = now + ttl * 1000;
  const pass = issuePass({ sub: address, h: held, k: keyId, n: cid, s: rec.site, i: now, e: exp, f: signInFingerprint(cfg, policy) }, cfg.passSecret); // 0.6.12
  return out('ok', { address, assets_held: held, pass, expires_at: iso(exp), key_id: keyId });
}

/** Pass lifetime: the challenge's, capped by the key's (or the policy default for its owner type) and the key's expiry. */
function passTtl(ttl: number, key: PolicyKey, policy: Policy, now: number): number {
  const kt = key.pass_ttl_s || (key.owner_type === 'agent' ? policy.settings?.agent_pass_ttl_s : policy.settings?.default_pass_ttl_s);
  if (kt) ttl = Math.min(ttl, kt);
  if (key.expires_at) ttl = Math.min(ttl, Math.max(60, Math.floor((Date.parse(key.expires_at) - now) / 1000)));
  return ttl;
}

// local pass: tl3.<base64url(json)>.<base64url(hmac-sha256)>, keyed by YOUR secret (never ours)
const enc = (b: Uint8Array | string) => Buffer.from(typeof b === 'string' ? te.encode(b) : b).toString('base64url');
/**
 * 0.6.12: the text a local pass's policy fingerprint is the hash of (the same as the PHP drop-in's
 * tokenlock_sv_pass_fingerprint_text). `mode`: 'token' | 'wallets' | 'wallets_token' (default from the policy: none or a
 * token-mode policy is 'token', v 2 'wallets', other registered_keys 'wallets_token'). `tokens` / `anyName`: the Token(s)
 * the site requires (default: the policy's `assets` / `any_name`); Approved Wallets requires none. Token names are
 * normalized and sorted, so case and order never change it. The list is every key of a registered_keys policy as
 * "address status", sorted.
 */
export function passFingerprintText(policy: Policy | null | undefined, o: { tokens?: string[]; anyName?: boolean; mode?: 'token' | 'wallets' | 'wallets_token' } = {}): string {
  const p: any = policy && typeof policy === 'object' ? policy : null;
  const mode = o.mode ?? (!p || p.mode !== 'registered_keys' ? 'token' : p.v === 2 ? 'wallets' : 'wallets_token');
  const raw = o.tokens ?? (p && Array.isArray(p.assets) ? p.assets : []);
  let any = o.anyName ?? (!!p && p.any_name === true);
  const t = new Set<string>();
  if (mode !== 'wallets') { for (const a of raw) if (typeof a === 'string') { let n = a; try { n = normalizeAsset(a); } catch { /* kept as written */ } t.add(n); } } else any = false;
  const byBytes = (x: string, y: string) => (x < y ? -1 : x > y ? 1 : 0);
  const tokens = [...t].sort(byBytes);
  const w: string[] = p && p.mode === 'registered_keys' && Array.isArray(p.keys)
    ? p.keys.filter((k: any) => k && typeof k === 'object').map((k: any) => (typeof k.address === 'string' ? k.address : '') + ' ' + (typeof k.status === 'string' ? k.status : '')).sort(byBytes) : [];
  return `tokenlock pass policy v1\nmode ${mode}\ntokens ${tokens.join(',')}\nany_name ${any ? 'yes' : 'no'}\nwallets ${w.length}` + (w.length ? '\n' + w.join('\n') : '');
}
/** 0.6.12: the policy fingerprint of a local pass (`f`): the first 32 hex of SHA-256 of passFingerprintText(). */
export function passFingerprint(policy: Policy | null | undefined, o: { tokens?: string[]; anyName?: boolean; mode?: 'token' | 'wallets' | 'wallets_token' } = {}): string {
  return createHash('sha256').update(passFingerprintText(policy, o), 'utf8').digest('hex').slice(0, 32);
}
const FP_RE = /^[0-9a-f]{32}$/;
function signInFingerprint(cfg: { fingerprint?: string }, policy: Policy | null): string {
  if (cfg.fingerprint !== undefined) { if (typeof cfg.fingerprint !== 'string' || !FP_RE.test(cfg.fingerprint)) fail('bad_options', '`fingerprint` must be 32 lower-case hex characters (passFingerprint()).', 500); return cfg.fingerprint; }
  return passFingerprint(policy);
}

export function issuePass(p: { sub: string; h: string[]; k: string | null; n: string; s: string; i: number; e: number; r?: number; f?: string }, secret: string) {
  if (!secret || secret.length < 32) fail('bad_secret', '`passSecret` must be at least 32 characters.', 500);
  const body = enc(JSON.stringify({ v: 1, ...p }));
  return `tl3.${body}.${createHmac('sha256', secret).update('tl3.' + body).digest('base64url')}`;
}
// valid: true with allowed: false is only ever answered AFTER the pass was verified (authentic, unexpired, access still
// granted) and the route/method/environment rule said no. 0.4.3 also listed bad_path here, and the path is checked before
// the pass, so a garbage token with a malformed path answered valid: true (found by the 0.4.4 widened audit).
const SCOPE = new Set(['route_not_allowed', 'method_not_allowed', 'environment_not_allowed']);
/**
 * Check a local pass. `valid` = authentic, unexpired and access still granted; `allowed` also covers this resource.
 * Identity only (no `resource`): `policy` is optional. With a `resource` ({ path, method, environment }) a `policy` is
 * required, because route, method and environment rules live in the policy: without one the answer is
 * `{ valid: false, allowed: false, code: 'policy_required' }` (a configuration error, never an allow). Since 0.4.0 the same
 * applies to a token-mode policy (registered keys off): it has no route rules, so a resource is never "explicitly permitted".
 * `identity_valid: true` on those answers means the pass itself (and, in token mode, the token) is still good.
 */
function tokenModeIdentity(pol: Policy, p: any, now: number): boolean { return evaluate(pol, { address: p.sub, held: p.h, identityOnly: true, now }).allowed; }
const LOCAL_PASS_KEYS = ['passSecret', 'policy', 'resource', 'identityOnly', 'now', 'site', 'revokedBefore', 'fingerprint'];
/**
 * 0.5.0 RC6: `site` (your origin, as given to createChallenge) binds the check to this site: a pass issued for another
 * site (which can only verify here if both sites share a passSecret) answers wrong_site and is never valid. Optional for
 * compatibility; recommended whenever more than one site could hold the same passSecret. Use one passSecret per site.
 */
type LocalPassAnswer = { valid: boolean; allowed: boolean; code: string; reason: string; identity_valid?: boolean; address?: string; assets_held?: string[]; expires_at?: string; key_id?: string | null };
/**
 * 0.6.8: with `signinLog` (and optionally `request`), a refused pass is logged as `pass_rejected` (a pass that is
 * allowed is not logged: that would be one line per page view). Both keys are taken off before the check below, so
 * they never change its answer.
 */
export async function verifyLocalPass(token: string, o: { passSecret: string; policy?: PolicySource; resource?: Resource | null; identityOnly?: true; now?: number; site?: string; revokedBefore?: string | number; fingerprint?: string } & SigninLogContext): Promise<LocalPassAnswer> {
  if (!o || typeof o !== 'object' || Array.isArray(o) || !(own(o, 'signinLog') || own(o, 'request'))) return verifyLocalPassCore(token, o);
  const { signinLog, request, ...rest } = o;
  const v = await verifyLocalPassCore(token, rest as any);
  if (!(v.valid && v.allowed) && typeof token === 'string' && token !== '') {
    await emitSignin(signinLog, { event: 'pass_rejected', via: 'self-verify', result: 'fail', code: v.code, address: v.address, pass: token, extra: (rest as any).resource && typeof (rest as any).resource === 'object' ? { resource_path: String((rest as any).resource.path ?? ''), resource_method: String((rest as any).resource.method ?? '') } : undefined }, request);
  }
  return v;
}
/** 0.6.10: `revokedBefore` as ms: an ISO 8601 time with a zone (Z or ±hh:mm) or ms since the epoch; else null. */
export function revokedBeforeMs(v: unknown): number | null {
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})$/.test(v)) return null;
  const t = Date.parse(v); return Number.isFinite(t) ? t : null;
}
async function verifyLocalPassCore(token: string, o: { passSecret: string; policy?: PolicySource; resource?: Resource | null; identityOnly?: true; now?: number; site?: string; revokedBefore?: string | number; fingerprint?: string }): Promise<LocalPassAnswer> {
  const early = (code: string) => ({ valid: false, allowed: false, code, reason: REASONS[code] || code }); // before the pass is verified: never valid
  const no = (code: string, extra = {}) => ({ valid: SCOPE.has(code), allowed: false, code, reason: REASONS[code] || code, ...extra });
  // 0.4.3: the authorization request is explicit. { identityOnly: true } (and no resource) is an identity-only check; a
  // resource must pass the shared schema; anything else (no resource, unknown option, malformed resource) is refused.
  if (!o || typeof o !== 'object' || Array.isArray(o)) return early('bad_resource');
  for (const k of Object.keys(o)) if (!LOCAL_PASS_KEYS.includes(k)) return early('bad_resource');
  // 0.4.4: the HMAC key is checked like issuePass() checks it. 0.4.3 used whatever it was given, so passSecret: '' (an
  // unset environment variable) verified passes anyone can forge with an empty key.
  if (typeof o.passSecret !== 'string' || o.passSecret.length < 32) return early('bad_secret');
  let site: string | null = null;
  if (own(o, 'site')) { site = siteOrigin(o.site); if (!site) return early('bad_site'); }
  // 0.6.10: passes issued before `revokedBefore` are refused (pass_revoked); an unreadable value is refused too.
  let revoked: number | null = null;
  if (o.revokedBefore !== undefined && o.revokedBefore !== '') { revoked = revokedBeforeMs(o.revokedBefore); if (revoked === null) return early('bad_resource'); }
  // 0.6.12: `fingerprint` (passFingerprint()): the policy fingerprint the pass must carry; default: the one of `policy`.
  if (o.fingerprint !== undefined && (typeof o.fingerprint !== 'string' || !FP_RE.test(o.fingerprint))) return early('bad_resource');
  let req: Resource | null;
  if (own(o, 'identityOnly')) { if (o.identityOnly !== true || o.resource !== undefined) return early('bad_resource'); req = null; }
  else { try { req = validateResource(o.resource, 'verifyLocalPass'); } catch (e: any) { return early(e?.code === 'bad_path' ? 'bad_path' : 'bad_resource'); } if (!req) return early('bad_resource'); }
  const m = /^tl3\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{43})$/.exec(String(token || ''));
  if (!m) return early('bad_pass');
  const want = createHmac('sha256', o.passSecret).update('tl3.' + m[1]).digest();
  const got = Buffer.from(m[2], 'base64url');
  if (got.length !== want.length || !timingSafeEqual(got, want)) return early('bad_pass');
  let p: any; try { p = JSON.parse(Buffer.from(m[1], 'base64url').toString('utf8')); } catch { return early('bad_pass'); }
  if (!p || typeof p !== 'object') return early('bad_pass');
  if (site !== null && p.s !== site) return early('wrong_site');
  if (revoked !== null && !(Number.isInteger(p.i) && p.i >= revoked)) return early('pass_revoked');
  const now = o.now === undefined ? Date.now() : o.now;
  if (typeof now !== 'number' || !Number.isFinite(now)) return early('bad_input');
  if (!(p.e > now)) return early('expired');
  const base = { address: p.sub, assets_held: p.h, expires_at: iso(p.e), key_id: p.k ?? null };
  // 0.6.12: the pass is bound to the policy in force when it was issued (mode, required Token(s), Approved Wallets list
  // with each key's status). Any change, or a pass without `f` (0.6.11 and older), means: sign in again
  // (pass_policy_changed, never valid). The policy's own refusals keep their codes; a pass that would be allowed, or only
  // refused for this page, is refused with pass_policy_changed instead. The HMAC covers `f`, so an edited `f` is bad_pass.
  // 0.6.12 follow-up: f must be 32 lower-case hex characters before the constant-time compare (equal byte lengths, so
  // timingSafeEqual never throws); anything else is a refusal, as PHP's hash_equals on strings.
  const policyChanged = (pol: Policy | null) => { const want = o.fingerprint ?? passFingerprint(pol); return typeof p.f !== 'string' || !FP_RE.test(p.f) || !timingSafeEqual(Buffer.from(p.f, 'utf8'), Buffer.from(want, 'utf8')); };
  if (o.policy) {
    let pol: Policy; try { pol = await o.policy.get(); } catch (e: any) { return no(e?.code === 'policy_expired' || e?.code === 'policy_invalid' ? e.code : 'policy_unavailable', base); }
    // evaluate() checks the policy's shape and validity window against `now` first (0.4.4), then the mode: a token-mode
    // policy has no route rules, so a resource is policy_required (0.4.0).
    const ev = evaluate(pol, req ? { address: p.sub, held: p.h, resource: req, now } : { address: p.sub, held: p.h, identityOnly: true, now });
    if (ev.reason === 'policy_required') {
      if (policyChanged(pol)) return early('pass_policy_changed');
      return { valid: false, allowed: false, identity_valid: tokenModeIdentity(pol, p, now), code: 'policy_required', reason: REASONS.policy_required, ...base };
    }
    if (!ev.allowed) { if (SCOPE.has(ev.reason) && policyChanged(pol)) return early('pass_policy_changed'); return no(ev.reason, base); }
    if (pol.mode === 'registered_keys' && (ev.key?.id ?? null) !== (p.k ?? null)) return no('not_registered', base); // pass bound to its key
    if (policyChanged(pol)) return early('pass_policy_changed');
  } else if (req != null) {
    // 0.3.2 returned allowed: true here, which read as "route, method and environment were checked". They were not.
    if (policyChanged(null)) return early('pass_policy_changed');
    return { valid: false, allowed: false, identity_valid: true, code: 'policy_required', reason: REASONS.policy_required, ...base };
  } else if (policyChanged(null)) return early('pass_policy_changed');
  return { valid: true, allowed: true, code: 'ok', reason: 'Allowed.', ...base };
}

// r37: Token checks on your own server (balance-server presets, your own node, fallback / agree) and the Token only /
// Approved Wallets + TOKEN sign-in helper with an onSignin hook. Kept in their own files to keep this one unchanged.
export * from './token-check.js';
export * from './token-signin.js';
export { localApprovedWallets, type LocalApprovedWalletsOptions, type ApprovedWalletsMode } from './approved-wallets.js'; // 0.6.11
export { approvedWalletsText, parseApprovedWalletsSignature, type ApprovedWalletsTextInput } from './approved-wallets.js'; // 0.6.12
export * from './serverless.js'; // 0.6.15: serverless helpers (origin, cookie Path, live policy, no-store, admin log sign-in)
