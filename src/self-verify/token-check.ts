// TOKENLOCK Token checks on your own server (SDK 0.6.x, r37): the same balance-server rules as the PHP drop-in 0.6.9
// (php/tokenlock/token-check.php). Used by Token only and Approved Wallets + TOKEN self-verify when the site does its
// own checks. Fetch only: no node: imports here, so this file also runs in Cloudflare Workers and other edge runtimes.
//
// Servers: presets ('tokenlock' (default), 'counterparty', 'xcp.io', 'tokenscan'), your own node, or any JSON URL.
// 'fallback' (default): ask in order, the first answer wins. 'agree': N servers must answer and agree.
// Every failure (timeout, error status, any redirect, oversized or unreadable answer) is "no answer". When not enough
// servers answer, the check fails closed: balance_unavailable (or balance_disagreement). Never a pass on an error.
import { sha256 } from '@noble/hashes/sha2.js';

export type ServerType = 'tokenlock' | 'counterparty-v2' | 'counterparty-v1' | 'tokenscan' | 'template';
export interface BalanceServer {
  preset?: PresetName;
  type?: ServerType;
  url?: string;
  name?: string;
  timeoutMs?: number;
  /** Header for a private node. `env` names an environment variable (read at request time); `value` is the literal. Never logged. */
  auth?: { header: string; env?: string; value?: string };
  /** Plain http:// only for localhost / private IPs (your own node on the same network). */
  allowHttp?: boolean;
  /** template only: dot path to the quantity; '*' walks a list and the values add up, e.g. 'result.*.quantity_normalized'. */
  quantityPath?: string;
  quantityFormat?: 'normalized' | 'raw';
  divisible?: boolean;
}
export type PresetName = 'tokenlock' | 'counterparty' | 'xcp.io' | 'tokenscan';
export const PRESETS: Readonly<Record<PresetName, { type: ServerType; url: string }>> = Object.freeze({
  tokenlock: Object.freeze({ type: 'tokenlock', url: 'https://tokenlock.ai' }),
  counterparty: Object.freeze({ type: 'counterparty-v2', url: 'https://api.counterparty.io:4000' }),
  'xcp.io': Object.freeze({ type: 'counterparty-v2', url: 'https://api.xcp.io' }),
  tokenscan: Object.freeze({ type: 'tokenscan', url: 'https://tokenscan.io/api' }),
});
export interface BalanceCache { get(key: string): Promise<string | null> | string | null; set(key: string, value: string, ttlSeconds: number): Promise<void> | void }
export interface TokenCheckOptions {
  servers?: PresetName | BalanceServer | (PresetName | BalanceServer)[];
  strategy?: 'fallback' | 'agree';
  agree?: number;
  /** The smallest qualifying quantity: one value for every asset, or per asset. Default: any amount above 0. */
  min?: string | number | Record<string, string | number>;
  timeoutMs?: number;
  /** Positive answers only, 0-300 s (default 60). In-memory per instance unless `cache` is given (e.g. KV / Redis). */
  cacheSeconds?: number;
  cache?: BalanceCache;
  unconfirmed?: boolean;
  /** Tests / custom transports. Default: globalThis.fetch with redirect 'manual'. */
  fetch?: (url: string, init?: any) => Promise<any>;
  /** Where `auth.env` is read from (default: process.env when it exists). Workers: pass `env`. */
  env?: Record<string, string | undefined>;
}
export interface CheckMeta { servers: string[]; failed: Record<string, string>; cached: boolean; code: string | null }
export interface BalanceHolding { held: boolean; how: 'balance' | 'owner' | null; quantity: string | null }

export class TokenCheckError extends Error {
  constructor(public code: 'balance_unavailable' | 'balance_disagreement' | 'bad_options', message: string, public meta?: CheckMeta) { super(message); }
}
class NoAnswer extends Error {}
const no = (why: string): never => { throw new NoAnswer(why); };

const MAX_BYTES = 1 << 20;
const V2_LIMIT = 500, V2_MAX_PAGES = 10;
const NAMED = /^[B-Z][A-Z]{3,11}$/, NUMERIC = /^A\d{12,21}$/, SUB = /^([B-Z][A-Z]{3,11}|A\d{12,21})\.[a-zA-Z0-9.\-_@!]{1,200}$/;

/** Upper-case base name; a subasset keeps its child part. null when not a valid asset name. */
export function tokenCheckAsset(raw: unknown): string | null {
  let a = typeof raw === 'string' ? raw.replace(/^[ \t\n\r\v]+|[ \t\n\r\v]+$/g, '') : '';
  const dot = a.indexOf('.');
  a = dot > 0 ? a.slice(0, dot).replace(/[a-z]+/g, (m) => m.toUpperCase()) + a.slice(dot) : a.replace(/[a-z]+/g, (m) => m.toUpperCase());
  return NAMED.test(a) || NUMERIC.test(a) || SUB.test(a) ? a : null;
}
/** "1.5" / 3 → units x 1e8 (BigInt). null when not an exact non-negative decimal with at most 8 places. */
export function toUnits(v: unknown): bigint | null {
  let s: string;
  if (typeof v === 'number') {
    if (!Number.isFinite(v) || v < 0 || v >= 1e21) return null;
    s = v.toFixed(8).replace(/0+$/, '').replace(/\.$/, '');
  } else if (typeof v === 'string') s = v.trim();
  else return null;
  const m = /^(\d{1,30})(?:\.(\d{1,8}))?$/.exec(s);
  return m ? BigInt(m[1]) * 100000000n + BigInt((m[2] || '').padEnd(8, '0') || '0') : null;
}
export function unitsToDec(u: bigint): string {
  const s = u.toString().padStart(9, '0');
  const frac = s.slice(-8).replace(/0+$/, '');
  return s.slice(0, -8).replace(/^0+(?=\d)/, '') + (frac ? '.' + frac : '');
}
/** host[:port] of a URL (no path, query or credentials), for logs. */
export function serverHost(url: string): string {
  try { const u = new URL(url); return u.hostname.toLowerCase() + (u.port && u.port !== '443' ? ':' + u.port : ''); } catch { return 'unknown'; }
}
function localHost(h: string): boolean {
  h = h.replace(/^\[|\]$/g, '').toLowerCase();
  if (h === 'localhost' || h === '::1') return true;
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(h);
  if (!m) return /^f[cd][0-9a-f]{2}:/.test(h);
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

type Server = Omit<BalanceServer, 'type' | 'url'> & { type: ServerType; url: string };
export interface TokenCheckSettings { servers: Server[]; strategy: 'fallback' | 'agree'; agree: number; min: Record<string, bigint>; timeoutMs: number; cacheSeconds: number; unconfirmed: boolean; cache: BalanceCache; fetch: (url: string, init?: any) => Promise<any>; env: Record<string, string | undefined> }

const bad = (m: string): never => { throw new TokenCheckError('bad_options', m); };
function server(s: PresetName | BalanceServer, i: number): Server {
  if (typeof s === 'string') { const p = (PRESETS as any)[s]; if (!p) bad(`servers[${i}]: unknown preset '${s}'. Presets: ${Object.keys(PRESETS).join(', ')}.`); return { ...p, name: s }; }
  if (!s || typeof s !== 'object') bad(`servers[${i}] must be a preset name or an object.`);
  const known = ['preset', 'type', 'url', 'name', 'timeoutMs', 'auth', 'allowHttp', 'quantityPath', 'quantityFormat', 'divisible'];
  for (const k of Object.keys(s)) if (!known.includes(k)) bad(`servers[${i}]: unknown key '${k}'.`);
  let x: any = { ...s };
  if (x.preset !== undefined) { const p = (PRESETS as any)[x.preset]; if (!p) bad(`servers[${i}]: unknown preset '${x.preset}'.`); x = { ...p, ...x }; delete x.preset; }
  if (!['tokenlock', 'counterparty-v2', 'counterparty-v1', 'tokenscan', 'template'].includes(x.type)) bad(`servers[${i}]: 'type' must be tokenlock, counterparty-v2, counterparty-v1, tokenscan or template.`);
  let u: URL | null = null; try { u = new URL(String(x.url)); } catch { /* below */ }
  if (!u || u.username || u.password || u.hash || /[\s\x00-\x1f]/.test(String(x.url))) bad(`servers[${i}]: 'url' must be an https:// URL with no user:password (use 'auth').`);
  if (u!.protocol !== 'https:' && !(u!.protocol === 'http:' && x.allowHttp === true && localHost(u!.hostname))) bad(`servers[${i}]: 'url' must be https:// (http:// only with allowHttp for localhost or a private IP).`);
  if (x.type === 'template') {
    if (!String(x.url).includes('{address}')) bad(`servers[${i}]: a template 'url' must contain {address}.`);
    if (typeof x.quantityPath !== 'string' || !/^[A-Za-z0-9_\-]+(\.([A-Za-z0-9_\-]+|\*))*$/.test(x.quantityPath)) bad(`servers[${i}]: a template needs 'quantityPath', e.g. 'result.*.quantity_normalized'.`);
    if (x.quantityFormat !== undefined && x.quantityFormat !== 'normalized' && x.quantityFormat !== 'raw') bad(`servers[${i}]: 'quantityFormat' must be 'normalized' or 'raw'.`);
    if (x.quantityFormat === 'raw' && typeof x.divisible !== 'boolean') bad(`servers[${i}]: 'quantityFormat' 'raw' needs 'divisible' true or false.`);
  } else if (x.quantityPath !== undefined || x.quantityFormat !== undefined) bad(`servers[${i}]: 'quantityPath' / 'quantityFormat' are only for type 'template'.`);
  if (x.timeoutMs !== undefined && !(Number.isInteger(x.timeoutMs) && x.timeoutMs >= 500 && x.timeoutMs <= 15000)) bad(`servers[${i}]: 'timeoutMs' must be 500-15000.`);
  if (x.auth !== undefined) {
    const a = x.auth;
    if (!a || typeof a.header !== 'string' || !/^[A-Za-z0-9-]{1,60}$/.test(a.header) || (a.env === undefined) === (a.value === undefined)
      || (a.env !== undefined && !/^[A-Za-z_][A-Za-z0-9_]{0,100}$/.test(a.env)) || (a.value !== undefined && (typeof a.value !== 'string' || /[\r\n]/.test(a.value)))) bad(`servers[${i}]: 'auth' must be { header, env } or { header, value }.`);
  }
  return { ...x, name: x.name ?? serverHost(x.url) };
}

/** Check and normalize options (throws TokenCheckError 'bad_options'). */
export function tokenCheckSettings(o: TokenCheckOptions = {}): TokenCheckSettings {
  const known = ['servers', 'strategy', 'agree', 'min', 'timeoutMs', 'cacheSeconds', 'cache', 'unconfirmed', 'fetch', 'env'];
  for (const k of Object.keys(o)) if (!known.includes(k)) bad(`unknown option '${k}'.`);
  const raw = o.servers ?? 'tokenlock';
  const list = typeof raw === 'string' || !Array.isArray(raw) ? [raw] : raw;
  if (!list.length || list.length > 8) bad("'servers' must list 1 to 8 servers.");
  const servers = list.map(server);
  const strategy = o.strategy ?? 'fallback';
  if (strategy !== 'fallback' && strategy !== 'agree') bad("'strategy' must be 'fallback' or 'agree'.");
  let agree = 1;
  if (strategy === 'agree') { agree = o.agree ?? 2; if (!Number.isInteger(agree) || agree < 2 || agree > servers.length) bad(`'agree' must be 2 to ${servers.length}.`); }
  else if (o.agree !== undefined) bad("'agree' needs strategy 'agree'.");
  const min: Record<string, bigint> = {};
  if (o.min !== undefined) {
    const m = typeof o.min === 'object' ? o.min : { '*': o.min };
    for (const [k, v] of Object.entries(m)) {
      const u = toUnits(typeof v === 'number' ? (Number.isInteger(v) ? String(v) : v) : v);
      const key = k === '*' ? '*' : tokenCheckAsset(k);
      if (u === null || u === 0n || key === null) bad("'min' must be a quantity above 0 (e.g. '1' or '0.5') or a map of asset => quantity.");
      min[key!] = u!;
    }
  }
  const timeoutMs = o.timeoutMs ?? 3000;
  if (!(Number.isInteger(timeoutMs) && timeoutMs >= 500 && timeoutMs <= 15000)) bad("'timeoutMs' must be 500-15000.");
  const cacheSeconds = o.cacheSeconds ?? 60;
  if (!(Number.isInteger(cacheSeconds) && cacheSeconds >= 0 && cacheSeconds <= 300)) bad("'cacheSeconds' must be 0-300.");
  const f = o.fetch ?? (globalThis as any).fetch;
  if (typeof f !== 'function') bad('no fetch available: pass `fetch`.');
  const env = o.env ?? ((globalThis as any).process?.env || {});
  return { servers, strategy, agree, min, timeoutMs, cacheSeconds, unconfirmed: o.unconfirmed === true, cache: o.cache ?? memoryBalanceCache(), fetch: f, env };
}

/** In-memory positive-answer cache (per process / isolate). */
export function memoryBalanceCache(max = 10_000): BalanceCache {
  const m = new Map<string, { v: string; until: number }>();
  return {
    get(k) { const x = m.get(k); if (!x) return null; if (x.until <= Date.now()) { m.delete(k); return null; } return x.v; },
    set(k, v, ttl) { if (m.size >= max) m.delete(m.keys().next().value as string); m.set(k, { v, until: Date.now() + ttl * 1000 }); },
  };
}

async function readCapped(r: any): Promise<string> {
  const reader = r.body?.getReader?.();
  if (!reader) { const t = await r.text(); if (t.length > MAX_BYTES) no('too_large'); return t; }
  const chunks: Uint8Array[] = []; let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.byteLength;
    if (n > MAX_BYTES) { try { await reader.cancel(); } catch { /* ignore */ } no('too_large'); }
    chunks.push(value);
  }
  const all = new Uint8Array(n); let off = 0; for (const c of chunks) { all.set(c, off); off += c.byteLength; }
  return new TextDecoder().decode(all);
}

async function request(n: TokenCheckSettings, srv: Server, method: 'GET' | 'POST', url: string, body?: string): Promise<any> {
  const headers: Record<string, string> = { accept: 'application/json' };
  if (srv.auth) {
    const v = srv.auth.value ?? n.env[srv.auth.env!];
    if (typeof v !== 'string' || !v || /[\r\n]/.test(v)) no('auth_missing'); // never an unauthenticated retry
    headers[srv.auth.header] = v as string;
  }
  if (method === 'POST') headers['content-type'] = 'application/json';
  const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), srv.timeoutMs ?? n.timeoutMs);
  try {
    let r: any;
    try { r = await n.fetch(url, { method, headers, body, redirect: 'manual', signal: ctl.signal }); } catch { no(ctl.signal.aborted ? 'timeout' : 'network'); }
    if (r.type === 'opaqueredirect' || (r.status >= 300 && r.status < 400)) no('redirect');
    if (r.status < 200 || r.status >= 300) no('status_' + r.status);
    let text: string;
    try { text = await readCapped(r); } catch (e) { if (e instanceof NoAnswer) throw e; no(ctl.signal.aborted ? 'timeout' : 'network'); }
    if (!text!) no('empty');
    let j: any; try { j = JSON.parse(text!); } catch { no('bad_json'); }
    if (!j || typeof j !== 'object') no('bad_json');
    return j;
  } finally { clearTimeout(t); }
}

const unconfirmedRow = (row: any) => row.confirmed === false || row.unconfirmed === true || row.status === 'unconfirmed';
/** A Counterparty balance row → units, or null when it cannot be read exactly. */
export function rowUnits(row: any): bigint | null {
  if (row.quantity_normalized !== undefined && row.quantity_normalized !== null) return toUnits(row.quantity_normalized);
  const q = typeof row.quantity === 'number' ? (Number.isSafeInteger(row.quantity) && row.quantity >= 0 ? String(row.quantity) : null) : typeof row.quantity === 'string' && /^\d{1,30}$/.test(row.quantity.trim()) ? row.quantity.trim() : null;
  if (q === null) return null;
  if (row.divisible === true || row.divisible === 1) return BigInt(q);
  if (row.divisible === false || row.divisible === 0) return BigInt(q) * 100000000n;
  return null;
}
type Bal = Map<string, bigint | null>;
function addRow(bal: Bal, row: any, u: bigint | null) {
  for (const k of [row.asset, row.asset_longname]) {
    if (typeof k !== 'string' || !k) continue;
    if (bal.has(k) && bal.get(k) === null) continue;
    bal.set(k, u === null ? null : (bal.get(k) ?? 0n) + u); // address + UTXO-attached rows add up
  }
}
async function fetchV2(n: TokenCheckSettings, srv: Server, address: string): Promise<Bal> {
  const base = srv.url.replace(/\/+$/, ''); const bal: Bal = new Map(); const seen = new Set<string>();
  let cursor: string | null = null, offset: number | null = null;
  for (let page = 0; page < V2_MAX_PAGES; page++) {
    const q = new URLSearchParams({ limit: String(V2_LIMIT), verbose: 'true' });
    if (cursor !== null) q.set('cursor', cursor); else if (offset !== null) q.set('offset', String(offset));
    const b = await request(n, srv, 'GET', `${base}/v2/addresses/${encodeURIComponent(address)}/balances?${q}`);
    if (b.error || !Array.isArray(b.result)) no('malformed');
    for (const row of b.result) {
      if (!row || typeof row !== 'object' || typeof row.asset !== 'string') no('malformed');
      if (!n.unconfirmed && unconfirmedRow(row)) continue;
      addRow(bal, row, rowUnits(row));
    }
    if (!b.result.length) return bal;
    if (b.next_cursor !== undefined && b.next_cursor !== null && b.next_cursor !== '') {
      const k = String(b.next_cursor); if (seen.has(k)) no('malformed'); seen.add(k); cursor = k; continue;
    }
    if (b.next_offset !== undefined && b.next_offset !== null && b.next_offset !== '') {
      const x = Number(b.next_offset); if (!Number.isSafeInteger(x) || x <= (offset ?? 0)) no('malformed'); offset = x; continue;
    }
    return bal;
  }
  return no('incomplete');
}
async function fetchV1(n: TokenCheckSettings, srv: Server, address: string, assets: string[]): Promise<Bal> {
  const rpc = async (method: string, params: any) => {
    const b = await request(n, srv, 'POST', srv.url, JSON.stringify({ jsonrpc: '2.0', id: 0, method, params }));
    if (b.error || !Array.isArray(b.result)) no('malformed');
    return b.result as any[];
  };
  const div = new Map<string, unknown>();
  for (const r of await rpc('get_asset_info', { assets })) if (r && typeof r.asset === 'string' && r.divisible !== undefined) div.set(r.asset, r.divisible);
  const rows = await rpc('get_balances', { filters: [{ field: 'address', op: '==', value: address }, { field: 'asset', op: 'IN', value: assets }], filterop: 'AND' });
  const bal: Bal = new Map();
  for (const row of rows) {
    if (!row || typeof row.asset !== 'string') no('malformed');
    if (row.address !== undefined && row.address !== address) continue;
    const d = div.get(row.asset);
    addRow(bal, row, rowUnits({ quantity: row.quantity, divisible: d === undefined ? null : Boolean(d) }));
  }
  return bal;
}
function walk(v: any, path: string): any[] {
  let cur = [v];
  for (const seg of path.split('.')) {
    const next: any[] = [];
    for (const c of cur) {
      if (seg === '*') { if (!Array.isArray(c)) no('malformed'); next.push(...c); }
      else if (c && typeof c === 'object' && Object.prototype.hasOwnProperty.call(c, seg)) next.push(c[seg]);
      else no('malformed'); // missing = unreadable, never zero
    }
    cur = next;
  }
  return cur;
}
async function fetchTemplate(n: TokenCheckSettings, srv: Server, address: string, assets: string[]): Promise<Bal> {
  const bal: Bal = new Map(); const raw = srv.quantityFormat === 'raw';
  for (const a of assets) {
    const b = await request(n, srv, 'GET', srv.url.replace(/\{address\}/g, encodeURIComponent(address)).replace(/\{asset\}/g, encodeURIComponent(a)));
    let sum = 0n;
    for (const q of walk(b, srv.quantityPath!)) {
      const u = raw ? rowUnits({ quantity: q, divisible: srv.divisible }) : rowUnits({ quantity_normalized: q });
      if (u === null) no('malformed');
      sum += u!;
    }
    bal.set(a, sum);
  }
  return bal;
}
interface Seen { held: boolean; units: bigint | null; owner: boolean }
async function fetchTokenlock(n: TokenCheckSettings, srv: Server, address: string, assets: string[]): Promise<Record<string, Seen>> {
  const b = await request(n, srv, 'GET', `${srv.url.replace(/\/+$/, '')}/api/v1/tokenlock/holdings?address=${encodeURIComponent(address)}&assets=${encodeURIComponent(assets.join(','))}`);
  if (!b.holdings || typeof b.holdings !== 'object' || Array.isArray(b.holdings)) no('malformed');
  const out: Record<string, Seen> = {};
  for (const a of assets) {
    const x = b.holdings[a];
    if (x === undefined || x === null) { out[a] = { held: false, units: 0n, owner: false }; continue; }
    if (typeof x !== 'object' || typeof x.held !== 'boolean') no('malformed');
    out[a] = { held: x.held, units: x.quantity !== undefined && x.quantity !== null ? toUnits(x.quantity) : null, owner: x.held && x.how === 'owner' };
  }
  return out;
}
async function fetchTokenscan(n: TokenCheckSettings, srv: Server, address: string, assets: string[]): Promise<Record<string, Seen>> {
  const base = srv.url.replace(/\/+$/, ''); const out: Record<string, Seen> = {}; let bal: Bal | null = null;
  for (const a of assets) {
    let info: any;
    try { info = await request(n, srv, 'GET', `${base}/asset/${encodeURIComponent(a)}`); }
    catch (e) { throw e; }
    if (info && /not found/i.test(String(info.error || ''))) { out[a] = { held: false, units: 0n, owner: false }; continue; }
    if (!info?.asset) no('malformed');
    if ((info.owner || info.issuer) === address) { out[a] = { held: true, units: null, owner: true }; continue; }
    if (!bal) {
      bal = new Map(); let got = 0, total: number | null = null, complete = false;
      for (let page = 1; page <= 4; page++) {
        const r = await request(n, srv, 'GET', `${base}/balances/${encodeURIComponent(address)}/${page}/500`);
        if (!Array.isArray(r.data)) no('malformed');
        if (r.total !== undefined && r.total !== null) { const t = Number(r.total); if (!Number.isSafeInteger(t) || t < 0) no('malformed'); total = t; }
        for (const row of r.data) {
          if (!row || typeof row.asset !== 'string') no('malformed');
          if (!n.unconfirmed && unconfirmedRow(row)) continue;
          addRow(bal, row, toUnits(row.quantity));
        }
        got += r.data.length;
        if (r.data.length < 500) { if (total !== null && total > got) no('incomplete'); complete = true; break; }
      }
      if (!complete) no('incomplete');
    }
    const u = bal.has(a) ? bal.get(a)! : 0n;
    if (u === null) no('malformed_quantity');
    out[a] = { held: u! > 0n, units: u, owner: false };
  }
  return out;
}

const minFor = (n: TokenCheckSettings, a: string) => n.min[a] ?? n.min['*'] ?? 1n;
interface Answer { ok: boolean; units: bigint | null; how: 'balance' | 'owner' | null }
async function ask(n: TokenCheckSettings, srv: Server, address: string, assets: string[]): Promise<Record<string, Answer>> {
  const out: Record<string, Answer> = {};
  if (srv.type === 'tokenlock' || srv.type === 'tokenscan') {
    const seen = srv.type === 'tokenlock' ? await fetchTokenlock(n, srv, address, assets) : await fetchTokenscan(n, srv, address, assets);
    for (const a of assets) {
      const x = seen[a]; const min = minFor(n, a);
      if (x.owner && (x.units === null || x.units < min)) out[a] = { ok: true, units: x.units, how: 'owner' }; // the asset's owner counts, as on hosted sign-in
      else if (x.units !== null) out[a] = { ok: x.units > 0n && x.units >= min, units: x.units, how: 'balance' };
      else if (x.held && min === 1n) out[a] = { ok: true, units: null, how: 'balance' };
      else if (x.held) no('no_quantity');
      else out[a] = { ok: false, units: 0n, how: null };
      if (!out[a].ok) out[a].how = null;
    }
    return out;
  }
  const bal = srv.type === 'counterparty-v2' ? await fetchV2(n, srv, address) : srv.type === 'counterparty-v1' ? await fetchV1(n, srv, address, assets) : await fetchTemplate(n, srv, address, assets);
  for (const a of assets) {
    const u = bal.has(a) ? bal.get(a)! : 0n;
    if (u === null) no('malformed_quantity'); // never "held" and never "zero"
    const ok = u! > 0n && u! >= minFor(n, a);
    out[a] = { ok, units: u, how: ok ? 'balance' : null };
  }
  return out;
}

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
function cacheKey(n: TokenCheckSettings, address: string, assets: string[]) {
  const s = JSON.stringify([1, n.servers.map((x) => [x.type, x.url, x.quantityPath ?? null]), n.strategy, n.agree, Object.entries(n.min).map(([k, v]) => [k, v.toString()]), n.unconfirmed, address, assets]);
  return 'tokenlock:balance:' + hex(sha256(new TextEncoder().encode(s))); // the address is never in the key
}

/**
 * Check `address` for `assets` against the configured servers. Resolves with holdings (per asset: held, how, quantity)
 * and meta (hosts that answered, hosts that failed and why, cached). Rejects with TokenCheckError
 * balance_unavailable / balance_disagreement (meta attached). Never resolves "held" on an error.
 */
export async function checkBalances(settings: TokenCheckSettings, address: string, assets: string[]): Promise<{ holdings: Record<string, BalanceHolding>; meta: CheckMeta }> {
  const n = settings; const meta: CheckMeta = { servers: [], failed: {}, cached: false, code: null };
  const key = n.cacheSeconds > 0 ? cacheKey(n, address, assets) : null;
  if (key) {
    try {
      const c = await n.cache.get(key);
      const j = c ? JSON.parse(c) : null;
      if (j && j.holdings && typeof j.until === 'number' && j.until > Date.now()) return { holdings: j.holdings, meta: { ...meta, servers: j.servers || [], cached: true } };
    } catch { /* a broken cache is a miss */ }
  }
  const answers: { host: string; r: Record<string, Answer> }[] = [];
  for (const srv of n.servers) {
    if (answers.length >= n.agree) break;
    const host = serverHost(srv.url);
    try { answers.push({ host, r: await ask(n, srv, address, assets) }); meta.servers.push(host); }
    catch (e) { meta.failed[host] = e instanceof NoAnswer ? e.message : 'error'; }
  }
  if (answers.length < n.agree) { meta.code = 'balance_unavailable'; throw new TokenCheckError('balance_unavailable', 'Not enough Token balance servers answered.', meta); }
  for (const a of assets) if (answers.some((x) => x.r[a].ok !== answers[0].r[a].ok)) { meta.code = 'balance_disagreement'; throw new TokenCheckError('balance_disagreement', 'Token balance servers disagree.', meta); }
  const holdings: Record<string, BalanceHolding> = {}; let any = false;
  for (const a of assets) { const x = answers[0].r[a]; holdings[a] = { held: x.ok, how: x.ok ? x.how : null, quantity: x.units === null ? null : unitsToDec(x.units) }; any = any || x.ok; }
  if (any && key) { try { await n.cache.set(key, JSON.stringify({ until: Date.now() + n.cacheSeconds * 1000, holdings, servers: meta.servers }), n.cacheSeconds); } catch { /* never blocks */ } }
  return { holdings, meta };
}

/**
 * A HoldingsProvider for verifySignIn(): errors become SelfVerifyError-like { code: 'lookup_failed' | 'lookup_disagreement' }.
 * `onCheck(meta)` (optional) receives which servers answered, for your sign-in log.
 */
export function tokenCheckProvider(o: TokenCheckOptions | TokenCheckSettings, onCheck?: (meta: CheckMeta) => void) {
  const n = isSettings(o) ? o : tokenCheckSettings(o);
  return {
    name: 'token-check(' + n.servers.map((s) => s.name).join(',') + ')',
    async holdings(address: string, assets: string[]) {
      try { const r = await checkBalances(n, address, assets); try { onCheck?.(r.meta); } catch { /* ignore */ } return r.holdings as any; }
      catch (e: any) {
        if (e instanceof TokenCheckError && e.meta) { try { onCheck?.(e.meta); } catch { /* ignore */ } }
        const err: any = new Error('Token balance servers: ' + (e?.code || 'error'));
        err.code = e?.code === 'balance_disagreement' ? 'lookup_disagreement' : 'lookup_failed'; err.status = 502;
        throw err;
      }
    },
  };
}
function isSettings(o: any): o is TokenCheckSettings { return !!o && Array.isArray(o.servers) && typeof o.agree === 'number' && typeof o.fetch === 'function' && o.cache && typeof o.cache.get === 'function' && o.min && typeof o.timeoutMs === 'number' && typeof o.strategy === 'string' && 'unconfirmed' in o; }
