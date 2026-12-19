// TOKENLOCK sign-in log (npm 0.6.8): a log of sign-ins kept by YOUR server. Sign-ins that your server checks itself
// (self-verify) never reach TOKENLOCK, so TOKENLOCK has no record of them; this keeps one where you choose.
//
// Same records as the PHP drop-in 0.6.8 (tokenlock/signin-log.php, schema 1): one JSON object per event, in monthly
// groups named signins-YYYY-MM.jsonl. Each record carries `prev`, the SHA-256 (hex) of the previous line in the same
// month (the first line's `prev` is the SHA-256 of "tokenlock-signin-log:1:<month name>"), so an edited or removed line
// breaks the chain from that point on. Cutting lines off the END is not detectable from the log alone.
//
// This entry has no node: imports, so it runs on Node, Vercel (Node and Edge) and Cloudflare Workers. The file sink is
// Node only: import { fileLog } from '@tokenlock/sdk/signin-log/node'.
//
// Logging is best effort: record() never throws, never rejects and never waits longer than `timeoutMs`. A bad option
// turns logging off with one console warning; it is never a configuration error (logging must not stop sign-in).
import { sha256 } from '@noble/hashes/sha2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { TokenlockClient, readPass, safeNext, DEFAULT_COOKIE, type ClientOptions } from '../core.js';
export { emitSignin, isSigninLog, type SigninLogLike } from './emit.js';

export const SIGNIN_LOG_SCHEMA = 1;
export const SIGNIN_LOG_VERSION = '0.6.15';
const MAX_LINE = 16384;
const te = new TextEncoder();
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export const sha256Hex = (s: string) => hex(sha256(te.encode(s)));
const hmacHex = (key: string, msg: string) => hex(hmac(sha256, te.encode(key), te.encode(msg)));

// ------------------------------------------------------------------ types
export type SigninMode = 'wallets' | 'wallets_token' | 'token';
/** What an adapter (or your code) reports. Request fields (IP, browser, path) are added by the logger. */
export interface SigninEvent {
  event: string; result?: 'pass' | 'fail' | null; code?: string | null; mode?: SigninMode | string | null; via?: 'self-verify' | 'hosted' | 'local';
  address?: string | null; signature?: string | null; pass?: string | null; pass_id?: string | null; pass_expires?: string | null;
  policy?: { v?: number; seq?: number | string | null; state_version?: number | string | null } | null;
  tokens_required?: string[] | null; tokens_held?: string[] | null; holder_check?: 'held' | 'not_held' | 'not_checked' | 'lookup_failed' | null;
  nonce?: string | null; nonce_issued?: string | null; nonce_expires?: string | null; extra?: Record<string, unknown> | null;
  /** Test/override: the event time in ms. */
  now?: number;
}
/** One stored record (schema 1). `prev` is added by the sink. */
export type SigninRecord = Record<string, unknown> & { schema: 1; t: string; event: string };
export interface ChainStatus { ok: boolean; lines: number; broken_at: number | null }
export interface ReadResult { rows: SigninRecord[]; chains: Record<string, ChainStatus> }
export interface SinkContext { now: number; maxBytes: number; retentionDays: number; rid: string }
/** Where records go. fileLog(), kvLog() and webhookLog() are sinks; write your own with this shape. */
export interface SigninLogSink {
  name: string;
  /** Append one record (adds `prev`). true when written. May throw: the logger catches it. */
  append(rec: SigninRecord, ctx: SinkContext): Promise<boolean>;
  /** The local key for IP hashes (64 hex), created once. */
  ipKey?(): Promise<string | null>;
  /** Records newer than `days`, newest first, with each month's chain status. Sinks without it cannot back the viewer. */
  read?(o: { days: number; limit: number; now: number }): Promise<ReadResult>;
  /** Admin wallets stored with the log (for example admins.txt next to the files). */
  admins?(): Promise<string[]>;
}
export type ProxyMode = 'auto' | 'none' | 'vercel' | 'cloudflare';
export interface SigninLogOptions {
  /** One sink or several (each record goes to all of them). Required. */
  sink: SigninLogSink | SigninLogSink[];
  /** 'hash' (default since 0.6.10: a local keyed hash only) or 'raw' (opt in: the IP too). */
  ip?: 'raw' | 'hash';
  /** Days to keep, 1-3650 (default 90). Whole months are removed once all of their days are older. */
  retentionDays?: number;
  /** Per month, 65536-1073741824 bytes (default 20971520). When full: one log_full record, then nothing until next month. */
  maxBytes?: number;
  /** Node requests: read X-Forwarded-For / CF-Connecting-IP only when the connection comes from one of these (IPs or CIDRs). */
  trustedProxies?: string[];
  /** Web requests (no socket address): which platform header names the visitor. 'auto' (default) = Vercel or Cloudflare when detected, else none. */
  proxy?: ProxyMode;
  /** Also log what this server sees of hosted (Token only) sign-ins. Default true. */
  hosted?: boolean;
  /** Wallets that may open the viewer (else the sink's own list, e.g. admins.txt). */
  admins?: string[];
  /** Your origin, e.g. https://shop.example (default: the request's origin). */
  site?: string;
  /** Longest one record() may take, 1-10000 ms (default 1500). Sign-in never waits longer. */
  timeoutMs?: number;
  /** Key for IP hashes (at least 32 characters). Default: the sink's own key (file: <dir>/.ip-key; KV: one key in the store). */
  ipKey?: string;
}
export interface SigninLog {
  readonly enabled: boolean;
  /** Why logging is off, when it is. */
  readonly problem: string | null;
  readonly settings: { ip: 'raw' | 'hash'; retentionDays: number; maxBytes: number; hosted: boolean; timeoutMs: number };
  /** Log one event. Resolves true when at least one sink wrote it. Never rejects. */
  record(e: SigninEvent | Record<string, unknown>, request?: unknown): Promise<boolean>;
  /** Read back (from the first sink that can). null when no sink can be read. */
  read(o?: { days?: number; limit?: number; now?: number }): Promise<ReadResult | null>;
  /** Admin wallets: the `admins` option, else the first sink's own list. */
  admins(): Promise<string[]>;
}

// ------------------------------------------------------------------ small helpers (same rules as the PHP drop-in)
const warned = new Set<string>();
/** One console warning per reason per process, never with an address, IP or pass in it. */
export function logNotice(why: string) {
  if (warned.has(why)) return;
  warned.add(why);
  try { console.warn('[TOKENLOCK] sign-in log: ' + why); } catch { /* no console */ }
}
/** Control characters out, at most `max` UTF-8 bytes, trimmed. null for empty. */
export function clean(v: unknown, max: number): string | null {
  if (v === null || v === undefined) return null;
  let s = String(v).replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/[\ud800-\udfff]/g, (c, i, all) => {
    const code = c.charCodeAt(0);
    if (code < 0xdc00) { const n = all.charCodeAt(i + 1); return n >= 0xdc00 && n <= 0xdfff ? c : '\ufffd'; }
    const p = all.charCodeAt(i - 1); return p >= 0xd800 && p < 0xdc00 ? c : '\ufffd';
  });
  if (te.encode(s).length > max) {
    let out = '', n = 0;
    for (const ch of s) { const b = te.encode(ch).length; if (n + b > max) break; out += ch; n += b; }
    s = out;
  }
  s = s.trim();
  return s === '' ? null : s;
}
/** A Bitcoin-looking address (charset and length only; the verifier decides validity), else null. */
export function logAddress(a: unknown): string | null {
  const s = typeof a === 'string' ? a.trim() : '';
  return /^[A-Za-z0-9]{14,100}$/.test(s) ? s : null;
}
/** p2wpkh | p2wsh | p2tr | p2pkh | p2sh from the address shape (prefix and length), or null. */
export function addressType(a: string | null): string | null {
  if (!a) return null;
  const l = a.toLowerCase();
  const m = /^(bc|tb|bcrt)1([qp])([02-9ac-hj-np-z]+)$/.exec(l);
  if (m) {
    if (a !== l && a !== a.toUpperCase()) return null;
    const n = m[3].length;
    if (m[2] === 'q') return n === 38 ? 'p2wpkh' : n === 58 ? 'p2wsh' : null;
    return n === 58 ? 'p2tr' : null;
  }
  if (!/^[1-9A-HJ-NP-Za-km-z]{25,35}$/.test(a)) return null;
  if (a[0] === '1' || a[0] === 'm' || a[0] === 'n') return 'p2pkh';
  if (a[0] === '3' || a[0] === '2') return 'p2sh';
  return null;
}
function b64Len(s: string): number | null {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s) || s.length % 4 !== 0) return null;
  return (s.length / 4) * 3 - (s.endsWith('==') ? 2 : s.endsWith('=') ? 1 : 0);
}
/** 'legacy' (65-byte Bitcoin Signed Message) | 'bip322' | 'unreadable' | null, from the signature bytes only. */
export function sigType(sig: unknown): string | null {
  const s = String(sig ?? '').replace(/\s+/g, '');
  if (s === '') return null;
  let n = b64Len(s);
  if (n === null || n === 0) { const h = s.replace(/^0x/i, ''); n = h.length % 2 === 0 && /^[0-9a-f]+$/i.test(h) ? h.length / 2 : null; }
  if (!n) return 'unreadable';
  return n === 65 ? 'legacy' : 'bip322';
}
/** Short id of a pass (16 hex of its SHA-256): lines about the same pass can be matched without storing the pass. */
export const passId = (pass: unknown) => (typeof pass === 'string' && pass !== '' ? sha256Hex(pass).slice(0, 16) : null);
const MODE_NAMES: Record<string, string> = { wallets: 'Approved Wallets', wallets_token: 'Approved Wallets + TOKEN', token: 'Token only' };
/** The mode name in records: 'Approved Wallets' | 'Approved Wallets + TOKEN' | 'Token only' | null. */
export const modeName = (m: unknown) => (typeof m === 'string' && MODE_NAMES[m] ? MODE_NAMES[m] : null);
/** The month name for a time: signins-YYYY-MM.jsonl (UTC). */
export const monthName = (ms: number) => `signins-${new Date(ms).toISOString().slice(0, 7)}.jsonl`;
/** First line's prev for a month. */
export const genesis = (name: string) => sha256Hex(`tokenlock-signin-log:${SIGNIN_LOG_SCHEMA}:${name}`);
/** Last millisecond of the month in a month name, or null. */
export function endOfMonth(name: string): number | null {
  const m = /^signins-(\d{4})-(\d{2})\.jsonl$/.exec(name);
  return m ? Date.UTC(+m[1], +m[2], 1) - 1 : null;
}
/** Check one month's lines. */
export function verifyChain(name: string, lines: string[]): ChainStatus {
  let prev = genesis(name), n = 0, broken: number | null = null;
  for (const line of lines) {
    if (line === '') continue;
    n++;
    let r: any = null; try { r = JSON.parse(line); } catch { /* broken */ }
    if (broken === null && (!r || typeof r !== 'object' || typeof r.prev !== 'string' || r.prev !== prev)) broken = n;
    prev = sha256Hex(line);
  }
  return { ok: broken === null, lines: n, broken_at: broken };
}
/** One line for a record chained to `last` (the previous line in the month, or null). null if it is too long. */
export function chainLine(rec: SigninRecord, last: string | null, name: string): string | null {
  const line = JSON.stringify({ ...rec, prev: last === null ? genesis(name) : sha256Hex(last) });
  return te.encode(line).length < MAX_LINE ? line : null;
}
/** The log_full record that replaces a record once a month reached maxBytes. */
export function fullRecord(rec: SigninRecord, maxBytes: number): SigninRecord {
  return { schema: 1, t: rec.t, event: 'log_full', result: null, code: 'max_bytes', rid: rec.rid, extra: { max_bytes: maxBytes } };
}
/** Same wallet? bech32 compares case-insensitively; base58 exactly. */
export function sameAddress(a: unknown, b: unknown): boolean {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const bech = /^(bc|tb|bcrt)1/i;
  if (bech.test(a) || bech.test(b)) return a.toLowerCase() === b.toLowerCase();
  return a === b;
}
/** Admin lines (admins.txt format): one address a line, '#' starts a comment. */
export function parseAdmins(text: unknown): string[] {
  if (Array.isArray(text)) return text.map(logAddress).filter((x): x is string => !!x);
  if (typeof text !== 'string') return [];
  return text.split(/\r\n|\r|\n/).map((l) => logAddress(l.replace(/#.*$/, ''))).filter((x): x is string => !!x);
}

// ------------------------------------------------------------------ IP addresses
function v4(s: string): number[] | null {
  const p = s.split('.');
  if (p.length !== 4) return null;
  const o = p.map((x) => (/^\d{1,3}$/.test(x) ? +x : -1));
  return o.every((x) => x >= 0 && x <= 255) ? o : null;
}
/** IP text to bytes (4 or 16), or null. */
export function ipBytes(ip: string): number[] | null {
  const s = String(ip || '').trim();
  if (!s.includes(':')) return v4(s);
  if (!/^[0-9a-fA-F:.]+$/.test(s)) return null;
  let tail: number[] = [], body = s;
  const lc = s.lastIndexOf(':');
  if (s.slice(lc + 1).includes('.')) {
    const t = v4(s.slice(lc + 1)); if (!t) return null;
    tail = t; body = s.slice(0, lc + 1);
    if (!body.endsWith('::')) body = body.slice(0, -1);
  }
  const want = tail.length ? 6 : 8;
  const parts = body.split('::');
  if (parts.length > 2) return null;
  const split = (x: string) => (x === '' ? [] : x.split(':'));
  const head = split(parts[0]), rest = parts.length === 2 ? split(parts[1]) : [];
  let groups: string[];
  if (parts.length === 2) { const fill = want - head.length - rest.length; if (fill < 0) return null; groups = [...head, ...new Array(fill).fill('0'), ...rest]; }
  else groups = head;
  if (groups.length !== want || !groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  const out: number[] = [];
  for (const g of groups) { const v = parseInt(g, 16); out.push(v >> 8, v & 255); }
  return [...out, ...tail];
}
/** Is `ip` inside `cidr` ("10.0.0.0/8", "::1", "2001:db8::/32")? */
export function ipIn(ip: string, cidr: string): boolean {
  const [net, b] = String(cidr).trim().split('/');
  const a = ipBytes(ip), n = ipBytes(net);
  if (!a || !n || a.length !== n.length) return false;
  const max = a.length * 8;
  if (b !== undefined && !/^\d+$/.test(b)) return false;
  const bits = b === undefined ? max : +b;
  if (bits > max) return false;
  for (let i = 0; i < bits; i++) { const k = i >> 3, m = 0x80 >> (i & 7); if ((a[k] & m) !== (n[k] & m)) return false; }
  return true;
}
const validIp = (s: string) => ipBytes(s) !== null;
const unmap = (s: string) => (/^::ffff:\d+\.\d+\.\d+\.\d+$/i.test(s) ? s.slice(7) : s);

function header(req: any, name: string): string | null {
  const h = req?.headers;
  if (!h) return null;
  let v: any;
  if (typeof h.get === 'function') v = h.get(name);
  else v = h[name] ?? h[name.toLowerCase()];
  if (Array.isArray(v)) v = v.join(', ');
  return typeof v === 'string' && v !== '' ? v : null;
}
function detectProxy(): ProxyMode {
  try { const p: any = (globalThis as any).process; if (p && p.env && p.env.VERCEL) return 'vercel'; } catch { /* no process */ }
  try { if ((globalThis as any).navigator?.userAgent === 'Cloudflare-Workers') return 'cloudflare'; } catch { /* no navigator */ }
  return 'none';
}
/**
 * The visitor's IP: [ip, source, forwarded]. Node requests: the socket address, unless it is a trusted proxy; then
 * CF-Connecting-IP or the right-most X-Forwarded-For hop that is not a trusted proxy (as in PHP). Web requests have no
 * socket address: the platform header for `proxy` (Vercel: x-real-ip; Cloudflare: cf-connecting-ip), else none.
 * `forwarded` is the raw header text (capped) whenever one was sent: it can be read but never decides.
 */
export function clientIp(req: any, trusted: string[] = [], proxy: ProxyMode = 'auto'): [string | null, string, string | null] {
  const cf = header(req, 'cf-connecting-ip'), xff = header(req, 'x-forwarded-for');
  const fwd: string[] = [];
  if (cf) fwd.push('cf-connecting-ip=' + cf);
  if (xff) fwd.push('x-forwarded-for=' + xff);
  const forwarded = fwd.length ? clean(fwd.join('; '), 300) : null;
  const sockRaw = req?.socket?.remoteAddress ?? req?.connection?.remoteAddress;
  const mode = proxy === 'auto' ? (typeof sockRaw === 'string' ? 'none' : detectProxy()) : proxy;
  if (mode === 'vercel') {
    const r = header(req, 'x-real-ip')?.trim();
    if (r && validIp(r)) return [unmap(r), 'x-real-ip', forwarded];
    const first = xff?.split(',')[0].trim();
    if (first && validIp(first)) return [unmap(first), 'x-forwarded-for', forwarded];
  }
  if (mode === 'cloudflare' && cf && validIp(cf.trim())) return [unmap(cf.trim()), 'cf-connecting-ip', forwarded];
  if (typeof sockRaw !== 'string' || !sockRaw) {
    if (typeof req?.ip === 'string' && validIp(req.ip) && typeof req?.headers?.get === 'function') return [unmap(req.ip), 'request.ip', forwarded];
    return [null, 'unknown', forwarded];
  }
  const remote = unmap(sockRaw);
  const isTrusted = (ip: string) => trusted.some((c) => ipIn(ip, c));
  if (!isTrusted(remote)) return [remote, 'remote_addr', forwarded];
  if (cf && validIp(cf.trim())) return [unmap(cf.trim()), 'cf-connecting-ip', forwarded];
  if (xff) {
    let ip = remote;
    for (const h of xff.split(',').map((x) => x.trim()).reverse()) {
      if (!validIp(h)) break;
      ip = unmap(h);
      if (!isTrusted(ip)) break;
    }
    return [ip, ip === remote ? 'remote_addr' : 'x-forwarded-for', forwarded];
  }
  return [remote, 'remote_addr', forwarded];
}
/** Same shape as the hosted log: 16 hex of HMAC-SHA256(key, "tokenlock:ip:<ip>"), with this server's own key. */
export const ipHash = (ip: string | null, key: string | null) => (!ip || !key ? null : hmacHex(key, 'tokenlock:ip:' + ip).slice(0, 16));
/** 64 random hex characters (Web Crypto), or null when the runtime has none. */
export function randomHex(bytes = 32): string | null {
  const c: any = (globalThis as any).crypto;
  if (!c || typeof c.getRandomValues !== 'function') return null;
  return hex(c.getRandomValues(new Uint8Array(bytes)));
}

// ------------------------------------------------------------------ request fields
const rids = new WeakMap<object, string>();
function requestId(req: any): string {
  const u = header(req, 'x-vercel-id') || header(req, 'cf-ray') || header(req, 'x-request-id');
  if (u && /^[A-Za-z0-9@_:.-]{8,64}$/.test(u)) return u;
  if (req && typeof req === 'object') { const k = rids.get(req); if (k) return k; }
  const r = randomHex(8) || Math.random().toString(16).slice(2, 18).padEnd(16, '0');
  if (req && typeof req === 'object') rids.set(req, r);
  return r;
}
function requestPath(req: any): { path: string | null; origin: string | null } {
  const raw = typeof req?.originalUrl === 'string' ? req.originalUrl : typeof req?.url === 'string' ? req.url : '';
  if (!raw) return { path: null, origin: null };
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) { try { const u = new URL(raw); return { path: clean(u.pathname, 300), origin: u.origin }; } catch { return { path: null, origin: null }; } }
  const host = header(req, 'host');
  const proto = (req?.protocol as string) || (req?.socket?.encrypted ? 'https' : 'http');
  return { path: clean(raw.split('?')[0], 300), origin: host && /^[A-Za-z0-9.:[\]-]{1,200}$/.test(host) ? `${proto}://${host}` : null };
}
const ISSUED = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,3}))?Z$/;
const t0 = (ms: number) => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');
const list = (v: unknown) => (Array.isArray(v) ? v.slice(0, 20).filter((x) => typeof x === 'string').map((x) => clean(x, 40)) : null);
const scalarId = (v: unknown) => (typeof v === 'number' && Number.isInteger(v)) || typeof v === 'string' ? v : null;

/** Build a schema 1 record (no `prev`) from an event and the request. Exported for tests and custom sinks. */
export function buildRecord(e: SigninEvent, req: unknown, s: { ip: 'raw' | 'hash'; trustedProxies: string[]; proxy: ProxyMode; site?: string | null }, key: string | null): SigninRecord {
  const now = typeof e.now === 'number' && Number.isFinite(e.now) ? e.now : Date.now();
  const [ip, ipSource, forwarded] = clientIp(req, s.trustedProxies, s.proxy);
  const addr = logAddress(e.address);
  const { path, origin } = requestPath(req);
  const p = e.policy && typeof e.policy === 'object' ? e.policy : null;
  const issued = e.nonce_issued !== undefined ? clean(e.nonce_issued, 40) : null;
  let signMs: number | null = null;
  const mm = issued ? ISSUED.exec(issued) : null;
  if (mm) { const ims = Date.parse(mm[1] + 'Z'); if (Number.isFinite(ims)) signMs = Math.max(0, now - (ims + (mm[2] ? +mm[2].padEnd(3, '0') : 0))); }
  const code = typeof e.code === 'string' && /^[a-z0-9_]{1,60}$/.test(e.code) ? e.code : e.code !== undefined && e.code !== null ? 'other' : null;
  const r: SigninRecord = {
    schema: 1,
    t: t0(now),
    event: clean(e.event, 40) || 'other',
    result: e.result === 'pass' || e.result === 'fail' ? e.result : null,
    code,
    mode: modeName(e.mode),
    via: e.via === 'self-verify' || e.via === 'hosted' || e.via === 'local' ? e.via : 'local',
    address: addr,
    address_type: addressType(addr),
    sig_type: e.signature !== undefined && e.signature !== null ? sigType(e.signature) : null,
    site: clean(s.site || origin, 200),
    method: clean((req as any)?.method, 10),
    path,
    rid: requestId(req),
    ip: s.ip === 'raw' ? clean(ip, 64) : null,
    ip_hash: ipHash(ip, key),
    ip_source: ipSource,
    forwarded: s.ip === 'raw' ? forwarded : forwarded !== null ? 'present' : null,
    ua: clean(header(req, 'user-agent'), 512),
    lang: clean(header(req, 'accept-language'), 120),
    referer: clean(header(req, 'referer'), 300),
    policy: p ? { v: typeof p.v === 'number' && Number.isInteger(p.v) ? p.v : 1, seq: scalarId(p.seq), state_version: scalarId(p.state_version) } : null,
    tokens_required: e.tokens_required !== undefined ? list(e.tokens_required) : null,
    tokens_held: e.tokens_held !== undefined ? list(e.tokens_held) : null,
    holder_check: ['held', 'not_held', 'not_checked', 'lookup_failed'].includes(e.holder_check as string) ? (e.holder_check as string) : null,
    nonce: typeof e.nonce === 'string' && /^[0-9a-f]{32}$/.test(e.nonce) ? e.nonce : null,
    nonce_issued: issued,
    nonce_expires: e.nonce_expires !== undefined ? clean(e.nonce_expires, 40) : null,
    sign_ms: signMs,
    pass_id: e.pass !== undefined && e.pass !== null ? passId(e.pass) : typeof e.pass_id === 'string' && /^[0-9a-f]{16}$/.test(e.pass_id) ? e.pass_id : null,
    pass_expires: e.pass_expires !== undefined ? clean(e.pass_expires, 40) : null,
  };
  if (e.extra && typeof e.extra === 'object' && !Array.isArray(e.extra)) {
    const x: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(e.extra).slice(0, 10)) {
      if (/^[a-z0-9_]{1,40}$/.test(k) && (v === null || ['string', 'number', 'boolean'].includes(typeof v))) x[k] = typeof v === 'string' ? clean(v, 200) : v;
    }
    r.extra = Object.keys(x).length ? x : null;
  }
  return r;
}

// ------------------------------------------------------------------ the logger
const intIn = (v: unknown, lo: number, hi: number) => typeof v === 'number' && Number.isInteger(v) && v >= lo && v <= hi;
const isSink = (s: any) => !!s && typeof s === 'object' && typeof s.append === 'function';
const KNOWN = ['sink', 'ip', 'retentionDays', 'maxBytes', 'trustedProxies', 'proxy', 'hosted', 'admins', 'site', 'timeoutMs', 'ipKey'];

/**
 * A sign-in log. Hand it to the self-verify functions (`signinLog: log`) and to the Next.js / Express adapters.
 *   const log = createSigninLog({ sink: fileLog({ dir: '/var/lib/myapp/tokenlock-data/signin-log' }) });
 */
export function createSigninLog(o: SigninLogOptions): SigninLog {
  const settings = { ip: 'hash' as 'raw' | 'hash', retentionDays: 90, maxBytes: 20971520, hosted: true, timeoutMs: 1500 };
  let problem: string | null = null;
  const off = (why: string) => { if (!problem) { problem = why; logNotice(why + ' Nothing is logged.'); } };
  const opt: any = o && typeof o === 'object' ? o : {};
  if (!o || typeof o !== 'object') off('createSigninLog needs options with a sink.');
  for (const k of Object.keys(opt)) if (!KNOWN.includes(k)) off(`unknown option "${k}".`);
  const sinks: SigninLogSink[] = (Array.isArray(opt.sink) ? opt.sink : [opt.sink]).filter(isSink);
  if (!sinks.length || (Array.isArray(opt.sink) && sinks.length !== opt.sink.length)) off('`sink` must be fileLog(), kvLog(), webhookLog() or a list of them.');
  if (opt.ip !== undefined) { if (opt.ip === 'raw' || opt.ip === 'hash') settings.ip = opt.ip; else off("`ip` must be 'raw' or 'hash'."); }
  if (opt.retentionDays !== undefined) { if (intIn(opt.retentionDays, 1, 3650)) settings.retentionDays = opt.retentionDays; else off('`retentionDays` must be a whole number from 1 to 3650.'); }
  if (opt.maxBytes !== undefined) { if (intIn(opt.maxBytes, 65536, 1073741824)) settings.maxBytes = opt.maxBytes; else off('`maxBytes` must be a whole number from 65536 to 1073741824.'); }
  if (opt.timeoutMs !== undefined) { if (intIn(opt.timeoutMs, 1, 10000)) settings.timeoutMs = opt.timeoutMs; else off('`timeoutMs` must be a whole number from 1 to 10000.'); }
  if (opt.hosted !== undefined) { if (typeof opt.hosted === 'boolean') settings.hosted = opt.hosted; else off('`hosted` must be true or false.'); }
  for (const k of ['trustedProxies', 'admins']) if (opt[k] !== undefined && !(Array.isArray(opt[k]) && opt[k].every((x: unknown) => typeof x === 'string'))) off(`\`${k}\` must be a list of strings.`);
  if (opt.proxy !== undefined && !['auto', 'none', 'vercel', 'cloudflare'].includes(opt.proxy)) off("`proxy` must be 'auto', 'none', 'vercel' or 'cloudflare'.");
  if (opt.site !== undefined && typeof opt.site !== 'string') off('`site` must be a string.');
  if (opt.ipKey !== undefined && !(typeof opt.ipKey === 'string' && opt.ipKey.length >= 32)) off('`ipKey` must be a string of at least 32 characters.');
  const build = { ip: settings.ip, trustedProxies: (opt.trustedProxies as string[]) || [], proxy: (opt.proxy as ProxyMode) || 'auto', site: (opt.site as string) || null };
  let keyMemo: Promise<string | null> | null = null;
  const ipKey = () => {
    if (typeof opt.ipKey === 'string') return Promise.resolve(opt.ipKey as string);
    if (!keyMemo) {
      const ks = sinks.find((s) => typeof s.ipKey === 'function');
      keyMemo = (ks ? ks.ipKey!() : Promise.resolve(randomHex())).then((k) => { if (k === null) keyMemo = null; return k; }, () => { keyMemo = null; return null; });
    }
    return keyMemo;
  };
  async function write(e: SigninEvent, req: unknown): Promise<boolean> {
    if (e.via === 'hosted' && !settings.hosted) return false;
    const key = await ipKey();
    const rec = buildRecord(e, req, build, key);
    const ctx: SinkContext = { now: typeof e.now === 'number' ? e.now : Date.now(), maxBytes: settings.maxBytes, retentionDays: settings.retentionDays, rid: String(rec.rid) };
    const res = await Promise.all(sinks.map((s) => s.append(rec, ctx).catch((x: any) => { logNotice(`could not write a line to ${s.name} (${x && typeof x.code === 'string' ? x.code : x && typeof x.name === 'string' ? x.name : 'error'}).`); return false; })));
    return res.some(Boolean);
  }
  const log: SigninLog = {
    get enabled() { return problem === null; },
    get problem() { return problem; },
    settings,
    async record(e: any, req?: unknown): Promise<boolean> {
      if (problem !== null || !e || typeof e !== 'object' || typeof e.event !== 'string') return false;
      let timer: any;
      try {
        const bound = new Promise<boolean>((ok) => { timer = setTimeout(() => { logNotice('a line took longer than timeoutMs and was dropped.'); ok(false); }, settings.timeoutMs); });
        return await Promise.race([write(e, req).catch((x: any) => { logNotice(`could not write a line (${x && typeof x.name === 'string' ? x.name : 'error'}).`); return false; }), bound]);
      } catch { return false; } finally { if (timer) clearTimeout(timer); }
    },
    async read(r = {}) {
      const s = sinks.find((x) => typeof x.read === 'function');
      if (!s || problem !== null) return null;
      const days = intIn(r.days, 1, 3650) ? (r.days as number) : settings.retentionDays;
      return s.read!({ days, limit: intIn(r.limit, 1, 100000) ? (r.limit as number) : 5000, now: typeof r.now === 'number' ? r.now : Date.now() });
    },
    async admins() {
      if (Array.isArray(opt.admins) && opt.admins.length) return parseAdmins(opt.admins);
      const s = sinks.find((x) => typeof x.admins === 'function');
      if (!s) return [];
      try { return parseAdmins(await s.admins!()); } catch { return []; }
    },
  };
  return log;
}

// ------------------------------------------------------------------ KV sink (serverless)
/**
 * The store shape kvLog() needs: @upstash/redis and @vercel/kv clients have it as they are; wrap other Redis clients.
 * `set(k, v, { nx: true, px })` must answer 'OK' (or true) only when it set the key. `expire` is optional (without it,
 * old months are not removed by the store; read() still shows only the retention window).
 */
export interface KvStore {
  get(key: string): Promise<unknown>;
  set(key: string, value: string, opts?: { nx?: boolean; px?: number }): Promise<unknown>;
  rpush(key: string, value: string): Promise<unknown>;
  lrange(key: string, start: number, stop: number): Promise<unknown[]>;
  del(key: string): Promise<unknown>;
  expire?(key: string, seconds: number): Promise<unknown>;
}
// Upstash deserialises JSON values on read; a record read back as an object is turned into the same line again
// (JSON.stringify of JSON.parse of a JSON.stringify line gives the same text).
const asLine = (v: unknown): string | null => (typeof v === 'string' ? v : v && typeof v === 'object' ? JSON.stringify(v) : null);
const sleep = (ms: number) => new Promise((ok) => setTimeout(ok, ms));
const HEX64 = /^[0-9a-f]{64}$/;

/** A sink for a Redis-like store (Vercel KV, Upstash, Redis). One list per month: <prefix>signins-YYYY-MM.jsonl. */
export function kvLog(store: KvStore, o: { prefix?: string } = {}): SigninLogSink {
  const prefix = typeof o.prefix === 'string' && /^[A-Za-z0-9:_.-]{1,80}$/.test(o.prefix) ? o.prefix : 'tokenlock:signin-log:';
  if (!store || typeof store.get !== 'function' || typeof store.set !== 'function' || typeof store.rpush !== 'function' || typeof store.lrange !== 'function' || typeof store.del !== 'function') {
    logNotice('kvLog needs a store with get, set, rpush, lrange and del.');
    return { name: 'kv', append: async () => false };
  }
  return {
    name: 'kv',
    async append(rec, ctx) {
      const name = monthName(ctx.now), key = prefix + name, lock = key + ':lock', bytesKey = key + ':bytes';
      // Short lock so two functions writing at once do not fork the chain. If the lock is not won in time the line is
      // written anyway (logging wins over the chain); a fork then shows up as a chain break.
      let mine = false;
      const until = Date.now() + 1000;
      const token = ctx.rid + ':' + (randomHex(4) || String(Math.random()).slice(2, 10));
      while (!mine) {
        const r = await store.set(lock, token, { nx: true, px: 2000 });
        mine = r === 'OK' || r === true;
        if (mine || Date.now() > until) break;
        await sleep(10);
      }
      try {
        const tail = await store.lrange(key, -1, -1);
        const last = Array.isArray(tail) && tail.length ? asLine(tail[tail.length - 1]) : null;
        const bytes = Number(await store.get(bytesKey)) || 0;
        let r = rec;
        if (bytes >= ctx.maxBytes) {
          let lastRec: any = null; try { lastRec = last ? JSON.parse(last) : null; } catch { /* not JSON */ }
          if (lastRec && lastRec.event === 'log_full') return false;
          r = fullRecord(rec, ctx.maxBytes);
          logNotice('this month reached maxBytes; logging stops until next month.');
        }
        const line = chainLine(r, last, name);
        if (line === null) return false;
        await store.rpush(key, line);
        await store.set(bytesKey, String(bytes + te.encode(line).length + 1));
        if (typeof store.expire === 'function') {
          const end = endOfMonth(name)!;
          const secs = Math.max(60, Math.ceil((end + ctx.retentionDays * 86400e3 - ctx.now) / 1000));
          await store.expire(key, secs); await store.expire(bytesKey, secs);
        }
        return r === rec;
      } finally {
        if (mine) { try { if ((await store.get(lock)) === token) await store.del(lock); } catch { /* expires by itself */ } }
      }
    },
    async ipKey() {
      const k = prefix + 'ip-key';
      const have = await store.get(k);
      if (typeof have === 'string' && HEX64.test(have)) return have;
      const fresh = randomHex();
      if (!fresh) return null;
      await store.set(k, fresh, { nx: true });
      const now = await store.get(k);
      return typeof now === 'string' && HEX64.test(now) ? now : null;
    },
    async read({ days, limit, now }) {
      const since = now - days * 86400e3;
      const names: string[] = [];
      for (let d = new Date(Date.UTC(new Date(now).getUTCFullYear(), new Date(now).getUTCMonth(), 1)); endOfMonth(monthName(d.getTime()))! >= since; d = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - 1, 1))) names.push(monthName(d.getTime()));
      const rows: SigninRecord[] = [], chains: Record<string, ChainStatus> = {};
      for (const name of names) {
        const items = await store.lrange(prefix + name, 0, -1);
        if (!Array.isArray(items) || !items.length) continue;
        const lines = items.map(asLine).map((x) => x ?? '');
        chains[name] = verifyChain(name, lines);
        for (const l of [...lines].reverse()) { try { const r = JSON.parse(l); if (r && typeof r.t === 'string' && Date.parse(r.t) >= since) rows.push(r); } catch { /* broken line */ } } // newest first within a second too
      }
      rows.sort((a, b) => (String(b.t) < String(a.t) ? -1 : String(b.t) > String(a.t) ? 1 : 0));
      return { rows: rows.slice(0, limit), chains };
    },
    async admins() { return parseAdmins(asList(await store.get(prefix + 'admins'))); },
  };
}
const asList = (v: unknown) => (Array.isArray(v) ? v : typeof v === 'string' ? v : null);

/** In-memory KvStore for tests and local development (lost on restart; one process only). */
export function memoryKvStore(): KvStore & { dump(): Record<string, unknown> } {
  const m = new Map<string, { v: any; exp: number | null }>();
  const live = (k: string) => { const e = m.get(k); if (e && e.exp !== null && e.exp <= Date.now()) { m.delete(k); return undefined; } return e; };
  return {
    async get(k) { const e = live(k); return e ? (Array.isArray(e.v) ? [...e.v] : e.v) : null; },
    async set(k, v, o = {}) { if (o.nx && live(k)) return null; m.set(k, { v: String(v), exp: o.px ? Date.now() + o.px : null }); return 'OK'; },
    async rpush(k, v) { const e = live(k); if (e && !Array.isArray(e.v)) throw new Error('WRONGTYPE'); const a = e ? e.v : []; a.push(String(v)); m.set(k, { v: a, exp: e ? e.exp : null }); return a.length; },
    async lrange(k, start, stop) {
      const e = live(k); if (!e || !Array.isArray(e.v)) return [];
      const n = e.v.length, s = start < 0 ? Math.max(0, n + start) : start, t = stop < 0 ? n + stop : Math.min(stop, n - 1);
      return e.v.slice(s, t + 1);
    },
    async del(k) { return m.delete(k) ? 1 : 0; },
    async expire(k, secs) { const e = live(k); if (!e) return 0; e.exp = Date.now() + secs * 1000; return 1; },
    dump() { const o: Record<string, unknown> = {}; for (const k of m.keys()) { const e = live(k); if (e) o[k] = e.v; } return o; },
  };
}

// ------------------------------------------------------------------ object-store sink (serverless, 0.6.15)
/**
 * 0.6.15: a pluggable async store for diskless hosts. One JSONL object per month, like the files.
 *   Vercel Blob: wrap `put` / `get` (read the text of the blob) with access 'private' where available.
 *   Any object store or async key-value store with get + put works (S3, R2, KV with string values).
 * `list(prefix)` is optional (used to find months). Without it, read() walks back month by month from now.
 */
export interface ObjectLogStore {
  get(key: string): Promise<string | null | undefined>;
  put(key: string, value: string): Promise<unknown>;
  list?(prefix: string): Promise<string[]>;
}
/**
 * A sink that keeps the sign-in log in an async object store (Vercel Blob and similar), for hosts with no disk.
 * Appends in one process are queued so they do not overwrite each other; two instances writing at the same moment can
 * still race, and a lost line shows up as a chain break in the viewer.
 */
export function objectStoreLog(store: ObjectLogStore, o: { prefix?: string } = {}): SigninLogSink {
  const prefix = typeof o.prefix === 'string' && /^[A-Za-z0-9:_./-]{0,120}$/.test(o.prefix) ? o.prefix : 'tokenlock/signin-log/';
  if (!store || typeof store.get !== 'function' || typeof store.put !== 'function') {
    logNotice('objectStoreLog needs a store with get and put.');
    return { name: 'object-store', append: async () => false };
  }
  const text = async (k: string): Promise<string | null> => { const v = await store.get(k); return typeof v === 'string' ? v : v == null ? null : String(v); };
  let queue: Promise<unknown> = Promise.resolve();
  return {
    name: 'object-store',
    append(rec, ctx) {
      const job = queue.then(async () => {
        const name = monthName(ctx.now), key = prefix + name;
        const cur = (await text(key)) || '';
        const lines = cur.split('\n').filter((l) => l !== '');
        const bytes = te.encode(cur).length;
        let r = rec;
        if (bytes >= ctx.maxBytes) {
          let lastRec: any = null; try { lastRec = lines.length ? JSON.parse(lines[lines.length - 1]) : null; } catch { /* not JSON */ }
          if (lastRec && lastRec.event === 'log_full') return false;
          r = fullRecord(rec, ctx.maxBytes);
          logNotice('this month reached maxBytes; logging stops until next month.');
        }
        const line = chainLine(r, lines.length ? lines[lines.length - 1] : null, name);
        if (line === null) return false;
        await store.put(key, (lines.length ? lines.join('\n') + '\n' : '') + line + '\n');
        return r === rec;
      });
      queue = job.catch(() => undefined);
      return job;
    },
    async ipKey() {
      const k = prefix + 'ip-key';
      const have = await text(k);
      if (have && HEX64.test(have.trim())) return have.trim();
      const fresh = randomHex();
      if (!fresh) return null;
      await store.put(k, fresh);
      return fresh;
    },
    async read({ days, limit, now }) {
      const since = now - days * 86400e3;
      const names: string[] = [];
      for (let d = new Date(Date.UTC(new Date(now).getUTCFullYear(), new Date(now).getUTCMonth(), 1)); endOfMonth(monthName(d.getTime()))! >= since; d = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - 1, 1))) names.push(monthName(d.getTime()));
      const rows: SigninRecord[] = [], chains: Record<string, ChainStatus> = {};
      for (const name of names) {
        const cur = await text(prefix + name);
        if (!cur) continue;
        const lines = cur.split('\n').filter((l) => l !== '');
        if (!lines.length) continue;
        chains[name] = verifyChain(name, lines);
        for (const l of [...lines].reverse()) { try { const r = JSON.parse(l); if (r && typeof r.t === 'string' && Date.parse(r.t) >= since) rows.push(r); } catch { /* broken line */ } }
      }
      rows.sort((a, b) => (String(b.t) < String(a.t) ? -1 : String(b.t) > String(a.t) ? 1 : 0));
      return { rows: rows.slice(0, limit), chains };
    },
    async admins() { return parseAdmins(await text(prefix + 'admins.txt')); },
  };
}
/** In-memory ObjectLogStore for tests and local development. */
export function memoryObjectStore(): ObjectLogStore & { dump(): Record<string, string> } {
  const m = new Map<string, string>();
  return { async get(k) { return m.has(k) ? m.get(k)! : null; }, async put(k, v) { m.set(k, String(v)); }, async list(p) { return [...m.keys()].filter((k) => k.startsWith(p)); }, dump() { return Object.fromEntries(m); } };
}

// ------------------------------------------------------------------ webhook sink
/**
 * Sends each record to your own endpoint: POST JSON, HTTPS only, no redirects followed, bounded by `timeoutMs`
 * (default 3000). Signed: x-tokenlock-timestamp (unix seconds) and x-tokenlock-signature "v1=<hex HMAC-SHA256 of
 * `<timestamp>.<body>` with your secret>". Check it with verifyWebhookSignature(). `prev` chains the records this
 * process sent in a month (a restart starts again from the month's first-line value).
 */
export function webhookLog(o: { url: string; secret: string; timeoutMs?: number; fetch?: typeof fetch }): SigninLogSink {
  let u: URL | null = null;
  try { u = new URL(o?.url); } catch { /* checked below */ }
  const bad = (why: string): SigninLogSink => { logNotice(why); return { name: 'webhook', append: async () => false }; };
  if (!u || u.protocol !== 'https:' || u.username || u.password) return bad('webhookLog `url` must be an https:// URL without a user name or password.');
  if (typeof o.secret !== 'string' || o.secret.length < 32) return bad('webhookLog `secret` must be a string of at least 32 characters.');
  const timeoutMs = intIn(o.timeoutMs, 1, 10000) ? (o.timeoutMs as number) : 3000;
  const f = o.fetch ?? (typeof fetch !== 'undefined' ? fetch : undefined);
  if (!f) return bad('webhookLog: no fetch in this runtime.');
  const url = u.toString(), secret = o.secret;
  const last = new Map<string, string>();
  let queue: Promise<unknown> = Promise.resolve();
  return {
    name: 'webhook',
    append(rec, ctx) {
      const run = async () => {
        const name = monthName(ctx.now);
        const line = chainLine(rec, last.get(name) ?? null, name);
        if (line === null) return false;
        const ts = String(Math.floor(Date.now() / 1000));
        const ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
        const timer = setTimeout(() => ac?.abort(), timeoutMs);
        try {
          const res = await f(url, { method: 'POST', redirect: 'manual', signal: ac?.signal, headers: { 'content-type': 'application/json', 'x-tokenlock-timestamp': ts, 'x-tokenlock-signature': 'v1=' + hmacHex(secret, ts + '.' + line), 'user-agent': 'tokenlock-signin-log/' + SIGNIN_LOG_VERSION }, body: line } as any);
          if (res.status >= 300 && res.status < 400) { logNotice('the webhook answered with a redirect, which is not followed.'); return false; }
          if (!res.ok) { logNotice('the webhook did not accept a line (HTTP ' + res.status + ').'); return false; }
          last.set(name, line);
          return true;
        } finally { clearTimeout(timer); }
      };
      const p = queue.then(run, run);
      queue = p.catch(() => undefined);
      return p;
    },
  };
}
/** For your webhook receiver: true when the signature is right and the timestamp is within `toleranceSeconds` (300). */
export function verifyWebhookSignature(o: { body: string; timestamp: string | null; signature: string | null; secret: string; toleranceSeconds?: number; now?: number }): boolean {
  if (!o || typeof o.body !== 'string' || typeof o.secret !== 'string' || !o.secret || typeof o.timestamp !== 'string' || typeof o.signature !== 'string') return false;
  if (!/^\d{1,12}$/.test(o.timestamp)) return false;
  const now = Math.floor((o.now ?? Date.now()) / 1000);
  if (Math.abs(now - Number(o.timestamp)) > (o.toleranceSeconds ?? 300)) return false;
  const want = 'v1=' + hmacHex(o.secret, o.timestamp + '.' + o.body);
  if (want.length !== o.signature.length) return false;
  let d = 0;
  for (let i = 0; i < want.length; i++) d |= want.charCodeAt(i) ^ o.signature.charCodeAt(i);
  return d === 0;
}

// ------------------------------------------------------------------ CSV
/** The CSV columns, in order (the same as the PHP drop-in). */
export const CSV_COLUMNS = ['t', 'event', 'result', 'code', 'mode', 'via', 'address', 'address_type', 'sig_type', 'site', 'method', 'path',
  'rid', 'ip', 'ip_hash', 'ip_source', 'forwarded', 'ua', 'lang', 'referer', 'policy_seq', 'policy_state_version',
  'tokens_required', 'tokens_held', 'holder_check', 'nonce', 'nonce_issued', 'nonce_expires', 'sign_ms', 'pass_id', 'pass_expires',
  'policy_source']; // 0.6.11: appended (extra.policy_source)
/** One CSV cell: formula prefixes (= + - @ tab CR) neutralised with a leading apostrophe, always quoted. */
export function csvCell(v: unknown): string {
  let s: string;
  if (Array.isArray(v)) s = v.filter((x) => ['string', 'number', 'boolean'].includes(typeof x)).map(String).join(' ');
  else if (typeof v === 'boolean') s = v ? 'true' : 'false';
  else if (v === null || v === undefined || typeof v === 'object') s = '';
  else s = String(v);
  if (s !== '' && '=+-@\t\r'.includes(s[0])) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}
export function toCsv(rows: Record<string, any>[]): string {
  let out = CSV_COLUMNS.map(csvCell).join(',') + '\r\n';
  for (const r of rows) {
    const x: Record<string, any> = { ...r, policy_seq: r?.policy?.seq ?? '', policy_state_version: r?.policy?.state_version ?? '',
      policy_source: typeof r?.extra?.policy_source === 'string' ? r.extra.policy_source : '' };
    out += CSV_COLUMNS.map((c) => csvCell(x[c] ?? '')).join(',') + '\r\n';
  }
  return out;
}

// ------------------------------------------------------------------ viewer
const esc = (v: unknown) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' }[c] as string));
/** First 8 and last 6 characters, or the full value when it is short enough. */
export function shortWallet(a: unknown): string {
  if (typeof a !== 'string' || !a) return '';
  return a.length <= 14 ? a : a.slice(0, 8) + '\u2026' + a.slice(-6);
}
/** Short browser label from a User-Agent, e.g. "Chrome 131 \u00b7 macOS" (same rules as the PHP viewer). */
export function browserLabel(ua: unknown): string {
  if (typeof ua !== 'string' || !ua) return '';
  let name: string | null = null, ver = '';
  const tryUa = (needle: string, label: string) => {
    if (name !== null) return;
    const i = ua.indexOf(needle);
    if (i < 0) return;
    name = label;
    const m = /^(\d+)/.exec(ua.slice(i + needle.length));
    if (m) ver = m[1];
  };
  tryUa('Edg/', 'Edge'); tryUa('EdgA/', 'Edge'); tryUa('EdgiOS/', 'Edge'); tryUa('OPR/', 'Opera'); tryUa('SamsungBrowser/', 'Samsung');
  tryUa('Firefox/', 'Firefox'); tryUa('FxiOS/', 'Firefox'); tryUa('CriOS/', 'Chrome'); tryUa('Chrome/', 'Chrome');
  if (name === null && ua.includes('Safari/')) { tryUa('Version/', 'Safari'); if (name === null) name = 'Safari'; }
  if (name === null) return 'Other';
  let os = '';
  if (/iPhone|iPod|iPad/.test(ua)) os = 'iOS';
  else if (ua.includes('Android')) os = 'Android';
  else if (ua.includes('CrOS')) os = 'Chrome OS';
  else if (ua.includes('Windows')) os = 'Windows';
  else if (ua.includes('Macintosh') || ua.includes('Mac OS X')) os = 'macOS';
  else if (ua.includes('Linux')) os = 'Linux';
  const label = name + (ver ? ' ' + ver : '');
  return os ? label + ' \u00b7 ' + os : label;
}
/** "YYYY-MM-DD HH:MM:SS UTC" from a record time. */
export function formatTime(t: unknown): string {
  if (typeof t !== 'string' || !t) return '';
  const m = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})Z$/.exec(t);
  if (m) return `${m[1]} ${m[2]} UTC`;
  const ms = Date.parse(t);
  return Number.isFinite(ms) ? new Date(ms).toISOString().slice(0, 19).replace('T', ' ') + ' UTC' : t;
}
/** Inline CSS, the same as the PHP viewer (no external stylesheets). */
export const VIEWER_CSS = `* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body { font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; background: #f4f4f4; color: #111; line-height: 1.45; min-height: 100vh; }
main { display: block; width: 100%; max-width: 1280px; margin: 0 auto; padding: 28px 24px 48px; }
header { margin: 0 0 18px; }
h1 { font-size: 1.5rem; letter-spacing: -.02em; font-weight: 700; margin: 0 0 6px; }
.note { margin: 0; color: #555; font-size: .92rem; }
.toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px 16px; margin: 0 0 12px; }
.filters { display: flex; flex-wrap: wrap; gap: 8px; }
.pill { display: inline-block; padding: 6px 12px; border: 1px solid #d0d0d0; border-radius: 999px; background: #fff; color: #111; text-decoration: none; font-size: .85rem; }
.pill:hover { border-color: #111; }
.pill.is-active { background: #111; color: #fff; border-color: #111; }
.btn { display: inline-block; padding: 8px 14px; border-radius: 8px; background: #F7931A; color: #111; font-weight: 650; font-size: .85rem; text-decoration: none; white-space: nowrap; }
.btn:hover { filter: brightness(1.05); }
.actions { display: inline-flex; gap: 8px; } .btn-ghost { background: #fff; color: #111; border: 1px solid #d0d0d0; } .btn-ghost:hover { border-color: #111; }\n.chain { margin: 0 0 14px; color: #555; font-size: .85rem; }
.chain-broken { color: #9b2c2c; font-weight: 650; }
.tablewrap { width: 100%; overflow: auto; max-height: calc(100vh - 230px); border: 1px solid #d6d6d6; border-radius: 8px; background: #fff; -webkit-overflow-scrolling: touch; }
table { width: 100%; border-collapse: collapse; font-size: .8rem; }
th, td { padding: 8px 10px; text-align: left; vertical-align: middle; white-space: nowrap; }
thead th { position: sticky; top: 0; z-index: 1; background: #111; color: #fff; font-weight: 600; letter-spacing: .01em; }
tbody tr:nth-child(even) { background: #f7f7f7; }
tbody tr:hover { background: #ececec; }
td.path { max-width: 11rem; overflow: hidden; text-overflow: ellipsis; }
.mono, td.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .8rem; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: .72rem; font-weight: 700; letter-spacing: .02em; line-height: 1.4; }
.badge-pass { background: #22c55e; color: #111; }
.badge-fail { background: #9b2c2c; color: #fff; }
.empty { margin: 8px 0 0; color: #555; }
a { color: #111; }
a:hover { color: #F7931A; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .9em; }
@media (max-width: 640px) { main { padding: 20px 14px 36px; } h1 { font-size: 1.35rem; } }
`;
export const VIEWER_HEADERS: Record<string, string> = {
  'cache-control': 'no-store, private',
  pragma: 'no-cache',
  'x-robots-tag': 'noindex, nofollow, noarchive',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
};
const page = (title: string, body: string) => '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
  + `<meta name="robots" content="noindex,nofollow,noarchive"><title>${esc(title)}</title><style>${VIEWER_CSS}</style></head><body><main>${body}</main></body></html>`;

export interface ViewerAnswer { status: number; headers: Record<string, string>; body: string }
export interface SigninLogViewerOptions {
  /** The log from createSigninLog() (its first readable sink is shown). */
  log: SigninLog;
  /** Who is signed in: the pass from the cookie in, the wallet address out (null = not signed in). hostedIdentity() or selfVerifyIdentity(). */
  identify: (pass: string, request?: unknown) => Promise<string | null | undefined>;
  /** Your sign-in page, e.g. '/signin' (visitors who are not signed in get a link there). Default '/signin'. */
  signInPage?: string;
  /** Pass cookie name. Default tokenlock_pass. */
  cookieName?: string;
  /**
   * 0.6.15: admin sign-in that checks the admin wallet list only (adminLogSignIn() from '@tokenlock/sdk/self-verify').
   * When given, the viewer accepts its admin cookie, and visitors who are not signed in are sent to `page`
   * (default '/admin/signin-log/signin'), never to the site's own sign-in, so the site's access mode (Token only,
   * Approved Wallets, or no Approved Wallets policy) can never lock an admin out. A site pass from `identify` still works.
   */
  adminSignIn?: { identify: (request?: unknown) => Promise<string | null | undefined>; page?: string };
  /** 0.6.15: where the Sign out button goes. Default '/api/tokenlock/signout'. */
  signOutPath?: string;
}

/**
 * Admin-only viewer for the sign-in log. Fails closed, in this order: GET or HEAD only (405); the log must be on and
 * readable here (503); at least one admin wallet (503); a pass the SDK's own sign-in issued (401, or 503 when it cannot
 * be checked); the pass's wallet must be an admin (403). Every answer is no-store and noindex; all output is escaped;
 * the CSV neutralises formula cells.
 *   Next.js (app/admin/signin-log/route.ts):  export const { GET } = signinLogViewer({ log, identify });
 *   Express:                                  app.get('/admin/signin-log', signinLogViewer({ log, identify }).express);
 */
export function signinLogViewer(o: SigninLogViewerOptions) {
  const cookieName = typeof o?.cookieName === 'string' && o.cookieName ? o.cookieName : DEFAULT_COOKIE;
  const adminPage = typeof o?.adminSignIn?.page === 'string' && /^\/(?!\/)[^\\]*$/.test(o.adminSignIn.page) ? o.adminSignIn.page : '/admin/signin-log/signin';
  const hasAdmin = typeof o?.adminSignIn?.identify === 'function';
  const signInPage = hasAdmin ? adminPage : typeof o?.signInPage === 'string' && o.signInPage.startsWith('/') ? o.signInPage : '/signin';
  const signOutPath = typeof o?.signOutPath === 'string' && /^\/(?!\/)[^\\s"'<>]*$/.test(o.signOutPath) ? o.signOutPath : '/api/tokenlock/signout';
  const html = (status: number, title: string, body: string): ViewerAnswer => ({ status, headers: { ...VIEWER_HEADERS, 'content-type': 'text/html; charset=utf-8' }, body: page(title, body) });
  const closed = (status: number, msg: string) => html(status, 'Sign-in log', `<h1>Sign-in log</h1><p>${msg}</p>`);

  async function respond(request: any): Promise<ViewerAnswer> {
    const method = String(request?.method || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD') return { status: 405, headers: { ...VIEWER_HEADERS, allow: 'GET, HEAD', 'content-type': 'text/plain; charset=utf-8' }, body: 'GET only.\n' };
    const log = o?.log;
    if (!log || typeof log.read !== 'function' || !log.enabled || (typeof o.identify !== 'function' && !hasAdmin)) return closed(503, 'The sign-in log is off or not set up on this server. The reason is in the server log.');
    let admins: string[] = [];
    try { admins = await log.admins(); } catch { admins = []; }
    if (!admins.length) return closed(503, 'No admin wallets are set, so this page is closed. Add your wallet address to <code>admins</code> in your sign-in log settings, or to <code>admins.txt</code> in the log folder (one address a line).');
    const rawUrl = typeof request?.originalUrl === 'string' ? request.originalUrl : String(request?.url || '/');
    let url: URL; try { url = new URL(rawUrl, 'http://localhost'); } catch { url = new URL('http://localhost/'); }
    const pass = readPass(request, cookieName);
    let addr: string | null = null, unavailable = false;
    // 0.6.15: the admin cookie first (admin list only, no access policy), then the site pass.
    if (hasAdmin) { try { addr = (await o.adminSignIn!.identify(request)) || null; } catch { addr = null; } }
    if (!addr && pass && typeof o.identify === 'function') { try { addr = (await o.identify(pass, request)) || null; } catch { unavailable = !hasAdmin; } }
    if (unavailable) return closed(503, 'Your sign-in could not be checked right now. Try again in a minute.');
    if (!addr) {
      const to = signInPage + '?next=' + encodeURIComponent(safeNext(url.pathname, '/'));
      return html(401, 'Sign in', `<h1>Sign-in log</h1><p>Sign in with an admin wallet first. <a class="btn" href="${esc(to)}">Sign in</a></p>`);
    }
    if (!admins.some((a) => sameAddress(a, addr))) {
      await log.record({ event: 'viewer_denied', result: 'fail', code: 'not_admin', address: addr }, request);
      return closed(403, 'This wallet is not an admin for this log.');
    }
    const q = url.searchParams;
    const result = ['pass', 'fail'].includes(q.get('result') || '') ? (q.get('result') as string) : '';
    const event = /^[a-z_]{1,40}$/.test(q.get('event') || '') ? (q.get('event') as string) : '';
    let data: ReadResult | null = null;
    try { data = await log.read({}); } catch { data = null; }
    if (!data) return closed(503, 'The sign-in log could not be read right now. The reason is in the server log.');
    const rows = data.rows.filter((r: any) => (!result || r.result === result) && (!event || r.event === event));
    const csv = q.get('format') === 'csv';
    await log.record({ event: csv ? 'viewer_csv' : 'viewer_open', result: 'pass', code: 'admin', address: addr }, request);
    if (csv) return { status: 200, headers: { ...VIEWER_HEADERS, 'content-type': 'text/csv; charset=utf-8', 'content-disposition': `attachment; filename="signins-${new Date().toISOString().slice(0, 10)}.csv"` }, body: toCsv(rows) };
    return html(200, 'Sign-in log', renderLogPage(rows, data.chains, { result, event, retentionDays: log.settings.retentionDays, signOutPath }));
  }
  async function toResponse(request: Request): Promise<Response> {
    const r = await respond(request);
    return new Response(String(request?.method).toUpperCase() === 'HEAD' ? null : r.body, { status: r.status, headers: r.headers });
  }
  return {
    respond,
    GET: (request: Request) => toResponse(request),
    HEAD: (request: Request) => toResponse(request),
    /** Express / Node http handler. */
    express: async (req: any, res: any, next?: (e?: unknown) => void) => {
      try {
        const r = await respond(req);
        res.statusCode = r.status;
        for (const [k, v] of Object.entries(r.headers)) res.setHeader(k, String(v).replace(/[\r\n]/g, ''));
        res.end(String(req?.method).toUpperCase() === 'HEAD' ? undefined : r.body);
      } catch (e) { if (next) next(e); else { res.statusCode = 500; res.end(); } }
    },
  };
}

/** The table page (escaped). Exported so the look can be checked with sample data. */
export function renderLogPage(rows: Record<string, any>[], chains: Record<string, ChainStatus>, o: { result?: string; event?: string; retentionDays: number; signOutPath?: string }): string {
  const result = o.result || '', event = o.event || '';
  let chain = '';
  for (const [f, c] of Object.entries(chains)) chain += (chain ? ' \u00b7 ' : '') + `${esc(f)}: ${esc(c.lines)} lines, ` + (c.ok ? 'chain OK' : `<span class="chain-broken">chain broken</span> at line ${esc(c.broken_at)}`);
  const qs = (x: Record<string, string>) => { const p = new URLSearchParams(); for (const [k, v] of Object.entries({ result, event, ...x })) if (v) p.set(k, v); return '?' + p.toString(); };
  const pill = (label: string, href: string, active: boolean) => `<a class="pill${active ? ' is-active' : ''}" href="${esc(href)}">${esc(label)}</a>`;
  const filters = '<div class="toolbar"><nav class="filters" aria-label="Filters">'
    + pill('all', qs({ result: '' }), result === '') + pill('pass', qs({ result: 'pass' }), result === 'pass') + pill('fail', qs({ result: 'fail' }), result === 'fail')
    + pill('sign-ins only', qs({ event: 'signin' }), event === 'signin') + pill('every event', qs({ event: '' }), event === '')
    + `</nav><span class="actions"><a class="btn" href="${esc(qs({ format: 'csv' }))}">Download CSV</a>`
    + (o.signOutPath ? ` <a class="btn btn-ghost" href="${esc(o.signOutPath)}">Sign out</a>` : '') + '</span></div>';
  let tr = '';
  for (const r of rows.slice(0, 500)) {
    const g = (k: string) => (r && ['string', 'number', 'boolean'].includes(typeof r[k]) ? String(r[k]) : '');
    const res = g('result');
    const resHtml = res === 'pass' || res === 'fail' ? `<span class="badge badge-${res}">${esc(res)}</span>` : esc(res);
    const wallet = g('address'), ua = g('ua'), path = g('path');
    const walletHtml = wallet ? `<span class="mono" title="${esc(wallet)}">${esc(shortWallet(wallet))}</span>` : '';
    const browserHtml = ua ? `<span title="${esc(ua)}">${esc(browserLabel(ua))}</span>` : '';
    const ip = g('ip') || g('ip_hash');
    tr += `<tr><td>${esc(formatTime(g('t')))}</td><td>${esc(g('event'))}</td><td>${resHtml}</td><td class="mono">${esc(g('code'))}</td><td>${esc(g('mode') || g('via'))}</td><td>${walletHtml}</td><td class="mono">${esc(ip)}</td><td class="path" title="${esc(path)}">${esc(path)}</td><td>${browserHtml}</td></tr>`;
  }
  return `<header><h1>Sign-in log</h1><p class="note">Kept on this server only; TOKENLOCK never sees it. Newest first, last ${esc(o.retentionDays)} days, ${esc(rows.length)} matching (up to 500; the CSV has all). Times are UTC.</p></header>${filters}`
    + `<p class="chain">${chain || 'No log entries yet.'}</p>`
    + (tr ? `<div class="tablewrap"><table><thead><tr><th>Time (UTC)</th><th>Event</th><th>Result</th><th>Code</th><th>Mode</th><th>Wallet</th><th>IP</th><th>Path</th><th>Browser</th></tr></thead><tbody>${tr}</tbody></table></div>` : '<p class="empty">No entries.</p>');
}

/** identify() for hosted sign-in (Token only): checks the pass with your secret key, identity only. */
export function hostedIdentity(opts: ClientOptions = {}) {
  let c: TokenlockClient | null = null;
  return async (pass: string): Promise<string | null> => {
    c ||= new TokenlockClient(opts);
    const info = await c.verifyPass(pass, { identityOnly: true });
    return info.valid && typeof info.address === 'string' ? info.address : null;
  };
}
