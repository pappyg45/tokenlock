// 0.6.11: Approved Wallets kept on your own server (localApprovedWallets). The list comes from your code and/or a plain
// file, never from tokenlock.ai, and becomes the same policy shape as the signed list, so every existing check runs
// unchanged (address match, pass binding to the key id, route/method/environment rules). Same parsing, normalization,
// validation, key ids and fail-closed rules as the PHP drop-in ('approved_wallets_local', approved-wallets.php).
import { sha256 } from '@noble/hashes/sha2.js';
import { decodeAddress, verifyMessageSignature } from './btcsig.js';
import { SelfVerifyError, addressNetwork, validatePolicy, type Policy, type PolicySource } from './index.js';
import { tokenCheckAsset } from './token-check.js';

export type ApprovedWalletsMode = 'wallets' | 'wallets_token';
export interface LocalApprovedWalletsOptions {
  /** 'wallets' = Approved Wallets; 'wallets_token' = Approved Wallets + TOKEN. */
  mode: ApprovedWalletsMode;
  /** One Approved Wallet per entry. */
  addresses?: string[];
  /** A plain list file: one address a line, # starts a comment. Absolute path; refused when it is a symlink, writable by group or others, or over 256 KiB. */
  file?: string;
  /** Approved Wallets + TOKEN: the Token(s) a listed wallet must hold (required in that mode; not allowed in Approved Wallets). */
  assets?: string[];
  /** 0.6.12: true = only a list signed by one of `ownerAddresses` is accepted (see approvedWalletsText()). */
  requireSigned?: boolean;
  /** 0.6.12 (requireSigned only): the owner address(es), 1 to 10, that sign the list with a wallet message signature (BIP-322 or legacy). */
  ownerAddresses?: string[];
  /** 0.6.12 (requireSigned only): absolute path of the signature file ("serial: N" and "signature: ..."). Same file rules as `file`. */
  signatureFile?: string;
  /** 0.6.12 (requireSigned only): absolute path where the highest accepted serial is kept (a private, writable place). */
  serialFile?: string;
  /** 0.6.12 (requireSigned only): this site's origin, e.g. https://shop.example. A signed list names its site. */
  site?: string;
  /** 'mainnet' (default) or 'testnet' (testnet, signet and regtest), as verifySignIn's `network`. */
  network?: 'mainnet' | 'testnet';
}

const MAX_BYTES = 262144;
const KNOWN = ['mode', 'addresses', 'file', 'assets', 'requireSigned', 'network', 'ownerAddresses', 'signatureFile', 'serialFile', 'site'];
const SIGNED_ONLY = ['ownerAddresses', 'signatureFile', 'serialFile', 'site'];
const SIGNED_HEADER = 'TOKENLOCK approved-wallets v1';
const MAX_SERIAL = 9007199254740991; // 2^53 - 1, as PHP
// PHP's trim(), \s, strtolower and strtoupper are ASCII-only; these match them exactly (JS's built-ins are Unicode-aware).
const phpTrim = (s: string) => s.replace(/^[ \t\n\r\0\x0B]+|[ \t\n\r\0\x0B]+$/g, '');
const asciiLower = (s: string) => s.replace(/[A-Z]+/g, (m) => m.toLowerCase());
const asciiUpper = (s: string) => s.replace(/[a-z]+/g, (m) => m.toUpperCase());
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/** One list entry normalized to the exact string sign-in compares with, or why it is refused (without the entry). */
export function normalizeApprovedWallet(raw: unknown, network: 'mainnet' | 'testnet' = 'mainnet'): { address: string | null; why: string | null } {
  if (typeof raw !== 'string') return { address: null, why: 'is not text' };
  let a = phpTrim(raw);
  if (a === '') return { address: null, why: 'is empty' };
  if (a.length > 100 || /[ \t\n\v\f\r]/.test(a)) return { address: null, why: 'is not a Bitcoin address' };
  if (/^(bc|tb|bcrt)1/i.test(a)) {
    if (a !== asciiLower(a) && a !== asciiUpper(a)) return { address: null, why: 'mixes upper and lower case' };
    a = asciiLower(a);
  }
  if (!/^[\x21-\x7e]+$/.test(a) || !decodeAddress(a)) return { address: null, why: 'is not a Bitcoin address' };
  if (addressNetwork(a) !== network) return { address: null, why: network === 'mainnet' ? 'is not a mainnet address' : 'is not a testnet, signet or regtest address' };
  return { address: a, why: null };
}

/** The key id of a listed address: stable across requests and restarts (local passes are bound to it). */
export function approvedWalletKeyId(address: string): string {
  return 'local-' + hex(sha256(new TextEncoder().encode('tokenlock-local-aw:' + address))).slice(0, 16);
}

/** Lines of a list file as [line number, text], blank lines and # comments left out (UTF-8 BOM, LF or CRLF). */
export function approvedWalletLines(text: string): [number, string][] {
  const t = text.startsWith('﻿') ? text.slice(1) : text;
  const out: [number, string][] = [];
  t.split('\n').forEach((line, i) => {
    const h = line.indexOf('#');
    const v = (h >= 0 ? line.slice(0, h) : line).replace(/^[ \t\r\0\x0B]+|[ \t\r\0\x0B]+$/g, '');
    if (v !== '') out.push([i + 1, v]);
  });
  return out;
}

const isAbs = (f: unknown) => typeof f === 'string' && (f.startsWith('/') || /^[A-Za-z]:[\\/]/.test(f));
async function readListFile(file: string, what = 'list'): Promise<{ text: string | null; why: string | null; missing?: boolean }> {
  if (what !== 'list') { // 0.6.12: the signature file has the same rules; the messages name it
    const r = await readListFile(file, 'list');
    return { ...r, why: r.why === null ? null : r.why.replace('the list file', `the ${what} file`).replace("'file'", `'${what}File'`) };
  }
  if (!isAbs(file)) return { text: null, why: "'file' must be an absolute path" };
  const fs = await import('node:fs/promises');
  let st;
  try { st = await fs.lstat(file); } catch (e: any) { return { text: null, why: 'the list file cannot be read', missing: e?.code === 'ENOENT' }; }
  if (st.isSymbolicLink()) return { text: null, why: 'the list file is a symlink' };
  if (!st.isFile()) return { text: null, why: 'the list file cannot be read' };
  if ((st.mode & 0o022) !== 0) return { text: null, why: 'the list file is writable by group or others' };
  if (st.size > MAX_BYTES) return { text: null, why: 'the list file is over 256 KiB' };
  try {
    const b = await fs.readFile(file);
    if (b.length > MAX_BYTES) return { text: null, why: 'the list file is over 256 KiB' };
    return { text: new TextDecoder().decode(b), why: null };
  } catch { return { text: null, why: 'the list file cannot be read' }; }
}

const invalid = (why: string): never => { throw new SelfVerifyError('approved_wallets_invalid', 'Approved Wallets list: ' + why + '.', 503); };

/** Check the options' shape (no list content). Throws approved_wallets_invalid / approved_wallets_unsigned. */
interface SignedSettings { owners: string[]; signatureFile: string; serialFile: string; site: string }
function checkOptions(o: LocalApprovedWalletsOptions): { mode: ApprovedWalletsMode; network: 'mainnet' | 'testnet'; assets: string[]; signed: SignedSettings | null } {
  if (!o || typeof o !== 'object' || Array.isArray(o)) invalid('the options must be an object');
  for (const k of Object.keys(o)) if (!KNOWN.includes(k)) invalid(`unknown option '${k.replace(/[^A-Za-z0-9_]/g, '?').slice(0, 40)}'`);
  if (o.mode !== 'wallets' && o.mode !== 'wallets_token') invalid("'mode' must be 'wallets' (Approved Wallets) or 'wallets_token' (Approved Wallets + TOKEN)");
  const network = o.network ?? 'mainnet';
  if (network !== 'mainnet' && network !== 'testnet') invalid("'network' must be 'mainnet' or 'testnet'");
  if (o.requireSigned !== undefined && typeof o.requireSigned !== 'boolean') invalid("'requireSigned' must be true or false");
  // 0.6.12: never let an owner believe a signature is checked when it is not.
  if (!o.requireSigned) for (const k of SIGNED_ONLY) if ((o as any)[k] !== undefined) invalid(`'${k}' is only used with requireSigned: true`);
  let signed: SignedSettings | null = null;
  if (o.requireSigned) {
    if (o.signatureFile === undefined) throw new SelfVerifyError('approved_wallets_unsigned', "Approved Wallets list: 'requireSigned' is true but there is no 'signatureFile'.", 503);
    if (!isAbs(o.signatureFile)) invalid("'signatureFile' must be an absolute path");
    if (!isAbs(o.serialFile)) invalid("'requireSigned' needs 'serialFile': an absolute path where the highest accepted serial is kept");
    if (!Array.isArray(o.ownerAddresses) || !o.ownerAddresses.length || o.ownerAddresses.length > 10) invalid("'requireSigned' needs 'ownerAddresses': a list of 1 to 10 owner addresses");
    const owners: string[] = [];
    (o.ownerAddresses as unknown[]).forEach((x, i) => { const { address, why } = normalizeApprovedWallet(x, (o.network ?? 'mainnet') as any); if (address === null) invalid(`'ownerAddresses' entry ${i + 1} ${why}`); owners.push(address as string); });
    const site = canonicalSite(o.site);
    if (site === null) invalid("'site' must be this site's origin, e.g. https://shop.example");
    signed = { owners, signatureFile: o.signatureFile as string, serialFile: o.serialFile as string, site: site as string };
  }
  const assets: string[] = [];
  if (o.assets !== undefined) {
    if (o.mode !== 'wallets_token') invalid("'assets' is only for mode 'wallets_token'");
    if (!Array.isArray(o.assets) || o.assets.length > 10) invalid("'assets' must be a list of up to 10 Token names");
    o.assets.forEach((x, i) => { const n = tokenCheckAsset(x); if (n === null) invalid(`'assets' entry ${i + 1} is not a Token name`); assets.push(n as string); });
  }
  // Approved Wallets + TOKEN needs its Token here: an empty key 'assets' would let a pass of any Token through page checks.
  if (o.mode === 'wallets_token' && !assets.length) invalid("mode 'wallets_token' (Approved Wallets + TOKEN) needs 'assets': the Token(s) a listed wallet must hold");
  if (o.addresses !== undefined && !Array.isArray(o.addresses)) invalid("'addresses' must be a list of Bitcoin addresses");
  return { mode: o.mode, network, assets, signed };
}

/** 0.6.12: a site origin in the canonical form the signed text uses (lower case, no default port, plain ASCII host), or null. */
function canonicalSite(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  // The host as typed must already be plain ASCII (no IDN, no IPv4 shorthand, no IPv6): URL rewrites those, PHP does not.
  const typed = /^https?:\/\/(?:[^@/?#]*@)?([A-Za-z0-9.-]+)(?::[0-9]+)?(?:[/?#]|$)/i.exec(raw);
  if (!typed) return null;
  let u: URL; try { u = new URL(raw); } catch { return null; }
  if ((u.protocol !== 'https:' && u.protocol !== 'http:') || !u.hostname || u.hostname !== asciiLower(typed[1])) return null;
  const o = u.origin;
  // A host name whose last label starts with a letter (no IP addresses), the same rule as PHP.
  return /^https?:\/\/([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)*[a-z]([a-z0-9-]*[a-z0-9])?(:[1-9][0-9]{0,4})?$/.test(o) ? o : null;
}

export interface ApprovedWalletsTextInput {
  serial: number; site: string; network?: 'mainnet' | 'testnet'; mode: ApprovedWalletsMode; tokens?: string[]; addresses: string[];
}
/**
 * 0.6.12: the canonical text an owner signs for a list of Approved Wallets ('require_signed' / requireSigned). Byte-identical
 * to PHP's tokenlock_aw_signed_text() (shared vectors: test/fixtures/approved-wallets-signed.json). Lines joined by "\n",
 * no newline at the end:
 *   TOKENLOCK approved-wallets v1 / serial: N / site: <origin> / network: mainnet|testnet /
 *   mode: Approved Wallets | Approved Wallets + TOKEN / tokens: A,B (sorted; "none" for Approved Wallets) / wallets: N /
 *   one normalized address a line, sorted by byte value.
 * Addresses are normalized here (as the list is); a bad entry, a duplicate, or a bad setting throws approved_wallets_invalid.
 */
export function approvedWalletsText(i: ApprovedWalletsTextInput): string {
  if (!i || typeof i !== 'object') invalid('the input must be an object');
  if (!Number.isSafeInteger(i.serial) || i.serial < 1 || i.serial > MAX_SERIAL) invalid('the serial must be a whole number from 1 to 9007199254740991');
  const site = canonicalSite(i.site);
  if (site === null) invalid('the site must be an origin such as https://shop.example');
  const network = i.network ?? 'mainnet';
  if (network !== 'mainnet' && network !== 'testnet') invalid("the network must be 'mainnet' or 'testnet'");
  if (i.mode !== 'wallets' && i.mode !== 'wallets_token') invalid("the mode must be 'wallets' or 'wallets_token'");
  let tokens: string[] = [];
  if (i.mode === 'wallets_token') {
    const set = new Set<string>();
    for (const x of i.tokens ?? []) { const n = tokenCheckAsset(x); if (n === null) invalid('a Token name is not valid'); set.add(n as string); }
    if (!set.size) invalid('Approved Wallets + TOKEN needs the Token(s)');
    tokens = [...set].sort(byteOrder);
  }
  if (!Array.isArray(i.addresses)) invalid('the addresses must be a list');
  const seen = new Set<string>();
  for (const [n, x] of i.addresses.entries()) {
    const { address, why } = normalizeApprovedWallet(x, network);
    if (address === null) invalid(`address ${n + 1} ${why}`);
    seen.add(address as string);
  }
  if (!seen.size) invalid('the list is empty');
  const addrs = [...seen].sort(byteOrder);
  return [SIGNED_HEADER, `serial: ${i.serial}`, `site: ${site}`, `network: ${network}`, `mode: ${i.mode === 'wallets_token' ? 'Approved Wallets + TOKEN' : 'Approved Wallets'}`,
    `tokens: ${tokens.length ? tokens.join(',') : 'none'}`, `wallets: ${addrs.length}`, ...addrs].join('\n');
}
// Byte order (PHP sort(SORT_STRING)); the strings here are ASCII, so code-unit order is the same.
const byteOrder = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** 0.6.12: a signature file: "serial: N" and "signature: ..." once each; blank lines and # lines ignored. Same rules as PHP. */
export function parseApprovedWalletsSignature(text: unknown): { serial: number; signature: string } | null {
  if (typeof text !== 'string') return null;
  const t = text.startsWith('﻿') ? text.slice(1) : text;
  const got: Record<string, string> = {};
  for (const raw of t.split('\n')) {
    const line = raw.replace(/^[ \t\r\0\x0B]+|[ \t\r\0\x0B]+$/g, '');
    if (line === '' || line[0] === '#') continue;
    const m = /^(serial|signature):[ \t]*([\x21-\x7e]+)$/.exec(line);
    if (!m || m[1] in got) return null;
    got[m[1]] = m[2];
  }
  if (!('serial' in got) || !('signature' in got) || !/^[1-9][0-9]{0,15}$/.test(got.serial)) return null;
  const n = Number(got.serial);
  if (!Number.isSafeInteger(n) || n > MAX_SERIAL) return null;
  return { serial: n, signature: got.signature };
}

/**
 * 0.6.12: replay protection, the same rules and file format as PHP. The serial file holds two lines: the highest accepted
 * serial and the SHA-256 (hex) of the signed text accepted with it. Lower serial: approved_wallets_rollback; the same
 * serial with other content: approved_wallets_rollback; the same serial and text: accepted; higher: stored with its
 * hash. A file with only the serial line (no hash kept) accepts its serial once and stores the hash. A missing file is
 * first use; a file that exists but is empty, unreadable or a symlink is approved_wallets_invalid.
 * The read and compare need no lock; a write goes through one queue per process, reads the file again, and replaces it
 * with a temp file in the same folder (0600) and rename(), so a crash leaves the old file whole. Node has no file lock:
 * give each process its own serialFile, or run one process per list (see the README).
 */
type SerialDecision = 'ok' | 'write';
async function serialDecide(file: string, serial: number, hash: string): Promise<SerialDecision> {
  const fs = await import('node:fs/promises');
  let st: any = null;
  try { st = await fs.lstat(file); } catch (e: any) { if (e?.code !== 'ENOENT') invalid('the serial file cannot be read'); }
  if (!st) return 'write'; // first use
  if (st.isSymbolicLink()) invalid('the serial file is a symlink');
  if (!st.isFile() || st.size > 128) invalid('the serial file cannot be read (it should hold a serial and a hash)');
  const raw = await fs.readFile(file, 'utf8').catch(() => invalid('the serial file cannot be read'));
  const m = /^([1-9][0-9]{0,15})\n(?:([0-9a-f]{64})\n)?$/.exec(raw as string);
  if (!m) invalid('the serial file is empty or cannot be read (it should hold a serial and a hash): restore it, or raise the serial and sign again');
  const kept = Number((m as RegExpExecArray)[1]);
  const keptHash = (m as RegExpExecArray)[2] ?? null;
  if (serial < kept) throw new SelfVerifyError('approved_wallets_rollback', `Approved Wallets list: the signed list has serial ${serial}, lower than serial ${kept} already accepted (an older list).`, 503);
  if (serial > kept) return 'write';
  if (keptHash === null) return 'write'; // no hash kept yet: accept once, keep it
  if (keptHash !== hash) throw new SelfVerifyError('approved_wallets_rollback', `Approved Wallets list: the signed list has serial ${serial}, already accepted with other content (the content changed): raise the serial and sign again.`, 503);
  return 'ok';
}
let serialQueue: Promise<unknown> = Promise.resolve();
async function serialAccept(file: string, serial: number, signedText: string): Promise<void> {
  const hash = hex(sha256(new TextEncoder().encode(signedText)));
  if ((await serialDecide(file, serial, hash)) === 'ok') return;
  const write = async () => {
    if ((await serialDecide(file, serial, hash)) === 'ok') return; // again: another check may have written meanwhile
    const fs = await import('node:fs/promises');
    const nodePath = await import('node:path');
    const { randomBytes } = await import('node:crypto');
    const tmp = nodePath.join(nodePath.dirname(file), `.${nodePath.basename(file)}.${randomBytes(6).toString('hex')}.tmp`);
    let fh: any = null;
    try {
      fh = await fs.open(tmp, 'wx', 0o600);
      await fh.writeFile(`${serial}\n${hash}\n`);
      await fh.sync();
      await fh.close(); fh = null;
      await fs.rename(tmp, file);
    } catch {
      if (fh) await fh.close().catch(() => {});
      await fs.unlink(tmp).catch(() => {});
      invalid('the serial file cannot be written');
    }
  };
  const p = serialQueue.then(write, write);
  serialQueue = p.catch(() => {});
  return p;
}

/** 0.6.12: check an owner-signed list (requireSigned). Throws approved_wallets_unsigned / _bad_signature / _rollback / _invalid. */
async function checkSigned(sg: SignedSettings, mode: ApprovedWalletsMode, network: 'mainnet' | 'testnet', tokens: string[], addresses: string[]): Promise<void> {
  const { text, why, missing } = await readListFile(sg.signatureFile, 'signature');
  if (text === null) {
    if (missing) throw new SelfVerifyError('approved_wallets_unsigned', "Approved Wallets list: 'requireSigned' is true but the signature file is missing.", 503);
    invalid(why as string);
  }
  const parsed = parseApprovedWalletsSignature(text);
  if (!parsed) throw new SelfVerifyError('approved_wallets_bad_signature', "Approved Wallets list: the signature file is not 'serial: N' and 'signature: ...'.", 503);
  const signed = approvedWalletsText({ serial: parsed.serial, site: sg.site, network, mode, tokens, addresses });
  if (!sg.owners.some((o) => verifyMessageSignature(o, signed, parsed.signature))) {
    throw new SelfVerifyError('approved_wallets_bad_signature', 'Approved Wallets list: the signature does not match this list, site, mode, Token(s) and serial from an owner address.', 503);
  }
  await serialAccept(sg.serialFile, parsed.serial, signed);
}

/** The policy for a checked list (the same shape as the signed list). */
export function approvedWalletsPolicy(mode: ApprovedWalletsMode, addresses: string[], assets: string[]): Policy {
  // Approved Wallets + TOKEN: each key names the Token(s), so every pass check (not only sign-in) needs a pass that held one.
  const keyAssets = mode === 'wallets_token' ? [...assets] : [];
  const keys = addresses.map((a) => ({ id: approvedWalletKeyId(a), address: a, status: 'active', org_id: null, assets: [...keyAssets], permissions: { routes: ['*'], methods: ['*'], environments: ['*'] }, expires_at: null }));
  const p: any = { v: 1, typ: 'tokenlock.policy', site_id: 'local', seq: 0, issued_at: '1970-01-01T00:00:00.000Z', expires_at: '9999-12-31T23:59:59.000Z', mode: 'registered_keys', orgs: [], revoked_assets: [], keys };
  if (mode === 'wallets') { p.v = 2; p.token_required = false; } else p.assets = [...assets];
  return p as Policy;
}

/**
 * 0.6.11: Approved Wallets kept on your server, as a policy source for verifySignIn / verifyLocalPass / tokenSelfVerify.
 * Nothing is fetched from tokenlock.ai. get() reads the list again each time (a wallet you remove is refused at once) and
 * fails closed: an empty list (approved_wallets_empty), any entry that is not a Bitcoin address of `network`, a duplicate
 * address, an unreadable or unsafe file, or an unknown option (approved_wallets_invalid) throws, so every decision is denied.
 * Each listed wallet may open every route (permissions '*'); for per-route rules use localPolicy() with your own keys.
 * Bad options (mode, unknown keys) throw here, at setup.
 * 0.6.12 requireSigned: only a list signed by an owner address is accepted (approved_wallets_unsigned when the signature
 * file is missing, approved_wallets_bad_signature, approved_wallets_rollback for a serial lower than one already accepted).
 */
export function localApprovedWallets(o: LocalApprovedWalletsOptions): PolicySource & { source: 'local'; mode: ApprovedWalletsMode } {
  const { mode, network, assets, signed } = checkOptions(o);
  const addressesIn = o.addresses ? [...o.addresses] : [];
  const file = o.file;
  return {
    source: 'local',
    mode,
    async get() {
      const entries: [string, unknown][] = addressesIn.map((x, i) => [`'addresses' entry ${i + 1}`, x]);
      if (file !== undefined) {
        const { text, why } = await readListFile(file);
        if (text === null) invalid(why as string);
        const name = String(file).split(/[\\/]/).pop();
        for (const [n, v] of approvedWalletLines(text as string)) entries.push([`line ${n} of ${name}`, v]);
      }
      const out: string[] = [];
      const seen = new Map<string, string>();
      for (const [where, raw] of entries) {
        const { address, why } = normalizeApprovedWallet(raw, network);
        if (address === null) invalid(`${where} ${why}`);
        const lc = asciiLower(address as string);
        if (seen.has(lc)) invalid(`${where} repeats ${seen.get(lc)}`);
        seen.set(lc, where);
        out.push(address as string);
      }
      if (!out.length) throw new SelfVerifyError('approved_wallets_empty', 'Approved Wallets list: the list is empty.', 503);
      if (signed) await checkSigned(signed, mode, network, assets, out); // 0.6.12
      const p = approvedWalletsPolicy(mode, out, assets);
      try { validatePolicy(p); } catch { invalid('the list does not make a valid policy'); }
      return p;
    },
  };
}
