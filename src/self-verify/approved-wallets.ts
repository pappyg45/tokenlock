// 0.6.11: Approved Wallets kept on your own server (localApprovedWallets). The list comes from your code and/or a plain
// file, never from tokenlock.ai, and becomes the same policy shape as the signed list, so every existing check runs
// unchanged (address match, pass binding to the key id, route/method/environment rules). Same parsing, normalization,
// validation, key ids and fail-closed rules as the PHP drop-in ('approved_wallets_local', approved-wallets.php).
import { sha256 } from '@noble/hashes/sha2.js';
import { decodeAddress } from './btcsig.js';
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
  /** true: only an owner-signed list is accepted. Owner-signed lists are not available in this version, so every list is refused. */
  requireSigned?: boolean;
  /** 'mainnet' (default) or 'testnet' (testnet, signet and regtest), as verifySignIn's `network`. */
  network?: 'mainnet' | 'testnet';
}

const MAX_BYTES = 262144;
const KNOWN = ['mode', 'addresses', 'file', 'assets', 'requireSigned', 'network'];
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

async function readListFile(file: string): Promise<{ text: string | null; why: string | null }> {
  if (typeof file !== 'string' || !(file.startsWith('/') || /^[A-Za-z]:[\\/]/.test(file))) return { text: null, why: "'file' must be an absolute path" };
  const fs = await import('node:fs/promises');
  let st;
  try { st = await fs.lstat(file); } catch { return { text: null, why: 'the list file cannot be read' }; }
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
function checkOptions(o: LocalApprovedWalletsOptions): { mode: ApprovedWalletsMode; network: 'mainnet' | 'testnet'; assets: string[] } {
  if (!o || typeof o !== 'object' || Array.isArray(o)) invalid('the options must be an object');
  for (const k of Object.keys(o)) if (!KNOWN.includes(k)) invalid(`unknown option '${k.replace(/[^A-Za-z0-9_]/g, '?').slice(0, 40)}'`);
  if (o.mode !== 'wallets' && o.mode !== 'wallets_token') invalid("'mode' must be 'wallets' (Approved Wallets) or 'wallets_token' (Approved Wallets + TOKEN)");
  const network = o.network ?? 'mainnet';
  if (network !== 'mainnet' && network !== 'testnet') invalid("'network' must be 'mainnet' or 'testnet'");
  if (o.requireSigned !== undefined && typeof o.requireSigned !== 'boolean') invalid("'requireSigned' must be true or false");
  if (o.requireSigned) throw new SelfVerifyError('approved_wallets_unsigned', "Approved Wallets list: 'requireSigned' is true but the list is a plain list (owner-signed lists are not available in this version).", 503);
  const assets: string[] = [];
  if (o.assets !== undefined) {
    if (o.mode !== 'wallets_token') invalid("'assets' is only for mode 'wallets_token'");
    if (!Array.isArray(o.assets) || o.assets.length > 10) invalid("'assets' must be a list of up to 10 Token names");
    o.assets.forEach((x, i) => { const n = tokenCheckAsset(x); if (n === null) invalid(`'assets' entry ${i + 1} is not a Token name`); assets.push(n as string); });
  }
  // Approved Wallets + TOKEN needs its Token here: an empty key 'assets' would let a pass of any Token through page checks.
  if (o.mode === 'wallets_token' && !assets.length) invalid("mode 'wallets_token' (Approved Wallets + TOKEN) needs 'assets': the Token(s) a listed wallet must hold");
  if (o.addresses !== undefined && !Array.isArray(o.addresses)) invalid("'addresses' must be a list of Bitcoin addresses");
  return { mode: o.mode, network, assets };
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
 */
export function localApprovedWallets(o: LocalApprovedWalletsOptions): PolicySource & { source: 'local'; mode: ApprovedWalletsMode } {
  const { mode, network, assets } = checkOptions(o);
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
      const p = approvedWalletsPolicy(mode, out, assets);
      try { validatePolicy(p); } catch { invalid('the list does not make a valid policy'); }
      return p;
    },
  };
}
