// Dev only: regenerate test/fixtures/approved-wallets-signed.json, the 0.6.12 owner-signed list vectors shared by the
// npm SDK (approvedWalletsText) and the PHP drop-in (tokenlock_aw_signed_text): the canonical text, byte for byte, and
// owner signatures over it (BIP-322 simple and legacy).
//
//   npm run build && node scripts/gen-approved-wallets-vectors.mjs
//
// Keys are THROWAWAY: fixed 32-byte seeds below, never funded, never used anywhere else. Signing is deterministic
// (RFC 6979 ECDSA, BIP-340 with zero aux), so the file is stable. Every signature is checked with the SDK's
// verifyMessageSignature before the file is written; the PHP tests check them again with tokenlock_verify_message_signature.
import { writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { secp256k1, schnorr } from '@noble/curves/secp256k1.js';
import { approvedWalletsText, verifyMessageSignature } from '../dist/self-verify.js';

const OUT = new URL('../test/fixtures/approved-wallets-signed.json', import.meta.url);

// ---------------------------------------------------------------- helpers (copied from gen-wallet-sig-vectors.mjs)
const sha = (b) => createHash('sha256').update(b).digest();
const dsha = (b) => sha(sha(b));
const h160 = (b) => createHash('ripemd160').update(sha(b)).digest();
const tagged = (tag, ...m) => { const t = sha(Buffer.from(tag)); return sha(Buffer.concat([t, t, ...m])); };
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const varint = (n) => (n < 0xfd ? Buffer.from([n]) : Buffer.from([0xfd, n & 255, n >> 8]));
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const b2n = (b) => BigInt('0x' + Buffer.from(b).toString('hex'));
const n2b = (n) => Buffer.from(n.toString(16).padStart(64, '0'), 'hex');
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58check(body) {
  const b = Buffer.concat([body, dsha(body).subarray(0, 4)]); let n = b2n(b), s = '';
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const x of b) { if (x === 0) s = '1' + s; else break; }
  return s;
}
const BECH = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function polymod(v) { const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]; let c = 1; for (const x of v) { const t = c >>> 25; c = ((c & 0x1ffffff) << 5) ^ x; for (let i = 0; i < 5; i++) if ((t >>> i) & 1) c ^= G[i]; } return c >>> 0; }
function segwit(hrp, ver, prog) {
  let acc = 0, bits = 0; const d = [ver];
  for (const x of prog) { acc = (acc << 8) | x; bits += 8; while (bits >= 5) { bits -= 5; d.push((acc >> bits) & 31); } }
  if (bits) d.push((acc << (5 - bits)) & 31);
  const he = [...[...hrp].map((c) => c.charCodeAt(0) >> 5), 0, ...[...hrp].map((c) => c.charCodeAt(0) & 31)];
  const pm = polymod([...he, ...d, 0, 0, 0, 0, 0, 0]) ^ (ver === 0 ? 1 : 0x2bc830a3);
  return hrp + '1' + [...d, ...[0, 1, 2, 3, 4, 5].map((i) => (pm >> (5 * (5 - i))) & 31)].map((x) => BECH[x]).join('');
}
const P = secp256k1.Point;
function tapTweakPub(comp) { const x = comp.subarray(1); const t = b2n(tagged('TapTweak', x)); return Buffer.from(P.fromBytes(Buffer.concat([Buffer.from([2]), x])).add(P.BASE.multiply(t)).toBytes(true)).subarray(1); }
function tapTweakPriv(d, comp) { let k = b2n(d); if (comp[0] === 3) k = N - k; return n2b((k + b2n(tagged('TapTweak', comp.subarray(1)))) % N); }

function key(seedHex) {
  const d = Buffer.from(seedHex.repeat(32), 'hex');
  const comp = Buffer.from(secp256k1.getPublicKey(d, true)), uncomp = Buffer.from(secp256k1.getPublicKey(d, false));
  const pkh = h160(comp), redeem = Buffer.concat([Buffer.from([0x00, 0x14]), pkh]), q = tapTweakPub(comp);
  return {
    d, comp, uncomp, pkh, redeem,
    p2pkh: b58check(Buffer.concat([Buffer.from([0]), pkh])), p2pkhU: b58check(Buffer.concat([Buffer.from([0]), h160(uncomp)])),
    p2sh: b58check(Buffer.concat([Buffer.from([5]), h160(redeem)])), p2wpkh: segwit('bc', 0, pkh), p2tr: segwit('bc', 1, q),
    spk: {
      p2wpkh: Buffer.concat([Buffer.from([0x00, 0x14]), pkh]), p2sh: Buffer.concat([Buffer.from([0xa9, 0x14]), h160(redeem), Buffer.from([0x87])]),
      p2tr: Buffer.concat([Buffer.from([0x51, 0x20]), q]),
    },
  };
}

// ---------------------------------------------------------------- legacy (BIP-137) and BIP-322
const magic = (m) => { const b = Buffer.from(m, 'utf8'); return dsha(Buffer.concat([Buffer.from('\x18Bitcoin Signed Message:\n'), varint(b.length), b])); };
function legacy(k, m, base) { const s = secp256k1.sign(magic(m), k.d, { prehash: false, format: 'recovered' }); return Buffer.concat([Buffer.from([base + s[0]]), Buffer.from(s.subarray(1))]); }

function toSpendTxid(m, spk) {
  const ss = Buffer.concat([Buffer.from([0x00, 0x20]), tagged('BIP0322-signed-message', Buffer.from(m, 'utf8'))]);
  return dsha(Buffer.concat([u32(0), Buffer.from([1]), Buffer.alloc(32), Buffer.from('ffffffff', 'hex'), varint(ss.length), ss, u32(0),
    Buffer.from([1]), Buffer.alloc(8), varint(spk.length), spk, u32(0)]));
}
const OPRET = Buffer.concat([Buffer.alloc(8), Buffer.from([1, 0x6a])]);
function sighash143(txid, pkh) {
  const op = Buffer.concat([txid, u32(0)]);
  const code = Buffer.concat([Buffer.from([0x19, 0x76, 0xa9, 0x14]), pkh, Buffer.from([0x88, 0xac])]);
  return dsha(Buffer.concat([u32(0), dsha(op), dsha(u32(0)), op, code, Buffer.alloc(8), u32(0), dsha(OPRET), u32(0), u32(1)]));
}
function sighash341(txid, spk, ht = 0x00) {
  const op = Buffer.concat([txid, u32(0)]);
  return tagged('TapSighash', Buffer.concat([Buffer.from([0x00, ht]), u32(0), u32(0), sha(op), sha(Buffer.alloc(8)), sha(Buffer.concat([varint(spk.length), spk])),
    sha(u32(0)), sha(OPRET), Buffer.from([0x00]), u32(0)]));
}
function der(rs, highS = false) {
  let r = b2n(rs.subarray(0, 32)), s = b2n(rs.subarray(32)); if (highS) s = N - s;
  const enc = (n) => { let b = Buffer.from(n.toString(16).padStart(64, '0'), 'hex'); while (b.length > 1 && b[0] === 0 && b[1] < 0x80) b = b.subarray(1); return b[0] & 0x80 ? Buffer.concat([Buffer.from([0]), b]) : b; };
  const R = enc(r), S = enc(s);
  return Buffer.concat([Buffer.from([0x30, R.length + S.length + 4, 0x02, R.length]), R, Buffer.from([0x02, S.length]), S]);
}
const witness = (items) => Buffer.concat([varint(items.length), ...items.flatMap((x) => [varint(x.length), x])]);
/** BIP-322 simple signature (the to_sign witness stack) for k's `type` address. */
function bip322Items(k, type, m, { highS = false } = {}) {
  const txid = toSpendTxid(m, k.spk[type]);
  if (type === 'p2tr') return [Buffer.from(schnorr.sign(sighash341(txid, k.spk.p2tr), tapTweakPriv(k.d, k.comp), Buffer.alloc(32)))];
  const rs = Buffer.from(secp256k1.sign(sighash143(txid, k.pkh), k.d, { prehash: false }));
  return [Buffer.concat([der(rs, highS), Buffer.from([0x01])]), k.comp];
}
const b64 = (b) => Buffer.from(b).toString('base64');

// ---------------------------------------------------------------- keys
const OWNER = key('5a'), OTHER = key('6b'), W1 = key('7c'), W2 = key('8d'), W3 = key('9e');

// ---------------------------------------------------------------- canonical text vectors (input as an owner might write it)
const TEXT = [
  { id: 'wallets-basic', input: { serial: 1, site: 'https://shop.example', network: 'mainnet', mode: 'wallets', addresses: [W2.p2wpkh, W1.p2wpkh] } },
  { id: 'wallets-token-messy', input: { serial: 42, site: 'HTTPS://Shop.Example:443/members?x=1', network: 'mainnet', mode: 'wallets_token', tokens: ['tokenlock', 'PEPECASH', 'TokenLock'],
    addresses: ['  ' + W1.p2wpkh.toUpperCase() + ' ', W3.p2pkh, W2.p2tr] } },
  { id: 'wallets-port-kept', input: { serial: 9007199254740991, site: 'http://shop.example:8080', network: 'mainnet', mode: 'wallets', tokens: ['IGNORED'], addresses: [W3.p2sh] } },
  { id: 'wallets-token-one', input: { serial: 7, site: 'https://club.example', mode: 'wallets_token', tokens: ['TOKENLOCK'], addresses: [W1.p2wpkh, W2.p2wpkh, W3.p2wpkh] } },
];
for (const v of TEXT) v.text = approvedWalletsText(v.input);

// ---------------------------------------------------------------- signatures over 'wallets-token-one'
const M = TEXT[3].text;
const SIG = [
  { id: 'owner-bip322-p2wpkh', address: OWNER.p2wpkh, signature: b64(witness(bip322Items(OWNER, 'p2wpkh', M))), owner: true, kind: 'bip322' },
  { id: 'owner-bip322-p2tr', address: OWNER.p2tr, signature: b64(witness(bip322Items(OWNER, 'p2tr', M))), owner: true, kind: 'bip322' },
  { id: 'owner-legacy-p2pkh', address: OWNER.p2pkh, signature: b64(legacy(OWNER, M, 31)), owner: true, kind: 'legacy' },
  { id: 'owner-legacy-p2wpkh', address: OWNER.p2wpkh, signature: b64(legacy(OWNER, M, 39)), owner: true, kind: 'legacy' },
  { id: 'not-owner-bip322-p2wpkh', address: OTHER.p2wpkh, signature: b64(witness(bip322Items(OTHER, 'p2wpkh', M))), owner: false, kind: 'bip322' },
];
for (const s of SIG) if (!verifyMessageSignature(s.address, M, s.signature)) throw new Error('signature does not verify: ' + s.id);

writeFileSync(OUT, JSON.stringify({
  note: 'TOKENLOCK 0.6.12 owner-signed Approved Wallets: canonical text vectors (PHP and npm must match byte for byte) and signatures over the wallets-token-one text. Throwaway keys (fixed seeds, never funded).',
  owner_addresses: [OWNER.p2wpkh, OWNER.p2tr, OWNER.p2pkh], not_owner: OTHER.p2wpkh, signed_text: 'wallets-token-one',
  text: TEXT, signatures: SIG,
}, null, 2) + '\n');
console.log('wrote', OUT.pathname);
