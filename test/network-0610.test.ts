// 0.6.10: verifySignIn / tokenSelfVerify accept mainnet addresses only by default; network:
// 'testnet' accepts testnet, signet and regtest (and refuses mainnet). btcsig.ts is unchanged. Throwaway keys.
// Run: npx tsx --test test/network-0610.test.ts (imports the TypeScript sources directly)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { createChallenge, verifySignIn, memoryNonceStore, staticProvider, addressNetwork, verifyMessageSignature, tokenSelfVerify, _addr } from '../src/self-verify/index.ts';

const sha = (b: Uint8Array) => createHash('sha256').update(b).digest();
function signLegacy(priv: Uint8Array, message: string) {
  const m = Buffer.from(message, 'utf8');
  const len = m.length < 253 ? Buffer.from([m.length]) : Buffer.from([253, m.length & 255, m.length >> 8]);
  const h = sha(sha(Buffer.concat([Buffer.from('\x18Bitcoin Signed Message:\n'), len, m])));
  const s = secp256k1.sign(h, priv, { prehash: false, format: 'recovered' });
  return Buffer.concat([Buffer.from([39 + s[0]]), Buffer.from(s.slice(1))]).toString('base64');
}
function b58check(payload: Buffer) {
  const A = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const b = Buffer.concat([payload, sha(sha(payload)).subarray(0, 4)]);
  let n = BigInt('0x' + b.toString('hex')); let s = '';
  while (n > 0n) { s = A[Number(n % 58n)] + s; n /= 58n; }
  for (const x of b) { if (x === 0) s = '1' + s; else break; }
  return s;
}
const h160 = (pub: Uint8Array) => createHash('ripemd160').update(sha(pub)).digest();
function wallet(kind: 'bc' | 'tb' | 'bcrt' | 'm') {
  const priv = secp256k1.utils.randomSecretKey(); const pub = secp256k1.getPublicKey(priv, true);
  return { priv, address: kind === 'm' ? b58check(Buffer.concat([Buffer.from([0x6f]), h160(pub)])) : _addr.p2wpkh(pub, kind) };
}
const SECRET = 'n'.repeat(40);
async function signIn(w: { priv: Uint8Array; address: string }, network?: 'mainnet' | 'testnet') {
  const store = memoryNonceStore();
  const c = await createChallenge({ site: 'https://good.example', assets: ['TOKENLOCK'], store });
  return verifySignIn({ challenge_id: c.challenge_id, address: w.address, signature: signLegacy(w.priv, c.message) },
    { store, passSecret: SECRET, holdings: staticProvider({ [w.address]: ['TOKENLOCK'] }), ...(network ? { network } : {}) });
}
const W = { bc: wallet('bc'), tb: wallet('tb'), bcrt: wallet('bcrt'), m: wallet('m') };

test('addressNetwork and the unchanged verifier', () => {
  assert.ok(W.tb.address.startsWith('tb1q') && W.bcrt.address.startsWith('bcrt1q') && /^[mn]/.test(W.m.address));
  assert.deepEqual([W.bc.address, W.tb.address, W.bcrt.address, W.m.address, '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', '1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2', 'xyz'].map(addressNetwork),
    ['mainnet', 'testnet', 'testnet', 'testnet', 'mainnet', 'mainnet', null]);
  for (const k of ['tb', 'bcrt', 'm'] as const) assert.ok(verifyMessageSignature(W[k].address, 'x', signLegacy(W[k].priv, 'x')), `verifier still accepts ${k}`);
});

test('default: a valid tb1q / bcrt1q / m… signature answers bad_address; bc1q signs in', async () => {
  for (const k of ['tb', 'bcrt', 'm'] as const) assert.equal((await signIn(W[k])).code, 'bad_address', k);
  const r = await signIn(W.bc);
  assert.deepEqual([r.valid, r.code], [true, 'ok']);
});

test("network: 'testnet' accepts the same input and refuses mainnet", async () => {
  for (const k of ['tb', 'bcrt', 'm'] as const) { const r = await signIn(W[k], 'testnet'); assert.deepEqual([r.valid, r.code, r.address], [true, 'ok', W[k].address], k); }
  assert.equal((await signIn(W.bc, 'testnet')).code, 'bad_address');
  await assert.rejects(signIn(W.bc, 'signet' as any), /network/);
});

test('tokenSelfVerify passes network through', async () => {
  const run = async (network?: 'testnet') => {
    const fetch = async () => new Response(JSON.stringify({ result: [{ asset: 'TOKENLOCK', quantity_normalized: '1' }], result_count: 1 }), { status: 200 });
    const tsv = tokenSelfVerify({ site: 'https://good.example', store: memoryNonceStore(), passSecret: SECRET, assets: ['TOKENLOCK'], network,
      tokenCheck: { servers: [{ type: 'counterparty-v2', url: 'https://node.example', name: 'node' }], cacheSeconds: 0, fetch } });
    const c = await tsv.challenge();
    return tsv.verify({ challenge_id: c.challenge_id!, address: W.tb.address, signature: signLegacy(W.tb.priv, c.message!) });
  };
  assert.equal((await run()).code, 'bad_address');
  assert.equal((await run('testnet')).ok, true);
});
