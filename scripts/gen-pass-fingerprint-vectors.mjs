// Dev only: regenerate test/fixtures/pass-fingerprint.json, the 0.6.12 pass policy fingerprint vectors shared by the npm
// SDK (passFingerprintText / passFingerprint) and the PHP drop-in (tokenlock_sv_pass_fingerprint_text / _fingerprint).
//
//   npm run build && node scripts/gen-pass-fingerprint-vectors.mjs
//
// Addresses are throwaway test addresses (never funded). No keys are involved: a fingerprint is a hash of the rules.
import { writeFileSync } from 'node:fs';
import { passFingerprintText, passFingerprint } from '../dist/self-verify.js';

const OUT = new URL('../test/fixtures/pass-fingerprint.json', import.meta.url);
const A = 'bc1qhsl2429czalu0dh0yks9ny7x4nse8pk29t0gy8', B = 'bc1qkt2r3m5lnzvmn7n3fcuh8xs5lnf7fs6pus3e4j', C = '167GdkJPpQXmWJD8GovhUwvc3zAe5edLx1';
const key = (id, address, status = 'active') => ({ id, address, status });
const CASES = [
  { id: 'no-policy', policy: null },
  { id: 'token-only', policy: null, tokens: ['TOKENLOCK'], mode: 'token' },
  { id: 'token-only-case-order', policy: null, tokens: ['pepecash', 'TokenLock', 'TOKENLOCK'], mode: 'token' },
  { id: 'token-policy', policy: { mode: 'token', assets: ['TOKENLOCK'] } },
  { id: 'token-policy-any-name', policy: { mode: 'token', assets: [], any_name: true } },
  { id: 'wallets-token', policy: { v: 1, mode: 'registered_keys', assets: ['TOKENLOCK'], keys: [key('k1', A), key('k2', B)] } },
  { id: 'wallets-token-reordered', policy: { v: 1, mode: 'registered_keys', assets: ['tokenlock'], keys: [key('k2', B), key('k1', A)] } },
  { id: 'wallets-token-revoked', policy: { v: 1, mode: 'registered_keys', assets: ['TOKENLOCK'], keys: [key('k1', A), key('k2', B, 'revoked')] } },
  { id: 'wallets', policy: { v: 2, token_required: false, mode: 'registered_keys', keys: [key('k1', A), key('k2', B), key('k3', C)] } },
  { id: 'wallets-forced-mode', policy: { v: 1, mode: 'registered_keys', assets: ['IGNORED'], keys: [key('k1', A)] }, mode: 'wallets' },
];
for (const c of CASES) {
  const o = {};
  if (c.tokens) o.tokens = c.tokens;
  if (c.mode) o.mode = c.mode;
  c.text = passFingerprintText(c.policy, o);
  c.fingerprint = passFingerprint(c.policy, o);
}
writeFileSync(OUT, JSON.stringify({ note: 'TOKENLOCK 0.6.12 pass policy fingerprints: PHP and npm must give the same text and fingerprint.', cases: CASES }, null, 2) + '\n');
console.log('wrote', OUT.pathname);
