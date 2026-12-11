import { defineConfig } from 'tsup';
const shared = { format: ['esm', 'cjs'] as const, dts: true, sourcemap: false, target: 'es2020', external: ['next', 'next/server', 'next/server.js', 'next/headers', 'next/headers.js', 'react', 'react/jsx-runtime'], splitting: false, treeshake: true };
export default defineConfig([
  { ...shared, entry: { index: 'src/index.ts', next: 'src/next.ts', express: 'src/express.ts' } },
  { ...shared, entry: { react: 'src/react.tsx' }, banner: { js: '"use client";' } },
  // Self-verify bundles its two audited crypto libraries (@noble/curves, @noble/hashes), so the package keeps zero runtime dependencies.
  { ...shared, entry: { 'self-verify': 'src/self-verify/index.ts' }, noExternal: [/^@noble\//], platform: 'node' },
  // 0.6.8 sign-in log. The main entry has no node: imports (Node, Vercel Edge, Cloudflare Workers) and bundles @noble/hashes
  // for SHA-256 / HMAC; the file sink and selfVerifyIdentity are Node only (node:fs, node:crypto).
  { ...shared, entry: { 'signin-log': 'src/signin-log/index.ts' }, noExternal: [/^@noble\//], platform: 'neutral' },
  { ...shared, entry: { 'signin-log/node': 'src/signin-log/node.ts' }, noExternal: [/^@noble\//], platform: 'node' },
  // r37: the Token balance check alone (fetch only, no node: imports) for Cloudflare Workers and other edge runtimes.
  { ...shared, entry: { 'token-check': 'src/self-verify/token-check.ts' }, noExternal: [/^@noble\//], platform: 'neutral' },
  // 0.6.13: TOKENLOCK Authenticator QR sign-in for self-verify sites (node:crypto, global fetch; bundles @noble like self-verify).
  { ...shared, entry: { qr: 'src/qr/index.ts' }, noExternal: [/^@noble\//], platform: 'node' },
]);
