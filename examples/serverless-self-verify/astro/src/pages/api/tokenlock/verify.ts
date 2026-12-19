import type { APIRoute } from 'astro';
import { jsonNoStore, passCookieHeader } from '@tokenlock/sdk/self-verify';
import { verifier } from '../../../../../lib/tokenlock.js';

export const prerender = false;
export const POST: APIRoute = async ({ request }) => {
  const body = await request.json().catch(() => ({}));
  const r: any = await verifier(request).verify(body, request);
  const { pass, ...shown } = r;
  // Path=/ by default, so a redirect from /wallets/ to /wallets still sends the cookie.
  return jsonNoStore(shown, r.status, r.ok && pass ? { 'set-cookie': passCookieHeader(pass) } : {});
};
