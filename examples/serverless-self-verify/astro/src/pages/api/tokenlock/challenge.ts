import type { APIRoute } from 'astro';
import { jsonNoStore } from '@tokenlock/sdk/self-verify';
import { verifier } from '../../../../../lib/tokenlock.js';

export const prerender = false; // never built as a static file: every challenge is fresh
export const POST: APIRoute = async ({ request }) => {
  const c = await verifier(request).challenge(request);
  return jsonNoStore(c, c.status);
};
