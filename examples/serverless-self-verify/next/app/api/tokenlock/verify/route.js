import { jsonNoStore, passCookieHeader } from '@tokenlock/sdk/self-verify';
import { verifier } from '../../../../../lib/tokenlock.js';

export const dynamic = 'force-dynamic';
export const revalidate = 0;
export async function POST(request) {
  const body = await request.json().catch(() => ({}));
  const r = await verifier(request).verify(body, request);
  const { pass, ...shown } = r;
  return jsonNoStore(shown, r.status, r.ok && pass ? { 'set-cookie': passCookieHeader(pass) } : {});
}
