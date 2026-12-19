import { jsonNoStore } from '@tokenlock/sdk/self-verify';
import { verifier } from '../../../../../lib/tokenlock.js';

export const dynamic = 'force-dynamic';
export const revalidate = 0;
export async function POST(request) {
  const c = await verifier(request).challenge(request);
  return jsonNoStore(c, c.status);
}
