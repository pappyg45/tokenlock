import { adminSignIn } from '../../../../../lib/tokenlock.js';

export const dynamic = 'force-dynamic';
// Admin sign-in for the sign-in log: checked against the admin wallet list only, never the site's access policy.
export const { GET, POST } = adminSignIn.routes();
