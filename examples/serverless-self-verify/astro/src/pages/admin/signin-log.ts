import type { APIRoute } from 'astro';
import { signinLogViewer } from '@tokenlock/sdk/signin-log';
import { selfVerifyIdentity } from '@tokenlock/sdk/signin-log/node';
import { log, adminSignIn } from '../../../../lib/tokenlock.js';

export const prerender = false;
const viewer = signinLogViewer({
  log,
  identify: selfVerifyIdentity({ passSecret: process.env.TOKENLOCK_PASS_SECRET }),
  adminSignIn: { identify: adminSignIn.identify, page: '/api/tokenlock/admin-signin' },
  signOutPath: '/api/tokenlock/admin-signin?action=signout', // clears the admin cookie
});
export const GET: APIRoute = ({ request }) => viewer.GET(request);
