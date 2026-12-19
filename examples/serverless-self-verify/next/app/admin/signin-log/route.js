import { signinLogViewer } from '@tokenlock/sdk/signin-log';
import { selfVerifyIdentity } from '@tokenlock/sdk/signin-log/node';
import { log, adminSignIn } from '../../../../lib/tokenlock.js';

export const dynamic = 'force-dynamic';
// Admins sign in at /api/tokenlock/admin-signin (admin list only). A site pass from an admin wallet still works.
export const { GET, HEAD } = signinLogViewer({
  log,
  identify: selfVerifyIdentity({ passSecret: process.env.TOKENLOCK_PASS_SECRET }),
  adminSignIn: { identify: adminSignIn.identify, page: '/api/tokenlock/admin-signin' },
  signOutPath: '/api/tokenlock/admin-signin?action=signout', // clears the admin cookie
});
