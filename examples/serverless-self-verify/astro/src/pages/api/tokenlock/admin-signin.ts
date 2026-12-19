import { adminSignIn } from '../../../../../lib/tokenlock.js';

export const prerender = false;
export const { GET, POST } = adminSignIn.routes();
