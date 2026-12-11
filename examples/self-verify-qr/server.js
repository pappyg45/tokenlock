// TOKENLOCK Authenticator on your own server (0.6.13): Approved Wallets checked here (self-verify), with the QR /
// iPhone hand-off from @tokenlock/sdk/qr. The popup is hosted gate.js (1.2.0 or later): renderSigner() with
// qr: { mode: 'own', base: '/api/tokenlock/qr', done }. No secret is in this file: they come from the environment.
import express from 'express';
import { tokenSelfVerify, localApprovedWallets, fileNonceStore, verifyLocalPass } from '@tokenlock/sdk/self-verify';
import { qrSessions, fileQrStore } from '@tokenlock/sdk/qr';

const SITE = process.env.TOKENLOCK_SITE_ORIGIN || 'http://localhost:3000'; // your origin, scheme and host only
const DATA = process.env.TOKENLOCK_DATA_DIR || '/var/lib/myapp/tokenlock-data'; // private, outside anything you serve
const PASS_SECRET = process.env.TOKENLOCK_PASS_SECRET; // 32+ random characters, only for this site
if (!PASS_SECRET || PASS_SECRET.length < 32) throw new Error('Set TOKENLOCK_PASS_SECRET (32+ characters).');

// One Approved Wallet a line in approved-wallets.txt (see the README "Approved Wallets on your own server").
const policy = localApprovedWallets({ mode: 'wallets', file: DATA + '/approved-wallets.txt' });
const verifier = tokenSelfVerify({ site: SITE, store: fileNonceStore(DATA + '/nonces'), passSecret: PASS_SECRET, mode: 'wallets', policy });
// qrRelay 'hosted' (default): only the 12-minute QR hand-off goes through tokenlock.ai; every check runs here.
// qrRelay: false turns the TOKENLOCK Authenticator button off.
const qr = qrSessions({ verifier, site: SITE, siteName: 'My members area', store: fileQrStore(DATA + '/qr') });

const app = express();
app.use('/api/tokenlock/qr', qr.express()); // POST /create, GET /:id/status, POST /:id/claim (same origin only)
app.use(express.json({ limit: '16kb' }));

app.post('/api/tokenlock/challenge', async (req, res) => { const r = await verifier.challenge(req); res.status(r.status).json(r); });
app.post('/api/tokenlock/verify', async (req, res) => {
  const r = await verifier.verify(req.body ?? {}, req);
  if (r.ok) setPass(res, r);
  res.status(r.status).json({ ok: r.ok, code: r.code, error: r.error, address: r.address });
});
// The Authenticator's claim answers what verify() answers; the page posts the pass here, as after a wallet sign-in.
app.post('/api/tokenlock/session', async (req, res) => {
  const v = await verifyLocalPass(String(req.body?.pass ?? ''), { passSecret: PASS_SECRET, policy, site: SITE, identityOnly: true });
  if (!(v.valid && v.allowed)) return res.status(401).json({ ok: false, code: v.code });
  setPass(res, { pass: req.body.pass, expires_at: v.expires_at });
  res.json({ ok: true, address: v.address });
});
function setPass(res, r) {
  res.cookie('tl_pass', r.pass, { httpOnly: true, secure: SITE.startsWith('https:'), sameSite: 'lax', path: '/', expires: new Date(r.expires_at) });
}

app.get('/members', async (req, res) => {
  const pass = /(?:^|;\s*)tl_pass=([^;]+)/.exec(req.headers.cookie || '')?.[1];
  const v = pass ? await verifyLocalPass(decodeURIComponent(pass), { passSecret: PASS_SECRET, policy, site: SITE, identityOnly: true }) : null;
  if (!v || !(v.valid && v.allowed)) return res.redirect('/signin');
  res.send('Hello, ' + v.address);
});

app.get('/signin', (_req, res) => res.type('html').send(`<!doctype html><meta charset="utf-8"><title>Sign in</title>
<div id="box"></div>
<script src="https://tokenlock.ai/gate.js"></script>
<script>
(async function () {
  const post = (u, b) => fetch(u, { method: 'POST', headers: { 'content-type': 'application/json' }, credentials: 'same-origin', body: JSON.stringify(b || {}) }).then((r) => r.json());
  const c = await post('/api/tokenlock/challenge');
  if (!c.ok) { document.getElementById('box').textContent = c.error || 'Sign-in is not available right now.'; return; }
  await ProveItGate.renderSigner(document.getElementById('box'), {
    message: c.message,
    onSigned: async (s) => { const r = await post('/api/tokenlock/verify', { challenge_id: c.challenge_id, address: s.address, signature: s.signature }); if (!r.ok) throw new Error(r.error || 'Sign-in refused.'); location.assign('/members'); },
    // TOKENLOCK Authenticator first: QR on a computer, the app on an iPhone. done() gets the claim answer (the pass).
    qr: { mode: 'own', base: '/api/tokenlock/qr', done: async (r) => { const s = await post('/api/tokenlock/session', { pass: r.pass }); if (!s.ok) throw new Error('Sign-in refused.'); location.assign('/members'); } },
  });
})();
</script>`));

app.listen(3000, () => console.log('http://localhost:3000/members'));
