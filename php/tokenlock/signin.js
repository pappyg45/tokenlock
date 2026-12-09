/*! TOKENLOCK PHP drop-in 0.6.11: sign-in UI (card button, wallet modal, one-click sign, auto-submit, paste fallback).
 * Wallet detection follows gate.js 1.1.0, but XCP Wallet is labelled "XCP Wallet" (0.6.4; was "Bitcoin wallet") (window.xcpwallet, with the
 * xcp-wallet#discover / xcp-wallet#initialized wait), then Unisat, Xverse, Leather and Horizon Wallet.
 *
 * The access mode comes from the server (data-mode on this script tag, written by signin.php). The server decides
 * again on every request; nothing here can change the mode or skip a check.
 *   token          Token only: challenge and sign-in through the TOKENLOCK API (data-api, data-site-key), then the pass is
 *                  posted to this site's session.php, which checks it and sets the cookie.
 *   wallets        Approved Wallets: challenge.php and verify.php on this site (self-verify).
 *   wallets_token  Approved Wallets + TOKEN: the same local endpoints; the server also does the Token check.
 *   token_self     Token only checked on this site (0.6.9, 'token_check' source 'self'): the same local endpoints; the
 *                  server checks the signature and reads Token balances from the servers the site owner chose.
 * This file loads no other script except, only when the TOKENLOCK API asks for it after repeated failed sign-ins, the
 * Cloudflare Turnstile quick check (the same as the hosted sign-in).
 */
(function () {
  'use strict';
  if (window.TokenlockSignIn) return;

  var SCRIPT = document.currentScript || (function () { var s = document.querySelectorAll('script[data-tokenlock-signin]'); return s[s.length - 1] || null; })();
  function attr(n, d) { var v = SCRIPT && SCRIPT.getAttribute(n); return v == null || v === '' ? d : v; }
  // Same-site relative path only (same rules as tokenlock_safe_next()).
  function safePath(v, fallback) {
    if (typeof v !== 'string' || !v || v.length > 2000) return fallback;
    var d = v;
    for (var i = 0; i < 4; i++) {
      if (d.charAt(0) !== '/' || d.charAt(1) === '/' || d.charAt(1) === '\\' || /[\u0000-\u001f\u007f-\u009f\\\u2028\u2029]/.test(d)) return fallback;
      if (!/%[0-9a-f]{2}/i.test(d)) return v;
      var n;
      try { n = decodeURIComponent(d); } catch (e) { return fallback; }
      if (n === d) return v;
      d = n;
    }
    return fallback;
  }
  var MODE = attr('data-mode', '');
  var API = String(attr('data-api', '')).replace(/\/+$/, '');
  var SITE_KEY = attr('data-site-key', '');
  var CHALLENGE_URL = safePath(attr('data-challenge', ''), '/tokenlock/challenge.php');
  var VERIFY_URL = safePath(attr('data-verify', ''), '/tokenlock/verify.php');
  var SESSION_URL = safePath(attr('data-session', ''), '/tokenlock/session.php');
  var FALLBACK = safePath(attr('data-fallback', ''), '/holders/');

  var COPY = {
    token: { title: 'Sign in with your Token' },
    token_self: { title: 'Sign in with your Token' },
    wallets: { title: 'Sign in with your wallet', body: 'This page is for Approved Wallets. Sign a one-time message with your Approved Wallet.' },
    wallets_token: { title: 'Sign in with your wallet', body: 'This page is for Approved Wallets that hold the Token. Sign a one-time message with your Approved Wallet.' }
  };

  // ------------------------------------------------------------------ wallets (gate.js 1.1.0)
  var WALLETS = [
    { id: 'xcpwallet', label: 'XCP Wallet', present: function () { return !!window.xcpwallet; } },
    { id: 'unisat', label: 'Unisat', present: function () { return !!window.unisat; } },
    { id: 'xverse', label: 'Xverse', present: function () { return !!xverse(); } },
    { id: 'leather', label: 'Leather', present: function () { return !!(window.LeatherProvider || window.HiroWalletProvider); } },
    { id: 'horizon', label: 'Horizon Wallet', present: function () { return !!window.HorizonWalletProvider; } }
  ];
  function xverse() { return (window.XverseProviders && window.XverseProviders.BitcoinProvider) || window.BitcoinProvider || null; }
  function unwrap(r) {
    if (r && typeof r === 'object' && r.error) { var e = r.error; throw new Error(typeof e === 'string' ? e : (e.message || 'Wallet error')); }
    return r && typeof r === 'object' && 'result' in r ? r.result : r;
  }
  function sigOf(r) { r = unwrap(r); return typeof r === 'string' ? r : (r && (r.signature || r.sig)) || ''; }
  function pick(list, want) {
    list = (list || []).filter(function (a) { return a && a.address && (!a.symbol || a.symbol === 'BTC'); });
    if (want) { var m = list.filter(function (a) { return a.address === want; })[0]; if (m) return m; }
    return list.filter(function (a) { return /^bc1q/.test(a.address); })[0] || list.filter(function (a) { return a.purpose === 'payment'; })[0] || list[0];
  }
  function wait(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  function waitForWallets() {
    if (window.xcpwallet) return Promise.resolve();
    return new Promise(function (r) {
      var t = setTimeout(r, 600);
      window.addEventListener('xcp-wallet#initialized', function () { clearTimeout(t); r(); }, { once: true });
      window.dispatchEvent(new Event('xcp-wallet#discover'));
    });
  }

  /** sign(walletId, message, { address }) -> { address, signature } with the wallet's sign-message (BIP-322 or legacy). */
  async function sign(id, message, opts) {
    var want = (opts && opts.address) || '';
    if (id === 'xcpwallet') {
      var p = window.xcpwallet;
      var acc = await p.request({ method: 'xcp_requestAccounts' });
      var info = await p.request({ method: 'xcp_getAddresses' }).catch(function () { return {}; });
      var addr = (info && info.active && info.active.address) || (acc && acc.accounts && acc.accounts[0]);
      if (want && addr !== want) {
        try { var s0 = await p.request({ method: 'xcp_signMessage', params: [message, want] }); return { address: want, signature: sigOf(s0) }; } catch (e) { /* fall back to the active address */ }
      }
      var s = await p.request({ method: 'xcp_signMessage', params: [message, addr] });
      return { address: addr, signature: sigOf(s) };
    }
    if (id === 'unisat') {
      var u = window.unisat;
      var accts = await u.requestAccounts();
      var a = accts && accts[0];
      var sg = await u.signMessage(message, /^[1]/.test(a) ? 'ecdsa' : 'bip322-simple');
      return { address: a, signature: sigOf(sg) };
    }
    if (id === 'xverse') {
      var x = xverse();
      var res = unwrap(await x.request('getAccounts', { purposes: ['payment', 'ordinals'], message: 'Sign in with your wallet' }));
      var ac = pick(Array.isArray(res) ? res : (res && (res.addresses || res.accounts)), want);
      var r = await x.request('signMessage', { address: ac.address, message: message, protocol: 'BIP322' });
      return { address: ac.address, signature: sigOf(r) };
    }
    if (id === 'leather') {
      var l = window.LeatherProvider || window.HiroWalletProvider;
      var ad = unwrap(await l.request('getAddresses'));
      var la = pick((ad && ad.addresses) || ad, want);
      var type = /^bc1p/.test(la.address) ? 'p2tr' : 'p2wpkh';
      var lr = unwrap(await l.request('signMessage', { message: message, paymentType: type, network: 'mainnet' }));
      return { address: (lr && lr.address) || la.address, signature: sigOf(lr) };
    }
    if (id === 'horizon') {
      var h = window.HorizonWalletProvider;
      var hr = unwrap(await h.request('getAddresses', {}));
      var ha = pick((hr && hr.addresses) || hr, want);
      var hs = await h.request('signMessage', { message: message, address: ha.address });
      return { address: ha.address, signature: sigOf(hs) };
    }
    throw new Error('Unknown wallet');
  }

  function wallets() { return WALLETS.map(function (w) { return { id: w.id, label: w.label, available: w.present() }; }); }

  // ------------------------------------------------------------------ requests
  async function readJson(r) { return r.json().catch(function () { return {}; }); }
  function fail(r, d, what) {
    var msg = r.status === 429 ? 'Too many tries. Wait ' + (r.headers.get('retry-after') || 'a few') + ' seconds and try again.'
      : ((d && (d.error || d.reason)) || (r.status ? (what + ' (' + r.status + ')') : what + '.'));
    var e = new Error(msg); e.code = d && d.code; e.status = r.status; e.body = d; return e;
  }
  /** TOKENLOCK API (Token only). */
  async function api(path, body) {
    // 0.6.6: name the cause (was 'Sign-in is not available right now. Refresh and try again.')
    if (!/^https?:\/\//.test(API)) throw new Error('This sign-in page has no valid TOKENLOCK address (api_base), so sign-in cannot start. If you run this site, check tokenlock/config.php.');
    var r = await fetch(API + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    var d = await readJson(r);
    if (!r.ok) throw fail(r, d, 'Request failed');
    return d;
  }
  /** This site (Approved Wallets modes, and the Token-only session.php). */
  async function local(url, body) {
    var r = await fetch(url, body ? {
      method: 'POST', headers: { 'content-type': 'application/json', 'accept': 'application/json' }, credentials: 'same-origin', body: JSON.stringify(body)
    } : { credentials: 'same-origin', cache: 'no-store', headers: { 'accept': 'application/json' } });
    var d = await readJson(r);
    if (!r.ok || !d || d.ok !== true) throw fail(r, d, body ? 'Request failed' : 'Could not get a challenge');
    return d;
  }

  // Cloudflare Turnstile, loaded only when the TOKENLOCK API asks for it (Token only, after repeated failed sign-ins).
  var tsLoad = null;
  function loadTurnstile(src) {
    if (window.turnstile) return Promise.resolve(window.turnstile);
    var url = /^https:\/\/challenges\.cloudflare\.com\//.test(src || '') ? src : 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
    if (!tsLoad) tsLoad = new Promise(function (res, rej) {
      var s = document.createElement('script'); s.src = url; s.async = true;
      s.onload = function () { window.turnstile ? res(window.turnstile) : rej(new Error('The quick check did not load.')); };
      s.onerror = function () { tsLoad = null; rej(new Error('The quick check did not load. Check your connection.')); };
      document.head.appendChild(s);
    });
    return tsLoad;
  }
  async function solveCaptcha(box, info) {
    var ts = await loadTurnstile(info.script);
    var holder = box.querySelector('.pig-captcha');
    if (!holder) { holder = el('div', { class: 'pig-captcha', style: 'margin:12px 0 0' }); box.appendChild(holder); }
    holder.innerHTML = '';
    return new Promise(function (res, rej) {
      ts.render(holder, { sitekey: info.site_key, theme: 'dark', callback: function (tok) { res(tok); }, 'error-callback': function () { rej(new Error('The quick check failed. Try again.')); } });
    });
  }

  // ------------------------------------------------------------------ modal (gate.js 1.1.0 look)
  var CSS = '.pig-overlay{position:fixed;inset:0;background:rgba(0,0,0,.72);display:flex;align-items:center;justify-content:center;z-index:2147483000;padding:16px;font-family:Montserrat,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}' +
    '.pig-box{background:#111;color:#f5f5f7;border:1px solid rgba(255,255,255,.12);border-radius:18px;max-width:440px;width:100%;padding:24px;box-shadow:0 20px 60px rgba(0,0,0,.6);max-height:92vh;overflow:auto}' +
    '.pig-box h2{margin:0 0 6px;font-size:21px;letter-spacing:-.02em}.pig-sub{margin:0 0 16px;color:#a1a1a6;font-size:14px;line-height:1.45}' +
    '.pig-signer{font-family:inherit;color:inherit}.pig-wallets{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:8px 0 12px}' +
    '.pig-w{appearance:none;border:1px solid rgba(255,255,255,.16);background:#1c1c1e;color:#f5f5f7;border-radius:12px;padding:11px 10px;font-weight:600;font-size:14px;line-height:1.2;font-family:inherit;cursor:pointer;text-align:center}' +
    '.pig-w:hover{border-color:#F7931A}.pig-w[disabled]{opacity:.38;cursor:not-allowed}.pig-w small{display:block;font-weight:500;font-size:11px;color:#86868b;margin-top:3px}' +
    '.pig-signer details{margin-top:6px;border-top:1px solid rgba(255,255,255,.1);padding-top:10px}.pig-signer summary{cursor:pointer;color:#c7c7cc;font-size:14px}' +
    '.pig-signer label{display:block;font-size:12px;color:#86868b;margin:10px 0 4px;text-transform:uppercase;letter-spacing:.06em}' +
    '.pig-signer textarea,.pig-signer input{width:100%;box-sizing:border-box;background:#000;color:#f5f5f7;border:1px solid rgba(255,255,255,.16);border-radius:10px;padding:9px 10px;font:12.5px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace}' +
    '.pig-signer textarea[readonly]{color:#c7c7cc}.pig-row{display:flex;gap:8px;margin-top:10px}' +
    '.pig-btn{appearance:none;border:0;border-radius:999px;padding:11px 18px;font-weight:700;font-size:14px;line-height:1;font-family:inherit;cursor:pointer;background:#F7931A;color:#000}.pig-btn.pig-ghost{background:transparent;color:#f5f5f7;border:1px solid rgba(255,255,255,.2)}' +
    '.pig-status{min-height:20px;margin:12px 0 0;font-size:14px;line-height:1.4}.pig-err{color:#ff6b6b}.pig-ok{color:#30d158}' +
    '.pig-note{color:#86868b;font-size:12px;line-height:1.45;margin:14px 0 0}.pig-close{float:right;background:none;border:0;color:#86868b;font-size:22px;cursor:pointer;line-height:1}';
  function css() { if (document.getElementById('pig-css')) return; var s = document.createElement('style'); s.id = 'pig-css'; s.textContent = CSS; document.head.appendChild(s); }
  function el(tag, attrs, html) { var e = document.createElement(tag); for (var k in (attrs || {})) e.setAttribute(k, attrs[k]); if (html != null) e.innerHTML = html; return e; }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }

  /**
   * renderSigner(container, { message, address, onSigned }) -> wallet buttons + "Paste a signature instead".
   * onSigned({ address, signature }) runs right after a wallet returns a signature (auto-submit); throw to show an error.
   */
  async function renderSigner(box, o) {
    css(); await waitForWallets();
    var list = wallets();
    var any = list.some(function (w) { return w.available; });
    box.innerHTML = '';
    var root = el('div', { class: 'pig-signer' });
    root.innerHTML = '<div class="pig-wallets"></div>' +
      '<details' + (any ? '' : ' open') + '><summary>Paste a signature instead</summary>' +
      '<label>Message to sign</label><textarea readonly rows="7" class="pig-msg"></textarea>' +
      '<div class="pig-row"><button type="button" class="pig-btn pig-ghost pig-copy">Copy message</button></div>' +
      '<label>Signing address</label><input class="pig-addr" spellcheck="false" autocomplete="off" placeholder="bc1q\u2026">' +
      '<label>Signature</label><textarea rows="3" class="pig-sig" spellcheck="false" placeholder="Base64 signature from your wallet\'s Sign message"></textarea>' +
      '<div class="pig-row"><button type="button" class="pig-btn pig-submit">Check signature</button></div></details>' +
      '<p class="pig-status" role="status"></p>';
    box.appendChild(root);
    var grid = root.querySelector('.pig-wallets'), status = root.querySelector('.pig-status');
    root.querySelector('.pig-msg').value = o.message;
    var addrIn = root.querySelector('.pig-addr');
    if (o.address) { addrIn.value = o.address; addrIn.readOnly = true; }
    function say(t, cls) { status.className = 'pig-status ' + (cls || ''); status.innerHTML = t; }
    async function done(res) {
      if (!res.signature) throw new Error('The wallet did not return a signature.');
      if (!res.address) throw new Error('The wallet did not return an address.');
      say('Checking\u2026');
      await o.onSigned(res);
    }
    list.forEach(function (w) {
      var b = el('button', { type: 'button', class: 'pig-w' }, esc(w.label) + (w.available ? '' : '<small>not detected</small>'));
      if (!w.available) b.disabled = true;
      b.onclick = async function () {
        say('Approve the request in ' + esc(w.label) + '\u2026');
        try { await done(await sign(w.id, o.message, { address: o.address })); }
        catch (e) { say(esc((e && e.message) || e), 'pig-err'); }
      };
      grid.appendChild(b);
    });
    if (!any) grid.insertAdjacentHTML('afterend', '<p class="pig-note" style="margin-top:0">No wallet extension found. Sign the message in any Bitcoin wallet that has "Sign message" (Sparrow, Electrum, Bitcoin Core) and paste the signature.</p>');
    root.querySelector('.pig-copy').onclick = function () { navigator.clipboard && navigator.clipboard.writeText(o.message); this.textContent = 'Copied'; };
    root.querySelector('.pig-submit').onclick = async function () {
      var a = addrIn.value.trim(), s = root.querySelector('.pig-sig').value.trim();
      if (!a) return say('Enter the address that signed.', 'pig-err');
      if (!s) return say('Paste the signature.', 'pig-err');
      try { await done({ address: a, signature: s }); } catch (e) { say(esc((e && e.message) || e), 'pig-err'); }
    };
    return { say: say };
  }

  /**
   * signIn({ next }) -> opens the modal; after a valid sign-in the pass cookie is set by this site and the page goes to next.
   * Resolves with the sign-in result; rejects with Error('closed') when the visitor closes the modal.
   */
  function signIn(opts) {
    opts = opts || {};
    css();
    var next = safePath(opts.next, FALLBACK);
    var mode = MODE;
    return new Promise(async function (resolve, reject) {
      var ov = el('div', { class: 'pig-overlay', role: 'dialog', 'aria-modal': 'true' });
      var bx = el('div', { class: 'pig-box' });
      ov.appendChild(bx); document.body.appendChild(ov);
      var settled = false;
      function close(err) { ov.remove(); if (settled) return; settled = true; if (err) reject(err); }
      ov.addEventListener('click', function (e) { if (e.target === ov) close(new Error('closed')); });
      var c = COPY[mode];
      bx.innerHTML = '<button type="button" class="pig-close" aria-label="Close">\u00d7</button><h2>' + esc(c ? c.title : 'Sign in') + '</h2><p class="pig-sub">Loading\u2026</p><div class="pig-body"></div>' +
        '<p class="pig-note">Signing proves you control the address. It moves no funds and costs nothing.</p>';
      bx.querySelector('.pig-close').onclick = function () { close(new Error('closed')); };
      function stop(msg) { bx.querySelector('.pig-sub').innerHTML = '<span class="pig-err">' + esc(msg) + '</span>'; }
      // 0.6.6: name the cause (was 'Sign-in is not available right now. Refresh and try again.')
      if (!c) { stop('This sign-in page names a mode this signin.js does not know. Reload the page; if it keeps happening and you run this site, upload the whole tokenlock folder from one release.'); return; }

      var ch;
      try {
        ch = mode === 'token'
          ? await api('/api/v1/gate/challenge', { site_key: SITE_KEY || undefined, assets: [], any_name: false, origin: location.origin })
          : await local(CHALLENGE_URL);
      } catch (e) { stop((e && e.message) || 'Could not get a challenge.'); return; }
      if (!ch || !ch.message || !ch.challenge_id) { stop('Could not get a challenge.'); return; }

      var sub = bx.querySelector('.pig-sub');
      if (mode === 'token' || mode === 'token_self') {
        var need = (ch.assets || []).concat(ch.any_name ? ['any name on Bitcoin'] : []);
        sub.innerHTML = need.length ? 'This page is for holders of <b>' + need.map(esc).join('</b> or <b>') + '</b>. Sign a one-time message with the wallet that holds it.'
          : 'This page is for Approved Wallets only. Sign a one-time message with an Approved Wallet.';
      } else {
        sub.textContent = c.body;
      }
      var body = bx.querySelector('.pig-body');
      var nameIn = null;
      if (ch.any_name) {
        body.insertAdjacentHTML('beforebegin', '<div class="pig-signer"><label>Your name on Bitcoin</label><input class="pig-name" placeholder="GOTPROOF" autocapitalize="characters" spellcheck="false"></div>');
        nameIn = bx.querySelector('.pig-name');
      }
      var ui = await renderSigner(body, {
        message: ch.message,
        onSigned: async function (s) {
          var req = { challenge_id: ch.challenge_id, address: s.address, signature: s.signature, name: nameIn ? nameIn.value.trim() : undefined };
          var r;
          if (mode === 'token') {
            r = await api('/api/v1/gate/signin', req);
            if (!r.valid && (r.code === 'captcha_required' || r.code === 'captcha_failed') && r.captcha && r.captcha.site_key) {
              ui.say(esc(r.reason || 'Complete the quick check.'));
              req.captcha_token = await solveCaptcha(body, r.captcha);
              ui.say('Checking\u2026');
              r = await api('/api/v1/gate/signin', req);
            }
            if (!r.valid || !r.pass) throw new Error(r.reason || 'Sign-in failed.');
            // This site checks the pass with its secret key and sets the cookie (session.php).
            await local(SESSION_URL, { pass: r.pass });
          } else {
            req.next = next;
            r = await local(VERIFY_URL, req);
          }
          ui.say('Signed in as ' + esc(r.address), 'pig-ok');
          await wait(500);
          ov.remove();
          if (!settled) { settled = true; resolve(r); }
          location.assign(mode === 'token' ? next : safePath(r.next, next));
        }
      });
    });
  }

  // The card button on signin.php (#tokenlock-go), next from <body data-next>.
  function bind() {
    var go = document.getElementById('tokenlock-go');
    var status = document.getElementById('tokenlock-status');
    if (!go || go.getAttribute('data-bound')) return;
    go.setAttribute('data-bound', '1');
    go.onclick = function () {
      go.disabled = true;
      if (status) { status.className = 'status'; status.textContent = 'Opening your wallet\u2026'; }
      signIn({ next: document.body.getAttribute('data-next') }).catch(function (e) {
        go.disabled = false;
        if (!status) return;
        if (e && e.message === 'closed') { status.className = 'status'; status.textContent = ''; return; }
        status.className = 'status err';
        status.textContent = (e && e.message) ? e.message : 'Could not sign in. Try again.';
      });
    };
  }

  window.TokenlockSignIn = { version: '0.6.11', mode: MODE, sign: sign, wallets: wallets, renderSigner: renderSigner, signIn: signIn };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind); else bind();
})();
