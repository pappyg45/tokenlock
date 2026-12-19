/*! TOKENLOCK PHP drop-in 0.6.15: sign-in UI (card button, wallet modal, one-click sign, auto-submit, paste fallback).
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
 * 0.6.13: TOKENLOCK Authenticator is the first button (data-qr: site = TOKENLOCK's own QR sessions with the site key,
 * hosted / own = qr.php on this site, off = no button). On a computer it shows a QR code (qrcode.js from this folder,
 * loaded only on that click); on an iPhone or iPad it opens the app. The page polls and finishes on its own.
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
  var QR = attr('data-qr', 'off'); // 0.6.13: site | hosted | own | off
  var QR_URL = safePath(attr('data-qr-url', ''), '/tokenlock/qr.php');
  var VERSION = '0.6.15';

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


  // ------------------------------------------------------------------ TOKENLOCK Authenticator (0.6.13)
  // A signing app (never a wallet): one session per click, a match code on both screens, polling; the pass comes only
  // from the claim, once. Classes follow the vault panel (tl-auth*), with the CSS below.
  var AUTH = 'TOKENLOCK Authenticator';
  var POLL_MS = 1500;
  var AUTH_REFUSED = {
    not_on_approved_list: 'This key isn\'t approved for this site.',
    not_token_holder: 'This key doesn\'t hold the Token this site needs.',
    lookup_failed: 'Can\'t check Tokens right now. Try again in a moment.',
    refused: 'Sign-in refused. Try again.' // any other refusal (captcha_required, refused, ...)
  };
  /** The three refusals the app words get their own line; any other code is the plain refusal. */
  function refusal(code) { return code === 'not_on_approved_list' || code === 'not_token_holder' || code === 'lookup_failed' ? AUTH_REFUSED[code] : AUTH_REFUSED.refused; }
  var AUTH_EXPIRED = 'This sign-in expired. Start again.';
  var AUTH_START_FAILED = 'Could not start the sign-in. Try again in a moment.';
  function isIOS() {
    var ua = navigator.userAgent || '';
    return /iPhone|iPad|iPod/.test(ua) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  }
  var SESSION_RE = /^[A-Za-z0-9_-]{16,64}$/;
  var POLLKEY_RE = /^[A-Za-z0-9_-]{32}$/;
  var LINK_RE = /^https:\/\/[A-Za-z0-9.-]+(:\d{1,5})?\/q\/[A-Za-z0-9_-]{16,64}$|^http:\/\/(127\.0\.0\.1|localhost)(:\d{1,5})?\/q\/[A-Za-z0-9_-]{16,64}$/;
  var DEEP_RE = /^tokenlock:\/\/q\/[A-Za-z0-9_-]{16,64}\?host=[A-Za-z0-9.%-]+$/;
  /** The link and the app link name the same host and the same session id (the app opens the host it is given). */
  function sameHost(d) {
    try { return new URL(d.link).host === decodeURIComponent(d.deep_link.split('?host=')[1]) && d.deep_link.indexOf('tokenlock://q/' + d.link.split('/q/')[1] + '?') === 0; } catch (e) { return false; }
  }
  /** QR codes: qrcode.js from this folder, loaded once, only when a computer needs one. */
  var qrLoad = null;
  function loadQr() {
    if (window.TokenlockQr) return Promise.resolve(window.TokenlockQr);
    if (!qrLoad) qrLoad = new Promise(function (res, rej) {
      var src = '/tokenlock/qrcode.js';
      try { var u = new URL('qrcode.js', SCRIPT && SCRIPT.src ? SCRIPT.src : location.href); if (u.origin === location.origin) src = u.pathname; } catch (e) { /* default */ }
      var s = document.createElement('script'); s.src = safePath(src, '/tokenlock/qrcode.js') + '?v=' + VERSION; s.async = true;
      s.onload = function () { window.TokenlockQr ? res(window.TokenlockQr) : (qrLoad = null, rej(new Error('qr'))); };
      s.onerror = function () { qrLoad = null; rej(new Error('qr')); };
      document.head.appendChild(s);
    });
    return qrLoad;
  }
  function qfetch(url, opts) {
    opts.cache = 'no-store';
    return fetch(url, opts).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (d) {
        d = d && typeof d === 'object' && !Array.isArray(d) ? d : {};
        d.__status = r.status; d.__retry = r.headers.get('retry-after');
        return d;
      });
    });
  }
  /** The three calls: TOKENLOCK's own sessions (site key, Token only) or qr.php on this site. */
  function authOps(q) {
    if (q.mode === 'site') {
      var base = API + '/api/v1/gate/qr-session';
      return {
        create: function () {
          if (!/^https?:\/\//.test(API)) return Promise.reject(new Error(AUTH_START_FAILED));
          return qfetch(base, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ site_key: SITE_KEY || undefined, assets: [], any_name: false, origin: location.origin }) });
        },
        status: function (s) { return qfetch(base + '/' + encodeURIComponent(s.session_id) + '/status', { headers: { 'x-poll-key': s.poll_key } }); },
        claim: function (s) { return qfetch(base + '/' + encodeURIComponent(s.session_id) + '/claim', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ poll_key: s.poll_key }) }); }
      };
    }
    var same = { credentials: 'same-origin', headers: { 'content-type': 'application/json', 'accept': 'application/json' } };
    return {
      create: function () { return qfetch(QR_URL + '?op=create', { method: 'POST', credentials: same.credentials, headers: same.headers, body: '{}' }); },
      status: function (s) { return qfetch(QR_URL + '?op=status&id=' + encodeURIComponent(s.session_id), { credentials: 'same-origin', headers: { 'accept': 'application/json', 'x-poll-key': s.poll_key } }); },
      claim: function (s) { return qfetch(QR_URL + '?op=claim&id=' + encodeURIComponent(s.session_id), { method: 'POST', credentials: same.credentials, headers: same.headers, body: JSON.stringify({ poll_key: s.poll_key, next: q.next || '' }) }); }
    };
  }
  // iPhone / iPad: one session made ahead of the tap, kept for the page, so re-opening the popup reuses it (no new create)
  // while it has more than a minute left. key: where the session was made (mode and URL).
  var PRE = { key: '', s: null, p: null };
  /**
   * The Authenticator button (first in the grid) and its panel. q: { mode, anyName, next, done(result) }. done runs the
   * same ending as a wallet sign-in; it throws to show an error. Returns { stop }.
   */
  function addAuthenticator(root, grid, q) {
    var ops = authOps(q);
    var st = { seq: 0, s: null, timer: 0, panel: null, pre: null, ios: isIOS(), open: 0 };
    var b = el('button', { type: 'button', class: 'pig-w tl-auth-btn', 'data-tokenlock-button': '1' }, esc(AUTH));
    grid.insertBefore(b, grid.firstChild);
    function disable() { b.disabled = true; b.innerHTML = esc(AUTH) + '<small>not available here</small>'; }
    if (q.anyName) { disable(); return { stop: function () {} }; }
    function fresh(s) { return s && Date.parse(s.expires_at) - Date.now() > 60000; }
    var preKey = q.mode + '|' + (q.mode === 'site' ? API : QR_URL);
    function takePre() { var s = st.pre; st.pre = null; if (PRE.s === s) { PRE.s = null; PRE.p = null; } return s; }
    function create() {
      return ops.create().then(function (d) {
        if (d.__status === 429) throw new Error('Too many tries. Wait ' + (/^\d{1,5}$/.test(d.__retry || '') ? d.__retry : 'a few') + ' seconds and try again.');
        if (d.__status === 400 && d.code === 'qr_not_supported') { var e = new Error('qr_not_supported'); e.unsupported = true; throw e; }
        if (!d.ok || !SESSION_RE.test(d.session_id || '') || !POLLKEY_RE.test(d.poll_key || '') || !LINK_RE.test(d.link || '') || !DEEP_RE.test(d.deep_link || '')
          || !/^[A-HJ-NP-Z2-9]{4,8}$/.test(d.match_code || '') || !sameHost(d)) throw new Error(AUTH_START_FAILED);
        return d;
      }, function (e) { throw (e && e.message === AUTH_START_FAILED) ? e : new Error(AUTH_START_FAILED); });
    }
    function stop() { clearTimeout(st.timer); clearTimeout(st.open); st.timer = 0; st.open = 0; }
    function close() { stop(); st.seq++; st.s = null; if (st.panel) st.panel.remove(); st.panel = null; }
    function say(text, cls) { var x = st.panel && st.panel.querySelector('.tl-auth-status'); if (x) { x.textContent = text; x.className = 'tl-auth-status' + (cls ? ' ' + cls : ''); } }
    function again() { var a = st.panel && st.panel.querySelector('.tl-auth-again'); if (a) a.hidden = false; if (st.panel) st.panel.removeAttribute('data-tokenlock-signin'); stop(); }
    function finish(seq, s) {
      ops.claim(s).then(function (r) {
        if (seq !== st.seq) return;
        if (r.__status === 409 && r.code === 'denied') { say(refusal(r.reason), 'tl-bad'); return again(); }
        var good = q.mode === 'site' ? (r.valid === true && typeof r.pass === 'string') : (r.ok === true);
        if (r.__status !== 200 || !good) { say(r.__status === 410 || r.__status === 404 ? AUTH_EXPIRED : AUTH_START_FAILED, 'tl-bad'); return again(); }
        say('Verified', 'tl-ok');
        st.panel.removeAttribute('data-tokenlock-signin');
        st.panel.classList.add('tl-done');
        delete r.__status; delete r.__retry;
        return Promise.resolve(q.done(r)).catch(function (e) { if (seq === st.seq) { say((e && e.message) || AUTH_START_FAILED, 'tl-bad'); again(); } });
      }, function () { if (seq === st.seq) { say(AUTH_START_FAILED, 'tl-bad'); again(); } });
    }
    function poll(seq, s) {
      if (seq !== st.seq) return;
      ops.status(s).then(function (d) {
        if (seq !== st.seq) return;
        if (d.status === 'approved') return finish(seq, s);
        if (d.status === 'denied') { say(d.code === 'expired' ? AUTH_EXPIRED : refusal(d.code), 'tl-bad'); return again(); }
        if (d.status === 'expired' || d.status === 'not_found' || Date.now() >= Date.parse(s.expires_at)) { say(AUTH_EXPIRED, 'tl-bad'); return again(); }
        st.timer = setTimeout(function () { poll(seq, s); }, document.hidden ? POLL_MS * 2 : POLL_MS);
      }, function () { if (seq === st.seq) st.timer = setTimeout(function () { poll(seq, s); }, POLL_MS * 2); });
    }
    // Back from the app (iOS): check at once instead of waiting for the next tick.
    function onVisible() { if (!document.hidden && st.s && st.timer) { clearTimeout(st.timer); st.timer = 0; poll(st.seq, st.s); } }
    document.addEventListener('visibilitychange', onVisible);
    function addQr(p, s, before) {
      loadQr().then(function (Q) {
        if (!st.panel || st.s !== s) return;
        var box = el('div', { class: 'tl-auth-qr' });
        box.innerHTML = Q.svg(s.link);
        var svg = box.querySelector('svg'); if (svg) { svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', 'Sign-in code for ' + AUTH); }
        p.insertBefore(box, before);
        p.insertBefore(el('p', { class: 'tl-auth-step' }, esc('Scan with ' + AUTH)), before);
      }, function () {
        if (!st.panel || st.s !== s) return;
        var t = el('p', { class: 'tl-auth-link' }); t.textContent = s.link;
        var c = el('button', { type: 'button', class: 'tl-auth-copy' }, 'Copy');
        c.onclick = function () { if (navigator.clipboard) navigator.clipboard.writeText(s.link); c.textContent = 'Copied'; };
        p.insertBefore(t, before); p.insertBefore(c, before);
      });
    }
    function panelFor(s) {
      // data-tokenlock-signin: the sign-in link, for the TOKENLOCK Chrome extension (it reads it when the visitor opens it on this
      // page, and checks the Site line against this page's origin). Removed once the sign-in ends.
      var p = el('div', { class: 'tl-auth', 'data-tokenlock-mode': st.ios ? 'ios' : 'qr', 'data-tokenlock-signin': s.link });
      var m = el('p', { class: 'tl-auth-match' }, 'Match code ');
      var code = el('b', { 'data-tokenlock-match': s.match_code }); code.textContent = s.match_code; m.appendChild(code);
      p.appendChild(m);
      var status = el('p', { class: 'tl-auth-status', role: 'status' }); status.textContent = 'Waiting for ' + AUTH + '\u2026';
      if (st.ios) {
        var a = el('a', { class: 'tl-auth-open', href: s.deep_link }); a.textContent = 'Open ' + AUTH; a.hidden = true;
        p.appendChild(a);
      }
      p.appendChild(status);
      var row = el('div', { class: 'tl-auth-row' });
      var ag = el('button', { type: 'button', class: 'tl-auth-again' }, 'Start again'); ag.hidden = true;
      ag.onclick = function () { start(); };
      var cn = el('button', { type: 'button', class: 'tl-auth-cancel' }, 'Cancel');
      cn.onclick = function () { close(); };
      row.appendChild(ag); row.appendChild(cn); p.appendChild(row);
      if (!st.ios) addQr(p, s, status);
      return p;
    }
    function show(s) {
      if (st.panel) st.panel.remove();
      st.s = s;
      st.panel = panelFor(s);
      grid.parentNode.insertBefore(st.panel, grid.nextSibling); // after the grid, before "Paste a signature instead"
      var seq = st.seq;
      st.timer = setTimeout(function () { poll(seq, s); }, POLL_MS);
    }
    function start() {
      stop();
      var seq = ++st.seq;
      // iPhone / iPad: a session made when the grid was drawn lets this tap open the app with no async gap.
      if (st.ios && fresh(st.pre)) {
        var s = takePre(); show(s);
        location.assign(s.link); // the universal link, checked by LINK_RE in create(); never from ?next=
        st.open = setTimeout(function () { var a = st.panel && st.panel.querySelector('.tl-auth-open'); if (a && !document.hidden) a.hidden = false; }, 1500);
        return;
      }
      if (st.panel) say(''); // the line hides while a new session starts (no extra copy)
      create().then(function (s) {
        if (seq !== st.seq) return;
        show(s);
        if (st.ios) { var a = st.panel.querySelector('.tl-auth-open'); if (a) a.hidden = false; }
      }, function (e) {
        if (seq !== st.seq) return;
        if (e && e.unsupported) { close(); disable(); return; }
        if (!st.panel) {
          st.s = null;
          st.panel = el('div', { class: 'tl-auth' });
          st.panel.innerHTML = '<p class="tl-auth-status tl-bad" role="status"></p><div class="tl-auth-row"><button type="button" class="tl-auth-again">Start again</button><button type="button" class="tl-auth-cancel">Cancel</button></div>';
          st.panel.querySelector('.tl-auth-again').onclick = function () { start(); };
          st.panel.querySelector('.tl-auth-cancel').onclick = function () { close(); };
          grid.parentNode.insertBefore(st.panel, grid.nextSibling);
        }
        say((e && e.message) || AUTH_START_FAILED, 'tl-bad'); again();
      });
    }
    b.onclick = function (ev) { ev.preventDefault(); start(); };
    // The session made ahead of the tap: the page's fresh one if there is one; none at all if the popup closed before it
    // drew this button; one made while the popup closes is kept for the next opening (never polled).
    if (st.ios) {
      if (PRE.key === preKey && fresh(PRE.s)) st.pre = PRE.s;
      else if (document.body && document.body.contains(grid)) {
        if (PRE.key !== preKey || !PRE.p || (PRE.s && !fresh(PRE.s))) {
          PRE.key = preKey; PRE.s = null;
          PRE.p = create().then(function (s) { if (PRE.key === preKey) PRE.s = s; return s; }, function (e) { if (PRE.key === preKey) PRE.p = null; throw e; });
        }
        PRE.p.then(function (s) { if (!st.gone && fresh(s) && PRE.s === s) st.pre = s; }, function (e) { if (e && e.unsupported && !st.gone) disable(); });
      }
    }
    return { stop: function () { st.gone = true; close(); document.removeEventListener('visibilitychange', onVisible); } };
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
    '.pig-note{color:#86868b;font-size:12px;line-height:1.45;margin:14px 0 0}.pig-close{float:right;background:none;border:0;color:#86868b;font-size:22px;cursor:pointer;line-height:1}' +
    // 0.6.13 TOKENLOCK Authenticator (the vault panel look). Colours: black, white, #F7931A, greys, #22c55e only.
    '.pig-w.tl-auth-btn{border-color:#F7931A;background:#000;color:#fff}' +
    '.pig-w.tl-auth-btn:disabled{border-color:rgba(255,255,255,.12);background:transparent;color:#a1a1a6}' +
    '.tl-auth{margin:4px 0 14px;padding:16px;border:1px solid rgba(247,147,26,.55);border-radius:14px;background:#0a0a0a;text-align:center}.tl-auth p{margin:0 0 8px}' +
    '.tl-auth-match{font-size:13px;color:#a1a1a6}.tl-auth-match b{display:inline-block;margin-left:6px;font:700 16px ui-monospace,"SF Mono",Menlo,monospace;letter-spacing:.14em;color:#fff}' +
    '.tl-auth-qr{width:220px;max-width:70vw;margin:6px auto 10px;padding:10px;background:#fff;border-radius:12px;line-height:0}.tl-auth-qr svg{width:100%;height:auto;display:block}' +
    '.tl-auth-open{display:block;margin:6px 0 10px;padding:14px 16px;border-radius:12px;background:#F7931A;color:#000!important;font-weight:700;text-decoration:none!important}.tl-auth-open[hidden]{display:none}' +
    '.tl-auth-step{font-size:13.5px;color:#d2d2d7}.tl-auth-link{font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;color:#d2d2d7;word-break:break-all}' +
    '.tl-auth-status{font-size:13.5px;color:#a1a1a6}.tl-auth-status:empty{display:none}.tl-auth-status.tl-ok{color:#22c55e;font-weight:700;font-size:16px}.tl-auth-status.tl-bad{color:#fff}' +
    '.tl-auth.tl-done{border-color:#22c55e}' +
    '.tl-auth.tl-done .tl-auth-row{display:none}' +
    '.tl-auth-row{display:flex;justify-content:center;gap:8px}' +
    '.tl-auth-row button,.tl-auth-copy{background:none;border:1px solid rgba(255,255,255,.25);color:#fff;border-radius:999px;padding:6px 14px;cursor:pointer;font-family:inherit;font-weight:600;font-size:13px}' +
    '.tl-auth-row button.tl-auth-again{border-color:#F7931A;color:#F7931A}.tl-auth-row button[hidden]{display:none}.tl-auth-copy{margin:0 0 10px}';
  function css() { if (document.getElementById('pig-css')) return; var s = document.createElement('style'); s.id = 'pig-css'; s.textContent = CSS; document.head.appendChild(s); }
  function el(tag, attrs, html) { var e = document.createElement(tag); for (var k in (attrs || {})) e.setAttribute(k, attrs[k]); if (html != null) e.innerHTML = html; return e; }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }

  /**
   * renderSigner(container, { message, address, onSigned, qr }) -> wallet buttons + "Paste a signature instead".
   * onSigned({ address, signature }) runs right after a wallet returns a signature (auto-submit); throw to show an error.
   * 0.6.13 qr: { mode: 'site'|'hosted'|'own', anyName, next, done(result) } adds TOKENLOCK Authenticator as the first button.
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
    var auth = o.qr ? addAuthenticator(root, grid, o.qr) : null; // 0.6.13: TOKENLOCK Authenticator first (only with o.qr)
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
    return { say: say, stop: function () { if (auth) auth.stop(); } };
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
      var ui = null;
      function close(err) { if (ui) ui.stop(); ov.remove(); if (settled) return; settled = true; if (err) reject(err); }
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
      // The ending of every sign-in (wallet or TOKENLOCK Authenticator): one function, the same steps and timing.
      async function finished(r) {
        ui.say('Signed in as ' + esc(r.address), 'pig-ok');
        await wait(500);
        if (ui) ui.stop();
        ov.remove();
        if (!settled) { settled = true; resolve(r); }
        location.assign(mode === 'token' ? next : safePath(r.next, next));
      }
      var useQr = mode === 'token' ? QR === 'site' : (QR === 'hosted' || QR === 'own');
      ui = await renderSigner(body, {
        message: ch.message,
        qr: useQr ? {
          mode: mode === 'token' ? 'site' : QR, anyName: !!ch.any_name, next: next,
          done: async function (r) {
            // Token only: the claim answer is what /api/v1/gate/signin answers; this site checks the pass (session.php).
            if (mode === 'token') await local(SESSION_URL, { pass: r.pass });
            await finished(r);
          }
        } : null,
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
          await finished(r);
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

  window.TokenlockSignIn = { version: '0.6.15', mode: MODE, sign: sign, wallets: wallets, renderSigner: renderSigner, signIn: signIn };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind); else bind();
})();
