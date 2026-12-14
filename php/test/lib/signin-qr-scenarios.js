/* 0.6.13: in-page scenarios for the TOKENLOCK Authenticator in php/tokenlock/signin.js. Plain browser JavaScript, run the
 * same way by the jsdom harness (sdk-0613-signin-js-dom.mjs) and the headless Chrome harness (sdk-0613-signin-chrome.mjs):
 * this file is loaded into the page BEFORE signin.js, replaces fetch with a fake backend (TOKENLOCK's hosted QR
 * sessions, challenge.php, qr.php, session.php), and window.__qr.run(name) clicks through one scenario and returns the
 * checks. Nothing leaves the page: any URL the fake does not know is refused. No keys: the end-to-end signature path is
 * tested in sdk-0613-qr.php and test/sdk-0613-qr.test.mjs.
 */
(function () {
  'use strict';
  var API = 'https://api.test.invalid';
  var SESSION = 'AbCdEfGhIjKlMnOpQrStUvWxYz012345';
  var POLL = 'PpPpPpPpPpPpPpPpPpPpPpPpPpPpPpPp';
  var ADDR = 'bc1qtestaddressxxxxxxxxxxxxxxxxxxxxxxxxx';
  var ORDER = ['TOKENLOCK Authenticator', 'XCP Wallet', 'Unisat', 'Xverse', 'Leather', 'Horizon Wallet'];
  var calls = [];
  var plan = { status: ['pending', 'approved'], deny: 'not_on_approved_list', create: 200, link: null, qrFail: false };
  var realFetch = window.fetch;
  var future = new Date(Date.now() + 600000).toISOString().replace(/\.\d{3}Z$/, '.000Z');
  var past = new Date(Date.now() - 1000).toISOString().replace(/\.\d{3}Z$/, '.000Z');
  function res(status, body, headers) {
    var h = headers || {};
    return Promise.resolve({ status: status, ok: status >= 200 && status < 300, headers: { get: function (k) { return h[k.toLowerCase()] || null; } },
      json: function () { return Promise.resolve(JSON.parse(JSON.stringify(body))); } });
  }
  function session(linkBase) {
    var link = plan.link || ((linkBase || 'https://tokenlock.ai') + '/q/' + SESSION);
    return { ok: true, session_id: SESSION, poll_key: POLL, link: link, deep_link: 'tokenlock://q/' + SESSION + '?host=tokenlock.ai', match_code: 'K7NP2R', expires_at: plan.expired ? past : future, mode: 'Token only' };
  }
  // The message self-verify.php builds: wallets modes read "Sign in with your wallet" / "Requires: an approved wallet".
  function message() {
    var t = document.querySelector('script[data-tokenlock-signin]'), w = /^wallets/.test((t && t.getAttribute('data-mode')) || '');
    return (w ? 'Sign in with your wallet' : 'Sign in with your Token') + '\nSite: ' + location.origin + '\nRequires: ' + (w ? 'an approved wallet' : 'TOKENLOCK') + '\nVia: self-verify\nNonce: ' + 'a'.repeat(32) + '\nIssued: 2026-12-10T18:00:00.000Z\nExpires: 2026-12-10T18:10:00.000Z\nSigning proves you control this address. It moves no funds.';
  }
  window.fetch = function (url, o) {
    url = String(url); o = o || {};
    var hdr = o.headers || {};
    calls.push({ url: url, method: o.method || 'GET', poll: hdr['x-poll-key'] || null, credentials: o.credentials || null, body: o.body || null });
    var st = function () { var s = plan.status.length > 1 ? plan.status.shift() : plan.status[0]; return s; };
    if (url === API + '/api/v1/gate/challenge') return res(200, { challenge_id: 'a'.repeat(32), message: message(), assets: ['TOKENLOCK'], any_name: !!plan.anyName });
    if (url === '/tokenlock/challenge.php') return res(200, { ok: true, challenge_id: 'a'.repeat(32), message: message(), assets: plan.walletsOnly ? [] : ['TOKENLOCK'], any_name: !!plan.anyName });
    if (url === API + '/api/v1/gate/qr-session' || url === '/tokenlock/qr.php?op=create') {
      if (plan.create === 429) return res(429, { ok: false, code: 'rate_limited' }, { 'retry-after': '42' });
      if (plan.create === 400) return res(400, { ok: false, code: 'qr_not_supported' });
      if (plan.create === 503) return res(503, { ok: false, code: 'unavailable' });
      return res(200, session());
    }
    if (url === API + '/api/v1/gate/qr-session/' + SESSION + '/status' || url === '/tokenlock/qr.php?op=status&id=' + SESSION) {
      if (hdr['x-poll-key'] !== POLL) return res(404, { status: 'not_found' });
      var s = st();
      return res(200, s === 'denied' ? { status: 'denied', code: plan.deny } : { status: s });
    }
    if (url === API + '/api/v1/gate/qr-session/' + SESSION + '/claim') return res(200, { valid: true, pass: 'pp1.test', address: ADDR, assets_held: ['TOKENLOCK'], expires_at: future });
    if (url === '/tokenlock/qr.php?op=claim&id=' + SESSION) return res(200, { ok: true, address: ADDR, assets_held: [], expires_at: future, next: '/holders/area' });
    if (url === '/tokenlock/session.php') return res(200, { ok: true, address: ADDR });
    return Promise.reject(new Error('blocked in this test: ' + url));
  };
  // "QR generator failed to load": make the qrcode.js script element fail (works the same in jsdom and in Chrome).
  var append = document.head.appendChild.bind(document.head);
  document.head.appendChild = function (n) {
    if (plan.qrFail && n && n.tagName === 'SCRIPT' && /qrcode\.js/.test(n.src || '')) { setTimeout(function () { n.onerror && n.onerror(new Event('error')); }, 0); return n; }
    return append(n);
  };
  var wait = function (ms) { return new Promise(function (r) { setTimeout(r, ms); }); };
  async function until(fn, ms) { var t = Date.now(); while (Date.now() - t < (ms || 4000)) { var v = fn(); if (v) return v; await wait(25); } return null; }

  async function openModal() {
    document.getElementById('tokenlock-go').click();
    return until(function () { var g = document.querySelector('.pig-wallets'); return g && g.children.length ? g : null; }, 3000);
  }
  var labels = function (g) { return Array.prototype.map.call(g.querySelectorAll('button.pig-w'), function (b) { return b.childNodes[0].textContent; }); };

  window.__qr = {
    plan: plan, calls: calls, SESSION: SESSION, POLL: POLL,
    run: async function (name) {
      var out = [];
      var ok = function (c, n, d) { out.push([!!c, n, d == null ? '' : String(d)]); };
      var creates = function () { return calls.filter(function (c) { return /qr-session$|op=create/.test(c.url); }).length; };
      if (name === 'skip') { // iPhone: the popup closes before it draws its buttons: no session is made
        document.getElementById('tokenlock-go').click();
        var ov0 = await until(function () { return document.querySelector('.pig-close'); });
        ov0.click(); await wait(1500);
        ok(creates() === 0, 'skip: a popup closed before the picker made no QR session', creates());
        return out;
      }
      if (name === 'reuse') { // iPhone: re-opening the popup reuses the session made for the first one
        var g1 = await openModal();
        await until(function () { return creates() === 1; }); await wait(200);
        document.querySelector('.pig-close').click(); await wait(300);
        var g2 = await openModal();
        await wait(500);
        ok(!!g1 && !!g2 && creates() === 1, 'reuse: one QR session for two openings of the popup', creates());
        g2.firstChild.click();
        var p2 = await until(function () { return document.querySelector('.tl-auth'); });
        ok(!!p2 && p2.getAttribute('data-tokenlock-mode') === 'ios' && creates() === 1, 'reuse: the tap uses it (no new session)');
        await wait(400);
        return out;
      }
      var g = await openModal();
      ok(!!g, name + ': the modal and its grid');
      if (!g) return out;
      var L = labels(g);
      if (name === 'picker' || name === 'iphone' || name === 'desktop') {
        ok(JSON.stringify(L) === JSON.stringify(ORDER), name + ': six buttons in order', JSON.stringify(L));
        var b = g.firstChild;
        ok(b.className === 'pig-w tl-auth-btn' && b.getAttribute('data-tokenlock-button') === '1' && b.tagName === 'BUTTON' && b.type === 'button', name + ': the Authenticator is a real button, first');
        ok(!b.disabled, name + ': the Authenticator is never disabled (wallets may be "not detected")');
        ok(document.querySelector('details summary').textContent === 'Paste a signature instead', name + ': "Paste a signature instead" unchanged');
      }
      if (name === 'off') {
        ok(JSON.stringify(L) === JSON.stringify(ORDER.slice(1)), 'off: no Authenticator button, the five wallets as before', JSON.stringify(L));
        ok(!document.querySelector('.tl-auth-btn'), 'off: no .tl-auth-btn');
        return out;
      }
      if (name === 'picker') return out;
      if (name === 'anyname') {
        var a = g.firstChild;
        ok(a.disabled && a.textContent === 'TOKENLOCK Authenticatornot available here' && a.querySelector('small').textContent === 'not available here', 'any name: disabled, "not available here"');
        ok(!calls.some(function (c) { return /qr-session|qr\.php/.test(c.url); }), 'any name: no QR session is made');
        return out;
      }
      if (name === 'iphone') {
        var pre = await until(function () { return calls.filter(function (c) { return /qr-session$|op=create$/.test(c.url); })[0]; });
        ok(!!pre, 'iphone: the session is made when the grid is drawn (no async gap at the tap)');
        await wait(50);
        g.firstChild.click();
        var p = await until(function () { return document.querySelector('.tl-auth'); });
        ok(!!p && p.getAttribute('data-tokenlock-mode') === 'ios', 'iphone: the panel, iOS mode');
        ok(!!p && !p.querySelector('.tl-auth-qr'), 'iphone: no QR code on the phone');
        var open = p && p.querySelector('a.tl-auth-open');
        ok(open && open.hidden === true, 'iphone: "Open TOKENLOCK Authenticator" waits 1.5 s (the tap opened the universal link)');
        ok(p && p.querySelector('.tl-auth-match b').textContent === 'K7NP2R', 'iphone: the match code');
        ok(p && p.querySelector('.tl-auth-status').textContent === 'Waiting for TOKENLOCK Authenticator…' && p.querySelector('.tl-auth-status').getAttribute('role') === 'status', 'iphone: waiting (role=status)');
        await wait(1600);
        ok(open && open.hidden === false && open.textContent === 'Open TOKENLOCK Authenticator' && open.getAttribute('href') === 'tokenlock://q/' + SESSION + '?host=tokenlock.ai', 'iphone: then the fallback link (tokenlock://q/<id>?host=tokenlock.ai)');
        window.__qr.waitDone = p;
        return out;
      }
      // desktop and the outcomes
      g.firstChild.click();
      if (name === 'unsupported') {
        await wait(100);
        ok(!document.querySelector('.tl-auth') && g.firstChild.disabled && g.firstChild.querySelector('small').textContent === 'not available here', 'qr_not_supported: the button is disabled, "not available here"');
        return out;
      }
      var panel = await until(function () { return document.querySelector('.tl-auth'); });
      ok(!!panel, name + ': the panel opens');
      if (!panel) return out;
      if (name === 'ratelimit' || name === 'startfail' || name === 'badlink') {
        var t = await until(function () { var x = panel.querySelector('.tl-auth-status'); return x && x.textContent ? x : null; });
        ok(t && t.textContent === (name === 'ratelimit' ? 'Too many tries. Wait 42 seconds and try again.' : 'Could not start the sign-in. Try again in a moment.'), name + ': the line', t && t.textContent);
        if (name === 'badlink') ok(!panel.querySelector('.tl-auth-qr') && !calls.some(function (c) { return /status/.test(c.url); }), 'badlink: a link whose host is not the app link\'s host is refused (no QR, no polling)');
        ok(!panel.querySelector('.tl-auth-again').hidden, name + ': Start again');
        return out;
      }
      var det = document.querySelector('.pig-signer details');
      ok(panel.parentNode === g.parentNode && panel.previousSibling === g && det && (panel.compareDocumentPosition(det) & 4), name + ': right after the grid, before "Paste a signature instead"');
      ok(panel.querySelector('.tl-auth-match').textContent === 'Match code K7NP2R', name + ': "Match code K7NP2R"');
      if (name === 'qrfail') {
        var link = await until(function () { return panel.querySelector('.tl-auth-link'); });
        ok(link && link.textContent === 'https://tokenlock.ai/q/' + SESSION, 'qr failed to load: the link as text');
        var cp = panel.querySelector('.tl-auth-copy');
        ok(cp && cp.tagName === 'BUTTON' && cp.textContent === 'Copy', 'qr failed to load: a Copy button');
        await wait(1700);
        ok(calls.some(function (c) { return /status/.test(c.url); }), 'qr failed to load: it still polls');
        return out;
      }
      var svg = await until(function () { return panel.querySelector('.tl-auth-qr svg'); });
      ok(svg && svg.getAttribute('role') === 'img' && svg.getAttribute('aria-label') === 'Sign-in code for TOKENLOCK Authenticator', name + ': the QR <svg role="img" aria-label=...>');
      var mk = document.createElement('div'); mk.innerHTML = window.TokenlockQr ? window.TokenlockQr.svg('https://tokenlock.ai/q/' + SESSION) : '';
      var pathOf = function (x) { var p = x && x.querySelector('path'); return p ? p.getAttribute('d') : ''; };
      ok(svg && pathOf(svg) !== '' && pathOf(svg.parentNode) === pathOf(mk), name + ': the QR encodes exactly the link (same modules as qrcode for that string)');
      ok(panel.querySelector('.tl-auth-step') && panel.querySelector('.tl-auth-step').textContent === 'Scan with TOKENLOCK Authenticator', name + ': "Scan with TOKENLOCK Authenticator"');
      var stl = panel.querySelector('.tl-auth-status');
      ok(stl.textContent === 'Waiting for TOKENLOCK Authenticator…' && stl.getAttribute('role') === 'status', name + ': waiting');
      ok(panel.getAttribute('data-tokenlock-signin') === 'https://tokenlock.ai/q/' + SESSION, name + ': the sign-in link marker the TOKENLOCK extension reads (0.6.14)');
      if (name === 'desktop') { window.__qr.waitDone = panel; return out; }
      if (name === 'cancel') {
        await wait(1700);
        var n1 = calls.filter(function (c) { return /status/.test(c.url); }).length;
        panel.querySelector('.tl-auth-cancel').click();
        await wait(3500);
        ok(!document.querySelector('.tl-auth') && calls.filter(function (c) { return /status/.test(c.url); }).length === n1, 'cancel: the panel closes and polling stops');
        return out;
      }
      if (name === 'close') {
        await wait(1700);
        var n2 = calls.filter(function (c) { return /status/.test(c.url); }).length;
        document.querySelector('.pig-close').click();
        await wait(3500);
        ok(!document.querySelector('.pig-overlay') && calls.filter(function (c) { return /status/.test(c.url); }).length === n2, 'popup closed: polling stops');
        return out;
      }
      if (name === 'visible') {
        await wait(300);
        var n3 = calls.filter(function (c) { return /status/.test(c.url); }).length;
        document.dispatchEvent(new Event('visibilitychange'));
        await wait(1200);
        ok(calls.filter(function (c) { return /status/.test(c.url); }).length > n3, 'back to the page (visibilitychange): polls at once');
        return out;
      }
      var end = await until(function () { return /tl-ok|tl-bad/.test(stl.className) ? stl : null; }, 6000);
      if (name === 'verified') {
        ok(end && end.textContent === 'Verified' && end.className === 'tl-auth-status tl-ok' && panel.className === 'tl-auth tl-done', 'verified: "Verified" (green)');
        ok(!panel.hasAttribute('data-tokenlock-signin'), 'verified: the marker is gone once the sign-in ends');
        var said = await until(function () { var s = document.querySelector('.pig-status.pig-ok'); return s && /^Signed in as /.test(s.textContent) ? s : null; });
        ok(!!said && said.textContent === 'Signed in as ' + ADDR, 'verified: then the wallet ending: "Signed in as <address>"');
        var cl = calls.filter(function (c) { return /claim/.test(c.url); });
        ok(cl.length === 1, 'verified: one claim', JSON.stringify(cl));
        ok(calls.filter(function (c) { return /status/.test(c.url); }).every(function (c) { return c.poll === POLL; }), 'verified: every poll carries X-Poll-Key');
        window.__qr.waitDone = panel;
        return out;
      }
      var want = { denied: 'This key isn\'t approved for this site.', noToken: 'This key doesn\'t hold the Token this site needs.', lookup: 'Can\'t check Tokens right now. Try again in a moment.', expired: 'This sign-in expired. Start again.', refused: 'Sign-in refused. Try again.' }[name];
      ok(end && end.textContent === want && end.className === 'tl-auth-status tl-bad', name + ': "' + want + '"', end && end.textContent);
      ok(!panel.querySelector('.tl-auth-again').hidden && panel.querySelector('.tl-auth-again').textContent === 'Start again', name + ': Start again');
      ok(!panel.hasAttribute('data-tokenlock-signin'), name + ': the marker is gone once the sign-in is refused');
      ok(!calls.some(function (c) { return /claim/.test(c.url); }), name + ': no claim');
      window.__qr.waitDone = panel;
      return out;
    }
  };
  void realFetch;
})();
