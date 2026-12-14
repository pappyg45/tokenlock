// 0.6.3: three fixes, each tested on the scenario it closes (offline: mocked API, local http server, no network).
//   1. A RegExp matcher with the g (global) or y (sticky) flag is refused; an accepted RegExp gives the same answer every time.
//   2. signInPage is one literal path; only that exact page is left open, even when protect covers it.
//   3. Token only answers are cached for at most the API's cache_max_s; an answer without a usable hint is not cached;
//      cache: false asks the API on every check; Approved Wallets answers are never cached.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import * as core from '../dist/index.js';
import * as ex from '../dist/express.js';
import * as nx from '../dist/next.js';

const SK = 'sk_' + 'a'.repeat(43);
const GOOD = 'pp1.' + 'Z'.repeat(40) + '.' + 'Q'.repeat(43);
const KEYED = 'pp1.' + 'K'.repeat(40) + '.' + 'Q'.repeat(43);
const isConfig = (e) => e && e.code === 'bad_config';
const adapters = { express: ex.tokenlock, next: nx.tokenlock };

// Mock hosted API. st.revoked: GOOD is now refused (pass_revoked). st.hint: the answer's cache_max_s (absent when
// undefined). st.expiresIn: seconds until the pass expires. KEYED answers like an Approved Wallets site (access object).
function api(calls, st = {}) {
  return async (url, init = {}) => {
    const b = init.body ? JSON.parse(init.body) : {};
    calls.push(b);
    const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json' } });
    if (!url.endsWith('/api/v1/gate/verify')) return J({ error: 'no' }, 404);
    const hint = st.hint === undefined ? {} : { cache_max_s: st.hint };
    const base = { address: 'bc1qtest', assets_held: ['TOKENLOCK'], site_id: 's1', origin: 'https://example.com', expires_at: new Date(Date.now() + (st.expiresIn ?? 3600) * 1000).toISOString() };
    if (b.pass === KEYED) {
      const resource = { path: b.path ?? null, method: b.method ?? null, environment: b.environment ?? null };
      return J({ valid: true, allowed: true, ...base, resource, access: { mode: 'registered_keys', allowed: true, reason: 'ok', resource }, ...hint });
    }
    if (b.pass !== GOOD) return J({ valid: false, code: 'bad_pass', reason: 'Not a valid pass.' });
    if (st.revoked) return J({ valid: false, allowed: false, code: 'pass_revoked', reason: 'This pass was revoked.', cache_max_s: 0 });
    return J({ valid: true, ...base, ...hint });
  };
}
async function withServer(mw, fn) {
  const srv = http.createServer((req, res) => mw(req, res, () => { res.statusCode = 200; res.end('OPEN ' + req.url); }));
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try { await fn(srv.address().port); } finally { srv.close(); }
}
// Byte-for-byte request path (fetch would normalise it first).
const raw = (port, p, headers = {}) => new Promise((ok, no) => { http.get({ host: '127.0.0.1', port, path: p, headers }, (res) => { res.resume(); res.on('end', () => ok({ status: res.statusCode, location: res.headers.location })); }).on('error', no); });
// Fake clock for the cache tests.
function clock() { const real = Date.now; let off = 0; Date.now = () => real() + off; return { advance: (ms) => { off += ms; }, restore: () => { Date.now = real; } }; }

// ------------------------------------------------------------------------------------------------ item 1
const STATEFUL = [new RegExp('^/members', 'g'), /^\/members/g, /^\/members/y, /^\/members/gi, /^\/members/gy];

test('I1 a RegExp with g or y is refused at startup (bad_config) in protect, publicPaths and apiPaths, on Express and Next, and by createMatcher', () => {
  for (const [name, mk] of Object.entries(adapters)) {
    for (const re of STATEFUL) {
      for (const key of ['protect', 'publicPaths', 'apiPaths']) {
        const o = { protect: ['/members/:path*'], signInPage: '/signin', secretKey: SK, fetch: api([]), tokenOnly: true };
        o[key] = key === 'protect' ? [re] : [re];
        assert.throws(() => mk(o), (e) => isConfig(e) && /\((g|y)\)/.test(e.message) && e.message.includes(String(re)), `${name} ${key} ${re}`);
      }
      // a single (non-list) matcher too
      assert.throws(() => mk({ protect: re, signInPage: '/signin', secretKey: SK, fetch: api([]) }), isConfig, `${name} protect: ${re}`);
    }
  }
  for (const re of STATEFUL) {
    assert.throws(() => core.createMatcher(re), (e) => isConfig(e) && e.message.startsWith('createMatcher:'), String(re));
    assert.throws(() => core.createMatcher(['/x', re]), isConfig, 'inside a list: ' + re);
  }
  // still accepted: plain, i, m, u, s; strings; functions
  for (const ok of [/^\/members/, /^\/members/i, /^\/members/m, /^\/members/u, /^\/members/s, /^\/members/imsu, '/members/:path*', (p) => p.startsWith('/members')]) {
    for (const mk of Object.values(adapters)) assert.doesNotThrow(() => mk({ protect: [ok], publicPaths: [ok], apiPaths: [ok], signInPage: '/signin', secretKey: SK, fetch: api([]) }), String(ok));
    assert.doesNotThrow(() => core.createMatcher(ok));
  }
});

test('I2 the same path always gets the same protection decision (60 rounds; hit, miss, near-miss, a second protected path)', () => {
  // The hazard itself: a global RegExp tested twice on the same string answers true, then false.
  const g = /^\/members/g; assert.equal(g.test('/members/a'), true); assert.equal(g.test('/members/a'), false, 'a g RegExp keeps lastIndex');
  const cases = {
    'regex (no g/y)': [/^\/members(\/|$)/, /^\/admin(\/|$)/i],
    'regex with m and u': [/^\/members(\/|$)/mu, /^\/admin(\/|$)/u],
    string: ['/members/:path*', '/admin/:path*'],
    function: [(p) => p === '/members' || p.startsWith('/members/'), (p) => p === '/admin' || p.startsWith('/admin/')],
  };
  const want = { '/members/a': true, '/members': true, '/admin/x': true, '/public': false, '/membersx': false, '/member': false };
  for (const [kind, list] of Object.entries(cases)) {
    const m = core.createMatcher(list);
    for (let i = 0; i < 60; i++) for (const [p, w] of Object.entries(want)) assert.equal(m(p), w, `${kind} round ${i}: ${p}`);
  }
});

test('I3 an accepted RegExp is copied: the caller\'s lastIndex is untouched, and a later change to the caller\'s object (compile to /g) changes nothing', () => {
  const re = /^\/members(\/|$)/;
  const m = core.createMatcher(re);
  re.lastIndex = 7; for (let i = 0; i < 10; i++) assert.equal(m('/members/a'), true);
  assert.equal(re.lastIndex, 7, 'the caller\'s object is not used for testing');
  re.compile('^/members', 'g'); // legacy API that changes a RegExp in place
  for (let i = 0; i < 20; i++) assert.equal(m('/members/a'), true, 'round ' + i); // the same path, back to back
  assert.equal(m('/public'), false);
});

test('I4 middleware with a RegExp protect: 50 requests to a protected path all need a pass; the neighbouring path stays open', async () => {
  core.clearCache();
  const mw = ex.tokenlock({ protect: [/^\/members(\/|$)/i], signInPage: '/signin', secretKey: SK, fetch: api([]), tokenOnly: true });
  await withServer(mw, async (port) => {
    for (let i = 0; i < 50; i++) {
      const r = await raw(port, '/members/a'); assert.equal(r.status, 302, 'round ' + i); assert.match(r.location, /^\/signin\?next=/);
      assert.equal((await raw(port, '/public')).status, 200);
    }
  });
  // The order that let 0.6.2 skip with /\/members/g: a path with two matches, then any protected path. With a non-g
  // RegExp (the g form is now refused, I1) both stay locked, every time.
  await withServer(ex.tokenlock({ protect: [/\/members/i], signInPage: '/signin', secretKey: SK, fetch: api([]), tokenOnly: true }), async (port) => {
    for (let i = 0; i < 25; i++) { assert.equal((await raw(port, '/members/members')).status, 302); assert.equal((await raw(port, '/members/a')).status, 302, 'round ' + i); }
  });
  const nmw = nx.tokenlock({ protect: [/^\/members(\/|$)/i], signInPage: '/signin', secretKey: SK, fetch: api([]), tokenOnly: true });
  const { NextRequest } = await import('next/server.js');
  for (let i = 0; i < 50; i++) assert.equal((await nmw(new NextRequest('https://example.com/members/a'))).status, 307, 'next round ' + i);
});

// ------------------------------------------------------------------------------------------------ item 2
const BAD_SIGNIN = ['/signin/:path*', '/signin/*', '*', '/signin?next=/', '/signin#x', 'signin', 'https://example.com/signin', '//example.com/signin',
  '/members/:path*', '/signin/', '/sign%69n', '/sign in', '/signin\\x', '', '   ', /^\/signin/, null, 7];

test('S1 signInPage must be one literal path: patterns, query, fragment, host, relative, RegExp and empty values are refused at startup', () => {
  for (const [name, mk] of Object.entries(adapters)) {
    for (const v of BAD_SIGNIN) assert.throws(() => mk({ protect: ['/members/:path*'], signInPage: v, secretKey: SK, fetch: api([]) }), isConfig, `${name}: ${JSON.stringify(String(v))}`);
    for (const v of ['/signin', '/signin.html', '/tokenlock/signin.php', '/', '/Account/Sign-In']) assert.doesNotThrow(() => mk({ protect: ['/members/:path*'], signInPage: v, secretKey: SK, fetch: api([]) }), v);
  }
});

test('S2 the sign-in page opens anonymously; its neighbours and children still need a pass (protect covers all of them)', async () => {
  core.clearCache();
  const opts = { protect: ['/signin/:path*', '/signin-x', '/members/:path*', '/s*'], signInPage: '/signin', secretKey: SK, fetch: api([]), tokenOnly: true };
  await withServer(ex.tokenlock(opts), async (port) => {
    for (const p of ['/signin', '/signin?next=%2Fmembers', '/signin/', '/SignIn', '/SIGNIN']) assert.equal((await raw(port, p)).status, 200, 'open: ' + p);
    for (const p of ['/signin-x', '/signin/child', '/signin/child/deeper', '/signinx', '/sign', '/members/a']) {
      const r = await raw(port, p); assert.equal(r.status, 302, 'locked: ' + p); assert.match(r.location, /^\/signin\?next=/);
      const j = await raw(port, p, { accept: 'application/json' }); assert.equal(j.status, 401, 'JSON 401: ' + p);
    }
    // encoded forms never collapse into the sign-in page: refused (400) or locked, never opened
    for (const p of ['/signin%2Fchild', '/signin%2F..%2Fmembers', '/signin/%2e%2e/members/a', '/signin/../members/a', '/signin;x', '/signin%00', '/signin%5Cx']) {
      const r = await raw(port, p); assert.ok(r.status === 400 || r.status === 302, `${p}: ${r.status}`); assert.notEqual(r.status, 200, p);
    }
  });
  // caseSensitive: true: only '/signin' itself; '/SignIn' is a different (protected) path
  await withServer(ex.tokenlock({ ...opts, protect: ['/*'], caseSensitive: true }), async (port) => {
    assert.equal((await raw(port, '/signin')).status, 200);
    for (const p of ['/SignIn', '/SIGNIN', '/signin/child', '/signin-x']) assert.equal((await raw(port, p)).status, 302, 'case-sensitive locked: ' + p);
  });
});

test('S3 a sign-in page listed in protect: only the exact page is exempt (Express and Next)', async () => {
  core.clearCache();
  const opts = { protect: ['/signin', '/signin/:path*', '/account/:path*'], signInPage: '/signin', secretKey: SK, fetch: api([]), tokenOnly: true };
  await withServer(ex.tokenlock(opts), async (port) => {
    assert.equal((await raw(port, '/signin')).status, 200);
    for (const p of ['/signin/x', '/account', '/account/signin']) assert.equal((await raw(port, p)).status, 302, p);
  });
  const { NextRequest } = await import('next/server.js');
  const nmw = nx.tokenlock(opts);
  assert.equal((await nmw(new NextRequest('https://example.com/signin'))).status, 200);
  for (const p of ['/signin/x', '/signin-x/../signin/x', '/account/signin']) assert.equal((await nmw(new NextRequest('https://example.com' + p))).status, 307, 'next ' + p);
  // the redirect still goes to the literal page with ?next=
  const r = await nmw(new NextRequest('https://example.com/account/a?b=1')); assert.equal(new URL(r.headers.get('location')).pathname, '/signin');
  assert.equal(new URL(r.headers.get('location')).searchParams.get('next'), '/account/a?b=1');
});

// ------------------------------------------------------------------------------------------------ item 3
test('C1 a cached Token only answer (cache_max_s 5) gives way to a hosted revocation within 5 s; after that the API is asked and denies', async () => {
  core.clearCache(); const calls = []; const st = { hint: 5 }; const t = clock();
  try {
    const c = new core.TokenlockClient({ secretKey: SK, fetch: api(calls, st) });
    assert.equal((await c.verifyPass(GOOD, { identityOnly: true })).valid, true);
    st.revoked = true;
    t.advance(4900); assert.equal((await c.verifyPass(GOOD, { identityOnly: true })).valid, true, 'inside the 5 s the API allowed'); assert.equal(calls.length, 1);
    t.advance(200); const r = await c.verifyPass(GOOD, { identityOnly: true });
    assert.equal(calls.length, 2, 'after 5 s the API is asked'); assert.equal(r.valid, false); assert.equal(r.code, 'pass_revoked');
    assert.equal((await c.verifyPass(GOOD, { identityOnly: true })).valid, false, 'the denial is not cached either'); assert.equal(calls.length, 3);
  } finally { t.restore(); }
});

test('C2 cache: false (client, per call, and middleware config): the very next check after a revocation is denied', async () => {
  core.clearCache(); const calls = []; const st = { hint: 5 };
  const c = new core.TokenlockClient({ secretKey: SK, fetch: api(calls, st), cache: false });
  assert.equal((await c.verifyPass(GOOD, { identityOnly: true })).valid, true);
  st.revoked = true; assert.equal((await c.verifyPass(GOOD, { identityOnly: true })).code, 'pass_revoked', 'client cache: false'); assert.equal(calls.length, 2);
  // per call on a caching client
  core.clearCache(); st.revoked = false; const c2 = new core.TokenlockClient({ secretKey: SK, fetch: api(calls, st) });
  assert.equal((await c2.verifyPass(GOOD, { identityOnly: true })).valid, true);
  st.revoked = true; assert.equal((await c2.verifyPass(GOOD, { identityOnly: true }, { cache: false })).code, 'pass_revoked', 'per-call cache: false');
  // middleware config: every protected request asks the API
  core.clearCache(); st.revoked = false; const mcalls = [];
  const mw = ex.tokenlock({ protect: ['/members/:path*'], signInPage: '/signin', secretKey: SK, fetch: api(mcalls, st), tokenOnly: true, cache: false });
  await withServer(mw, async (port) => {
    const ck = { cookie: 'tokenlock_pass=' + GOOD };
    assert.equal((await raw(port, '/members/a', ck)).status, 200); assert.equal((await raw(port, '/members/a', ck)).status, 200);
    assert.equal(mcalls.length, 2, 'not cached'); st.revoked = true;
    assert.equal((await raw(port, '/members/a', { ...ck, accept: 'application/json' })).status, 401, 'the very next request is refused');
  });
  // the same middleware with the cache on keeps the API's 5 s (the documented window)
  core.clearCache(); st.revoked = false; const ccalls = [];
  const mw2 = ex.tokenlock({ protect: ['/members/:path*'], signInPage: '/signin', secretKey: SK, fetch: api(ccalls, st), tokenOnly: true });
  await withServer(mw2, async (port) => {
    const ck = { cookie: 'tokenlock_pass=' + GOOD };
    assert.equal((await raw(port, '/members/a', ck)).status, 200); st.revoked = true;
    assert.equal((await raw(port, '/members/a', ck)).status, 200, 'cache on: allowed from cache inside cache_max_s'); assert.equal(ccalls.length, 1);
  });
});

test('C3 no usable cache_max_s → not cached: the second check asks the API (missing, string, NaN, Infinity, negative, null, 0)', async () => {
  for (const hint of [undefined, '5', Number.NaN, Infinity, -1, null, 0, true, {}]) {
    core.clearCache(); const calls = [];
    const c = new core.TokenlockClient({ secretKey: SK, fetch: api(calls, { hint }) });
    assert.equal((await c.verifyPass(GOOD, { identityOnly: true })).valid, true);
    assert.equal((await c.verifyPass(GOOD, { identityOnly: true })).valid, true);
    assert.equal(calls.length, 2, 'hint ' + String(hint));
  }
});

test('C4 a hinted answer is cached, never longer than cache_max_s, the pass expiry, or 60 s', async () => {
  const run = async (st, okMs, askMs) => {
    core.clearCache(); const calls = []; const t = clock();
    try {
      const c = new core.TokenlockClient({ secretKey: SK, fetch: api(calls, st) });
      await c.verifyPass(GOOD, { identityOnly: true });
      t.advance(okMs); await c.verifyPass(GOOD, { identityOnly: true }); assert.equal(calls.length, 1, `${JSON.stringify(st)} cached at +${okMs} ms`);
      t.advance(askMs - okMs); await c.verifyPass(GOOD, { identityOnly: true }); assert.equal(calls.length, 2, `${JSON.stringify(st)} asked at +${askMs} ms`);
    } finally { t.restore(); }
  };
  await run({ hint: 5 }, 4900, 5001);
  await run({ hint: 2 }, 1900, 2001);
  await run({ hint: 5, expiresIn: 2 }, 1500, 2100); // the pass expires first
  await run({ hint: 120 }, 59000, 60001); // capped at 60 s
});

test('C5 Approved Wallets answers (with an access object) are never cached, with or without cache_max_s', async () => {
  for (const hint of [undefined, 5, 60]) {
    core.clearCache(); const calls = [];
    const c = new core.TokenlockClient({ secretKey: SK, fetch: api(calls, { hint }) });
    for (let i = 0; i < 3; i++) assert.equal((await c.verifyPass(KEYED, { path: '/admin/x', method: 'GET' })).valid, true);
    assert.equal(calls.length, 3, 'hint ' + hint);
  }
});

// ------------------------------------------------------------------------------------------------ pins, docs, undo pack
import { readFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { undoSdk063, sdk063Base, sha256, SDK063_FILES, SDK063_HUNKS, SDK063_BASE_SHA256, SDK063_NEW_FILES, SDK063_BASE } from './lib/sdk063-undo.mjs';
import { undoSdk064, SDK064_FILES } from './lib/sdk064-undo.mjs'; // 0.6.4 retarget: P1-P3 read the 0.6.3 text with 0.6.4 peeled
import { SDK064DOCS_FILES } from './lib/sdk064docs-undo.mjs'; import { R31G_FILES } from './lib/r31g-undo.mjs'; import { R31H_FILES } from './lib/r31h-undo.mjs'; import { R31I_FILES } from './lib/r31i-undo.mjs'; // r31i retarget: P1 file list
import { H0610_FILES } from './lib/h0610-undo.mjs'; // h0610 retarget (0.6.10 candidate): P1 file list
import { R38_BASE, R38_FILES } from './lib/r38-undo.mjs'; // r38 retarget (0.6.9): P1 file list; P3 copy scan ends at 39fce9b (R38 checks the rest)
const ROOT = new URL('..', import.meta.url);
const read = (p) => readFileSync(new URL(p, ROOT), 'utf8');

test('P1 undo pack: every 0.6.3-modified file turns back into the exact v0.6.2 bytes; new files are listed apart', () => {
  assert.equal(execFileSync('git', ['rev-parse', SDK063_BASE + '^{tree}'], { cwd: ROOT, encoding: 'utf8' }).trim(), '386f5841c65887dd78137777e70b34df0887ae59');
  for (const f of SDK063_FILES) {
    const base = sdk063Base(f);
    assert.equal(sha256(base), SDK063_BASE_SHA256[f], f + ': recorded hash of the original');
    assert.equal(undoSdk063(f), base, f);
    assert.notEqual(read(f), base, f + ' is modified');
  }
  const counts = Object.fromEntries(SDK063_FILES.map((f) => [f, SDK063_HUNKS[f].length]));
  assert.deepEqual(counts, {
    'CHANGELOG.md': 1, 'README.md': 5, 'examples/cloudflare-worker/worker.js': 1, 'package-lock.json': 2, 'package.json': 2, 'php/README.md': 5,
    'php/test/dropin-ui-061.mjs': 2, 'php/test/dropin-ui-061.php': 1, 'php/test/signin-js-dom-062.mjs': 2, 'php/test/unit.php': 6,
    'php/tokenlock/challenge.php': 1, 'php/tokenlock/config.sample.php': 1, 'php/tokenlock/early.php': 3, 'php/tokenlock/signin-ui.php': 1,
    'php/tokenlock/signin.js': 2, 'php/tokenlock/signin.php': 1, 'php/tokenlock/tokenlock.php': 5, 'php/tokenlock/verify.php': 1,
    'src/core.ts': 7, 'src/session.ts': 5, 'test/default-origin-051.test.mjs': 2, 'test/security.test.mjs': 2, 'test/unit.test.mjs': 4,
  });
  for (const f of SDK063_NEW_FILES) { assert.ok(existsSync(new URL(f, ROOT)), f); assert.ok(!SDK063_FILES.includes(f), f + ' is new, not a hunk'); }
  const changed = execFileSync('git', ['diff', '--name-only', '--diff-filter=M', SDK063_BASE], { cwd: ROOT, encoding: 'utf8' }).split('\n').filter(Boolean).sort();
  // 0.6.4 retarget: files 0.6.4 modified (and 0.6.3 did not) are covered by the 0.6.4 pack. Was:
  //   assert.deepEqual(changed, [...SDK063_FILES].sort(), 'the hunks cover every modified file');
  for (const f of SDK063_FILES) assert.ok(changed.includes(f), f);
  // r31i retarget: the later packs (0.6.4 docs commits, r31g, r31h, r31i) cover the rest; every modified file is in one of
  // the packs that undoSdk063 peels. Was: for (const f of changed) assert.ok(SDK063_FILES.includes(f) || SDK064_FILES.includes(f), f + ' is in the 0.6.3 or the 0.6.4 hunks');
  // r38 retarget (0.6.9). Was: const LATER = new Set([...SDK064_FILES, ...SDK064DOCS_FILES, ...R31G_FILES, ...R31H_FILES, ...R31I_FILES]);
  // h0610 retarget (0.6.10 candidate). Was: const LATER = new Set([...SDK064_FILES, ...SDK064DOCS_FILES, ...R31G_FILES, ...R31H_FILES, ...R31I_FILES, ...R38_FILES]);
  const LATER = new Set([...SDK064_FILES, ...SDK064DOCS_FILES, ...R31G_FILES, ...R31H_FILES, ...R31I_FILES, ...R38_FILES, ...H0610_FILES]);
  for (const f of changed) assert.ok(SDK063_FILES.includes(f) || LATER.has(f), f + ' is in the 0.6.3 hunks or a later pack');
});

test('P2 README and PHP README: the Token only cache sentences are replaced (old text gone, new text present); the 60 s self-verify refresh is untouched', () => {
  // 0.6.4 retarget: the 0.6.3 wording is checked with 0.6.4's hunks peeled (undoSdk064 asserts the remainder is the 0.6.3
  // file); the 0.6.4 release lines are checked live below. Was: const r = read('README.md'), p = read('php/README.md');
  const r = undoSdk064('README.md'), p = undoSdk064('php/README.md');
  // 0.6.5 retarget. Was (earlier 0.6.4 candidate): read('README.md').includes('Current release: **0.6.4** (SDK and PHP drop-in 0.6.4).')
  // r31g retarget (PHP drop-in 0.6.5; README.md is not changed: it ships with npm, which stays 0.6.5). Was:
  //   assert.ok(read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.5**, PHP drop-in **0.6.4**.') && read('php/README.md').includes('## Upgrading to 0.6.4 (current)'));
  // r31i retarget (npm and PHP drop-in 0.6.6). Was:
  //   assert.ok(read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.5**, PHP drop-in **0.6.4**.') && read('php/README.md').includes('## Upgrading to 0.6.5 (current)') && read('php/README.md').includes('\n## Upgrading to 0.6.4\n') && !read('php/README.md').includes('## Upgrading to 0.6.4 (current)'));
  // copyfix (0.6.7). Was: Current release: npm … **0.6.6**, PHP drop-in **0.6.6**.
  // r36 retarget (npm 0.6.8). Was: assert.ok(read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.6**, PHP drop-in **0.6.7**.') && read('README.md').includes('\nRelease: npm `@tokenlock/sdk` **0.6.5**, PHP drop-in **0.6.4**.') && !read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.5**'));
  // r38 retarget (0.6.9). Was: assert.ok(read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.8**, PHP drop-in **0.6.8**.') && read('README.md').includes('\nRelease: npm `@tokenlock/sdk` **0.6.5**, PHP drop-in **0.6.4**.') && !read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.5**'));
  assert.ok(read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.14**, PHP drop-in **0.6.14**.') && read('README.md').includes('\nRelease: npm `@tokenlock/sdk` **0.6.5**, PHP drop-in **0.6.4**.') && !read('README.md').includes('Current release: npm `@tokenlock/sdk` **0.6.5**')); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // copyfix (0.6.7). Was: ## Upgrading to 0.6.6 (current) and not 0.6.[45] (current)
  // r38 retarget (0.6.9). Was: assert.ok(read('php/README.md').includes('## Upgrading to 0.6.7 (current)') && read('php/README.md').includes('\n## Upgrading to 0.6.6\n') && read('php/README.md').includes('\n## Upgrading to 0.6.5\n') && read('php/README.md').includes('\n## Upgrading to 0.6.4\n') && !/## Upgrading to 0\.6\.[456] \(current\)/.test(read('php/README.md')));
  assert.ok(read('php/README.md').includes('## Upgrading to 0.6.14 (current)') && read('php/README.md').includes('\n## Upgrading to 0.6.8\n') && read('php/README.md').includes('\n## Upgrading to 0.6.7\n') && read('php/README.md').includes('\n## Upgrading to 0.6.6\n') && read('php/README.md').includes('\n## Upgrading to 0.6.5\n') && read('php/README.md').includes('\n## Upgrading to 0.6.4\n') && !/## Upgrading to 0\.6\.[45678] \(current\)/.test(read('php/README.md'))); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  assert.ok(read('README.md').includes('## 0.6.3: safer matchers, a literal sign-in page, and no cache without a hint\n\nSDK and PHP drop-in 0.6.3.'), 'the 0.6.3 section stays, no longer "Current release"');
  // Was (README): "Identity answers on token-only sites are cached up to 60 s unless `cache: false`."
  assert.ok(!r.includes('Identity answers on token-only sites are cached up to 60 s unless `cache: false`.'));
  assert.ok(r.includes("Identity answers on Token only sites are reused for at most the API's\n`cache_max_s` (never past the pass expiry, never more than 60 s); an answer without a usable `cache_max_s` is not\ncached, and `cache: false` asks the API every time."));
  // Was (README table): "...An existing pass stays good until it expires; good answers are cached in the SDK up to 60 s unless `cache: false` |"
  assert.ok(!r.includes('good answers are cached in the SDK up to 60 s unless `cache: false`'));
  assert.ok(r.includes("| **Hosted verification**, Token only sites (no Approved Wallets) | No keys to revoke (access controls are off). An existing pass stays good until it expires or the site revokes it on the hosted API. A good answer is reused for at most the API's `cache_max_s` (the hosted API sends at most 5 s once a site has revoked a pass); an answer without a usable `cache_max_s` is not cached. For revocation on the very next request, set `cache: false` on every instance |"));
  assert.ok(r.includes('| **Self-verify**, signed policy bundle | On the next successful policy refresh (**60 s** by default).'), 'the self-verify 60 s is a different clock, unchanged');
  // Was (PHP README): "Identity answers on token-only sites are cached on disk up to 60 s unless `'cache' => false`."
  assert.ok(!p.includes("are cached on disk up to 60 s unless `'cache' => false`"));
  assert.ok(p.includes("Identity answers on Token only sites are reused from disk for at most the API's `cache_max_s` (never past the pass\nexpiry, never more than 60 s); an answer without a usable `cache_max_s` is not cached, and `'cache' => false` asks the\nAPI every time."));
  // Was (PHP README table): "| Token-only sites | Holdings checked at sign-in; a pass stays good until it expires (cached up to 60 s) |"
  assert.ok(!p.includes('(cached up to 60 s) |'));
  assert.ok(p.includes("| Token only sites | Holdings checked at sign-in; a pass stays good until it expires or the site revokes it on the hosted API. A good answer is reused for at most the API's `cache_max_s` (the hosted API sends at most 5 s once a site has revoked a pass); an answer without one is not cached. `'cache' => false`: the very next request asks the API |"));
  assert.ok(r.includes('Current release: **0.6.3** (SDK and PHP drop-in 0.6.3).') && p.includes('## Upgrading to 0.6.3 (current)') && p.includes('Current release: **0.6.3**'));
  assert.ok(!r.includes('Current release: **0.6.2**') && !p.includes('Current release: **0.6.2**') && !p.includes('## Upgrading to 0.6.2 (current)'));
  // 0.6.5 retarget: the newest changelog heading is 0.6.5; 0.6.4 peeled gives the 0.6.3 heading. Was (0.6.4 docs-only): assert.match(read('CHANGELOG.md'), /^# Changelog\n\n## 0\.6\.3 \(/);
  // 0.6.5 rebase: peeled, the changelog starts with the published docs-only 0.6.4 section, and the 0.6.3 section is still there. Was:
  //   assert.match(undoSdk064('CHANGELOG.md'), /^# Changelog\n\n## 0\.6\.3 \(/);
  assert.match(undoSdk064('CHANGELOG.md'), /^# Changelog\n\n## 0\.6\.4 \(docs only/);
  assert.match(undoSdk064('CHANGELOG.md'), /\n## 0\.6\.3 \(/);
  // r31g retarget: the newest heading is the PHP-only 0.6.5 entry; npm 0.6.5 follows it. Was: assert.match(read('CHANGELOG.md'), /^# Changelog\n\n## 0\.6\.5 \(/); (0.6.5 retarget. Was: '## 0.6.4 (')
  // r31i retarget: the newest headings are npm 0.6.6 and PHP drop-in 0.6.6, then the r31g PHP-only 0.6.5 entry and npm 0.6.5. Was:
  //   assert.match(read('CHANGELOG.md'), /^# Changelog\n\n## PHP drop-in 0\.6\.5 \(wording[^\n]*; npm SDK stays 0\.6\.5\)\n[\s\S]*?\n## 0\.6\.5 \(wording/);
  // copyfix (0.6.7). Was: /^# Changelog\n\n## 0.6.6 (npm…)/
  // r38 retarget (0.6.9). Was: assert.match(read('CHANGELOG.md'), /^# Changelog\n\n## PHP drop-in 0\.6\.7 \(copy[^\n]*\)\n[\s\S]*?\n## 0\.6\.6 \(npm[^\n]*\)\n[\s\S]*?\n## PHP drop-in 0\.6\.6 \([^\n]*\)\n[\s\S]*?\n## PHP drop-in 0\.6\.5 \(wording[^\n]*; npm SDK stays 0\.6\.5\)\n[\s\S]*?\n## 0\.6\.5 \(wording/);
  // h0610 retarget (0.6.10 candidate): an Unreleased 0.6.10 section may come first. Was:
  //   assert.match(read('CHANGELOG.md'), /^# Changelog\n\n## 0\.6\.9 \(npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n## PHP drop-in 0\.6\.8 \(local sign-in log[^\n]*\)\n[\s\S]*?\n## PHP drop-in 0\.6\.7 \(copy[^\n]*\)\n[\s\S]*?\n## 0\.6\.6 \(npm[^\n]*\)\n[\s\S]*?\n## PHP drop-in 0\.6\.6 \([^\n]*\)\n[\s\S]*?\n## PHP drop-in 0\.6\.5 \(wording[^\n]*; npm SDK stays 0\.6\.5\)\n[\s\S]*?\n## 0\.6\.5 \(wording/);
  assert.match(read('CHANGELOG.md'), /^# Changelog\n\n(## 0\.6\.14 \(npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n)?(## 0\.6\.12 \(npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n)?(## 0\.6\.11 \(npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n)?(## 0\.6\.10 \(2026-12-09, npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n)?## 0\.6\.9 \(npm and PHP drop-in\)[^\n]*\n[\s\S]*?\n## PHP drop-in 0\.6\.8 \(local sign-in log[^\n]*\)\n[\s\S]*?\n## PHP drop-in 0\.6\.7 \(copy[^\n]*\)\n[\s\S]*?\n## 0\.6\.6 \(npm[^\n]*\)\n[\s\S]*?\n## PHP drop-in 0\.6\.6 \([^\n]*\)\n[\s\S]*?\n## PHP drop-in 0\.6\.5 \(wording[^\n]*; npm SDK stays 0\.6\.5\)\n[\s\S]*?\n## 0\.6\.5 \(wording/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: no 0.6.13 group
  assert.match(read('CHANGELOG.md'), /\n## 0\.6\.4 \(docs only/); // 0.6.5: the published docs-only 0.6.4 section stays
  assert.ok(r.includes('| `cache` | `true` |') && r.includes('| `signInPage` | (required) | One literal path such as `\'/signin\'`.'));
});

// r31g: was test('P3 npm is 0.6.5 and the PHP drop-in is 0.6.4; gate.js …
// r31i retarget (0.6.6). Was: test('P3 npm is 0.6.5 and the PHP drop-in is 0.6.5; gate.js is not in this repo; copy rules on the new text; PHP 7.4 syntax only in the changed PHP', () => {
// copyfix (0.6.7). Was: test('P3 npm is 0.6.6 and the PHP drop-in is 0.6.6; …', () => {
// r36 retarget (npm 0.6.8). Was: test('P3 npm stays 0.6.6 and the PHP drop-in is 0.6.7; gate.js is not in this repo; copy rules on the new text; PHP 7.4 syntax only in the changed PHP', () => {
// r38 retarget (0.6.9). Was: test('P3 npm is 0.6.8 and the PHP drop-in is 0.6.7; gate.js is not in this repo; copy rules on the new text; PHP 7.4 syntax only in the changed PHP', () => {
test('P3 npm is 0.6.9 and the PHP drop-in is 0.6.9; gate.js is not in this repo; copy rules on the new text; PHP 7.4 syntax only in the changed PHP', () => {
  // 0.6.5 retarget: npm pins 0.6.4 → 0.6.5, PHP pins 0.6.3 → 0.6.4. Was (0.6.4 docs-only): package.json / lock / JS VERSION / worker are 0.6.4; PHP pins stay 0.6.3.
  // r31i retarget (0.6.6). Was: assert.equal(JSON.parse(read('package.json')).version, '0.6.5'); // 0.6.5 retarget. Was: '0.6.4'
  // r36 retarget (npm 0.6.8). Was: assert.equal(JSON.parse(read('package.json')).version, '0.6.6'); // 0.6.5 retarget. Was: '0.6.4'
  // r38 retarget (0.6.9). Was: assert.equal(JSON.parse(read('package.json')).version, '0.6.8'); // 0.6.5 retarget. Was: '0.6.4'
  assert.equal(JSON.parse(read('package.json')).version, '0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12' (0.6.5 retarget. Was: '0.6.4')
  // r31i retarget (0.6.6). Was: const lock = JSON.parse(read('package-lock.json')); assert.equal(lock.version, '0.6.5'); assert.equal(lock.packages[''].version, '0.6.5'); // 0.6.5 retarget. Was: '0.6.4'
  // r36 retarget (npm 0.6.8). Was: const lock = JSON.parse(read('package-lock.json')); assert.equal(lock.version, '0.6.6'); assert.equal(lock.packages[''].version, '0.6.6'); // 0.6.5 retarget. Was: '0.6.4'
  // r38 retarget (0.6.9). Was: const lock = JSON.parse(read('package-lock.json')); assert.equal(lock.version, '0.6.8'); assert.equal(lock.packages[''].version, '0.6.8'); // 0.6.5 retarget. Was: '0.6.4'
  const lock = JSON.parse(read('package-lock.json')); assert.equal(lock.version, '0.6.14'); assert.equal(lock.packages[''].version, '0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12' (0.6.5 retarget. Was: '0.6.4')
  // r31i retarget (0.6.6). Was: assert.equal(core.VERSION, '0.6.5'); // 0.6.5 retarget. Was: '0.6.4'
  // r36 retarget (npm 0.6.8). Was: assert.equal(core.VERSION, '0.6.6'); // 0.6.5 retarget. Was: '0.6.4'
  // r38 retarget (0.6.9). Was: assert.equal(core.VERSION, '0.6.8'); // 0.6.5 retarget. Was: '0.6.4'
  assert.equal(core.VERSION, '0.6.14'); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12' (0.6.5 retarget. Was: '0.6.4')
  // r31i retarget (0.6.6). Was: assert.match(read('src/core.ts'), /export const VERSION = '0\.6\.5';/); // 0.6.5 retarget. Was: '0.6.4'
  // r36 retarget (npm 0.6.8). Was: assert.match(read('src/core.ts'), /export const VERSION = '0\.6\.6';/); // 0.6.5 retarget. Was: '0.6.4'
  // r38 retarget (0.6.9). Was: assert.match(read('src/core.ts'), /export const VERSION = '0\.6\.8';/); // 0.6.5 retarget. Was: '0.6.4'
  assert.match(read('src/core.ts'), /export const VERSION = '0\.6\.14';/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12' (0.6.5 retarget. Was: '0.6.4')
  // r31g retarget (PHP drop-in 0.6.5). Was: assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.4'\);/);
  // r31i retarget (0.6.6). Was: assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.5'\);/);
  // copyfix (0.6.7). Was: TOKENLOCK_PHP 0.6.6
  // r38 retarget (0.6.9). Was: assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.7'\);/);
  assert.match(read('php/tokenlock/tokenlock.php'), /define\('TOKENLOCK_PHP', '0\.6\.14'\);/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // r31i retarget (0.6.6). Was: assert.match(read('examples/cloudflare-worker/worker.js'), /const VERSION = '0\.6\.5';/); // 0.6.5 retarget. Was: '0.6.4'
  // r36 retarget (npm 0.6.8). Was: assert.match(read('examples/cloudflare-worker/worker.js'), /const VERSION = '0\.6\.6';/); // 0.6.5 retarget. Was: '0.6.4'
  // r38 retarget (0.6.9). Was: assert.match(read('examples/cloudflare-worker/worker.js'), /const VERSION = '0\.6\.8';/); // 0.6.5 retarget. Was: '0.6.4'
  assert.match(read('examples/cloudflare-worker/worker.js'), /const VERSION = '0\.6\.14';/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12' (0.6.5 retarget. Was: '0.6.4')
  // r31g retarget. Was: assert.match(read('php/tokenlock/signin.js'), /TokenlockSignIn = \{ version: '0\.6\.4',/);
  // r31i retarget (0.6.6). Was: assert.match(read('php/tokenlock/signin.js'), /TokenlockSignIn = \{ version: '0\.6\.5',/);
  // copyfix (0.6.7). Was: version: '0.6.6'
  // r38 retarget (0.6.9). Was: assert.match(read('php/tokenlock/signin.js'), /TokenlockSignIn = \{ version: '0\.6\.7',/);
  assert.match(read('php/tokenlock/signin.js'), /TokenlockSignIn = \{ version: '0\.6\.14',/); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  // r31g retarget. Was: … assert.match(read('php/tokenlock/' + f), /TOKENLOCK PHP drop-in 0\.6\.4:/, f);
  // r31i retarget (0.6.6). Was: for (const f of ['verify.php', 'challenge.php', 'signin-ui.php', 'signin.php', 'signin.js']) assert.match(read('php/tokenlock/' + f), /TOKENLOCK PHP drop-in 0\.6\.5:/, f);
  // copyfix (0.6.7). Was: TOKENLOCK PHP drop-in 0.6.6:
  // r38 retarget (0.6.9). Was: for (const f of ['verify.php', 'challenge.php', 'signin-ui.php', 'signin.php', 'signin.js']) assert.match(read('php/tokenlock/' + f), /TOKENLOCK PHP drop-in 0\.6\.7:/, f);
  for (const f of ['verify.php', 'challenge.php', 'signin-ui.php', 'signin.php', 'signin.js']) assert.match(read('php/tokenlock/' + f), /TOKENLOCK PHP drop-in 0\.6\.14:/, f); // 0.6.14 retarget. Was: '0.6.13' (0.6.13 retarget. Was: '0.6.12'
  const files = execFileSync('git', ['ls-files'], { cwd: ROOT, encoding: 'utf8' }).split('\n');
  assert.ok(!files.some((f) => /(^|\/)gate\.js$/.test(f)), 'no gate.js in this repo');
  // the new and edited user-facing text
  // r38 retarget (0.6.9). Was: const added = execFileSync('git', ['diff', '-U0', SDK063_BASE, '--', 'README.md', 'php/README.md', 'CHANGELOG.md', 'php/tokenlock', 'src', 'examples'], { cwd: ROOT, encoding: 'utf8' })
  const added = execFileSync('git', ['diff', '-U0', SDK063_BASE, R38_BASE, '--', 'README.md', 'php/README.md', 'CHANGELOG.md', 'php/tokenlock', 'src', 'examples'], { cwd: ROOT, encoding: 'utf8' })
    .split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).join('\n');
  // 0.6.4: the site-aligned README names the policy field `registered_keys` (API field names stay unchanged).
  // Was: assert.doesNotMatch(added, /registered.key/i);
  assert.doesNotMatch(added.replace(/`registered_keys`/g, ''), /registered.key/i); assert.doesNotMatch(added, /Counterparty/);
  assert.doesNotMatch(added.replace(/XCP Wallet/g, ''), /\bXCP\b/); assert.doesNotMatch(added, /Prove It Onchain|we check the list|2FA/);
  assert.doesNotMatch(added, /\btoken[- ]only\b/, 'Token only takes a capital T'); assert.doesNotMatch(added, /Approved wallets/, 'Approved Wallets');
  assert.doesNotMatch(added, /audit(ed)? (is )?complete|independently audited/i);
  // PHP 7.4: nothing newer in the lines 0.6.3 adds to the drop-in and its tests
  // 0.6.13 retarget: PHP files only (the vendored php/tokenlock/qrcode.js has a JavaScript c.match(...), not PHP 8 match). Was: '--', 'php/tokenlock', 'php/test/unit.php', ...
  const php = execFileSync('git', ['diff', '-U0', SDK063_BASE, '--', 'php/tokenlock/*.php', 'php/tokenlock/.htaccess', 'php/test/unit.php', 'php/test/dropin-ui-061.php'], { cwd: ROOT, encoding: 'utf8' }).split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).join('\n')
    + read('php/test/sdk-063-review-fixes.php');
  assert.doesNotMatch(php, /\?->|\bmatch\s*\(|\bstr_(contains|starts_with|ends_with)\(|#\[|\bnever\b\s*[{;]|\):\s*(mixed|static)\b|\breadonly\b|\benum\s+\w/);
});
