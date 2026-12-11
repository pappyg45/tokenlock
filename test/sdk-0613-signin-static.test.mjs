// 0.6.13: static checks on php/tokenlock/signin.js for TOKENLOCK Authenticator (brief 9.4): new strings are exactly the
// agreed ones, no XCP / Counterparty / 2FA / "wallet" for the signing key, the new CSS uses black, white, #F7931A, greys
// and #22c55e only, and against v0.6.12 (TL_BASE_REF, read with git show; skipped when git or the ref is missing) the
// file only adds lines, apart from a short list of structural edits that keep every existing string byte-identical.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';

const SRC = readFileSync(new URL('../php/tokenlock/signin.js', import.meta.url), 'utf8');
const lines = SRC.split('\n');
const start = lines.findIndex((l) => l.includes('-- TOKENLOCK Authenticator (0.6.13)'));
const end = lines.findIndex((l, i) => i > start && /^ {2}\/\/ -{20,}/.test(l));
const BLOCK = lines.slice(start, end).join('\n');
const cssStart = lines.findIndex((l) => l.includes('0.6.13 TOKENLOCK Authenticator (the vault panel look)'));
let cssEnd = cssStart + 1; while (cssEnd < lines.length && !/';\s*$/.test(lines[cssEnd])) cssEnd++;
const CSS = lines.slice(cssStart + 1, cssEnd + 1).join('\n');
const literals = (s) => { const out = []; const re = /'((?:[^'\\\n]|\\.)*)'/g; let m; while ((m = re.exec(s))) out.push(m[1].replace(/\\'/g, "'").replace(/\\u2026/g, '…')); return out; };
const text = (s) => s.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();

test('the Authenticator block and its CSS are found', () => {
  assert.ok(start > 0 && end > start && cssStart > end && cssEnd > cssStart);
});

test('every brief string is in the file, exactly', () => {
  for (const s of ['TOKENLOCK Authenticator', 'not available here', 'Match code ', 'Scan with ', 'Open ', 'Waiting for ', 'Verified', 'Cancel', 'Start again',
    'This sign-in expired. Start again.', "This key isn't approved for this site.", "This key doesn't hold the Token this site needs.",
    "Can't check Tokens right now. Try again in a moment.", 'Too many tries. Wait ', ' seconds and try again.', 'Could not start the sign-in. Try again in a moment.',
    'Sign-in code for ', 'Sign-in refused. Try again.']) {
    assert.ok(literals(BLOCK).some((l) => l.includes(s)), s);
  }
  assert.ok(BLOCK.includes("'Waiting for ' + AUTH + '\\u2026'") || BLOCK.includes("'Waiting for ' + esc(AUTH) + '\\u2026'"), 'Waiting for TOKENLOCK Authenticator…');
});

test('no other user-facing text in the Authenticator block', () => {
  const allowed = new Set(['TOKENLOCK Authenticator', 'not available here', 'Match code', 'Scan with', 'Open', 'Waiting for', 'Verified', 'Cancel', 'Start again',
    'This sign-in expired. Start again.', "This key isn't approved for this site.", "This key doesn't hold the Token this site needs.",
    "Can't check Tokens right now. Try again in a moment.", 'Too many tries. Wait', 'seconds and try again.', 'Could not start the sign-in. Try again in a moment.',
    'Sign-in code for', 'Copy', 'Copied', '…', 'a few', 'Sign-in refused. Try again.']);
  const found = new Set();
  for (const l of literals(BLOCK)) {
    if (/^[\w.-]+$/.test(l) && !/^[A-Z][a-z]+$/.test(l) && l !== 'Verified' && l !== 'Cancel' && l !== 'Copy' && l !== 'Copied' && l !== 'Open') continue; // ids, classes, codes
    if (/^(\/|\?|https?:|tokenlock:|application\/)/.test(l)) continue; // paths, query strings, link prefixes, content types
    const pieces = l.split(/<[^>]*>/).map((x) => x.replace(/\s+/g, ' ').trim()).filter(Boolean);
    for (const piece of pieces) for (const part of piece.split(/\s*(?:TOKENLOCK Authenticator)\s*/).concat(piece.includes('TOKENLOCK Authenticator') ? ['TOKENLOCK Authenticator'] : [])) {
      const t = part.trim(); if (!t || !/[A-Za-z]{2}/.test(t) && t !== '…') continue;
      if (/^[a-z][\w-]*$/.test(t) || /^[.#\[\w-]+[\w-]*(\s[.#\w-]+)*$/.test(t) && !/[A-Z]/.test(t) && !/ /.test(t)) continue;
      found.add(t);
    }
  }
  const extra = [...found].filter((t) => !allowed.has(t) && !/^(button|small|p|div|a|svg|b|span)\b/.test(t) && !/^[a-z-]+(\s[a-z-]+)*$/.test(t));
  assert.deepEqual(extra, []);
});

test('no XCP, Counterparty, 2FA, two-factor, MFA, "wallet", balance or amount in any new string', () => {
  for (const l of literals(BLOCK).concat(literals(CSS))) {
    assert.doesNotMatch(l, /XCP|Counterparty|2FA|two-factor|\bMFA\b|wallet|balance|amount/i, l);
  }
});

test('new CSS colours: black, white, #F7931A, greys and #22c55e only', () => {
  const greys = new Set();
  const colours = CSS.match(/#[0-9a-fA-F]{3,8}\b|rgba?\([^)]*\)|\b(red|green|blue|orange|yellow|purple|pink|gray|grey)\b/g) || [];
  assert.ok(colours.length > 5);
  for (const c of colours) {
    let r, g, b;
    if (c[0] === '#') { const h = c.length === 4 ? c.slice(1).split('').map((x) => x + x).join('') : c.slice(1, 7); [r, g, b] = [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16)); }
    else if (c.startsWith('rgb')) [r, g, b] = c.replace(/[^\d.,]/g, '').split(',').map(Number);
    else assert.fail('named colour ' + c);
    const orange = r === 247 && g === 147 && b === 26, success = r === 34 && g === 197 && b === 94;
    const grey = r === g && g === b || Math.max(r, g, b) - Math.min(r, g, b) <= 8;
    if (grey && !(r === 0 && g === 0 && b === 0) && !(r === 255 && g === 255 && b === 255)) greys.add(c.toLowerCase());
    assert.ok(orange || success || grey, 'colour ' + c);
  }
  // The greys in use (CHANGES.md lists them): #0a0a0a, #a1a1a6, #d2d2d7 (and white or black with alpha).
  assert.deepEqual([...greys].filter((c) => c.startsWith('#')).sort(), ['#0a0a0a', '#a1a1a6', '#d2d2d7']);
});

test('accessibility: the QR is role="img" with its label, the status is role="status", buttons are <button>', () => {
  assert.match(BLOCK, /setAttribute\('role', 'img'\); svg\.setAttribute\('aria-label', 'Sign-in code for ' \+ AUTH\)/);
  assert.match(BLOCK, /class="tl-auth-status[^"]*" role="status"/);
  assert.doesNotMatch(BLOCK, /onclick="|\beval\(|new Function/);
});

// Against v0.6.12: only additions, plus these structural edits (each keeps every existing string byte-identical).
const EDITS = [
  /^\/\*! TOKENLOCK PHP drop-in 0\.6\.12: sign-in UI/, // banner version
  /^ {4}'\.pig-note\{.*\.pig-close\{.*';$/, // the CSS string now goes on with the Authenticator rules
  /^ {3}\* renderSigner\(container, \{ message, address, onSigned \}\)/, // its doc comment names o.qr
  /^ {4}return \{ say: say \};$/, // renderSigner also returns stop
  /^ {6}function close\(err\) \{ ov\.remove\(\);/, // closing the popup stops the polling
  /^ {6}var ui = await renderSigner\(body, \{$/, // passes qr
  /^ {10}ui\.say\('Signed in as ' \+ esc\(r\.address\), 'pig-ok'\);$/, // the tail moves into finished(r), unchanged
  /^ {10}await wait\(500\);$/,
  /^ {10}ov\.remove\(\);$/,
  /^ {10}if \(!settled\) \{ settled = true; resolve\(r\); \}$/,
  /^ {10}location\.assign\(mode === 'token' \? next : safePath\(r\.next, next\)\);$/,
  /^ {2}window\.TokenlockSignIn = \{ version: '0\.6\.12',/, // version
];
function removedLines(a, b) { // LCS line diff: the lines of a that are not in b
  const n = a.length, m = b.length, L = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = a[i] === b[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  const out = []; let i = 0, j = 0;
  while (i < n && j < m) { if (a[i] === b[j]) { i++; j++; } else if (L[i + 1][j] >= L[i][j + 1]) out.push(a[i++]); else j++; }
  while (i < n) out.push(a[i++]);
  return out;
}
const REF = process.env.TL_BASE_REF || 'v0.6.12';
let OLD = null;
try { OLD = execFileSync('git', ['show', REF + ':php/tokenlock/signin.js'], { cwd: new URL('..', import.meta.url), encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }); } catch { /* skipped below */ }

test('against ' + REF + ': only additions, apart from the listed structural edits', { skip: OLD ? false : 'git show ' + REF + ' failed (set TL_BASE_REF)' }, () => {
  const gone = removedLines(OLD.split('\n'), lines);
  const unexpected = gone.filter((l) => !EDITS.some((re) => re.test(l)));
  assert.deepEqual(unexpected, []);
  assert.ok(gone.length <= EDITS.length + 1, 'removed ' + gone.length);
  // and every old string literal outside the version is still in the file, byte for byte
  const now = new Set(literals(SRC));
  const missing = literals(OLD).filter((l) => !now.has(l) && !/0\.6\.12/.test(l));
  assert.deepEqual(missing, []);
});
