// TOKENLOCK sign-in log, Node-only parts (npm 0.6.8): fileLog() keeps the log in files on your server, the same files
// the PHP drop-in 0.6.8 writes (signins-YYYY-MM.jsonl, schema 1, SHA-256 chain, .ip-key, admins.txt). Not for
// Cloudflare Workers or the Edge runtime (it uses node:fs); use kvLog() or webhookLog() there.
import { promises as fs, constants as FS } from 'node:fs';
import { randomBytes } from 'node:crypto';
import * as nodePath from 'node:path';
import { chainLine, endOfMonth, fullRecord, logNotice, monthName, parseAdmins, verifyChain, type ChainStatus, type SigninLogSink, type SigninRecord } from './index.js';
import { verifyLocalPass, type PolicySource } from '../self-verify/index.js';

const MAX_LINE = 16384;
const HEX64 = /^[0-9a-f]{64}$/;
const queues = new Map<string, Promise<unknown>>();
const inside = (p: string, root: string) => { const a = p.replace(/[\\/]+$/, ''), r = root.replace(/[\\/]+$/, ''); return a === r || a.startsWith(r + nodePath.sep); };

async function lastLine(fh: fs.FileHandle): Promise<{ last: string | null; size: number }> {
  const { size } = await fh.stat();
  if (size === 0) return { last: null, size };
  const take = Math.min(size, 2 * MAX_LINE);
  const buf = Buffer.alloc(take);
  await fh.read(buf, 0, take, size - take);
  const s = buf.toString('utf8').replace(/\n+$/, '');
  const i = s.lastIndexOf('\n');
  return { last: i < 0 ? s : s.slice(i + 1), size };
}

/**
 * Files on this server. `dir` must be an absolute path OUTSIDE anything you serve to the web (it is refused inside
 * `refuseInside`, default <cwd>/public and <cwd>/static). Created 0700; files 0600; appends are serialised in this
 * process and across processes with a short lock file (<month>.lock; a lock older than 5 s is taken over).
 */
export function fileLog(o: { dir: string; refuseInside?: string[] }): SigninLogSink {
  const dir = typeof o?.dir === 'string' ? o.dir : '';
  const refuse = Array.isArray(o?.refuseInside) ? o.refuseInside.filter((x) => typeof x === 'string') : [nodePath.join(process.cwd(), 'public'), nodePath.join(process.cwd(), 'static')];
  let ready: Promise<string | null> | null = null;
  const prepare = (): Promise<string | null> => {
    if (ready) return ready;
    ready = (async () => {
      if (!dir || !nodePath.isAbsolute(dir) || dir.includes('\0')) { logNotice('fileLog `dir` must be an absolute path. Nothing is logged.'); return null; }
      const resolved = nodePath.resolve(dir);
      const roots = await Promise.all(refuse.map(async (r) => { try { return await fs.realpath(r); } catch { return nodePath.resolve(r); } }));
      if (roots.some((r) => inside(resolved, r))) { logNotice('fileLog `dir` is inside a folder you serve to the web, so it is refused. Nothing is logged.'); return null; }
      try { await fs.mkdir(resolved, { recursive: true, mode: 0o700 }); } catch { /* checked below */ }
      let real: string;
      try { real = await fs.realpath(resolved); } catch { logNotice('fileLog `dir` does not exist and could not be created. Nothing is logged.'); return null; }
      if (roots.some((r) => inside(real, r))) { logNotice('fileLog `dir` is inside a folder you serve to the web, so it is refused. Nothing is logged.'); return null; }
      try { await fs.access(real, FS.W_OK); } catch { logNotice('fileLog `dir` is not writable. Nothing is logged.'); return null; }
      try { const st = await fs.stat(real); if ((st.mode & 0o077) !== 0) await fs.chmod(real, 0o700); } catch { /* best effort */ }
      return real;
    })().then((r) => { if (r === null) ready = null; return r; });
    return ready;
  };
  const serial = <T>(key: string, fn: () => Promise<T>): Promise<T> => {
    const prev = queues.get(key) || Promise.resolve();
    const p = prev.then(fn, fn);
    const settled = p.catch(() => undefined);
    queues.set(key, settled);
    settled.then(() => { if (queues.get(key) === settled) queues.delete(key); });
    return p;
  };
  async function withLock<T>(lockPath: string, fn: () => Promise<T>): Promise<T> {
    let fh: fs.FileHandle | null = null;
    for (let i = 0; i < 40 && !fh; i++) {
      try { fh = await fs.open(lockPath, 'wx', 0o600); }
      catch (e: any) {
        if (e?.code !== 'EEXIST') break;
        try { const st = await fs.stat(lockPath); if (Date.now() - st.mtimeMs > 5000) { await fs.unlink(lockPath).catch(() => undefined); continue; } } catch { continue; }
        await new Promise((ok) => setTimeout(ok, 25));
      }
    }
    try { return await fn(); }
    finally { if (fh) { await fh.close().catch(() => undefined); await fs.unlink(lockPath).catch(() => undefined); } }
  }
  async function prune(real: string, days: number, now: number): Promise<string[]> {
    const cut = now - days * 86400e3, gone: string[] = [];
    let names: string[] = [];
    try { names = await fs.readdir(real); } catch { return gone; }
    for (const n of names) { const end = endOfMonth(n); if (end !== null && end < cut) { try { await fs.unlink(nodePath.join(real, n)); gone.push(n); } catch { /* next time */ } } }
    return gone;
  }
  return {
    name: 'file',
    async append(rec: SigninRecord, ctx) {
      const real = await prepare();
      if (!real) return false;
      const name = monthName(ctx.now), file = nodePath.join(real, name);
      return serial(file, () => withLock(file + '.lock', async () => {
        let isNew = false;
        try { await fs.access(file); } catch { isNew = true; }
        const fh = await fs.open(file, 'a+', 0o600);
        let written = false;
        try {
          const { last, size } = await lastLine(fh);
          let r = rec;
          if (size >= ctx.maxBytes) {
            let lr: any = null; try { lr = last ? JSON.parse(last) : null; } catch { /* not JSON */ }
            if (lr && lr.event === 'log_full') return false;
            r = fullRecord(rec, ctx.maxBytes);
            logNotice('the monthly file reached maxBytes; logging stops until next month.');
          }
          const line = chainLine(r, last, name);
          if (line !== null) { await fh.appendFile(line + '\n', 'utf8'); written = r === rec; }
        } finally { await fh.close(); }
        if (isNew) await fs.chmod(file, 0o600).catch(() => undefined);
        if (isNew || Math.random() < 0.02) await prune(real, ctx.retentionDays, ctx.now);
        return written;
      }));
    },
    async ipKey() {
      const real = await prepare();
      if (!real) return null;
      const f = nodePath.join(real, '.ip-key');
      const readKey = async () => { try { const k = (await fs.readFile(f, 'utf8')).trim(); return HEX64.test(k) ? k : null; } catch { return null; } };
      const have = await readKey();
      if (have) return have;
      try { const fh = await fs.open(f, 'wx', 0o600); try { await fh.writeFile(randomBytes(32).toString('hex')); } finally { await fh.close(); } await fs.chmod(f, 0o600).catch(() => undefined); } catch { /* another request made it first */ }
      return readKey();
    },
    async read({ days, limit, now }) {
      const real = await prepare();
      const rows: SigninRecord[] = [], chains: Record<string, ChainStatus> = {};
      if (!real) return { rows, chains };
      const since = now - days * 86400e3;
      let names: string[] = [];
      try { names = (await fs.readdir(real)).filter((n) => /^signins-\d{4}-\d{2}\.jsonl$/.test(n)).sort().reverse(); } catch { return { rows, chains }; }
      for (const n of names) {
        if (endOfMonth(n)! < since) continue;
        let text: string;
        try { text = await fs.readFile(nodePath.join(real, n), 'utf8'); } catch { chains[n] = { ok: false, lines: 0, broken_at: 0 }; continue; }
        const lines = text.split('\n').filter((l) => l !== '');
        chains[n] = verifyChain(n, lines);
        for (const l of [...lines].reverse()) { try { const r = JSON.parse(l); if (r && typeof r.t === 'string' && Date.parse(r.t) >= since) rows.push(r); } catch { /* broken line */ } } // newest first within a second too
      }
      rows.sort((a, b) => (String(b.t) < String(a.t) ? -1 : String(b.t) > String(a.t) ? 1 : 0));
      return { rows: rows.slice(0, limit), chains };
    },
    async admins() {
      const real = await prepare();
      if (!real) return [];
      try { return parseAdmins(await fs.readFile(nodePath.join(real, 'admins.txt'), 'utf8')); } catch { return []; }
    },
  };
}

/**
 * identify() for self-verify sign-in: checks the local pass (identity only) with your passSecret, policy and site, the
 * same check your app uses. Approved Wallets modes: give the same `policy` so a wallet taken off the list is refused.
 * 0.6.12: Token only (tokenSelfVerify) passes carry the fingerprint of the site's Token(s): give
 * `fingerprint: passFingerprint(null, { mode: 'token', tokens: ['YOURTOKEN'] })`, or the pass is refused
 * (pass_policy_changed).
 */
export function selfVerifyIdentity(o: { passSecret: string; policy?: PolicySource; site?: string; fingerprint?: string }) {
  return async (pass: string): Promise<string | null> => {
    const v = await verifyLocalPass(pass, { passSecret: o.passSecret, ...(o.policy ? { policy: o.policy } : {}), ...(o.site !== undefined ? { site: o.site } : {}),
      ...(o.fingerprint !== undefined ? { fingerprint: o.fingerprint } : {}), identityOnly: true });
    return v.valid && v.allowed && typeof v.address === 'string' ? v.address : null;
  };
}

export * from './index.js';
