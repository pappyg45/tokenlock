// 0.6.8: the one place the adapters (self-verify, Next.js, Express) hand an event to a sign-in log. No imports, so it adds
// nothing to the edge bundles. It NEVER throws and never waits longer than the bound: logging cannot block or fail a
// sign-in. A logger from createSigninLog() bounds itself; a plain function gets the same bound here.

/** A logger from createSigninLog() (`@tokenlock/sdk/signin-log`), or your own function `(event, request) => ...`. */
export type SigninLogLike = { record(event: Record<string, unknown>, request?: unknown): unknown } | ((event: Record<string, unknown>, request?: unknown) => unknown);

const EMIT_BOUND_MS = 3000;
let warned = false;
function warnOnce(kind: string) {
  if (warned) return;
  warned = true;
  try { console.warn(`[TOKENLOCK] sign-in log: an event was not logged (${kind}). Sign-in is not affected.`); } catch { /* no console */ }
}

/** true when `v` can be used as a sign-in log. */
export function isSigninLog(v: unknown): v is SigninLogLike {
  return typeof v === 'function' || (!!v && typeof v === 'object' && typeof (v as any).record === 'function');
}

/** Hand one event to the log. Resolves (never rejects) once it is written, failed, or the bound passed. */
export async function emitSignin(log: unknown, event: Record<string, unknown>, request?: unknown): Promise<void> {
  if (log === undefined || log === null) return;
  if (!isSigninLog(log)) { warnOnce('signinLog is not a logger'); return; }
  let timer: any;
  try {
    const p = Promise.resolve().then(() => (typeof log === 'function' ? log(event, request) : log.record(event, request)));
    const own = typeof log === 'object' ? Number((log as any).settings?.timeoutMs) : NaN; // a logger's own bound, plus a little
    const bound = new Promise((ok) => { timer = setTimeout(() => ok('timeout'), Number.isFinite(own) && own > 0 && own <= 10000 ? own + 250 : EMIT_BOUND_MS); });
    const r = await Promise.race([p.then(() => 'ok', (e) => 'error:' + (e && typeof e === 'object' && typeof e.name === 'string' ? e.name : typeof e)), bound]);
    if (r !== 'ok') warnOnce(String(r));
  } catch (e: any) {
    warnOnce('error:' + (e && typeof e.name === 'string' ? e.name : typeof e));
  } finally {
    if (timer) clearTimeout(timer);
  }
}
