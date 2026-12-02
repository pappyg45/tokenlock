// Frozen copy of the SDK 0.5.4 policy gate: verifyPolicyBundle and validatePolicy from the v0.5.4 tag, types stripped,
// logic unchanged. Used by test/self-verify-approved-wallets-060.test.mjs only when the v0.5.4 tag cannot be rebuilt, to
// show that a 0.5.4 client refuses a v2 policy bundle. Test fixture; not part of the package.
import { createHash } from "node:crypto";
import { schnorr } from "@noble/curves/secp256k1.js";
const sha256 = (b) => new Uint8Array(createHash("sha256").update(b).digest());
const taggedHash = (tag, ...msgs) => {
  const t = sha256(Buffer.from(tag));
  return sha256(Buffer.concat([t, t, ...msgs.map((m) => Buffer.from(m))]));
};
class SelfVerifyError extends Error {
  code;
  status;
  constructor(code, message, status = 400) {
    super(message);
    this.code = code;
    this.status = status;
  }
}
const fail = (code, message, status = 400) => {
  throw new SelfVerifyError(code, message, status);
};
const b64url = (s) => {
  const b = s.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(Buffer.from(b + "=".repeat((4 - b.length % 4) % 4), "base64"));
};
const hexb = (h) => {
  if (!/^([0-9a-f]{2})+$/i.test(h)) return null;
  return Uint8Array.from(Buffer.from(h, "hex"));
};
function verifyPolicyBundle(bundle, o) {
  if (!bundle || bundle.v !== 1 || bundle.alg !== "BIP340" || typeof bundle.payload !== "string" || typeof bundle.sig !== "string") fail("policy_invalid", "Not a policy bundle.", 502);
  const candidates = Array.isArray(o.publicKeys) ? o.publicKeys : [o.publicKeys[bundle.kid]].filter(Boolean);
  if (!candidates.length) fail("policy_untrusted_key", `Policy signed by unknown key ${String(bundle.kid).slice(0, 20)}.`, 502);
  const bytes = b64url(bundle.payload);
  const sig = hexb(bundle.sig);
  const msg = taggedHash("TOKENLOCK/policy/v1", bytes);
  const ok = !!sig && sig.length === 64 && candidates.some((pk) => {
    const p2 = hexb(pk);
    try {
      return !!p2 && p2.length === 32 && schnorr.verify(sig, msg, p2);
    } catch {
      return false;
    }
  });
  if (!ok) fail("policy_bad_signature", "Policy bundle signature does not verify.", 502);
  let p;
  try {
    p = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return fail("policy_invalid", "Policy payload is not JSON.", 502);
  }
  if (!p || typeof p !== "object" || Array.isArray(p) || p.typ !== "tokenlock.policy" || p.v !== 1) fail("policy_invalid", "Unknown policy version.", 502);
  if (p.site_id !== o.siteId) fail("policy_wrong_site", "Policy is for another site.", 502);
  const now = o.now ?? Date.now();
  validatePolicy(p, now, true);
  if (!(Date.parse(p.expires_at) > now)) fail("policy_expired", "Policy bundle expired. Fetch a fresh one.", 503);
  if (o.maxAgeSeconds && now - Date.parse(p.issued_at) > o.maxAgeSeconds * 1e3) fail("policy_stale", "Policy bundle is older than allowed.", 503);
  if (o.minSeq != null && p.seq < o.minSeq) fail("policy_rollback", "Policy bundle is older than one already seen.", 502);
  if (o.previous && o.previous.mode === "registered_keys" && p.mode !== "registered_keys" && !(stateVersion(p) > stateVersion(o.previous))) fail("policy_downgrade", "Policy bundle drops registered-keys mode without a newer state version.", 502);
  return p;
}
const stateVersion = (p) => Number.isSafeInteger(p?.state_version) && p.state_version >= 0 ? p.state_version : -1;
const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
const isoMs = (v) => typeof v === "string" && ISO_TIME.test(v) && Number.isFinite(Date.parse(v)) ? Date.parse(v) : null;
const strList = (v) => Array.isArray(v) && v.every((x) => typeof x === "string");
const KEY_STATUSES = ["active", "revoked", "pending_approval"];
const POLICY_FUTURE_SKEW_MS = 5 * 6e4;
function validatePolicy(p, now = Date.now(), signed = false) {
  void signed;
  const bad = (why) => fail("policy_invalid", "Policy is malformed: " + why + ".", 502);
  if (!p || typeof p !== "object" || Array.isArray(p)) bad("not an object");
  if (p.v !== 1 || p.typ !== "tokenlock.policy") bad("unknown version");
  if (typeof p.site_id !== "string" || !p.site_id) bad("site_id");
  if (!Number.isSafeInteger(p.seq) || p.seq < 0) bad("seq must be a whole number >= 0");
  const iss = isoMs(p.issued_at), exp = isoMs(p.expires_at);
  if (iss === null) bad("issued_at");
  if (exp === null) bad("expires_at");
  if (exp < iss) bad("expires_at is before issued_at");
  if (typeof now !== "number" || !Number.isFinite(now)) bad("no valid current time to check it against");
  if (iss > now + POLICY_FUTURE_SKEW_MS) bad("issued_at is in the future");
  if (exp <= now) fail("policy_expired", "Access policy expired at " + p.expires_at + ". Fetch or write a fresh one.", 503);
  if (p.mode !== "token" && p.mode !== "registered_keys") bad('mode must be "token" or "registered_keys"');
  if (!Array.isArray(p.orgs) || !p.orgs.every((x) => x && typeof x === "object" && typeof x.id === "string" && typeof x.status === "string")) bad("orgs");
  if (!strList(p.revoked_assets)) bad("revoked_assets");
  if (p.assets !== void 0 && !strList(p.assets)) bad("assets");
  if (p.origins !== void 0 && !strList(p.origins)) bad("origins");
  if (p.any_name !== void 0 && typeof p.any_name !== "boolean") bad("any_name");
  if (p.settings !== void 0 && (!p.settings || typeof p.settings !== "object" || Array.isArray(p.settings))) bad("settings");
  if (p.state_version !== void 0 && !(Number.isSafeInteger(p.state_version) && p.state_version >= 0)) bad("state_version must be a whole number >= 0");
  if (!Array.isArray(p.keys)) bad("keys must be a list");
  for (const k of p.keys) {
    if (!k || typeof k !== "object" || Array.isArray(k)) bad("key");
    if (typeof k.id !== "string" || !k.id || typeof k.address !== "string" || !k.address) bad("key id/address");
    if (!KEY_STATUSES.includes(k.status)) bad("key status");
    if (k.org_id != null && typeof k.org_id !== "string") bad("key org_id");
    if (k.assets != null && !strList(k.assets)) bad("key assets");
    if (k.expires_at != null && isoMs(k.expires_at) === null) bad("key expires_at");
    if (k.pass_ttl_s != null && !(typeof k.pass_ttl_s === "number" && k.pass_ttl_s > 0)) bad("key pass_ttl_s");
    if (k.permissions != null) {
      const pm = k.permissions;
      if (typeof pm !== "object" || Array.isArray(pm)) bad("key permissions");
      for (const f of ["routes", "methods", "environments"]) if (pm[f] != null && !strList(pm[f])) bad(`key permissions.${f} must be a list`);
      for (const f of Object.keys(pm)) if (!["routes", "methods", "environments"].includes(f)) bad(`key permissions.${f} is not a known field`);
    }
  }
  const ids = /* @__PURE__ */ new Set(), addrs = /* @__PURE__ */ new Set();
  for (const k of p.keys) {
    const a = k.address.toLowerCase();
    if (ids.has(k.id)) bad("duplicate key id " + String(k.id).slice(0, 40));
    if (addrs.has(a)) bad("duplicate key address");
    ids.add(k.id);
    addrs.add(a);
  }
}
export {
  KEY_STATUSES,
  POLICY_FUTURE_SKEW_MS,
  SelfVerifyError,
  validatePolicy,
  verifyPolicyBundle
};
