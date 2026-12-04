import crypto from "node:crypto";
import { getStore } from "@netlify/blobs";

export const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });

/* Login tokens are signed with COACH_SESSION_SECRET (no fallback to AUTH_SECRET). Password-reset links no longer use any signing key (opaque stored tokens, see below),
   so COACH_RESET_SECRET is obsolete and ignored.
   The key must be 32+ random bytes (hex 64+ chars or base64url 43+ chars), different from AUTH_SECRET / ADMIN_KEY.
   If a key is missing or weak, signing fails (the caller gets the generic "ref" error, the log names the variable and the reason, never the value)
   and verifying returns "invalid" - it never falls back to another secret. AUTH_SECRET is no longer used for tokens (only for hashing counter names). */
const KEY_NAMES = { session: "COACH_SESSION_SECRET" };
export function signingKeyProblem(kind = "session") {
  const name = KEY_NAMES[kind];
  const v = process.env[name];
  const p = adminKeyProblem(v);
  if (p) return p;
  if ([process.env.AUTH_SECRET, process.env.ADMIN_KEY].some((o) => o && o === v)) return "not_independent";
  return null;
}
const signingKey = (kind) => {
  const problem = signingKeyProblem(kind);
  if (problem) throw new Error(`${KEY_NAMES[kind]} is ${problem} (needs 32+ random bytes as hex or base64url, different from every other secret)`);
  return process.env[KEY_NAMES[kind]];
};
const sign = (kind, payload) => crypto.createHmac("sha256", signingKey(kind)).update(payload);

const b64 = (v) => Buffer.from(v).toString("base64url");

/* ---------- logging without secrets ----------
   Every console output of the functions goes through logSafe(). redact() removes secrets and personal data but keeps what helps to diagnose a problem:
   HTTP status codes, model and provider names, variable NAMES, error types and the first stack frames. It replaces
     1) the actual VALUES of every secret-looking environment variable (name kept: [redacted:GEMINI_API_KEY]),
     2) well-known secret shapes (Google keys, Bearer/Basic values, key=/token=/password= pairs, signed tokens),
     3) e-mail addresses, IPv4 addresses and Windows user names.
   It cannot recognise a secret of an unknown shape that is not in the environment. */
const SECRET_ENV = /(SECRET|API_?KEY|TOKEN|PASSWORD|ADMIN_KEY)/i;
function secretValues() {
  const out = [];
  for (const [name, val] of Object.entries(process.env)) {
    if (SECRET_ENV.test(name) && typeof val === "string" && val.trim().length >= 8) {
      const v = val.trim();
      out.push([name, v]);
      const enc = encodeURIComponent(v);
      if (enc !== v) out.push([name, enc]);
    }
  }
  return out.sort((a, b) => b[1].length - a[1].length);
}
export function redact(input, max = 600) {
  let s;
  if (typeof input === "string") s = input;
  else { try { s = JSON.stringify(input); } catch { s = String(input); } if (s === undefined) s = String(input); }
  for (const [name, v] of secretValues()) s = s.split(v).join(`[redacted:${name}]`);
  s = s
    .replace(/AIza[0-9A-Za-z_-]{20,}/g, "[redacted:google-key]")
    .replace(/\b(?:sk|gsk|pk)[-_][A-Za-z0-9_-]{16,}/g, "[redacted:api-key]")
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+\/=-]{8,}/gi, "$1 [redacted]")
    .replace(/\b(x-api-key|x-admin-key|x-goog-api-key|authorization|api[_-]?key|access[_-]?token|password|secret|token|site[_-]?id|key)(["']?\s*[:=]\s*["']?)[^\s"'&,;}]{4,}/gi, "$1$2[redacted]")
    .replace(/\b[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b/g, "[redacted:token]")
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[email]")
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "[ip]")
    .replace(/([A-Za-z]:\\Users\\)[^\\\s]+/gi, "$1[user]");
  return s.length > max ? s.slice(0, max) + "…[truncated]" : s;
}
export function logSafe(label, err) {
  let detail = "";
  if (err instanceof Error) {
    const parts = [err.name + ": " + err.message];
    for (const k of ["status", "code"]) if (err[k] !== undefined) parts.push(k + "=" + err[k]);
    if (err.detail) parts.push("detail=" + err.detail);
    const frames = String(err.stack || "").split("\n").slice(1, 4).map((x) => x.trim()).filter(Boolean);
    detail = parts.join(" ") + (frames.length ? " | " + frames.join(" | ") : "");
  } else if (err !== undefined) detail = typeof err === "string" ? err : redact(err);
  console.error("[" + redact(label, 120) + "]", redact(detail));
}
export const newRef = () => crypto.randomBytes(4).toString("hex");

/* ---------- identifiers that must not be stored in clear (IP addresses, e-mail addresses used as counter keys) ----------
   HMAC with a key derived from AUTH_SECRET (so a leaked counter name cannot be brute-forced offline over the small IPv4 space).
   If AUTH_SECRET is missing, it falls back to an unkeyed hash instead of failing, so a limiter never silently turns itself off. */
export function hmacId(label, value) {
  const s = process.env.AUTH_SECRET && process.env.AUTH_SECRET.length >= 16 ? process.env.AUTH_SECRET : null;
  const key = s ? crypto.createHmac("sha256", s).update("vd-id:" + label).digest() : Buffer.from("vd-id-unkeyed:" + label);
  return crypto.createHmac("sha256", key).update(String(value)).digest("hex").slice(0, 32);
}
/* The client address as Netlify reports it. X-Forwarded-For is NOT used: a caller can write it. */
let warnedIp = false;
export const clientIp = (ctx, req) => {
  const ip = (ctx && ctx.ip) || (req && req.headers && req.headers.get("x-nf-client-connection-ip"));
  if (ip) return ip;
  if (!warnedIp) { warnedIp = true; logSafe("client IP unavailable", "all such requests share ONE rate-limit bucket (strict, but one noisy client can exhaust it)"); }
  return "unknown";
};

/* Runs `fn` after every earlier call with the same key in THIS process has finished. It makes read-modify-write counters exact
   among concurrent requests handled by ONE function instance. It does NOTHING across instances (see the notes at the limiters). */
const chains = new Map();
export function serial(key, fn) {
  const prev = chains.get(key) || Promise.resolve();
  const next = prev.catch(() => {}).then(fn);
  chains.set(key, next);
  next.then(() => {}, () => {}).then(() => { if (chains.get(key) === next) chains.delete(key); });
  return next;
}

/* ---------- storage layer (Netlify Blobs) ----------
   Every store that decides security (sessions, users, limits, quotas, reset tokens) is opened with consistency:"strong", so a completed write
   (e.g. "log out everywhere") is visible to the next read from ANY function instance. The default (eventual) can serve stale data for up to ~60 s.
   Atomic updates use a compare-and-swap loop: strong read with ETag, then a conditional write (onlyIfMatch / onlyIfNew); exactly one of several
   concurrent writers can succeed, the others re-read and retry. WHETHER THE INSTALLED @netlify/blobs ENFORCES THOSE CONDITIONS IS NOT ASSUMED:
   older versions silently ignore them. atomicStorageStatus() proves it at run time (parallel writers on a throw-away key; exactly one must win).
   If the proof fails: security-critical paths stay CLOSED (atomic:true callers throw), the others fall back to the old non-atomic behaviour
   with a log line and `atomic_storage` in /api/health, so the product keeps working but nobody mistakes it for atomic protection. */
export class StorageError extends Error {
  constructor(code, detail) { super(detail ? `${code}: ${detail}` : code); this.name = "StorageError"; this.code = code; }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const store = (name) => getStore({ name, consistency: "strong" });

/* Degraded (non-atomic) operation is OFF by default: when atomic storage is not verified, everything that relies on it answers 503 instead of silently
   running with in-instance-only protection. The owner may opt in with COACH_ALLOW_DEGRADED=1 (e.g. while upgrading @netlify/blobs), knowing that
   limits and quotas are then only exact inside one function instance. */
export const allowDegraded = () => process.env.COACH_ALLOW_DEGRADED === "1";

/* The self-test. THREE independent stages, each with its own failure reason:
     1. onlyIfNew  : 10 parallel creates of one key -> exactly one may win.
     2. onlyIfMatch: 10 parallel updates with the same ETag -> exactly one may win.
     3. strong read: prime a default-consistency handle's view of the key, overwrite it, then a strong handle must see the NEW value at once.
   Stage 3 is a heuristic: it can catch a library that ignores consistency:"strong" and serves a cached read; it cannot PROVE strong consistency
   (a lucky pass is possible), so the deployment still has to be measured on real Netlify. Stages 1-2 likewise prove behaviour of ONE burst from ONE
   process, not cross-region atomicity. */
async function probeStages() {
  const N = 10;
  const wins = (rs) => rs.filter((r) => r && r.modified === true).length;
  const st = store("casprobe"), loose = getStore("casprobe");
  const key = "p-" + crypto.randomBytes(8).toString("hex");
  try {
    const created = await Promise.all(Array.from({ length: N }, (_, i) => st.setJSON(key, { i }, { onlyIfNew: true })));
    if (wins(created) !== 1) return { ok: false, reason: wins(created) === 0 ? "conditional_writes_unsupported" : "only_if_new_not_atomic" };
    const cur = await st.getWithMetadata(key, { type: "json", consistency: "strong" });
    if (!cur || typeof cur.etag !== "string" || !cur.etag) return { ok: false, reason: "no_etag" };
    const updated = await Promise.all(Array.from({ length: N }, (_, i) => st.setJSON(key, { i, u: 1 }, { onlyIfMatch: cur.etag })));
    if (wins(updated) !== 1) return { ok: false, reason: wins(updated) === 0 ? "conditional_writes_unsupported" : "only_if_match_not_atomic" };
    await loose.get(key, { type: "json" }); // prime whatever cache the default handle uses
    const marker = crypto.randomBytes(6).toString("hex");
    await st.setJSON(key, { marker });
    const seen = await st.get(key, { type: "json" });
    if (!seen || seen.marker !== marker) return { ok: false, reason: "strong_read_stale" };
    return { ok: true };
  } finally {
    try { await st.delete(key); } catch { /* best effort: the key is random, in its own store, and holds no data */ }
  }
}
const probeTimeout = () => Number(process.env.VD_PROBE_TIMEOUT_MS) || 6000; // the env knob exists only so tests need not wait 6 s
async function runProbe() {
  const once = async () => {
    let timer;
    try {
      return await Promise.race([probeStages(), new Promise((r) => { timer = setTimeout(() => r({ ok: false, reason: "probe_timeout" }), probeTimeout()); })]);
    } catch (e) {
      logSafe("atomic storage probe error", e);
      return { ok: false, reason: "probe_error" };
    } finally { clearTimeout(timer); }
  };
  let r = await once();
  if (!r.ok && (r.reason === "probe_error" || r.reason === "probe_timeout")) r = await once(); // one retry for transient storage trouble only; a verdict about behaviour is never retried
  return r;
}
let probe = null, probeAt = 0, probeTtl = 0;
const PROBE_OK_TTL_MS = 10 * 60 * 1000, PROBE_BAD_TTL_MS = 60 * 1000; // a failure is re-tested soon, so a transient fault does not close things for long
/* { ok:true } or { ok:false, reason }. Cached per function instance (10 min when ok, 60 s when not). Never hangs: every stage is bounded by a timeout. */
export function atomicStorageStatus(force = false) {
  const now = Date.now();
  if (!probe || force || now - probeAt > probeTtl) {
    probeAt = now; probeTtl = PROBE_OK_TTL_MS;
    probe = runProbe().then((r) => {
      probeTtl = r.ok ? PROBE_OK_TTL_MS : PROBE_BAD_TTL_MS;
      logSafe(r.ok ? "atomic storage verified" : "atomic storage NOT available", r.ok ? "probe=ok" : `reason=${r.reason}; owner endpoints, password reset${allowDegraded() ? "" : ", login, sign-up and the AI quota"} stay closed until fixed (upgrade @netlify/blobs)`);
      return r;
    });
  }
  return probe;
}

/* Atomic read-modify-write of one JSON value.
   fn(current|null) must be PURE (it may run again on retry) and return { result } (no write) or { write, result }.
   Default: requires verified atomic storage, otherwise throws StorageError("atomic_unavailable").
   opts.legacy=true AND COACH_ALLOW_DEGRADED=1: without atomic storage it falls back to a read-then-write serialised inside this instance (NOT atomic across instances). */
export async function atomicUpdate(storeName, key, fn, { legacy = false, retries = 14 } = {}) {
  const status = await atomicStorageStatus();
  const st = store(storeName);
  if (!status.ok) {
    if (!(legacy && allowDegraded())) throw new StorageError("atomic_unavailable", status.reason);
    return serial(`legacy:${storeName}:${key}`, async () => {
      const cur = await st.get(key, { type: "json" });
      const step = fn(cur === undefined ? null : cur);
      if ("write" in step) await st.setJSON(key, step.write);
      return step.result;
    });
  }
  for (let attempt = 0; attempt <= retries; attempt++) {
    const cur = await st.getWithMetadata(key, { type: "json", consistency: "strong" });
    const have = cur && cur.data !== null && cur.data !== undefined;
    if (have && (typeof cur.etag !== "string" || !cur.etag)) throw new StorageError("no_etag", `${storeName} record has no ETag`); // an undefined onlyIfMatch would be an UNCONDITIONAL write
    const step = fn(have ? cur.data : null);
    if (!("write" in step)) return step.result;
    const r = await st.setJSON(key, step.write, have ? { onlyIfMatch: cur.etag } : { onlyIfNew: true });
    if (r && r.modified === true) return step.result;
    await sleep(Math.floor(Math.random() * 12 * (attempt + 1)));
  }
  throw new StorageError("contention", `${storeName} key busy after ${retries + 1} attempts`);
}

/* Windowed counter. Allows at most `max` successful reservations per window; a denied call writes nothing.
   Returns { allowed, n }. `now` lets tests move the clock. */
export const reserveWindow = (storeName, key, { max, windowMs, now = Date.now(), legacy = false }) =>
  atomicUpdate(storeName, key, (cur) => {
    const rec = cur && typeof cur.first === "number" && now - cur.first < windowMs ? cur : { n: 0, first: now };
    if (rec.n >= max) return { result: { allowed: false, n: rec.n } };
    return { write: { ...rec, n: rec.n + 1 }, result: { allowed: true, n: rec.n + 1 } };
  }, { legacy });
/* Gives one reservation back (e.g. a correct password or key must not count as a failure). Best effort: callers ignore errors (the unit simply stays counted). */
export const releaseWindow = (storeName, key, { legacy = false } = {}) =>
  atomicUpdate(storeName, key, (cur) => (cur && cur.n > 0 ? { write: { ...cur, n: cur.n - 1 }, result: true } : { result: false }), { legacy });

/* ---------- login sessions ----------
   Token v2 = { v:2, email, sv, exp }. `sv` is the user's session version, kept in its OWN store ("sessionver"), never in the user record.
   Changing it (password change, "log out everywhere", owner revoke) makes every earlier token of that user invalid. A token without v:2 (every token
   issued before this format) is refused, so deploying this code ends all old sessions without touching any account or user data. */
export const SESSION_DAYS = 7;
const SESSION_MS = SESSION_DAYS * 864e5;
const sessionStore = () => store("sessionver");
const SV_RE = /^[0-9a-f]{32}$/;

export function signToken(email, sv, days = SESSION_DAYS) {
  if (typeof sv !== "string" || !sv) throw new Error("a session version is required");
  const payload = b64(JSON.stringify({ v: 2, email, sv, exp: Date.now() + days * 864e5 }));
  const sig = sign("session", payload).digest("base64url");
  return `${payload}.${sig}`;
}

export function verifyToken(token) {
  try {
    const [payload, sig] = String(token || "").split(".");
    if (!payload || !sig) return null;
    const expected = sign("session", payload).digest();
    const given = Buffer.from(sig, "base64url");
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
    if (given.toString("base64url") !== sig) return null; // canonical form only: the last base64url character carries 2 unused bits that the decoder ignores, so up to 3 altered spellings of a genuine signature would otherwise verify`;
    const data = JSON.parse(Buffer.from(payload, "base64url").toString());
    if (data.t) return null; // special-purpose tokens (password reset) are never accepted as a login token
    if (data.v !== 2 || typeof data.email !== "string" || typeof data.sv !== "string" || !SV_RE.test(data.sv)) return null; // pre-v2 tokens and the old "0" version are refused
    const now = Date.now();
    if (!(data.exp > now) || data.exp > now + SESSION_MS + 60000) return null; // expired, or a lifetime longer than we ever issue
    return data;
  } catch {
    return null;
  }
}

/* The stored session version, or null when the user has no record. A missing record NEVER means "valid": see userFromToken. */
export async function getSessionVersion(email) {
  const r = await sessionStore().get(hmacId("sv", email), { type: "json" });
  return r && typeof r.sv === "string" && SV_RE.test(r.sv) ? r.sv : null;
}
/* Gives the user a fresh random session version: all their existing tokens stop working. Nothing else about the account changes. A blind write is
   enough here (any new random value ends the old sessions) and it never deletes the record. */
export async function revokeSessions(email) {
  await sessionStore().setJSON(hmacId("sv", email), { sv: crypto.randomBytes(16).toString("hex"), at: new Date().toISOString() });
}
/* The version to put in a new token. Creates the record only if none exists (create-if-absent when storage is atomic), so two first logins cannot
   replace each other's version and a user who never had one gets an explicit random value. */
export async function ensureSessionVersion(email) {
  const have = await getSessionVersion(email);
  if (have) return have;
  const key = hmacId("sv", email), fresh = crypto.randomBytes(16).toString("hex");
  if ((await atomicStorageStatus()).ok) {
    const r = await sessionStore().setJSON(key, { sv: fresh, at: new Date().toISOString() }, { onlyIfNew: true });
    if (r && r.modified === true) return fresh;
    const again = await getSessionVersion(email);
    if (again) return again;
    throw new StorageError("sv_create_failed");
  }
  if (!allowDegraded()) throw new StorageError("atomic_unavailable");
  return serial("svnew:" + key, async () => {
    const again = await getSessionVersion(email);
    if (again) return again;
    await sessionStore().setJSON(key, { sv: fresh, at: new Date().toISOString() });
    return fresh;
  });
}

/* ---------- password reset (opaque, server-stored, single use) ----------
   The link carries 32 random bytes (256 bits, base64url, 43 characters) and NOTHING else: no e-mail, no password-hash fragment, no signature.
   The server keeps only SHA-256(token) -> { email, ph, exp, state }, where ph = SHA-256(password hash at creation) (server side only).
   Consuming = ONE conditional write of state "new" -> "used" with the ETag just read (onlyIfMatch): of several concurrent requests exactly one wins,
   also across function instances. It needs verified atomic storage: without it creating and using links is refused (503), never done non-atomically.
   Recovery: if the token is consumed but the password could not be written, the link is dead on purpose (security first); the owner issues a new one. */
export const RESET_HOURS = 48;
export const RESET_TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
const resetStore = () => store("resettok");
const sha256hex = (v) => crypto.createHash("sha256").update(String(v)).digest("hex");
export const resetKey = (token) => sha256hex(token);
export const passwordBinding = (user) => sha256hex(user.hash);
export async function createResetToken(email, user) {
  const st = await atomicStorageStatus();
  if (!st.ok) throw new StorageError("atomic_unavailable", st.reason);
  const token = crypto.randomBytes(32).toString("base64url");
  const rec = { email, ph: passwordBinding(user), exp: Date.now() + RESET_HOURS * 36e5, state: "new", created: new Date().toISOString() };
  const r = await resetStore().setJSON(resetKey(token), rec, { onlyIfNew: true });
  if (!r || r.modified !== true) throw new StorageError("reset_create_failed");
  return token;
}

export function hashPassword(pw, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(pw, salt, 64).toString("hex");
  return { salt, hash };
}

export function checkPassword(pw, salt, hash) {
  const a = crypto.scryptSync(pw, salt, 64);
  const b = Buffer.from(hash, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export const usersStore = () => store("users");
export const dataStore = () => store("userdata");

/* The user a Bearer token belongs to, or null. The e-mail comes ONLY from the signed token, never from the request body. */
export async function userFromToken(token) {
  const p = verifyToken(token);
  if (!p) return null;
  const user = await usersStore().get(p.email, { type: "json" });
  if (!user) return null;
  const current = await getSessionVersion(p.email);
  return current !== null && current === p.sv ? user : null; // no record = no valid session (a lost record must not revive revoked tokens)
}
export async function requireUser(req) {
  return userFromToken((req.headers.get("authorization") || "").replace(/^Bearer\s+/i, ""));
}

const emptyData = () => ({ sessions: [], usage: { date: "", count: 0 }, bonus: {}, bonusPending: {} });

export async function loadData(email) {
  return (await dataStore().get(email, { type: "json" })) || emptyData();
}

export async function saveData(email, data) {
  await dataStore().setJSON(email, data);
}
/* Atomic edit of the user's data record: mutate(data) runs on the freshest copy (again on conflict), so two concurrent saves cannot erase each other. */
export const mutateData = (email, mutate) =>
  atomicUpdate("userdata", email, (cur) => {
    const d = cur ? JSON.parse(JSON.stringify(cur)) : emptyData();
    mutate(d);
    return { write: d, result: d };
  }, { legacy: true });

/* Daily AI-request quota. The counter lives in its own small record so it can be reserved atomically BEFORE the (slow) AI call. */
/* `seed`: today's count already recorded in the user's data (older versions kept it there), used only when the quota record does not exist yet,
   so the first day after an upgrade does not hand out a free reset. */
export const reserveQuota = (email, limit, seed = 0) =>
  atomicUpdate("quota", hmacId("quota", email), (cur) => {
    const t = today();
    const rec = cur && cur.date === t ? cur : { date: t, n: seed };
    if (rec.n >= limit) return { result: { ok: false, used: rec.n } };
    return { write: { date: t, n: rec.n + 1 }, result: { ok: true, used: rec.n + 1 } };
  }, { legacy: true });
/* `day` = the day the unit was reserved on, so a refund after midnight (UTC) never lowers the NEW day's counter. */
export const releaseQuota = (email, day = today()) =>
  atomicUpdate("quota", hmacId("quota", email), (cur) => (cur && cur.date === day && cur.n > 0 ? { write: { ...cur, n: cur.n - 1 }, result: true } : { result: false }), { legacy: true });
/* Two revocations are needed around a password change; the second one must not be lost to one storage hiccup. */
export async function revokeSessionsReliably(email, tries = 3) {
  let last;
  for (let n = 0; n < tries; n++) { try { await revokeSessions(email); return; } catch (e) { last = e; await sleep(40 * (n + 1)); } }
  throw last;
}

// Gemini keys: GEMINI_API_KEY, GEMINI_API_KEY_1, GEMINI_API_KEY_2 ... (any number). Duplicates and empty values are ignored.
export function geminiKeys() {
  const found = [];
  for (const [name, val] of Object.entries(process.env)) {
    const m = /^GEMINI_API_KEY(?:_(\d+))?$/.exec(name);
    const key = String(val || "").trim();
    if (m && key) found.push({ order: m[1] === undefined ? 0 : Number(m[1]), key });
  }
  return [...new Set(found.sort((a, b) => a.order - b.order).map((f) => f.key))];
}

// Daily limit = base limit + a bonus for each social network the user followed.
export const NETWORKS = ["facebook", "linkedin", "instagram"];
export const baseLimit = () => {
  const n = Number(process.env.DAILY_LIMIT);
  return n > 0 ? n : geminiKeys().length ? 10 : 40;
};
export const bonusPerNetwork = () => {
  const raw = process.env.FOLLOW_BONUS;
  const n = raw === undefined || raw === "" ? 5 : Number(raw);
  return n >= 0 ? n : 5;
};
export const dailyLimit = (data) => baseLimit() + NETWORKS.filter((k) => data.bonus && data.bonus[k]).length * bonusPerNetwork();
export const bonusState = (data) => Object.fromEntries(NETWORKS.map((k) => [k, !!(data.bonus && data.bonus[k])]));

export const today = () => new Date().toISOString().slice(0, 10);

export function publicUser(u) {
  return { name: u.name, email: u.email, createdAt: u.createdAt };
}

// Wraps a handler so a crash returns a generic JSON error with a reference number. The details go to the (redacted) log under the same reference.
export const safe = (fn) => async (req, ctx) => {
  try {
    return await fn(req, ctx);
  } catch (e) {
    const ref = newRef();
    logSafe("handler error ref=" + ref, e);
    return json({ error: `Something went wrong on our side (ref ${ref}). Please try again later.`, ref }, 500);
  }
};

// Recurring weaknesses, computed from the user's own history (used for adaptive questions and the progress page).
export function weakSpots(sessions) {
  const recent = sessions.slice(-15).filter((s) => s.star);
  const miss = {};
  if (recent.length >= 3) {
    for (const k of ["situation", "task", "action", "result"]) {
      const n = recent.filter((s) => !s.star[k]).length;
      if (n / recent.length >= 0.5) miss[k] = Math.round((n / recent.length) * 100);
    }
  }
  const gaps = sessions.slice(-6).flatMap((s) => s.gaps || []).slice(-6);
  return { miss, gaps };
}

/* ---------- owner access (ADMIN_KEY) ----------
   The key is accepted ONLY in the x-admin-key header. A request that puts `key` in the URL is refused (400) without looking at it.
   The key must be 32+ random bytes: hex of 64+ characters or base64url of 43+ characters. (Code cannot prove randomness; generating it is the owner's job.)
   If the key is missing or weak, every owner endpoint answers 503 (closed), and the reason goes to the log, not to the caller.
   Failed-attempt limits: ADMIN_LIMITS.ipMax per address per window and ADMIN_LIMITS.globalMax overall. Every attempt is counted BEFORE the key is compared,
   so if the counter cannot be written the key is never evaluated (fail closed). A correct key gives its attempt back.
   Counters use compare-and-swap on strongly consistent reads (atomicUpdate), so parallel requests cannot all pass: at most ipMax / globalMax attempts are
   evaluated per window, also across instances. FAIL CLOSED: if atomic storage is not verified (atomicStorageStatus) or the counter is contended/unwritable,
   the owner endpoint answers 503 and the key is never compared. Trade-off: with a non-atomic @netlify/blobs the owner endpoints stay unavailable until it is upgraded. */
export const ADMIN_LIMITS = Object.freeze({ ipMax: 5, ipWindowMs: 15 * 60 * 1000, globalMax: 30, globalWindowMs: 60 * 60 * 1000 });
export function adminKeyProblem(k) {
  if (typeof k !== "string" || !k) return "missing";
  if (/^[0-9a-fA-F]+$/.test(k)) { if (k.length < 64) return "too_short"; }
  else if (/^[A-Za-z0-9_-]+$/.test(k)) { if (k.length < 43) return "too_short"; }
  else return "bad_format";
  if (new Set(k).size < 10) return "low_variety";
  return null;
}
const sha = (v) => crypto.createHash("sha256").update(String(v)).digest();
/* Browser-origin guard for POST endpoints: a request that names an Origin must come from this site, a Sec-Fetch-Site other than same-origin/none is refused,
   and the body must be declared application/json (a cross-site page cannot send that without a CORS preflight, which this site never allows).
   Requests without Origin (curl, server-to-server) are allowed: they carry no ambient browser credentials and are covered by the rate limits. */
export function rejectCrossSite(req) {
  const own = new Set([new URL(req.url).host, req.headers.get("host")].filter(Boolean));
  const o = req.headers.get("origin");
  if (o) { try { if (!own.has(new URL(o).host)) return json({ error: "Forbidden" }, 403); } catch { return json({ error: "Forbidden" }, 403); } }
  const sfs = req.headers.get("sec-fetch-site");
  if (sfs && sfs !== "same-origin" && sfs !== "none") return json({ error: "Forbidden" }, 403);
  if (!/^application\/json\b/i.test(req.headers.get("content-type") || "")) return json({ error: "Unsupported content type" }, 415);
  return null;
}
/* Returns { ok:true } or { ok:false, response }. Callers must `return gate.response` when ok is false. */
export async function adminGate(req, ctx, scope = "") {
  const deny = (status, error) => ({ ok: false, response: json({ error }, status) });
  if (new URL(req.url).searchParams.has("key")) return deny(400, "Send the admin key in the x-admin-key header, never in the URL.");
  // Optional per-capability keys: when ADMIN_KEY_<SCOPE> (RESET, EXPORT) is set, THAT key (and only it) opens that endpoint, so a leaked general key
  // cannot create account-takeover links or dump all data. When it is not set the general ADMIN_KEY applies.
  const scopeVar = scope ? `ADMIN_KEY_${scope.toUpperCase()}` : "";
  const scoped = scopeVar ? process.env[scopeVar] : "";
  const want = scoped || process.env.ADMIN_KEY || "";
  const keyName = scoped ? scopeVar : "ADMIN_KEY";
  const problem = adminKeyProblem(want) || (scoped && scoped === process.env.ADMIN_KEY ? "not_independent" : null);
  if (problem) { logSafe("admin access disabled", keyName + " is " + problem + " (needs 32+ random bytes as hex or base64url, different from the other admin keys)"); return deny(503, "Admin access is unavailable."); }
  const ipKey = "ip:" + hmacId("admin-ip", clientIp(ctx, req));
  try {
    // atomic reservation BEFORE the comparison; a denied call writes nothing. Not verified-atomic storage or contention => closed (503).
    const ip = await reserveWindow("adminfails", ipKey, { max: ADMIN_LIMITS.ipMax, windowMs: ADMIN_LIMITS.ipWindowMs });
    if (!ip.allowed) return deny(429, "Too many attempts. Try again later.");
    const all = await reserveWindow("adminfails", "global", { max: ADMIN_LIMITS.globalMax, windowMs: ADMIN_LIMITS.globalWindowMs });
    if (!all.allowed) { try { await releaseWindow("adminfails", ipKey); } catch { /* stays counted */ } return deny(429, "Too many attempts. Try again later."); }
  } catch (e) {
    logSafe("admin limiter unavailable, access denied", e);
    return deny(503, "Admin access is unavailable.");
  }
  const given = req.headers.get("x-admin-key") || "";
  // Audit trail (incident response): who (keyed hash of the address, shortened), what (route, scope), when (the log timestamp). Never the key, never query values.
  const who = ipKey.slice(3, 11), route = new URL(req.url).pathname;
  if (!crypto.timingSafeEqual(sha(given), sha(want))) { logSafe("admin AUDIT rejected", `route=${route} scope=${scope || "general"} ip#${who}`); return deny(401, "Not allowed."); }
  logSafe("admin AUDIT ok", `route=${route} scope=${scope || "general"} method=${req.method} ip#${who}`);
  try { await releaseWindow("adminfails", ipKey); await releaseWindow("adminfails", "global"); } catch { /* the attempt simply stays counted */ }
  return { ok: true };
}

/* Shared rate limit across all function instances (Netlify Blobs), counted per key per hour. Returns true when the caller is OVER the limit.
   The counter key holds a keyed hash of the identifier, never the address itself. When the first request of an hour arrives, the previous hour's key is deleted.
   Atomic (compare-and-swap) when storage is verified atomic; otherwise legacy read-then-write (in-instance exact only, logged, see /api/health atomic_storage).
   FAILS OPEN on storage errors on purpose (public endpoints: a storage problem must not block real users); contention exhaustion counts as over the limit.
   `nowMs` exists so tests can move the clock. */
export async function overLimit(name, id, max, nowMs = Date.now()) {
  try {
    const h = hmacId("rl:" + name, id);
    const hour = (t) => new Date(t).toISOString().slice(0, 13);
    const k = `${name}:${h}:${hour(nowMs)}`;
    const r = await atomicUpdate("ratelimit", k, (cur) => {
      if (cur && cur.n >= max) return { result: { over: true } };
      return { write: { n: (cur ? cur.n : 0) + 1 }, result: { over: false, first: !cur } };
    }, { legacy: true });
    if (r.first) { try { await store("ratelimit").delete(`${name}:${h}:${hour(nowMs - 3600000)}`); } catch { /* best effort */ } }
    return r.over;
  } catch (e) {
    // atomic storage unavailable or CONTENTION exhaustion: over (closed). Any other storage error: open (public endpoint; logged).
    if (e instanceof StorageError) return true;
    logSafe("rate limiter storage error, failing open", e);
    return false;
  }
}
