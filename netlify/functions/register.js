import { json, rejectCrossSite, usersStore, hashPassword, publicUser, safe, hmacId, clientIp, reserveWindow, StorageError, atomicStorageStatus, logSafe } from "./_lib.js";

export const config = { path: "/api/register" };

// Registration rate limit (counted BEFORE any work, never refunded - a failed sign-up still costs a scrypt hash):
//   per IP address REG_IP_MAX per hour, plus a global ceiling REG_GLOBAL_MAX per hour for the whole site.
// Trade-off of the global ceiling: a distributed attacker can use it up and block new sign-ups for that hour (login is not affected); without
// it a botnet could create unlimited accounts. Existing users are never blocked by this.
// Failure policy: plain storage error -> fail OPEN (logged); contention exhaustion -> 429; atomic storage not verified -> 503 (closed) unless COACH_ALLOW_DEGRADED=1.
const REG_IP_MAX = 5, REG_GLOBAL_MAX = 200, REG_WINDOW_MS = 60 * 60 * 1000;

export default safe(async (req, ctx) => {
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  const xs = rejectCrossSite(req); if (xs) return xs;
  let body;
  try { body = await req.json(); } catch { return json({ error: "Invalid request" }, 400); }

  const name = String(body.name || "").trim().slice(0, 60);
  const email = String(body.email || "").trim().toLowerCase().slice(0, 120);
  if (body.password !== undefined && typeof body.password !== "string") return json({ error: "Password must be text." }, 400); /* a number/array/object would be silently turned into a weak "password" ("[object Object]"): break-it finding */
  const password = String(body.password || "");

  if (name.length < 2) return json({ error: "Please enter your name." }, 400);
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) return json({ error: "Please enter a valid email." }, 400);
  if (password.length < 8 || password.length > 100) return json({ error: "Password must be 8 to 100 characters." }, 400);

  try {
    const ip = await reserveWindow("regfails", "ip:" + hmacId("reg-ip", clientIp(ctx, req)), { max: REG_IP_MAX, windowMs: REG_WINDOW_MS, legacy: true });
    if (!ip.allowed) return json({ error: "Too many sign-ups from this connection. Please try again later." }, 429);
    const all = await reserveWindow("regfails", "global", { max: REG_GLOBAL_MAX, windowMs: REG_WINDOW_MS, legacy: true });
    if (!all.allowed) return json({ error: "Sign-ups are busy right now. Please try again later." }, 429);
  } catch (e) {
    if (e instanceof StorageError && e.code === "contention") return json({ error: "Sign-ups are busy right now. Please try again later." }, 429);
    if (e instanceof StorageError) return json({ error: "Sign-up is temporarily unavailable. Please try again later." }, 503); // atomic storage not verified: closed
    logSafe("register limiter unavailable, failing open", e);
  }

  const store = usersStore();
  // F-06: the answer never reveals whether the e-mail already has an account (same status, same body, same work done). An existing account is left untouched.
  const SAME = () => json({ ok: true }, 201);
  const { salt, hash } = hashPassword(password); // done in every case, so timing does not give it away either
  if (await store.get(email, { type: "json" })) return SAME();
  const user = { name, email, salt, hash, createdAt: new Date().toISOString() };
  // Create-if-absent: two simultaneous sign-ups for one e-mail cannot overwrite each other (needs verified atomic storage; otherwise the old get-then-set).
  if ((await atomicStorageStatus()).ok) { // (not ok here only happens with COACH_ALLOW_DEGRADED=1)
    const r = await store.setJSON(email, user, { onlyIfNew: true });
    if (!r || r.modified !== true) return SAME(); // lost a race with another sign-up for the same e-mail: the other one stands
  } else {
    await store.setJSON(email, user);
  }

  // No token on purpose: the new user must log in once with the password they just chose.
  return SAME();
});
