import { json, rejectCrossSite, usersStore, checkPassword, hashPassword, signToken, getSessionVersion, ensureSessionVersion, publicUser, safe, hmacId, clientIp, reserveWindow, releaseWindow, StorageError, logSafe } from "./_lib.js";

export const config = { path: "/api/login" };

// Brute-force protection (two limits, both over a 15-minute window):
//   * 8 attempts for the same email from the same IP lock that pair;
//   * 30 attempts from the same IP across ALL emails lock that IP (stops password spraying).
// Every attempt RESERVES a slot BEFORE the password is checked (atomic compare-and-swap counter, shared by all function instances), so parallel guesses
// cannot all pass a check that has not been updated yet. A correct password gives its slot back; a denied attempt writes nothing.
// Counter names are keyed hashes: neither the IP nor the email is stored in clear.
// Failure policy: a plain STORAGE error fails OPEN (a Blobs hiccup must not lock real users out; logged); counter CONTENTION exhaustion fails CLOSED (429);
// atomic storage NOT verified fails CLOSED (503) unless the owner opted into COACH_ALLOW_DEGRADED=1 (then in-instance-only counters, logged).
const MAX_FAILS = 8;
const MAX_FAILS_IP = 30;
const WINDOW_MS = 15 * 60 * 1000;

// A real scrypt hash of a throw-away value: checked when the account does not exist, so "unknown email" costs the same time as "wrong password".
const DUMMY = hashPassword("not-a-real-password", "00000000000000000000000000000000");

export default safe(async (req, ctx) => {
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  const xs = rejectCrossSite(req); if (xs) return xs;
  let body;
  try { body = await req.json(); } catch { return json({ error: "Invalid request" }, 400); }

  const email = String(body.email || "").trim().toLowerCase().slice(0, 120);
  const password = typeof body.password === "string" ? body.password.slice(0, 100) : ""; /* non-text is simply a wrong password */

  const ip = clientIp(ctx, req);
  const ipKey = "ip:" + hmacId("login-ip", ip);
  const pairKey = "pair:" + hmacId("login-pair", email + "|" + ip);

  const tooMany = () => json({ error: "Too many failed attempts. Please try again in a few minutes." }, 429);
  let reservedPair = false, reservedIp = false;
  const refund = async () => {
    try { if (reservedPair) await releaseWindow("loginfails", pairKey, { legacy: true }); } catch { /* stays counted */ }
    try { if (reservedIp) await releaseWindow("loginfails", ipKey, { legacy: true }); } catch { /* stays counted */ }
  };
  try {
    const p = await reserveWindow("loginfails", pairKey, { max: MAX_FAILS, windowMs: WINDOW_MS, legacy: true });
    if (!p.allowed) return tooMany();
    reservedPair = true;
    const i = await reserveWindow("loginfails", ipKey, { max: MAX_FAILS_IP, windowMs: WINDOW_MS, legacy: true });
    if (!i.allowed) { await refund(); return tooMany(); }
    reservedIp = true;
  } catch (e) {
    if (e instanceof StorageError && e.code === "contention") { await refund(); return tooMany(); }
    // Atomic storage not verified (and COACH_ALLOW_DEGRADED not set): no password is evaluated without a protected counter.
    if (e instanceof StorageError) { await refund(); return json({ error: "Login is temporarily unavailable. Please try again later." }, 503); }
    logSafe("login limiter unavailable, failing open", e);
  }

  // Read the session version BEFORE the user record and sign with that earlier value. A password reset revokes, writes the password,
  // then revokes again; a login that validated the old password therefore always holds a version that one of those revokes ends.
  const sv0 = await getSessionVersion(email);
  const user = await usersStore().get(email, { type: "json" });
  const ok = user ? checkPassword(password, user.salt, user.hash) : (checkPassword(password, DUMMY.salt, DUMMY.hash), false);
  if (!user || !ok) return json({ error: "Incorrect email or password." }, 401);

  let sv = sv0;
  if (sv === null) {
    // No version record (new account, or one that was lost): create it only now, after the password proved right, never for unknown e-mails.
    // Then re-read the user: if the password changed while we were creating it, the password we validated is no longer current.
    sv = await ensureSessionVersion(email);
    const again = await usersStore().get(email, { type: "json" });
    if (!again || again.hash !== user.hash) return json({ error: "Incorrect email or password." }, 401);
  }
  await refund();
  return json({ token: signToken(email, sv), user: publicUser(user) });
});
