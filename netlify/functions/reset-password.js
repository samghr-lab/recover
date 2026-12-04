import { json, rejectCrossSite, store, usersStore, hashPassword, revokeSessions, revokeSessionsReliably, safe, atomicStorageStatus, RESET_TOKEN_RE, resetKey, passwordBinding, logSafe, newRef } from "./_lib.js";

export const config = { path: "/api/reset-password" };

// The person opens the link they received (/?reset=TOKEN) and chooses a new password here.
// TOKEN is an opaque random value; the server only knows its SHA-256 (see createResetToken in _lib.js).
//   1. read the token record (strong) with its ETag and check state / expiry
//   2. read the user (strong) with its ETag and check the password has not changed since the link was made
//   3. CONSUME the token: one conditional write "new" -> "used" (onlyIfMatch). Of any number of simultaneous requests, across any instances, one wins.
//   4. revoke sessions, write the new password conditionally on the user ETag from step 2 (a stale write cannot overwrite a newer account record),
//      revoke again (closes the race with a login that validated the old password).
// If step 4 fails after step 3, the link is already dead ON PURPOSE (security first): the owner issues a new link. Nothing is half-applied
// except possibly an extra session revocation.
const INVALID = { error: "This reset link is invalid, expired or already used. Ask us for a new one." };

export default safe(async (req) => {
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  const xs = rejectCrossSite(req); if (xs) return xs;
  let body;
  try { body = await req.json(); } catch { return json({ error: "Invalid request" }, 400); }

  if (body.password !== undefined && typeof body.password !== "string") return json({ error: "Password must be text." }, 400); /* a number/array/object would be silently turned into a weak "password" ("[object Object]"): break-it finding */
  const password = String(body.password || "");
  if (password.length < 8 || password.length > 100) return json({ error: "Password must be 8 to 100 characters." }, 400);

  const token = typeof body.token === "string" ? body.token : "";
  if (!RESET_TOKEN_RE.test(token)) return json(INVALID, 400);

  const status = await atomicStorageStatus();
  if (!status.ok) {
    const ref = newRef();
    logSafe(`password reset refused, storage is not verified atomic (ref ${ref})`, status.reason);
    return json({ error: "Password reset is unavailable right now.", ref }, 503);
  }

  const tokens = store("resettok");
  const tkey = resetKey(token);
  const rec = await tokens.getWithMetadata(tkey, { type: "json", consistency: "strong" });
  const t = rec && rec.data;
  if (!t || t.state !== "new" || typeof t.email !== "string" || !(t.exp > Date.now())) return json(INVALID, 400);
  if (typeof rec.etag !== "string" || !rec.etag) return json({ error: "Password reset is unavailable right now.", ref: newRef() }, 503); // never consume without a real ETag (undefined = unconditional write)

  const users = usersStore();
  const cur = await users.getWithMetadata(t.email, { type: "json", consistency: "strong" });
  const user = cur && cur.data;
  if (!user || typeof cur.etag !== "string" || !cur.etag || passwordBinding(user) !== t.ph) return json(INVALID, 400);

  const used = await tokens.setJSON(tkey, { ...t, state: "used", usedAt: new Date().toISOString() }, { onlyIfMatch: rec.etag });
  if (!used || used.modified !== true) return json(INVALID, 400); // someone else consumed it first

  await revokeSessions(t.email);
  const { salt, hash } = hashPassword(password);
  const written = await users.setJSON(t.email, { ...user, salt, hash }, { onlyIfMatch: cur.etag });
  if (!written || written.modified !== true) {
    const ref = newRef();
    logSafe(`password reset: link consumed but the account changed meanwhile, password NOT written (ref ${ref})`, "stale user record");
    return json({ error: "The account was changed at the same moment, so the password was not updated and this link is now used. Ask us for a new link.", ref }, 409);
  }
  await revokeSessionsReliably(t.email);
  return json({ ok: true });
});
