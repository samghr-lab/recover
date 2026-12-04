import { json, rejectCrossSite, requireUser, adminGate, usersStore, revokeSessions, safe } from "./_lib.js";

export const config = { path: "/api/sessions" };

// POST /api/sessions
//   { "action": "logout_all" }                       signed-in user: ends ALL of their own sessions (every device). The e-mail is never read from the body.
//   { "action": "revoke_user", "email": "a@b.c" }    owner only (x-admin-key header): ends all sessions of that user.
// Revocation only replaces the user's random session version (store "sessionver"); the account and its data are not touched.
export default safe(async (req, ctx) => {
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  const xs = rejectCrossSite(req); if (xs) return xs;
  let body;
  try { body = await req.json(); } catch { return json({ error: "Invalid request" }, 400); }
  if (!body || typeof body !== "object" || Array.isArray(body)) return json({ error: "Invalid request" }, 400);

  if (body.action === "logout_all") {
    if (Object.keys(body).some((k) => k !== "action")) return json({ error: "Invalid request" }, 400); // no way to name another user
    const user = await requireUser(req);
    if (!user) return json({ error: "Please log in again." }, 401);
    await revokeSessions(user.email);
    return json({ ok: true });
  }

  if (body.action === "revoke_user") {
    const gate = await adminGate(req, ctx);
    if (!gate.ok) return gate.response;
    const email = String(body.email || "").trim().toLowerCase().slice(0, 120);
    if (!email) return json({ error: "Missing email." }, 400);
    const user = await usersStore().get(email, { type: "json" });
    if (!user) return json({ error: "No account with this exact email." }, 404);
    await revokeSessions(email);
    return json({ ok: true, email });
  }

  return json({ error: "Unknown action" }, 400);
});
