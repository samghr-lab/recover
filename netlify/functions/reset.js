import { json, usersStore, createResetToken, StorageError, logSafe, newRef, safe, adminGate } from "./_lib.js";

export const config = { path: "/api/reset" };

// Owner-only password reset (no email service needed).
// The admin key goes ONLY in the x-admin-key header (a key in the URL is rejected). Example:
//   curl -H "x-admin-key: $ADMIN_KEY" "https://SITE/api/reset?email=user@mail.com"               -> tells you if the account exists
//   curl -H "x-admin-key: $ADMIN_KEY" "https://SITE/api/reset?email=user@mail.com&confirm=1"     -> JSON with a one-time reset link
// Send the link to the person privately (email or social message). They choose their own new password.
const esc = (v) => String(v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

export default safe(async (req, ctx) => {
  const q = new URL(req.url).searchParams;
  const gate = await adminGate(req, ctx, "reset");
  if (!gate.ok) return gate.response;
  const email = String(q.get("email") || "").trim().toLowerCase().slice(0, 120);
  if (!email) return json({ error: "Add &email=the-user-email" }, 400);

  const store = usersStore();
  const user = await store.get(email, { type: "json" });
  if (!user) return json({ exists: false, email, note: "No account with this exact email. The person may have typed it differently when registering." });
  if (q.get("confirm") !== "1") {
    return json({ exists: true, email, name: user.name, createdAt: user.createdAt, next: "Add &confirm=1 to create a reset link." });
  }

  let token;
  try { token = await createResetToken(email, user); } catch (e) {
    const ref = newRef();
    logSafe(`reset link not created (ref ${ref})`, e);
    return json({ error: "Could not create a reset link right now.", ref }, 503);
  }
  const link = `${new URL(req.url).origin}/coach/#reset=${token}`;
  if (!(req.headers.get("accept") || "").includes("text/html") || q.get("format") === "json") {
    return json({ email, name: user.name, link, expiresInHours: 48, note: "Send this link privately. It works once." });
  }
  return new Response(
    `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Password reset link</title>` +
      `<body style="font-family:system-ui;padding:20px;max-width:560px;margin:auto"><h2>Password reset link</h2><p>${esc(email)} (${esc(user.name)})</p>` +
      `<p>Send this link to the person (email or message). They open it and choose a new password. It works once and expires in 48 hours:</p>` +
      `<p style="word-break:break-all;font-family:monospace;background:#eee;padding:10px;border-radius:8px">${esc(link)}</p></body>`,
    { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } }
  );
});
