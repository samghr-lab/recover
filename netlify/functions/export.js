import { json, usersStore, dataStore, adminGate, safe } from "./_lib.js";
import { getStore } from "@netlify/blobs";

export const config = { path: "/api/export" };

// Owner-only backup: curl -H "x-admin-key: $ADMIN_KEY" /api/export  -> JSON with users (no password hashes), usage data and feedback.
export default safe(async (req, ctx) => {
  const gate = await adminGate(req, ctx, "export");
  if (!gate.ok) return gate.response;
  const all = async (st) => {
    const out = {};
    let cursor;
    do {
      const r = await st.list(cursor ? { cursor } : {});
      for (const b of r.blobs) out[b.key] = await st.get(b.key, { type: "json" });
      cursor = r.cursor;
    } while (cursor);
    return out;
  };
  const users = await all(usersStore());
  for (const u of Object.values(users)) if (u) { delete u.hash; delete u.salt; delete u.pw; }
  const body = { exportedAt: new Date().toISOString(), users, userdata: await all(dataStore()), feedback: await all(getStore("feedback")) };
  return new Response(JSON.stringify(body, null, 1), { headers: { "content-type": "application/json", "content-disposition": "attachment; filename=velodesk-backup.json", "cache-control": "no-store" } });
});
