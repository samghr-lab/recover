#!/usr/bin/env node
/* Restore from the JSON that GET /api/export produces (velodesk-backup.json). DRY RUN by default: it only reports what it would do.
   What the backup CONTAINS: users (WITHOUT password hashes), userdata (sessions, usage, bonus), feedback.
   What it does NOT contain (so it cannot be restored): password hashes, public report records (verify numbers), session versions, quotas, reset tokens, rate-limit counters.
   Consequences: restored users get an UNUSABLE random password and must receive a reset link from the owner (GET /api/reset ...); every old login token is dead anyway.
   Existing records are never overwritten unless --overwrite is given.

   Usage:  node tools/restore-backup.mjs velodesk-backup.json                         (dry run)
           NETLIFY_SITE_ID=... NETLIFY_AUTH_TOKEN=... node tools/restore-backup.mjs velodesk-backup.json --apply [--overwrite]
   Needs @netlify/blobs installed (the same version as the site). */
import fs from "node:fs";
import crypto from "node:crypto";

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const scrypt = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString("hex");

export function planRestore(b) {
  const plan = { users: [], userdata: [], feedback: [], skipped: [] };
  if (!b || typeof b !== "object") throw new Error("not a backup file");
  for (const [k, u] of Object.entries(b.users || {})) {
    if (!u || typeof u !== "object" || !EMAIL.test(k) || String(u.email || k).toLowerCase() !== k) { plan.skipped.push(`users/${k}`); continue; }
    plan.users.push([k, u]);
  }
  for (const [k, d] of Object.entries(b.userdata || {})) {
    if (!d || typeof d !== "object" || !Array.isArray(d.sessions) || !EMAIL.test(k)) { plan.skipped.push(`userdata/${k}`); continue; }
    plan.userdata.push([k, d]);
  }
  for (const [k, f] of Object.entries(b.feedback || {})) {
    if (!f || typeof f !== "object") { plan.skipped.push(`feedback/${k}`); continue; }
    plan.feedback.push([k, f]);
  }
  return plan;
}

/* `open(name)` returns a store with get/setJSON (@netlify/blobs shape). Conditional create (onlyIfNew) is used so a record written meanwhile is never overwritten. */
export async function restore(backup, { open, apply = false, overwrite = false }) {
  const plan = planRestore(backup), out = { applied: apply, overwrite, created: { users: 0, userdata: 0, feedback: 0 }, existing: { users: 0, userdata: 0, feedback: 0 }, skipped: plan.skipped };
  const put = async (name, key, val) => {
    if (!apply) { const cur = await open(name).get(key, { type: "json" }); (cur ? out.existing : out.created)[name]++; return; }
    const st = open(name);
    if (overwrite) { await st.setJSON(key, val); out.created[name]++; return; }
    const r = await st.setJSON(key, val, { onlyIfNew: true });
    if (r && r.modified === true) out.created[name]++; else out.existing[name]++;
  };
  for (const [k, u] of plan.users) {
    const salt = crypto.randomBytes(16).toString("hex");
    await put("users", k, { name: u.name, email: k, createdAt: u.createdAt || new Date().toISOString(), salt, hash: scrypt(crypto.randomBytes(24).toString("hex"), salt), restoredAt: new Date().toISOString() });
  }
  for (const [k, d] of plan.userdata) await put("userdata", k, d);
  for (const [k, f] of plan.feedback) await put("feedback", k, f);
  return out;
}

const isMain = process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href;
if (isMain) {
  const a = process.argv.slice(2), file = a.find((x) => !x.startsWith("--"));
  if (!file) { console.error("usage: node tools/restore-backup.mjs velodesk-backup.json [--apply] [--overwrite]"); process.exit(2); }
  const apply = a.includes("--apply");
  let open;
  if (apply) {
    const { NETLIFY_SITE_ID: siteID, NETLIFY_AUTH_TOKEN: token } = process.env;
    if (!siteID || !token) { console.error("--apply needs NETLIFY_SITE_ID and NETLIFY_AUTH_TOKEN"); process.exit(2); }
    const { getStore } = await import("@netlify/blobs");
    open = (name) => getStore({ name, siteID, token, consistency: "strong" });
  } else {
    const { getStore } = await import("@netlify/blobs").catch(() => ({ getStore: null }));
    const { NETLIFY_SITE_ID: siteID, NETLIFY_AUTH_TOKEN: token } = process.env;
    open = getStore && siteID && token ? (name) => getStore({ name, siteID, token, consistency: "strong" }) : () => ({ get: async () => null }); // no credentials: every record counts as "would be created"
  }
  const res = await restore(JSON.parse(fs.readFileSync(file, "utf8")), { open, apply, overwrite: a.includes("--overwrite") });
  console.log(JSON.stringify(res, null, 2));
  if (!apply) console.error("DRY RUN: nothing was written. Add --apply to write.");
}
