import crypto from "node:crypto";
import { getStore } from "@netlify/blobs";
import { json, requireUser, loadData, mutateData, safe, rejectCrossSite, overLimit, clientIp } from "./_lib.js";

export const config = { path: "/api/verify" };

const reports = () => getStore("reports");
const ID_RE = /^VD-\d{4}-[A-HJ-NP-Z2-9]{6}$/;
const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789".replace("L", ""); // no look-alike characters (I, O, 0, 1, L)
const MIN_ANSWERS = 5;

const avg = (a) => (a.length ? Math.round((a.reduce((x, y) => x + y, 0) / a.length) * 10) / 10 : 0);
const newId = () => {
  let s = "";
  for (const b of crypto.randomBytes(6)) s += ALPHABET[b % ALPHABET.length];
  return `VD-${new Date().getUTCFullYear()}-${s}`;
};

export default safe(async (req, ctx) => {
  // Public check: /api/verify?id=VD-2026-XXXXXX (what the QR code on the PDF opens).
  if (req.method === "GET") {
    if (await overLimit("verify", clientIp(ctx, req), 60)) return json({ error: "Too many requests. Try again later." }, 429); // public lookup: no unlimited guessing of report numbers
    const id = String(new URL(req.url).searchParams.get("id") || "").trim().toUpperCase();
    if (!ID_RE.test(id)) return json({ error: "That report number is not valid." }, 400);
    const r = await reports().get(id, { type: "json" });
    if (!r) return json({ error: "No report found with this number." }, 404);
    return json(r); // never includes the email address
  }

  // Create (or reuse) a verifiable report for the signed-in user.
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  const xs = rejectCrossSite(req); if (xs) return xs;
  const user = await requireUser(req);
  if (!user) return json({ error: "Please log in again." }, 401);

  const data = await loadData(user.email);
  const s = data.sessions;
  if (s.length < MIN_ANSWERS) {
    return json({ error: `Practice at least ${MIN_ANSWERS} answers first, then you can create a verifiable report.` }, 400);
  }
  data.reports = data.reports || [];
  const last = data.reports.at(-1);
  if (last && last.total === s.length) return json(await reports().get(last.id, { type: "json" })); // nothing new since the last report

  const roleCount = {};
  for (const x of s) roleCount[x.role] = (roleCount[x.role] || 0) + 1;
  const record = {
    id: newId(),
    name: user.name,
    issuedAt: new Date().toISOString(),
    total: s.length,
    avgTech: avg(s.map((x) => x.tech)),
    avgLang: avg(s.map((x) => x.langScore)),
    languages: [...new Set(s.map((x) => x.lang))],
    roles: Object.entries(roleCount).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([r]) => r),
    from: s[0].ts,
    to: s.at(-1).ts,
  };
  await reports().setJSON(record.id, record);
  await mutateData(user.email, (d) => {
    d.reports = d.reports || [];
    d.reports.push({ id: record.id, ts: record.issuedAt, total: s.length });
    if (d.reports.length > 30) d.reports = d.reports.slice(-30);
  });
  return json(record, 201);
});
