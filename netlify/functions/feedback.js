import crypto from "node:crypto";
import { getStore } from "@netlify/blobs";
import { json, rejectCrossSite, requireUser, safe, adminGate, hmacId, clientIp, atomicUpdate, StorageError, logSafe } from "./_lib.js";

export const config = { path: "/api/feedback" };

const store = () => getStore("feedback");
const TYPES = { bug: "Something is not working", idea: "Idea / feature request", quality: "AI feedback was wrong or weak", praise: "I like it", other: "Other", rating: "Session rating" };
const DAILY_PER_PERSON = 5;
const DAILY_RATINGS = 30;

const clean = (v, max) => String(v || "").replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, " ").trim().slice(0, max);
const escHtml = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

export default safe(async (req, ctx) => {
  // ---- Read the messages (owner only): send the admin key in the x-admin-key header ----
  if (req.method === "GET") {
    const gate = await adminGate(req, ctx);
    if (!gate.ok) return gate.response;
    const { blobs } = await store().list();
    const keys = blobs.map((b) => b.key).sort().reverse().slice(0, 200);
    const items = (await Promise.all(keys.map((k) => store().get(k, { type: "json" })))).filter(Boolean);
    if (!(req.headers.get("accept") || "").includes("text/html") || new URL(req.url).searchParams.get("format") === "json") {
      return json({ count: items.length, items });
    }
    const ratings = items.filter((m) => m.rating).map((m) => m.rating);
    const rows = items.map((m) =>
      `<tr><td>${escHtml(new Date(m.ts).toLocaleString("en-GB"))}</td><td>${escHtml(TYPES[m.type] || m.type)}${m.rating ? " " + "★".repeat(m.rating) + " (" + m.rating + "/5)" : ""}</td>` +
      `<td style="white-space:pre-wrap">${escHtml(m.message)}</td><td>${escHtml(m.user ? m.user.name + " <" + m.user.email + ">" : "guest")}<br>${escHtml(m.contact || "")}</td>` +
      `<td>${escHtml(JSON.stringify(m.context || {}))}<br>${escHtml(m.ua || "")}</td></tr>`
    ).join("");
    const page = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Feedback</title>
<style>body{font:14px/1.5 system-ui;margin:16px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:6px 8px;vertical-align:top;text-align:left}th{background:#f3f4f6}</style>
<h1>Feedback (${items.length})</h1><p>${ratings.length ? `Average session rating: <b>${(ratings.reduce((a, b) => a + b, 0) / ratings.length).toFixed(2)} / 5</b> from ${ratings.length} ratings` : "No star ratings yet."}</p><table><tr><th>Date</th><th>Type</th><th>Message</th><th>From</th><th>Details</th></tr>${rows || '<tr><td colspan="5">No messages yet.</td></tr>'}</table>`;
    return new Response(page, { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });
  }

  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  const xs = rejectCrossSite(req); if (xs) return xs;
  let body;
  try { body = await req.json(); } catch { return json({ error: "Invalid request" }, 400); }

  if (body.hp) return json({ ok: true }); // hidden field filled in = a bot: pretend it worked

  const type = TYPES[body.type] ? body.type : "other";
  const rating = Math.round(Number(body.rating));
  const isRating = type === "rating";
  if (isRating && !(rating >= 1 && rating <= 5)) return json({ error: "Please choose 1 to 5 stars." }, 400);
  const message = clean(body.message, isRating ? 600 : 1500);
  if (!isRating && message.length < 5) return json({ error: "Please write a few words so we can understand." }, 400);

  // Optional login: attach the name and email if the person is signed in.
  let user = null;
  const u = (req.headers.get("authorization") || "") ? await requireUser(req) : null; // also refuses revoked sessions
  if (u) user = { name: u.name, email: u.email };

  // Small anti-spam limit per person per day (the IP is only stored as a hash).
  // The counter name holds a keyed hash (of the e-mail or of the IP), never the address itself.
  const who = user ? hmacId("fb-user", user.email) : hmacId("fb-ip", clientIp(ctx, req));
  const day = new Date().toISOString().slice(0, 10);
  const ck = `${day}:${who}${isRating ? ":r" : ""}`;
  // Atomic daily counter (value { n }); legacy integer values from older versions are read as n. Storage error: fail open (logged); contention: over.
  const cap = isRating ? DAILY_RATINGS : DAILY_PER_PERSON;
  let over = false;
  try {
    over = await atomicUpdate("feedbackcount", ck, (cur) => {
      const used = typeof cur === "number" ? cur : Number(cur && cur.n) || 0;
      return used >= cap ? { result: true } : { write: { n: used + 1 }, result: false };
    }, { legacy: true });
  } catch (e) {
    if (e instanceof StorageError) over = true; // contention or atomic storage not verified: closed
    else logSafe("feedback counter unavailable, failing open", e);
  }
  if (over) return json({ error: "You already sent several messages today. Thank you, please come back tomorrow!" }, 429);

  const ctxIn = body.context && typeof body.context === "object" ? body.context : {};
  const record = {
    ts: new Date().toISOString(),
    type,
    message,
    ...(isRating ? { rating } : {}),
    contact: clean(body.contact, 120),
    user,
    context: { tab: clean(ctxIn.tab, 20), lang: clean(ctxIn.lang, 5), mode: clean(ctxIn.mode, 20), persona: clean(ctxIn.persona, 20) },
    ua: clean(req.headers.get("user-agent"), 140),
  };
  await store().setJSON(`${Date.now()}-${crypto.randomBytes(3).toString("hex")}`, record);
  return json({ ok: true }, 201);
});
