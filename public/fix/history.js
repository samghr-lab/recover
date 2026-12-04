"use strict";
/* VeloDesk Personal diagnostic history (schema velodesk-diagnostic-history/1).
   - Lives ONLY in this browser's localStorage. This file contains no network code and nothing here is ever uploaded.
   - It is NOT a ticket: no priority, assignee, SLA, company/tenant, queue or approval fields exist, and the validator rejects them.
   - Pure module (no DOM). Loaded by /fix/ (as window.VDHistory) and by tests/personal-history.test.mjs.
   - Storage is passed in (getItem/setItem/removeItem) so failures (private mode, quota, corrupted data) can be tested. */
(function (g) {
const SCHEMA = "velodesk-diagnostic-history/1", EXPORT_SCHEMA = "velodesk-diagnostic-history-export/1", KEY = "vd_history", MAX_ENTRIES = 50;
const LIM = { problem: 1000, msg: 600, conv: 40, scanLines: 120, scanLine: 200, note: 500, fixes: 10 };
const LANGS = ["en", "fr", "ar"], OUTCOMES = ["open", "resolved", "unresolved"];
const FIX_OUTCOMES = ["completed", "failed", "cancelled", "needs_admin", "unknown"];
const VERIFICATION = ["verified", "not_verified", "partial", "no_change_needed", "state_ok_no_baseline", "cannot_verify"]; // kept equal to lib/fix/verify.mjs by a test
const TOP = ["schema", "id", "createdAt", "updatedAt", "lang", "problem", "conversation", "scan", "fixes", "outcome", "userNote"];
/* Ticket / Service Desk / company concepts that must never appear as a field name anywhere in a history record. */
const FORBIDDEN = ["ticket", "tickets", "priority", "severity", "assignee", "technician", "sla", "queue", "companyid", "tenant", "tenantid", "approval", "approvals", "status", "workspace", "externalref", "reporterref", "audit"];

const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
const clip = (s, n) => String(s == null ? "" : s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "").slice(0, n);
const iso = (v) => typeof v === "string" && /^\d{4}-\d{2}-\d{2}T/.test(v) && !Number.isNaN(Date.parse(v));
function uid() {
  let r = "";
  try { const a = new Uint8Array(8); g.crypto.getRandomValues(a); r = Array.from(a, (b) => b.toString(16).padStart(2, "0")).join(""); } catch (e) { r = ""; }
  if (!r) r = Math.random().toString(16).slice(2, 10) + Date.now().toString(16).slice(-8);
  return "h_" + r;
}
function forbiddenKey(x, depth) {
  if (depth > 6 || x === null || typeof x !== "object") return null;
  for (const k of Object.keys(x)) {
    if (!Array.isArray(x) && FORBIDDEN.indexOf(k.toLowerCase()) >= 0) return k;
    const f = forbiddenKey(x[k], depth + 1); if (f) return f;
  }
  return null;
}
function fixIdOk(id) {
  if (typeof id !== "string" || !/^[a-z][a-z0-9_-]{1,24}$/.test(id)) return false;
  const c = g.VDFixCatalog; return !(c && Array.isArray(c.ids)) || c.ids.indexOf(id) >= 0; // when the catalog is loaded, only its fixes are accepted
}
function create(o, now) {
  o = o || {}; const t = new Date(now == null ? Date.now() : now).toISOString();
  return { schema: SCHEMA, id: uid(), createdAt: t, updatedAt: t, lang: LANGS.indexOf(o.lang) >= 0 ? o.lang : "en",
    problem: clip(o.problem, LIM.problem), conversation: [], scan: null, fixes: [], outcome: "open", userNote: "" };
}
function validate(r) {
  const e = [];
  if (!isObj(r)) return ["not an object"];
  for (const k of Object.keys(r)) if (TOP.indexOf(k) < 0) e.push("unknown field: " + k);
  const fk = forbiddenKey(r, 0); if (fk) e.push("forbidden field: " + fk);
  if (r.schema !== SCHEMA) e.push("schema");
  if (typeof r.id !== "string" || !/^h_[a-z0-9]{6,40}$/.test(r.id)) e.push("id");
  if (!iso(r.createdAt)) e.push("createdAt"); if (!iso(r.updatedAt)) e.push("updatedAt");
  if (LANGS.indexOf(r.lang) < 0) e.push("lang");
  if (typeof r.problem !== "string" || r.problem.length > LIM.problem) e.push("problem");
  if (!Array.isArray(r.conversation) || r.conversation.length > LIM.conv || !r.conversation.every((m) => isObj(m) && Object.keys(m).length === 2 && (m.role === "user" || m.role === "ai") && typeof m.text === "string" && m.text.length <= LIM.msg)) e.push("conversation");
  if (r.scan !== null && !(isObj(r.scan) && Object.keys(r.scan).length === 1 && Array.isArray(r.scan.lines) && r.scan.lines.length <= LIM.scanLines && r.scan.lines.every((l) => typeof l === "string" && l.length <= LIM.scanLine))) e.push("scan");
  if (!Array.isArray(r.fixes) || r.fixes.length > LIM.fixes || !r.fixes.every((f) => isObj(f) && fixIdOk(f.fixId) && typeof f.shown === "boolean"
      && (f.userConsented === null || typeof f.userConsented === "boolean")
      && (f.userReportedOutcome === null || FIX_OUTCOMES.indexOf(f.userReportedOutcome) >= 0)
      && (f.verification === null || VERIFICATION.indexOf(f.verification) >= 0)
      && Object.keys(f).every((k) => ["fixId", "shown", "userConsented", "userReportedOutcome", "verification"].indexOf(k) >= 0))) e.push("fixes");
  if (OUTCOMES.indexOf(r.outcome) < 0) e.push("outcome");
  if (typeof r.userNote !== "string" || r.userNote.length > LIM.note) e.push("userNote");
  return e;
}
/* ---- editing a record (in memory; callers persist with upsert) ---- */
function touch(r, now) { r.updatedAt = new Date(now == null ? Date.now() : now).toISOString(); return r; }
function addMessage(r, role, text, now) {
  r.conversation.push({ role: role === "user" ? "user" : "ai", text: clip(text, LIM.msg) });
  if (r.conversation.length > LIM.conv) r.conversation = r.conversation.slice(-LIM.conv);
  return touch(r, now);
}
function setScan(r, lines, now) {
  r.scan = { lines: (Array.isArray(lines) ? lines : String(lines || "").split(/\r?\n/)).map((l) => clip(l, LIM.scanLine)).filter((l) => l.trim()).slice(0, LIM.scanLines) };
  return touch(r, now);
}
function addFix(r, fixId, now) {
  if (!fixIdOk(fixId) || r.fixes.some((f) => f.fixId === fixId) || r.fixes.length >= LIM.fixes) return r;
  r.fixes.push({ fixId, shown: false, userConsented: null, userReportedOutcome: null, verification: null }); return touch(r, now);
}
/* userConsented stays null unless the user explicitly says so: the YES prompt runs inside PowerShell, where this page cannot see it. */
function markShown(r, fixId, now) { const f = r.fixes.find((x) => x.fixId === fixId); if (f) { f.shown = true; touch(r, now); } return r; }
function setOutcome(r, outcome, now) { if (OUTCOMES.indexOf(outcome) >= 0) { r.outcome = outcome; touch(r, now); } return r; }
/* ---- storage (all failure modes are returned, never thrown) ---- */
function defaultStore() { try { return g.localStorage || null; } catch (e) { return null; } }
function load(store) {
  if (!store) return { items: [], dropped: 0, error: "unavailable" };
  let raw;
  try { raw = store.getItem(KEY); } catch (e) { return { items: [], dropped: 0, error: "unavailable" }; }
  if (raw == null) return { items: [], dropped: 0, error: null };
  let data; try { data = JSON.parse(raw); } catch (e) { return { items: [], dropped: 0, error: "malformed" }; }
  if (!Array.isArray(data)) return { items: [], dropped: 0, error: "malformed" };
  const seen = new Set(), items = []; let dropped = 0;
  for (const x of data) { if (validate(x).length || seen.has(x.id)) { dropped++; continue; } seen.add(x.id); items.push(x); }
  items.sort((a, b) => (a.updatedAt < b.updatedAt ? 1 : a.updatedAt > b.updatedAt ? -1 : 0));
  return { items: items.slice(0, MAX_ENTRIES), dropped: dropped + Math.max(0, items.length - MAX_ENTRIES), error: dropped ? "partly_malformed" : null };
}
function save(store, items) {
  if (!store) return { ok: false, error: "unavailable" };
  let list = items.filter((x) => validate(x).length === 0); // an invalid record is never written
  list.sort((a, b) => (a.updatedAt < b.updatedAt ? 1 : -1)); list = list.slice(0, MAX_ENTRIES);
  for (let tries = 0; tries < 3; tries++) {
    try { store.setItem(KEY, JSON.stringify(list)); return { ok: true, error: null, kept: list.length }; }
    catch (e) { if (list.length <= 1) break; list = list.slice(0, Math.ceil(list.length / 2)); } // quota: keep the newest half and retry
  }
  return { ok: false, error: "storage_failed" };
}
function upsert(store, rec) {
  const cur = load(store);
  if (cur.error === "unavailable") return { ok: false, error: "unavailable", items: [] };
  const items = cur.items.filter((x) => x.id !== rec.id); items.push(JSON.parse(JSON.stringify(rec)));
  const s = save(store, items); return { ok: s.ok, error: s.error, items };
}
function remove(store, id) {
  const cur = load(store); if (cur.error === "unavailable") return { ok: false, error: "unavailable" };
  return save(store, cur.items.filter((x) => x.id !== id));
}
function clear(store) {
  if (!store) return { ok: false, error: "unavailable" };
  try { store.removeItem(KEY); return { ok: true, error: null }; } catch (e) { return { ok: false, error: "storage_failed" }; }
}
function exportJSON(items, now) {
  return JSON.stringify({ schema: EXPORT_SCHEMA, exportedAt: new Date(now == null ? Date.now() : now).toISOString(), items: items.filter((x) => validate(x).length === 0) }, null, 2);
}
const api = { SCHEMA, EXPORT_SCHEMA, KEY, MAX_ENTRIES, LIMITS: LIM, FORBIDDEN, OUTCOMES, VERIFICATION, create, validate, addMessage, setScan, addFix, markShown, setOutcome, defaultStore, load, save, upsert, remove, clear, exportJSON };
g.VDHistory = api;
})(typeof globalThis !== "undefined" ? globalThis : window);
