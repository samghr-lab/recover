import test from "node:test"; import assert from "node:assert/strict";
import fs from "node:fs"; import vm from "node:vm";
import { VERIFY_STATUSES } from "../lib/fix/verify.mjs";

/* public/fix/history.js is a pure browser module. It runs here in a vm context where EVERY network API is a trap. */
const SRC = fs.readFileSync("public/fix/history.js", "utf8");
function load(extra = {}) {
  const trips = [];
  const trap = (n) => function () { trips.push(n); throw new Error("network API used: " + n); };
  const ctx = { fetch: trap("fetch"), XMLHttpRequest: trap("XMLHttpRequest"), WebSocket: trap("WebSocket"), EventSource: trap("EventSource"), Image: trap("Image"),
    navigator: { sendBeacon: trap("sendBeacon") }, ...extra };
  ctx.window = ctx; vm.createContext(ctx); vm.runInContext(SRC, ctx);
  return { H: ctx.VDHistory, ctx, trips };
}
const J = (x) => JSON.parse(JSON.stringify(x));
const mem = (init) => { const m = new Map(init ? [["vd_history", init]] : []); return { m, getItem: (k) => (m.has(k) ? m.get(k) : null), setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) }; };
const T0 = Date.parse("2026-11-09T10:00:00Z");
const rec = (H, i = 0, extra) => { const r = J(H.create({ lang: "en", problem: "No sound " + i }, T0 + i * 1000)); r.id = "h_" + String(100000 + i); Object.assign(r, extra); return r; };

/* ---------- creation and validation ---------- */
test("history: a new record is valid, open, empty and carries the history schema", () => {
  const { H } = load(); const r = H.create({ lang: "fr", problem: "Pas de son" }, T0);
  assert.deepEqual(J(H.validate(r)), []); assert.equal(r.schema, "velodesk-diagnostic-history/1"); assert.equal(r.outcome, "open"); assert.equal(r.lang, "fr");
  assert.equal(r.conversation.length, 0); assert.equal(r.scan, null); assert.equal(r.fixes.length, 0);
  assert.equal(H.create({ lang: "xx" }).lang, "en");
});
test("history: editing helpers keep the record valid and enforce the size limits", () => {
  const { H } = load(); const r = H.create({ lang: "en", problem: "p".repeat(5000) }, T0);
  assert.equal(r.problem.length, H.LIMITS.problem);
  for (let i = 0; i < 60; i++) H.addMessage(r, i % 2 ? "ai" : "user", "m" + i + "\u0000x".repeat(1000));
  assert.equal(r.conversation.length, H.LIMITS.conv); assert.equal(r.conversation[0].text.slice(0, 3), "m20"); // newest kept
  assert.ok(r.conversation.every((m) => m.text.length <= H.LIMITS.msg && !m.text.includes("\u0000")));
  H.setScan(r, Array.from({ length: 400 }, (_, i) => "Line " + i + ": " + "y".repeat(500)).join("\n"));
  assert.equal(r.scan.lines.length, H.LIMITS.scanLines); assert.ok(r.scan.lines.every((l) => l.length <= H.LIMITS.scanLine));
  H.addFix(r, "dns"); H.addFix(r, "dns"); assert.equal(r.fixes.length, 1); H.markShown(r, "dns"); assert.equal(r.fixes[0].shown, true); assert.equal(r.fixes[0].userConsented, null);
  H.setOutcome(r, "resolved"); H.setOutcome(r, "bogus"); assert.equal(r.outcome, "resolved");
  assert.deepEqual(J(H.validate(r)), []);
});
test("history: the validator is closed: unknown fields, bad values and tampering are rejected", () => {
  const { H } = load(); const ok = rec(H);
  const bad = (mut, re) => { const r = J(ok); mut(r); const e = H.validate(r); assert.ok(e.length && (!re || e.some((x) => re.test(x))), JSON.stringify(e)); };
  bad((r) => { r.schema = "velodesk-diagnostic-history/2"; }, /schema/); bad((r) => { r.id = "x"; }, /id/); bad((r) => { r.createdAt = "yesterday"; }, /createdAt/);
  bad((r) => { r.lang = "de"; }, /lang/); bad((r) => { r.problem = 5; }, /problem/); bad((r) => { r.outcome = "closed"; }, /outcome/); bad((r) => { r.extra = 1; }, /unknown field/);
  bad((r) => { r.conversation = [{ role: "system", text: "x" }]; }, /conversation/); bad((r) => { r.conversation = [{ role: "user", text: "x", id: 1 }]; }, /conversation/);
  bad((r) => { r.scan = { lines: [1] }; }, /scan/); bad((r) => { r.fixes = [{ fixId: "Bad Id", shown: true, userConsented: null, userReportedOutcome: null, verification: null }]; }, /fixes/);
  bad((r) => { r.fixes = [{ fixId: "dns", shown: "yes", userConsented: null, userReportedOutcome: null, verification: null }]; }, /fixes/);
  for (const x of [null, [], "x", 5, undefined]) assert.ok(H.validate(x).length);
});
test("history: it is NOT a ticket: every ticket / Service Desk / company field is rejected at any depth", () => {
  const { H } = load();
  for (const k of H.FORBIDDEN) {
    const top = rec(H); top[k] = "x"; assert.ok(H.validate(top).some((e) => /forbidden field/.test(e)), "top-level " + k);
    const nested = rec(H); nested.fixes = [{ fixId: "dns", shown: true, userConsented: null, userReportedOutcome: null, verification: null, [k]: "x" }];
    assert.ok(H.validate(nested).some((e) => /forbidden field/.test(e)), "nested " + k);
    const conv = rec(H); conv.conversation = [{ role: "user", text: "x", [k]: 1 }]; assert.ok(H.validate(conv).length, "conversation " + k);
  }
  for (const k of ["ticket", "priority", "assignee", "technician", "sla", "companyid", "tenant", "approval", "status", "queue"]) assert.ok(H.FORBIDDEN.includes(k), k);
  // words inside the user's text are fine: only FIELD NAMES are forbidden
  const r = rec(H); r.problem = "my ticket priority and assignee words"; assert.deepEqual(J(H.validate(r)), []);
});
test("history: when the fix catalog is loaded only catalog fixes are accepted", () => {
  const cat = fs.readFileSync("public/fix/catalog.js", "utf8"); const ctx = {}; ctx.window = ctx; vm.createContext(ctx); vm.runInContext(cat, ctx); vm.runInContext(SRC, ctx);
  const H = ctx.VDHistory, r = J(H.create({ lang: "en", problem: "x" })); r.id = "h_123456";
  r.fixes = [{ fixId: "dns", shown: true, userConsented: null, userReportedOutcome: null, verification: null }]; assert.deepEqual(J(H.validate(r)), []);
  r.fixes[0].fixId = "format-disk"; assert.ok(H.validate(r).some((e) => /fixes/.test(e)));
});
test("history: the verification vocabulary matches lib/fix/verify.mjs (no drift)", () => { const { H } = load(); assert.deepEqual([...H.VERIFICATION], [...VERIFY_STATUSES]); });

/* ---------- storage: create, list, delete, clear, export ---------- */
test("history storage: save, reload sorted newest-first, delete one, delete all", () => {
  const { H } = load(); const s = mem();
  for (const i of [2, 0, 1]) assert.equal(H.upsert(s, rec(H, i)).ok, true);
  let l = H.load(s); assert.equal(l.error, null); assert.deepEqual(J(l.items.map((x) => x.problem)), ["No sound 2", "No sound 1", "No sound 0"]);
  const upd = J(l.items[0]); upd.outcome = "resolved"; H.upsert(s, upd); l = H.load(s); assert.equal(l.items.length, 3); assert.equal(l.items.find((x) => x.id === upd.id).outcome, "resolved");
  assert.equal(H.remove(s, l.items[0].id).ok, true); assert.equal(H.load(s).items.length, 2);
  assert.equal(H.clear(s).ok, true); assert.equal(s.m.has("vd_history"), false); assert.deepEqual(J(H.load(s)), { items: [], dropped: 0, error: null });
});
test("history storage: at most 50 entries are kept, the newest", () => {
  const { H } = load(); const s = mem(); for (let i = 0; i < 55; i++) H.upsert(s, rec(H, i));
  const l = H.load(s); assert.equal(l.items.length, 50); assert.equal(l.items[0].problem, "No sound 54"); assert.equal(l.items[49].problem, "No sound 5");
});
test("history export: valid JSON with its own schema, only valid records, nothing else", () => {
  const { H } = load(); const items = [rec(H, 1), rec(H, 2), { not: "a record" }];
  const o = JSON.parse(H.exportJSON(items, T0)); assert.equal(o.schema, "velodesk-diagnostic-history-export/1"); assert.equal(o.exportedAt, "2026-11-09T10:00:00.000Z");
  assert.equal(o.items.length, 2); assert.deepEqual(Object.keys(o).sort(), ["exportedAt", "items", "schema"]); o.items.forEach((x) => assert.deepEqual(J(H.validate(x)), []));
  assert.equal(JSON.parse(H.exportJSON([], T0)).items.length, 0);
});

/* ---------- failures and malformed data ---------- */
test("history storage: unavailable storage never throws and says so", () => {
  const { H } = load();
  assert.equal(H.load(null).error, "unavailable"); assert.equal(H.upsert(null, rec(H)).ok, false); assert.equal(H.upsert(null, rec(H)).error, "unavailable");
  assert.equal(H.clear(null).ok, false); assert.equal(H.remove(null, "h_123456").ok, false);
  const throwing = { getItem() { throw new Error("denied"); }, setItem() { throw new Error("denied"); }, removeItem() { throw new Error("denied"); } };
  assert.equal(H.load(throwing).error, "unavailable"); assert.equal(H.upsert(throwing, rec(H)).error, "unavailable"); assert.equal(H.clear(throwing).error, "storage_failed");
  const blocked = load({}).ctx; Object.defineProperty(blocked, "localStorage", { get() { throw new Error("SecurityError"); } });
  assert.equal(blocked.VDHistory.defaultStore(), null);
});
test("history storage: write failures are reported, quota failure keeps the newest half", () => {
  const { H } = load(); const dead = { getItem: () => null, setItem() { throw new Error("QuotaExceededError"); }, removeItem() {} };
  const r = H.upsert(dead, rec(H)); assert.equal(r.ok, false); assert.equal(r.error, "storage_failed");
  const small = mem(); const set = small.setItem; small.setItem = (k, v) => { if (v.length > 2600) throw new Error("QuotaExceededError"); set(k, v); };
  const items = Array.from({ length: 12 }, (_, i) => rec(H, i)); const s = H.save(small, items);
  assert.equal(s.ok, true); assert.ok(s.kept < 12 && s.kept >= 1, "kept " + s.kept); assert.equal(H.load(small).items[0].problem, "No sound 11");
});
test("history storage: malformed localStorage data is handled, never thrown, and invalid entries are dropped", () => {
  const { H } = load();
  for (const raw of ["not json", "{", "{\"a\":1}", "\"str\"", "42", "null"]) { const l = H.load(mem(raw)); assert.deepEqual(J(l.items), []); assert.equal(l.error, "malformed", raw); }
  const good = rec(H, 1), dup = J(good), forged = rec(H, 2, { priority: "High" }), junk = { schema: "velodesk-diagnostic-history/1" }, ticket = { schema: "velodesk-ticket/2" };
  const l = H.load(mem(JSON.stringify([good, dup, forged, junk, ticket, null, 7])));
  assert.equal(l.items.length, 1); assert.equal(l.items[0].id, good.id); assert.equal(l.dropped, 6); assert.equal(l.error, "partly_malformed");
  const s = mem("garbage"); assert.equal(H.upsert(s, rec(H, 3)).ok, true); assert.equal(H.load(s).items.length, 1); // writing replaces the unreadable value
});
test("history storage: an invalid record is never written", () => {
  const { H } = load(); const s = mem(); const bad = rec(H, 1, { assignee: "tech" });
  assert.equal(H.save(s, [bad, rec(H, 2)]).ok, true); assert.equal(JSON.parse(s.m.get("vd_history")).length, 1);
  H.upsert(s, bad); assert.equal(H.load(s).items.length, 1);
});

/* ---------- no network ---------- */
test("history: no network API exists in the module and none is called by any operation", () => {
  assert.ok(!/\b(fetch|XMLHttpRequest|sendBeacon|WebSocket|EventSource|importScripts|navigator\.|new Image|<form|\.submit\()/.test(SRC.replace(/\/\*[\s\S]*?\*\//, "")), "module source mentions a network API");
  const { H, trips } = load(); const s = mem(); const r = H.create({ lang: "en", problem: "x" }); H.addMessage(r, "user", "hello"); H.setScan(r, "OS: x"); H.addFix(r, "dns"); H.markShown(r, "dns"); H.setOutcome(r, "resolved");
  H.upsert(s, r); H.load(s); H.exportJSON(H.load(s).items); H.remove(s, r.id); H.clear(s); H.defaultStore();
  assert.deepEqual(trips, []);
});
test("history: the page's only network call is /api/diagnose and it carries no saved history", () => {
  const app = fs.readFileSync("public/fix/app.js", "utf8"); const calls = app.split("\n").filter((l) => /\bfetch\(/.test(l));
  assert.equal(calls.length, 1); assert.match(calls[0], /fetch\("\/api\/diagnose"/); assert.match(calls[0], /body:JSON\.stringify\(\{history:hist,report:report\|\|"",lang\}\)/);
  assert.ok(!/VDHistory|vd_history|\brec\b/.test(calls[0]));
  assert.ok(!app.includes("vd_history"), "the storage key is private to history.js");
  assert.ok(!/sendBeacon|XMLHttpRequest|WebSocket/.test(app));
});
