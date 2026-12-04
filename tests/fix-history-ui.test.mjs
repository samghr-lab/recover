/* Real-browser check (Chromium via Playwright, local static server, /api/diagnose mocked, service workers blocked).
   It proves the history UI works in the actual page and that NOTHING from the saved history leaves the browser.
   If Playwright is not installed the tests are reported as SKIPPED, never as passed. */
import test from "node:test"; import assert from "node:assert/strict";
import http from "node:http"; import fs from "node:fs"; import path from "node:path"; import { createRequire } from "node:module";
let chromium = null; try { ({ chromium } = createRequire(import.meta.url)("playwright")); } catch { /* skipped below */ }
const skip = chromium ? false : "playwright is not installed";
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".png": "image/png", ".json": "application/json", ".ico": "image/x-icon", ".svg": "image/svg+xml" };
const ROOT = path.resolve("public");
function serve() {
  return new Promise((res) => { const s = http.createServer((q, r) => {
    let p = decodeURIComponent(new URL(q.url, "http://x").pathname); if (p.endsWith("/")) p += "index.html";
    const f = path.join(ROOT, p); if (!f.startsWith(ROOT) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { r.writeHead(404); return r.end("nf"); }
    r.writeHead(200, { "Content-Type": MIME[path.extname(f)] || "application/octet-stream" }); fs.createReadStream(f).pipe(r);
  }).listen(0, "127.0.0.1", () => res({ s, base: "http://127.0.0.1:" + s.address().port })); });
}
const QUESTION = { status: "question", question: "Wi-Fi or cable?", options: ["Wi-Fi", "Cable"] };
const DIAG = { status: "diagnosis", title: "DNS cache problem", cause: "stale DNS cache", explain: "Clearing the cache usually fixes this.", confidence: "high", microSteps: [], fixId: "dns" };
async function session(opts = {}) {
  const { s, base } = await serve(); const browser = await chromium.launch();
  const ctx = await browser.newContext({ serviceWorkers: "block", acceptDownloads: true, ...(opts.ctx || {}) });
  if (opts.init) await ctx.addInitScript(opts.init);
  const page = await ctx.newPage(); const reqs = [], errs = []; let n = 0;
  page.on("pageerror", (e) => errs.push(String(e))); page.on("console", (m) => { if (m.type() === "error" && !/Failed to load resource/.test(m.text())) errs.push(m.text()); });
  page.on("request", (r) => { if (!r.url().startsWith(base + "/assets/") && !r.url().startsWith(base + "/fix/")) reqs.push({ url: r.url(), method: r.method(), body: r.postData() || "" }); else if (r.method() !== "GET") reqs.push({ url: r.url(), method: r.method(), body: r.postData() || "" }); });
  await page.route("**/api/diagnose", (route) => route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(opts.replies ? opts.replies[Math.min(n++, opts.replies.length - 1)] : (n++ === 0 ? QUESTION : DIAG)) }));
  await page.goto(base + "/fix/"); await page.waitForSelector("#txt");
  return { page, reqs, errs, base, close: async () => { await browser.close(); s.close(); } };
}
const stored = (page) => page.evaluate(() => { try { return JSON.parse(localStorage.getItem("vd_history") || "null"); } catch { return "BAD"; } });

test("ui: a diagnosis is saved locally; nothing from the saved history is ever sent anywhere", { skip, timeout: 60000 }, async () => {
  const S = await session();
  try {
    await S.page.fill("#txt", "Sites do not load"); await S.page.click("#go"); await S.page.click("#chat .opts button >> nth=0");
    await S.page.waitForSelector("#chat .card"); await S.page.click("#chat .card button:has-text('Show the fix')");
    await S.page.click("#chat .card button:has-text('No, still broken')");
    const h = await stored(S.page); assert.equal(h.length, 1); const r = h[0];
    assert.equal(r.schema, "velodesk-diagnostic-history/1"); assert.equal(r.problem, "Sites do not load"); assert.equal(r.outcome, "unresolved");
    assert.deepEqual(r.conversation.map((m) => m.role), ["user", "ai", "user", "ai"]); assert.equal(r.fixes[0].fixId, "dns"); assert.equal(r.fixes[0].shown, true); assert.equal(r.fixes[0].userConsented, null);
    for (const k of ["ticket", "priority", "assignee", "sla", "companyId", "status", "approval"]) assert.ok(!(k in r), k);
    const posts = S.reqs.filter((q) => q.method === "POST"); assert.equal(posts.length, 2); // the two diagnose calls, nothing else
    for (const q of S.reqs) assert.ok(q.url.startsWith(S.base) && /\/api\/diagnose$/.test(q.url) || q.method === "GET" && q.url.startsWith(S.base), q.method + " " + q.url);
    for (const q of posts) { assert.deepEqual(Object.keys(JSON.parse(q.body)).sort(), ["history", "lang", "report"]); assert.ok(!q.body.includes("velodesk-diagnostic-history") && !q.body.includes(r.id) && !q.body.includes("vd_history")); }
    assert.ok(S.reqs.every((q) => !q.url.includes(r.id)), "history id leaked into a URL"); assert.deepEqual(S.errs, []);
    await S.page.waitForSelector("#hist-list .pill"); assert.equal(await S.page.locator("#hist-list .pill").innerText(), "Not solved");
  } finally { await S.close(); }
});
test("ui: history survives a reload, can be exported, deleted, and cleared (two clicks)", { skip, timeout: 60000 }, async () => {
  const S = await session({ replies: [DIAG] });
  try {
    for (const w of ["First problem", "Second problem"]) { await S.page.fill("#txt", w); await S.page.click("#go"); await S.page.waitForSelector("#chat .card"); await S.page.click("#reset"); }
    await S.page.reload(); await S.page.waitForSelector("#hist-list .row"); assert.equal(await S.page.locator("#hist-list .row").count(), 2);
    const [dl] = await Promise.all([S.page.waitForEvent("download"), S.page.click("#hist-export")]);
    assert.equal(dl.suggestedFilename(), "velodesk-history.json"); const o = JSON.parse(fs.readFileSync(await dl.path(), "utf8"));
    assert.equal(o.schema, "velodesk-diagnostic-history-export/1"); assert.equal(o.items.length, 2);
    await S.page.click("#hist-list .row >> nth=0 >> button"); assert.equal(await S.page.locator("#hist-list .row").count(), 1); assert.equal((await stored(S.page)).length, 1);
    await S.page.click("#hist-clear"); assert.equal((await stored(S.page)).length, 1, "one click must not delete"); assert.match(await S.page.locator("#hist-clear").innerText(), /again/i);
    await S.page.click("#hist-clear"); assert.equal(await stored(S.page), null); assert.equal(await S.page.locator("#hist-list .row").count(), 0);
    assert.equal(S.reqs.filter((q) => q.method === "POST").every((q) => /\/api\/diagnose$/.test(q.url)), true); assert.deepEqual(S.errs, []);
  } finally { await S.close(); }
});
test("ui: if localStorage is blocked, or writes fail, the diagnosis still works and the user is told", { skip, timeout: 60000 }, async () => {
  for (const [name, init, msg] of [
    ["blocked", () => { Object.defineProperty(window, "localStorage", { get() { throw new Error("SecurityError"); } }); }, /blocking local storage/],
    ["write fails", () => { const s = Storage.prototype.setItem; Storage.prototype.setItem = function (k, v) { if (k === "vd_history") throw new Error("QuotaExceededError"); return s.call(this, k, v); }; }, /Could not save/],
  ]) {
    const S = await session({ init, replies: [DIAG] });
    try {
      await S.page.fill("#txt", "No sound"); await S.page.click("#go"); await S.page.waitForSelector("#chat .card", { timeout: 15000 });
      assert.match(await S.page.locator("#hist-msg").innerText(), msg, name); assert.deepEqual(S.errs, [], name);
    } finally { await S.close(); }
  }
});
test("ui: corrupted history in localStorage is ignored with a notice and does not break the page", { skip, timeout: 60000 }, async () => {
  const S = await session({ init: () => { try { if (!localStorage.getItem("vd_history")) localStorage.setItem("vd_history", "{{{not json"); } catch { /* none */ } } });
  try {
    await S.page.waitForSelector("#hist-list"); assert.equal(await S.page.locator("#hist-list .row").count(), 0); assert.match(await S.page.locator("#hist-msg").innerText(), /unreadable and were ignored/); assert.deepEqual(S.errs, []);
    await S.page.fill("#txt", "Slow PC"); await S.page.click("#go"); await S.page.waitForSelector("#chat .opts"); const h = await stored(S.page); assert.equal(h.length, 1); assert.equal(h[0].problem, "Slow PC");
  } finally { await S.close(); }
});
test("ui: the history section is localized (FR, AR with RTL) and states it is not a ticket and never uploaded", { skip, timeout: 60000 }, async () => {
  const S = await session();
  try {
    assert.match(await S.page.locator("#hist .note").first().innerText(), /never uploaded.*not a support ticket/i);
    await S.page.click(".lang button[data-lang=fr]"); assert.match(await S.page.locator("#hist-h").innerText(), /historique/i); assert.match(await S.page.locator("#hist .note").first().innerText(), /ticket/i);
    await S.page.click(".lang button[data-lang=ar]"); assert.match(await S.page.locator("#hist-h").innerText(), /سجل/); assert.equal(await S.page.evaluate(() => document.documentElement.dir), "rtl");
    assert.deepEqual(S.errs, []);
  } finally { await S.close(); }
});
