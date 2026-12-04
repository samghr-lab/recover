/* Browser test support: real Chromium + the REAL files in public/ + the REAL function code (fake Blobs / fake AI, see coach-harness.mjs).
   NOT real Netlify: no CDN, no response headers from netlify.toml (so no CSP), no real storage latency, no real client IP. */
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { makeInstance, setEnv, blobs, ADMIN_KEY } from "./coach-harness.mjs";

const PUBLIC = path.resolve("public");
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".png": "image/png", ".ico": "image/x-icon", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".json": "application/json" };
export const INSTALL_HELP = "Chromium tests need Playwright with a Chromium browser. Install once: `npm install --no-save playwright` and `npx playwright install chromium`, " +
  "or point VD_PLAYWRIGHT at an existing playwright folder. To skip them on purpose (e.g. a machine without Chromium) set VD_SKIP_BROWSER=1; the skip is then printed, never silent.";

/** Find Playwright WITHOUT adding a dependency to package.json: VD_PLAYWRIGHT, the project, then common global folders. */
export async function loadChromium() {
  const candidates = [process.env.VD_PLAYWRIGHT, process.cwd(), "/opt/npm-tools/node_modules/playwright", path.join(os.homedir(), ".npm-global/lib/node_modules/playwright")].filter(Boolean);
  const tried = [];
  for (const c of candidates) {
    try {
      const req = createRequire(path.join(c.endsWith("playwright") ? path.dirname(c) : c, "noop.js"));
      const pkg = req(c.endsWith("playwright") ? c : "playwright");
      if (pkg && pkg.chromium) return pkg.chromium;
    } catch (e) { tried.push(c + ": " + String(e.message).split("\n")[0]); }
  }
  try { const m = await import("playwright"); if ((m.default || m).chromium) return (m.default || m).chromium; } catch (e) { tried.push("import playwright: " + String(e.message).split("\n")[0]); }
  throw new Error("Playwright not found.\n" + tried.map((t) => "  - " + t).join("\n") + "\n" + INSTALL_HELP);
}

/** A local app: static public/ files + /api/* handled by the real functions. */
export async function startApp() {
  blobs.reset(); setEnv();
  const inst = await makeInstance();
  const requests = []; // diagnostics: every API call the page made
  const inject = {};    // inject.sessions = { status, body } fails the next call to that function once
  const srv = http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://x");
    if (u.pathname.startsWith("/api/")) {
      const name = u.pathname.slice(5);
      const chunks = []; for await (const c of req) chunks.push(c);
      const body = chunks.length ? Buffer.concat(chunks).toString() : undefined;
      if (inject[name]) { const f = inject[name]; delete inject[name]; requests.push(`${req.method} /api/${name} -> ${f.status} (injected failure)`); res.writeHead(f.status, { "content-type": "application/json" }); return res.end(f.body); }
      const headers = { authorization: req.headers.authorization || "" };
      if (req.headers["x-admin-key"]) headers["x-admin-key"] = req.headers["x-admin-key"];
      if (body) headers["content-type"] = "application/json";
      const r = await inst.call(name, { method: req.method, body, headers, query: u.search, ip: "198.51.100.5" });
      requests.push(`${req.method} /api/${name} -> ${r.status}`);
      res.writeHead(r.status, { "content-type": "application/json" }); return res.end(r.text);
    }
    let p = path.join(PUBLIC, decodeURIComponent(u.pathname)); if (p.endsWith(path.sep)) p += "index.html";
    if (!p.startsWith(PUBLIC) || !fs.existsSync(p) || fs.statSync(p).isDirectory()) { res.writeHead(404); return res.end(); }
    res.writeHead(200, { "content-type": MIME[path.extname(p)] || "application/octet-stream" }); res.end(fs.readFileSync(p));
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  return { base: "http://127.0.0.1:" + srv.address().port, inst, requests, inject, adminKey: ADMIN_KEY, close: () => new Promise((r) => srv.close(r)) };
}

/** A browser "device" = its own context (own localStorage), with page errors and console errors collected for diagnostics. */
export async function newDevice(browser, app, notes) {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  page.on("pageerror", (e) => notes.push("pageerror: " + e.message));
  page.on("console", (m) => { if (m.type() === "error") notes.push("console.error: " + m.text()); });
  await page.goto(app.base + "/coach/");
  return { ctx, page };
}
export const token = (page) => page.evaluate(() => localStorage.getItem("ip_token"));
export const apiStatus = (page, name) => page.evaluate(async (n) => (await fetch("/api/" + n, { headers: { authorization: "Bearer " + localStorage.getItem("ip_token") } })).status, name);
export async function uiLogin(page, email = "t@x.com", pw = "correct horse battery") {
  await page.click("#tab-login"); await page.fill("#f-email", email); await page.fill("#f-pass", pw);
  await page.click("#auth-submit");
  await page.waitForSelector("#logout:visible", { timeout: 8000 });
}
export async function seedUser(app, email = "t@x.com", pw = "correct horse battery") {
  const r = await app.inst.call("register", { body: { name: "Test User", email, password: pw }, ip: "198.51.100.5" });
  if (r.status !== 201) throw new Error("seed register failed: " + r.status + " " + r.text);
}
/** Saves a screenshot + state when a test fails, so the failure can be reproduced and looked at. */
export async function dumpFailure(name, devices, app, notes, err) {
  const dir = path.join(os.tmpdir(), "vd-browser-failures"); fs.mkdirSync(dir, { recursive: true });
  const lines = [`TEST: ${name}`, `ERROR: ${err && err.message}`, "", "API calls:", ...app.requests.map((r) => "  " + r), "", "Browser notes:", ...notes.map((n) => "  " + n)];
  let i = 0;
  for (const d of devices) {
    try {
      const f = path.join(dir, name.replace(/[^a-z0-9]+/gi, "_").slice(0, 60) + `-device${++i}.png`);
      await d.page.screenshot({ path: f }); lines.push("", `device ${i}: screenshot ${f}`, `  url: ${d.page.url()}`, `  token present: ${!!(await token(d.page))}`, `  #auth-error: ${JSON.stringify(await d.page.locator("#auth-error").textContent().catch(() => null))}`);
    } catch (e) { lines.push(`device ${i}: could not capture (${e.message})`); }
  }
  const f = path.join(dir, name.replace(/[^a-z0-9]+/gi, "_").slice(0, 60) + ".txt"); fs.writeFileSync(f, lines.join("\n"));
  return f + "\n" + lines.join("\n");
}
