import test from "node:test";import assert from "node:assert/strict";
import fs from "node:fs";import vm from "node:vm";import crypto from "node:crypto";import { spawnSync } from "node:child_process";
import { CATALOG, IDS, byId } from "../lib/fix/catalog.mjs";
const ps = fs.readFileSync("public/fix/VeloDesk-Agent.ps1", "utf8");
const app = fs.readFileSync("public/fix/app.js", "utf8");
const cat = (() => { const c = { window: {} }; vm.createContext(c); vm.runInContext(fs.readFileSync("public/fix/catalog.js", "utf8"), c); return c.window.VDFixCatalog; })();
const unq = (s) => s.replace(/''/g, "'");
test("generated files are up to date with lib/fix/catalog.mjs (run: node tools/build-fix.mjs)", () => {
  const r = spawnSync(process.execPath, ["tools/build-fix.mjs", "--check"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr + r.stdout);
});
test("the repair list is exactly the 8 reviewed fixes (no silent expansion)", () => {
  assert.deepEqual([...IDS], ["dns", "network", "slow", "audio", "explorer", "sfc", "printer", "update"]);
  assert.equal(new Set(IDS).size, IDS.length);
});
test("agent: each fix's displayed command text equals the catalog command", () => {
  for (const f of CATALOG) {
    const m = ps.match(new RegExp("^ " + f.id + "=@\\{a=\\$(true|false);d='((?:[^']|'')*)';c='((?:[^']|'')*)'\\}$", "im"));
    assert.ok(m, "table row for " + f.id);
    assert.equal(unq(m[3]), f.cmd, f.id + " command");
    assert.equal(unq(m[2]), f.desc, f.id + " description");
    assert.equal(m[1].toLowerCase() === "true", f.admin, f.id + " admin flag");
  }
});
test("agent: executes the displayed text itself (script block built from $x.c), with no separate run-block", () => {
  assert.ok(ps.includes("foreach($st in ($x.c -split '; '))") && ps.includes("[scriptblock]::Create($st)")); // steps = displayed text split at '; ' (see fix-phase1a tests)
  assert.ok(ps.includes('Write-Host "Exact command: $($x.c)"'));
  assert.ok(!/\br=\{/.test(ps), "old separate r={...} blocks must not exist");
  const shown = ps.indexOf('Exact command: $($x.c)'), yes = ps.indexOf("Type YES"), run = ps.indexOf("[scriptblock]::Create");
  assert.ok(shown < yes && yes < run, "order: show command -> ask YES -> run");
});
test("agent: admin check happens before the YES prompt; ValidateSet = scan + catalog ids", () => {
  assert.ok(ps.indexOf("IsAdmin)") < ps.indexOf("Read-Host"));
  const vs = ps.match(/ValidateSet\(([^)]*)\)/)[1].split(",").map((s) => s.replace(/'/g, "").trim());
  assert.deepEqual(vs, ["scan", ...IDS]);
});
test("agent: no restore point / no verification are claimed (Phase 1 items stay honestly absent)", () => {
  assert.ok(!/Checkpoint-Computer/.test(ps));
});
test("agent: header documents the connections made by the scan", () => {
  for (const s of ["8.8.8.8", "example.com", "https://www.microsoft.com"]) assert.ok(ps.includes(s), s);
  for (const s of ["Test-Connection", "Resolve-DnsName", "Invoke-WebRequest"]) assert.ok(ps.includes(s), "scan really uses " + s);
});
test("browser catalog: carries no pre-signing hash (B1); manual commands and admin flags equal the catalog", () => {
  assert.equal(cat.agentSha, undefined, "B1: no pre-signing hash in the generated catalog; the hash lives in the sealed MANIFEST");
  assert.deepEqual([...cat.ids], [...IDS]);
  for (const f of CATALOG) { assert.equal(cat.fixes[f.id].manual, f.cmd); assert.equal(cat.fixes[f.id].admin, f.admin); }
});
test("app.js: no hard-coded agent hash or command list; every language names every fix", () => {
  assert.ok(!/[0-9A-F]{64}/.test(app), "no literal SHA in app.js");
  assert.ok(app.includes("VDFixCatalog") && !/ipconfig \/flushdns/.test(app));
  const blocks = [...app.matchAll(/fixes:\{([^}]*)\}/g)].map((m) => m[1]);
  assert.equal(blocks.length, 3);
  for (const b of blocks) for (const id of IDS) assert.ok(new RegExp("\\b" + id + ":").test(b), id);
});
test("page loads catalog.js before app.js; service worker caches it", () => {
  const h = fs.readFileSync("public/fix/index.html", "utf8");
  assert.ok(h.indexOf("/fix/catalog.js") > 0 && h.indexOf("/fix/catalog.js") < h.indexOf("/fix/app.js"));
  assert.ok(fs.readFileSync("public/fix/sw.js", "utf8").includes("/fix/catalog.js"));
});
test("server catalog matches", async () => {
  const s = await import("../netlify/functions/_catalog.js");
  assert.deepEqual([...s.IDS], [...IDS]);
  for (const f of CATALOG) assert.ok(s.HINTS.includes(f.id + "=" + f.when));
});
test("privacy page exists in EN, FR and AR and mentions Gemini, the IP counter and the scan connections in each", () => {
  const h = fs.readFileSync("public/fix/privacy.html", "utf8");
  for (const l of ["en", "fr", "ar"]) {
    const m = h.match(new RegExp('<div class="pl" lang="' + l + '"[\\s\\S]*?</div>\\s*(?=<div class="pl"|</div><script)'));
    assert.ok(m, l + " block"); const t = m[0];
    for (const w of ["Gemini", "Netlify Blobs", "8.8.8.8", "example.com", "microsoft.com"]) assert.ok(t.includes(w), l + " mentions " + w);
    assert.ok(!/\b(30|60|90) (days|jours)|يوم/.test(t.replace(/\d+ ?نوفمبر/g, "")), l + ": no invented retention period");
  }
});
