import test from "node:test"; import assert from "node:assert/strict";
import fs from "node:fs"; import path from "node:path"; import vm from "node:vm";
import { validateTicket, ticketVersion, buildTicket, newReportId } from "../lib/business/ticket.mjs";

/* Personal and Business share engines (lib/fix) but never workflows. These tests read the real source and fail if the boundary is crossed. */
const ROOT = process.cwd();
const walk = (d, out = []) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { if (e.name === "node_modules" || e.name.startsWith(".")) continue; const p = path.join(d, e.name); e.isDirectory() ? walk(p, out) : out.push(p); } return out; };
const rel = (p) => path.relative(ROOT, p).split(path.sep).join("/");
const CODE = /\.(m?js|html)$/;
const IMPORT_RES = [/\bfrom\s*["']([^"']+)["']/g, /\bimport\s*["']([^"']+)["']/g, /\bimport\s*\(\s*["']([^"']+)["']\s*\)/g, /\brequire\s*\(\s*["']([^"']+)["']\s*\)/g, /<script[^>]*\ssrc=["']([^"']+)["']/g];
const importsOf = (src) => { const out = []; for (const re of IMPORT_RES) { re.lastIndex = 0; let m; while ((m = re.exec(src))) out.push(m[1]); } return out; };
function resolveSpec(from, spec, files) {
  let base;
  if (spec.startsWith("/")) base = spec.slice(1).replace(/^/, "public/"); // browser absolute path: /fix/app.js -> public/fix/app.js
  else if (spec.startsWith(".")) base = path.posix.join(path.posix.dirname(from), spec);
  else return null; // bare / node: specifiers are not project files
  for (const c of [base, base + ".js", base + ".mjs", base + "/index.js"]) if (files.has(c)) return c;
  return base;
}
const isBusiness = (f) => f.startsWith("lib/business/");
const isTest = (f) => f.startsWith("tests/");
const isPersonalOrShared = (f) => !isBusiness(f) && !isTest(f) && !f.startsWith("tools/");
/* files: Map(relative path -> source). Returns a list of boundary violations. */
export function violations(files) {
  const bad = [], graph = new Map();
  for (const [f, src] of files) graph.set(f, importsOf(src).map((s) => resolveSpec(f, s, files)).filter(Boolean));
  const reach = (start) => { const seen = new Set(), st = [start]; while (st.length) { const x = st.pop(); for (const y of graph.get(x) || []) if (!seen.has(y)) { seen.add(y); st.push(y); } } return seen; };
  for (const f of files.keys()) {
    const r = reach(f);
    if (isPersonalOrShared(f)) {
      for (const y of r) { if (isBusiness(y)) bad.push(f + " reaches Business module " + y); if (isTest(y)) bad.push(f + " reaches test helper " + y); }
    }
    if (isBusiness(f)) for (const y of r) { if (y.startsWith("public/") || y.startsWith("netlify/")) bad.push(f + " depends on Personal/runtime file " + y); if (isTest(y)) bad.push(f + " depends on test code " + y); }
  }
  // nothing but tests may import the Business modules (they are not wired to any page or endpoint yet)
  return [...new Set(bad)];
}
const real = new Map(walk(ROOT).filter((p) => CODE.test(p) && !p.includes("/fixtures/")).map((p) => [rel(p), fs.readFileSync(p, "utf8")]));

test("boundary: the project scan sees the files it must guard", () => {
  for (const f of ["public/fix/app.js", "public/fix/history.js", "netlify/functions/diagnose.js", "lib/fix/catalog.mjs", "lib/business/ticket.mjs", "lib/business/servicedesk-adapter.mjs", "lib/business/servicedesk-model.mjs", "lib/business/fix-registry.mjs", "lib/business/agent-permit-contract.mjs", "tests/helpers/servicedesk-fake.mjs", "tests/helpers/agent-permit-fake.mjs"]) assert.ok(real.has(f), f);
  assert.ok(![...real.keys()].some((f) => f === "lib/business/servicedesk-fake.mjs"), "the fake must live under tests/ only");
});
test("boundary: no Personal / shared / runtime file can reach a Business module or a test helper (direct or through other files)", () => {
  assert.deepEqual(violations(real), []);
});
test("boundary: Business modules depend only on the shared engines, never on Personal files, pages or functions", () => {
  for (const f of real.keys()) if (isBusiness(f)) for (const s of importsOf(real.get(f))) assert.ok(s.startsWith("./") || s.startsWith("../fix/") || s.startsWith("node:") || s === "../limits/approval-window.mjs" /* the ONE shared leaf (imports nothing) holding the approval window parameter */, f + " imports " + s);
  for (const f of real.keys()) if (isBusiness(f)) assert.ok(!/history\.js|VDHistory|diagnostic-history/.test(real.get(f)), f + " must not know about the Personal history");
});
test("boundary: the checker itself catches a crossing (negative tests on synthetic projects)", () => {
  const ok = new Map([["public/fix/app.js", "const x = 1;"], ["lib/business/ticket.mjs", 'import { a } from "../fix/util.mjs";'], ["lib/fix/util.mjs", "export const a = 1;"], ["tests/t.mjs", 'import "../lib/business/ticket.mjs";']]);
  assert.deepEqual(violations(ok), []);
  const cases = {
    "a function imports a Business module": { "netlify/functions/diagnose.js": 'import { buildTicket } from "../../lib/business/ticket.mjs";', "lib/business/ticket.mjs": "" },
    "shared core imports Business": { "lib/fix/verify.mjs": 'import "../business/lifecycle.mjs";', "lib/business/lifecycle.mjs": "" },
    "indirect: app -> util -> Business": { "public/fix/app.js": 'import "./util.js";', "public/fix/util.js": 'import "../../lib/business/policy.mjs";', "lib/business/policy.mjs": "" },
    "dynamic import": { "public/fix/app.js": 'const m = await import("../../lib/business/ticket.mjs");', "lib/business/ticket.mjs": "" },
    "require": { "netlify/functions/x.js": 'const t = require("../../lib/business/ticket.mjs");', "lib/business/ticket.mjs": "" },
    "page script tag": { "public/fix/index.html": '<script src="/fix/b.js"></script>', "public/fix/b.js": 'import "../../lib/business/ticket.mjs";', "lib/business/ticket.mjs": "" },
    "production imports the fake": { "netlify/functions/x.js": 'import "../../tests/helpers/servicedesk-fake.mjs";', "tests/helpers/servicedesk-fake.mjs": "" },
    "Business imports the Personal history": { "lib/business/ticket.mjs": 'import "../../public/fix/history.js";', "public/fix/history.js": "" },
    "Business imports a function": { "lib/business/policy.mjs": 'import "../../netlify/functions/_lib.js";', "netlify/functions/_lib.js": "" },
  };
  for (const [name, o] of Object.entries(cases)) assert.notDeepEqual(violations(new Map(Object.entries(o))), [], name);
});
test("boundary: Personal runtime files contain no ticket / company / Service Desk workflow code", () => {
  const RE = /companyId|service\s?desk|servicedesk|buildTicket|createTicket|submitTicket|velodesk-ticket|externalRef|createSubmitter|firstLineStep|actionStep|mapPriority/i;
  const personal = [...real.keys()].filter((f) => (f.startsWith("public/fix/") && f !== "public/fix/history.js") || f.startsWith("netlify/functions/") || f === "tools/build-fix.mjs");
  assert.ok(personal.length >= 8);
  for (const f of personal) assert.ok(!RE.test(real.get(f)), f + " mentions " + (real.get(f).match(RE) || [])[0]);
  // there is no endpoint that could create a ticket, for anyone
  for (const f of [...real.keys()].filter((x) => x.startsWith("netlify/functions/"))) assert.ok(!/ticket/i.test(real.get(f)), f);
});
test("boundary: the history module only NAMES ticket/company concepts to forbid them", () => {
  const src = real.get("public/fix/history.js"); const m = /const FORBIDDEN = \[([^\]]*)\]/.exec(src); assert.ok(m, "FORBIDDEN list present");
  const names = m[1].match(/"([^"]+)"/g).map((x) => x.slice(1, -1));
  for (const n of ["ticket", "priority", "assignee", "technician", "sla", "companyid", "tenant", "approval", "workspace", "externalref"]) assert.ok(names.includes(n), n);
  assert.ok(!/companyId|servicedesk/i.test(src.replace(m[0], "")), "no other use of company / Service Desk terms");
});

/* ---------- the two data models reject each other ---------- */
const VH = (() => { const ctx = {}; ctx.window = ctx; vm.createContext(ctx); vm.runInContext(fs.readFileSync("public/fix/history.js", "utf8"), ctx); return ctx.VDHistory; })();
/* The module runs in a vm realm: copy its error list into THIS realm, otherwise deepEqual/notDeepEqual against [] compare across realms and prove nothing. */
const H = { create: (o) => JSON.parse(JSON.stringify(VH.create(o))), validate: (x) => Array.from(VH.validate(x), String) };
const ai = async () => ({ category: "Other", impact: {}, evidence: [] });
test("boundary: a Personal history record is not a ticket, and a ticket is not a history record", async () => {
  const rec = H.create({ problem: "My PC is slow", lang: "en" }); assert.deepEqual(H.validate(rec), []);
  assert.equal(ticketVersion(rec), 0); assert.notDeepEqual(validateTicket(rec), []);
  const t = await buildTicket({ reportId: newReportId(), workspace: { companyId: "acme-corp" }, description: "x problem", conversation: [], now: "2026-11-10T08:00:00Z" }, ai);
  assert.deepEqual(validateTicket(t), []); assert.notDeepEqual(H.validate(t), []);
  const v1 = JSON.parse(fs.readFileSync("tests/fixtures/ticket-v1.json", "utf8")); assert.notDeepEqual(H.validate(v1), []);
  // a history record cannot be turned into a ticket by adding fields, nor a ticket smuggled into history
  for (const extra of [{ ticket: {} }, { priority: "High" }, { assignee: "tech" }, { sla: {} }, { companyId: "acme-corp" }, { workspace: { companyId: "acme-corp" } }, { status: "new" }, { approval: "approved" }, { externalRef: {} }])
    assert.notDeepEqual(H.validate({ ...rec, ...extra }), [], JSON.stringify(extra));
  assert.notDeepEqual(H.validate({ ...rec, fixes: [{ fixId: "dns", approval: "approved" }] }), [], "nested ticket-like fields are rejected too");
});
test("boundary: Business ticket creation still needs a company, so a Personal conversation can never become a ticket by accident", async () => {
  const rec = H.create({ problem: "My PC is slow", lang: "en" });
  await assert.rejects(() => buildTicket({ description: rec.problem.text, conversation: rec.conversation }, ai), /company/i);
  await assert.rejects(() => buildTicket(rec, ai));
});
test("boundary: Personal history is never part of any request body to the server", () => {
  const app = real.get("public/fix/app.js");
  const fetches = app.match(/fetch\([^;]*;/g) || []; assert.equal(fetches.length, 1); assert.match(fetches[0], /\/api\/diagnose/);
  assert.ok(!/VDHistory|vd_history|\bH\./.test(fetches[0]), "the request must not reference the saved history");
  for (const f of [...real.keys()].filter((x) => x.startsWith("netlify/functions/"))) assert.ok(!/vd_history|diagnostic-history/.test(real.get(f)), f + " must not know the history");
});
