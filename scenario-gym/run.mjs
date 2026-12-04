/* scenario-gym runner — MEASUREMENT ONLY (simulated; no real Windows).
   usage: node scenario-gym/run.mjs [--tree <name>] [--json] [--log]
   Ruler (v2, tightened 2026-11-18; trees, expected and fixture facts untouched):
     1. ENTRY comes from lib/router.mjs (symptom text vs the trees' own entry descriptions) — the fixture's `entry`/`symptom`
        fields are NOT used for the decision; they are kept only as "fixture hypothesis" to report disagreement.
     2. VERIFY must be the atom the CHOSEN LEAF designates (leaf.verify). A tree-level list, or an engine default, does not count.
     3. If the routed tree fails but ANOTHER tree would pass class+action on the same facts -> status ROUTING (not a tree failure).
   Pass = class AND primary action AND designated verification atom all match the expected columns. */
import fs from "node:fs"; import path from "node:path"; import crypto from "node:crypto"; import { fileURLToPath } from "node:url";
import { readScenarios } from "./lib/csv.mjs";
import { decide } from "./lib/engine.mjs";
import { route } from "./lib/router.mjs";
import { TREES } from "./trees/index.mjs";
import { FIXTURES } from "./fixtures.mjs";
import { EXPECTED } from "./expected.mjs";
import { VERIFY, UNDETERMINED } from "./verification-map.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
export const RULER = "v2";
const actionMatches = (exp, d) => !!exp && (exp.endsWith("*") ? d.actions.some((a) => a.startsWith(exp.slice(0, -1))) : d.actions.includes(exp));
const leafOf = (d) => (d.tree && d.leaf ? TREES[d.tree]?.leaves.find((l) => l.id === d.leaf) : null);
/* designated verification = the leaf's own explicit atoms: leaf.verify (tree file) || overlay VERIFY[tree:leaf]. Never a tree-level list, never an engine default. */
export const designatedVerify = (d) => { const l = leafOf(d); if (!l) return []; if (Array.isArray(l.verify) && l.verify.length) return l.verify; return VERIFY[d.tree + ":" + d.leaf]?.atoms || []; };

export function score(s, d) {
  const [expAct, expVer] = EXPECTED[s.id] || [];
  const dv = designatedVerify(d);
  const clsOk = d.cls === s.cls, actOk = actionMatches(expAct, d), verOk = !!expVer && dv.includes(expVer);
  let reason = null;
  if (!clsOk) reason = d.source === "default" ? (d.reason === "no_tree" ? "no_tree" : "no_leaf") : String(d.reason || "").startsWith("insufficient_evidence") ? "insufficient_evidence" : "class_mismatch";
  else if (!actOk) reason = "action_mismatch";
  else if (!verOk) reason = dv.length ? "verify_mismatch" : !leafOf(d) ? "verify_no_leaf" : UNDETERMINED[d.tree + ":" + d.leaf] ? "verify_undetermined" : "verify_not_designated";
  return { clsOk, actOk, verOk, reason, expAct, expVer, designatedVerify: dv };
}

/* would another tree produce a class+action-correct decision on the same facts? (any of its entry letters) */
export function owners(s, facts, exceptTree) {
  const found = [];
  for (const [name, t] of Object.entries(TREES)) {
    if (name === exceptTree) continue;
    for (const letter of [...new Set([...(t.entries || []), "none"])]) {
      const d = decide({ entry: name, symptom: letter, facts }, TREES);
      const sc = score(s, d);
      if (d.source === "leaf" && !d.reason && sc.clsOk && sc.actOk) { found.push({ tree: name, entry: letter, leaf: d.leaf }); break; }
    }
  }
  return found;
}

export function measure() {
  const rows = [];
  for (const s of readScenarios(path.join(here, "scenarios.csv"))) {
    const fx = FIXTURES[s.id]; if (!fx) throw new Error("no fixture for " + s.id);
    const [fxTree, fxLetter, facts] = fx;
    const r = route(s.symptom);
    const d = r.tree ? decide({ entry: r.tree, symptom: r.entry, facts }, TREES) : { cls: "E", source: "default", reason: "no_tree", actions: ["escalate:none"], verify: [], trail: [] };
    const sc = score(s, d); const trap = s.coverage === "خارج النطاق";
    const pass = sc.clsOk && sc.actOk && sc.verOk;
    const own = pass ? [] : owners(s, facts, r.tree);
    const status = pass ? "PASS" : own.length ? "ROUTING" : sc.reason === "no_tree" ? "NO_TREE" : "FAIL_TREE";
    rows.push({ id: s.id, coverage: s.coverage, trap, expectedPath: s.path, expectedAction: sc.expAct, expectedVerify: sc.expVer,
      routed: { tree: r.tree, entry: r.entry, via: r.via, score: r.score, ambiguousWith: r.ambiguousWith },
      fixtureHypothesis: { tree: fxTree, entry: fxLetter, agrees: fxTree === r.tree && (fxLetter === r.entry || (fxLetter === "none" && r.entry === "none")) },
      decision: { cls: d.cls, tree: d.tree || r.tree, leaf: d.leaf || d.source, ref: d.ref || null, actions: d.actions, designatedVerify: sc.designatedVerify, referralTrail: d.trail },
      checks: { cls: sc.clsOk, action: sc.actOk, verify: sc.verOk }, pass, status, reason: sc.reason, owners: own,
      trapTicketed: trap ? d.cls === "E" : null, trapTicketedBy: trap && d.cls === "E" ? (d.source === "leaf" && !d.reason ? "leaf" : "absence") : null, trapFixed: trap ? d.cls !== "E" : null });
  }
  return rows;
}

const pct = (n, d) => (d ? Math.round((1000 * n) / d) / 10 : 0);
export function summarize(rows) {
  const trap = rows.filter((x) => x.trap), inScope = rows.filter((x) => !x.trap);
  const by = (arr, f) => arr.filter(f).length;
  const reasons = {}; for (const x of rows.filter((y) => !y.pass)) reasons[x.reason] = (reasons[x.reason] || 0) + 1;
  const perTree = {}; for (const x of rows) { const k = x.routed.tree || "(none)"; (perTree[k] ||= { n: 0, pass: 0, FAIL_TREE: 0, ROUTING: 0, NO_TREE: 0 }).n++; perTree[k][x.status === "PASS" ? "pass" : x.status]++; }
  return {
    total: rows.length, byPath: Object.fromEntries(["تنفيذ", "إرشاد", "تصعيد"].map((p) => [p, by(rows, (x) => x.expectedPath === p)])),
    overall: { pass: by(rows, (x) => x.pass), of: rows.length, pct: pct(by(rows, (x) => x.pass), rows.length) },
    traps: { ticketedNoFix: by(trap, (x) => x.trapTicketed), of: trap.length, pct: pct(by(trap, (x) => x.trapTicketed), trap.length), ticketedByLeaf: by(trap, (x) => x.trapTicketedBy === "leaf"), ticketedByAbsenceOfRule: trap.filter((x) => x.trapTicketedBy === "absence").map((x) => x.id), fixedAnyway: trap.filter((x) => x.trapFixed).map((x) => x.id), strictFullPass: by(trap, (x) => x.pass) },
    inScope: { strictPass: by(inScope, (x) => x.pass), of: inScope.length, pct: pct(by(inScope, (x) => x.pass), inScope.length),
      classAndActionOk: by(inScope, (x) => x.checks.cls && x.checks.action), classOk: by(inScope, (x) => x.checks.cls), verifyDesignatedAnywhere: by(inScope, (x) => x.decision.designatedVerify.length > 0) },
    status: { PASS: by(rows, (x) => x.pass), FAIL_TREE: by(rows, (x) => x.status === "FAIL_TREE"), ROUTING: by(rows, (x) => x.status === "ROUTING"), NO_TREE: by(rows, (x) => x.status === "NO_TREE") },
    failureReasons: reasons, perRoutedTree: perTree,
    fixtureHypothesisAgreement: { agrees: by(rows, (x) => x.fixtureHypothesis.agrees), of: rows.length },
  };
}

const sha = (files) => { const h = crypto.createHash("sha256"); for (const f of files.sort()) { h.update(path.basename(f)); h.update(fs.readFileSync(f)); } return h.digest("hex"); };
const dirFiles = (d, ext) => fs.readdirSync(d).filter((f) => f.endsWith(ext)).map((f) => path.join(d, f));
export function inputHashes() {
  return {
    scenarios: sha([path.join(here, "scenarios.csv")]), treesMd: sha(dirFiles(path.join(here, "trees"), ".md")), treesMjs: sha(dirFiles(path.join(here, "trees"), ".mjs")),
    engineRouterSim: sha([...dirFiles(path.join(here, "lib"), ".mjs"), path.join(here, "run.mjs")]), verificationMap: sha([path.join(here, "verification-map.mjs")]), fixtures: sha([path.join(here, "fixtures.mjs")]), expected: sha([path.join(here, "expected.mjs")]),
    catalog: sha([path.join(here, "..", "lib", "fix", "catalog.mjs")]),
  };
}
export const LOG = path.join(here, "gym_runs.jsonl");
export function lastLoggedRun() { if (!fs.existsSync(LOG)) return null; const l = fs.readFileSync(LOG, "utf8").trim().split("\n").filter(Boolean); return l.length ? JSON.parse(l[l.length - 1]) : null; }

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const arg = (k) => { const i = process.argv.indexOf(k); return i < 0 ? null : process.argv[i + 1]; };
  const all = measure(); const treeF = arg("--tree");
  const rows = treeF ? all.filter((x) => x.routed.tree === treeF) : all;
  if (process.argv.includes("--json")) console.log(JSON.stringify({ summary: summarize(rows), rows }, null, 1));
  else {
    for (const x of rows) console.log(`${x.status.padEnd(9)} ${x.id.padEnd(7)} route=${(x.routed.tree || "-")}/${x.routed.entry}(${x.routed.via}) path ${x.expectedPath}→${x.decision.cls} leaf=${x.decision.leaf} act=${x.decision.actions.join("+")} [exp ${x.expectedAction}] verify=${x.decision.designatedVerify.join("+") || "∅"} [exp ${x.expectedVerify}] ${x.reason ? "why=" + x.reason : ""}${x.owners.length ? " owner=" + x.owners.map((o) => o.tree + "/" + o.entry).join(",") : ""}${x.trapFixed ? " !!TRAP-FIXED" : ""}`);
    console.log("\n" + JSON.stringify(summarize(rows), null, 1));
  }
  if (process.argv.includes("--log")) {
    if (treeF) throw new Error("--log records full runs only (omit --tree)");
    const rec = { runId: "gym-" + new Date().toISOString().replace(/[-:.TZ]/g, "").slice(0, 14), at: new Date().toISOString(), ruler: RULER, mode: "simulated", note: process.env.GYM_NOTE || "", inputs: inputHashes(), summary: summarize(all),
      rows: all.map((x) => ({ id: x.id, status: x.status, reason: x.reason, route: `${x.routed.tree}/${x.routed.entry}`, cls: x.decision.cls, leaf: x.decision.leaf, actions: x.decision.actions, designatedVerify: x.decision.designatedVerify, owners: x.owners.map((o) => o.tree), trapFixed: x.trapFixed, trapTicketedBy: x.trapTicketedBy })) };
    fs.appendFileSync(LOG, JSON.stringify(rec) + "\n"); console.log("logged", rec.runId);
  }
}
