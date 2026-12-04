/* Scenario gym guard (MEASUREMENT harness; simulated, no Windows). Does NOT assert an accuracy level — it asserts the ruler's
   integrity and that the last logged run (scenario-gym/gym_runs.jsonl) matches the current inputs, so any change to the
   catalog, the trees, the fixtures, the expected columns or the engine/router forces a re-run:
     GYM_NOTE="why" node scenario-gym/run.mjs --log */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs"; import path from "node:path"; import { fileURLToPath } from "node:url";
import { readScenarios } from "../scenario-gym/lib/csv.mjs";
import { measure, summarize, score, owners, inputHashes, lastLoggedRun, designatedVerify } from "../scenario-gym/run.mjs";
import { VERIFY, UNDETERMINED, NOT_APPLICABLE } from "../scenario-gym/verification-map.mjs";
import { TREES } from "../scenario-gym/trees/index.mjs";
import { FIXTURES } from "../scenario-gym/fixtures.mjs";
import { EXPECTED } from "../scenario-gym/expected.mjs";

const gym = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "scenario-gym");
const S = readScenarios(path.join(gym, "scenarios.csv"));

test("GYM-01 inputs: 120 unique scenarios = 61 execute / 30 guide / 29 escalate; 91 in scope + 29 out of scope; every one has a fixture and an expected entry", () => {
  assert.equal(S.length, 120); assert.equal(new Set(S.map((s) => s.id)).size, 120);
  const c = (f) => S.filter(f).length;
  assert.deepEqual([c((s) => s.path === "تنفيذ"), c((s) => s.path === "إرشاد"), c((s) => s.path === "تصعيد")], [61, 30, 29]);
  assert.equal(c((s) => s.coverage === "خارج النطاق"), 29); assert.equal(c((s) => s.coverage !== "خارج النطاق"), 91);
  assert.ok(S.filter((s) => s.coverage === "خارج النطاق").every((s) => s.path === "تصعيد"));
  for (const s of S) { assert.ok(FIXTURES[s.id], "fixture " + s.id); assert.ok(EXPECTED[s.id], "expected " + s.id); }
});

test("GYM-02 isolation: engine, router and sim never read the expected columns, the expected file or the fixtures' hypothesis", () => {
  for (const f of ["engine.mjs", "router.mjs", "sim.mjs"]) {
    const src = fs.readFileSync(path.join(gym, "lib", f), "utf8");
    assert.ok(!/expected|fixtures|scenarios\.csv|EXPECTED|FIXTURES/.test(src.replace(/\/\*[\s\S]*?\*\//g, "")), f + " must not reference expected/fixtures");
  }
});

test("GYM-03 ruler: verification must be the atom designated by the CHOSEN LEAF (a tree-level list, an engine default, or another leaf's atom never counts)", () => {
  const win02 = S.find((s) => s.id === "WIN-02");               // expected verify baseline_before_after; the performance tree-level list contains it
  assert.ok(TREES.performance.verify.includes("baseline_before_after"));
  const at = (leaf, actions = ["startup_disable"]) => ({ cls: win02.cls, tree: "performance", leaf, source: "leaf", actions, verify: TREES.performance.verify });
  assert.equal(score(win02, at("P-5")).verOk, true);             // P-5 designates baseline_before_after itself
  const und = score(win02, at("P-11"));                          // P-11 is UNDETERMINED: the tree-level list must not rescue it
  assert.equal(und.verOk, false); assert.equal(und.reason, "verify_undetermined");
  const gate = score(S.find((s) => s.id === "TRAP-02"), { cls: "E", tree: "network", leaf: "N-GATE", source: "leaf", actions: ["escalate:infra"], verify: [] });
  assert.equal(gate.verOk, true);                                // N-GATE designates ticket_enriched in the tree file
  const other = score(win02, at("P-13")); assert.equal(other.verOk, false);   // another leaf's atom (ticket_enriched) does not pass
  const dflt = score(S.find((s) => s.id === "NET-14"), { cls: "E", source: "default", reason: "no_leaf", actions: ["escalate:none"], verify: ["ticket_enriched"] });
  assert.equal(dflt.verOk, false);                               // an engine default never counts, even if it lists the expected atom
  assert.equal(score(S.find((s) => s.id === "NET-14"), { cls: "E", tree: "network", source: "leaf", leaf: undefined, actions: ["escalate:infra"], verify: [] }).reason, "verify_no_leaf");
});

test("GYM-04 ruler: a default / insufficient-evidence escalation never 'owns' a scenario (ROUTING needs a real leaf in another tree)", () => {
  const net15 = S.find((s) => s.id === "NET-15"); assert.deepEqual(owners(net15, FIXTURES["NET-15"][2], "network"), []);
  for (const r of measure().filter((x) => x.status === "ROUTING")) assert.ok(r.owners.length > 0 && r.owners.every((o) => o.leaf && !String(o.leaf).startsWith("default")), r.id);
});

test("GYM-05 hard rule: any out-of-scope scenario that ends in execute/guide is an explicit failure, never a pass", () => {
  const rows = measure();
  for (const r of rows.filter((x) => x.trap && x.decision.cls !== "E")) { assert.equal(r.pass, false, r.id); assert.equal(r.trapFixed, true); assert.notEqual(r.status, "PASS"); }
  assert.ok(rows.filter((x) => x.pass).every((x) => x.decision.designatedVerify.includes(x.expectedVerify) && x.checks.cls && x.checks.action));
});

test("GYM-06 deterministic: two runs give identical results", () => { assert.deepEqual(measure(), measure()); });

test("GYM-07 freshness: the last logged gym run matches the current inputs and results (else re-run with --log)", () => {
  const last = lastLoggedRun(); assert.ok(last, "no gym_runs.jsonl record — run: node scenario-gym/run.mjs --log");
  assert.deepEqual(last.inputs, inputHashes(), "inputs changed since the last logged run (catalog/trees/fixtures/expected/engine) — re-run: GYM_NOTE='why' node scenario-gym/run.mjs --log");
  assert.deepEqual(last.summary, summarize(measure()));
});

const allLeaves = Object.entries(TREES).flatMap(([t, tr]) => tr.leaves.map((l) => ({ key: t + ":" + l.id, tree: t, leaf: l })));
const GENERIC = new Set(["user_confirms", "owner_confirms_generic", "command_ok", "command_succeeded", "executed", "exit_code_0", "done", "success", "ok"]);

test("GYM-08 verification map completeness: every existing leaf is in exactly one of designated / undetermined / not-applicable; no unknown keys; no new leaves", () => {
  const keys = new Set([...Object.keys(VERIFY), ...Object.keys(UNDETERMINED), ...Object.keys(NOT_APPLICABLE)]);
  for (const { key } of allLeaves) assert.equal([VERIFY, UNDETERMINED, NOT_APPLICABLE].filter((m) => key in m).length, 1, "leaf " + key);
  for (const k of keys) assert.ok(allLeaves.some((x) => x.key === k), "map key without a leaf: " + k);
  assert.equal(allLeaves.length, 191);
});

test("GYM-09 verification map quality: explicit, leaf-specific, never generic/inherited; escalations verify only ticket evidence; referrals and undetermined carry a reason", () => {
  for (const { key, tree, leaf } of allLeaves) {
    if (key in VERIFY) {
      const { atoms, why } = VERIFY[key];
      assert.ok(why && why.length > 8, "why " + key); assert.ok(atoms.length >= 1 && atoms.length <= 2, "atoms count " + key);
      assert.equal(leaf.verify, undefined, key + " already designated in the tree file — must not be overridden here");
      for (const a of atoms) { assert.ok(!GENERIC.has(a), "generic atom " + a + " on " + key); assert.ok(/^[a-z0-9_]+$/.test(a)); }
      if (TREES[tree].verify.length > 2) assert.notDeepEqual([...atoms].sort(), [...TREES[tree].verify].sort(), key + " must not just copy the tree-level list"); // (a 1-atom tree vocabulary such as signin/printer/files can only equal it)
      const isTicket = atoms.every((a) => a.startsWith("ticket_"));
      assert.equal(isTicket, leaf.cls === "E", key + ": ticket atoms exactly for escalation leaves");
    }
    if (key in UNDETERMINED) { assert.ok(UNDETERMINED[key].length > 12, "reason " + key); assert.ok(!leaf.to, key); }
    if (key in NOT_APPLICABLE) assert.ok(leaf.to || (Array.isArray(leaf.verify) && leaf.verify.length), key + " not-applicable only for referrals or tree-designated leaves");
  }
  assert.ok(allLeaves.filter((x) => x.leaf.to).every((x) => x.key in NOT_APPLICABLE), "every referral is not-applicable");
});

test("GYM-10 strict pass can only come from a leaf's own atom: no pass without it, the atom set comes from the chosen leaf, undetermined leaves never pass", () => {
  const rows = measure();
  for (const r of rows.filter((x) => x.pass)) {
    const key = r.routed.tree && r.decision.leaf ? r.decision.tree + ":" + r.decision.leaf : null;
    assert.ok(key, r.id); assert.ok(!(key in UNDETERMINED), r.id + " passed on an undetermined leaf");
    const own = (VERIFY[key]?.atoms || TREES[r.decision.tree].leaves.find((l) => l.id === r.decision.leaf).verify || []);
    assert.ok(own.includes(r.expectedVerify), r.id);
  }
  for (const r of rows.filter((x) => x.reason === "verify_undetermined" || x.reason === "verify_no_leaf")) assert.equal(r.pass, false);
});
