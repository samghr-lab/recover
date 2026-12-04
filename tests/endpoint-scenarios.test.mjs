/* Phase 3, station 5: Windows-in-the-Loop scenarios for the Endpoint Agent. Label of every result: محاكاة تنفيذ.
   The REAL main flow of agent/endpoint/VeloDesk-EndpointAgent.ps1 runs under PowerShell 7 on Linux against a simulated machine (agent/endpoint/tests/windows-card.json),
   with only three substitutions (CNG key, admin check, Desktop path; see Run-AgentScenario.ps1). The environment card was WRITTEN BY THE EXECUTOR (Claude), not by an independent hand:
   these scenarios find logic errors in the Agent and in the server contract; they cannot find a wrong belief about Windows that the card shares. Nothing here ran on Windows.
   Each scenario's output is verified with the SERVER's own code (signature, canonical form, paste parser, assessResult) and, where it applies, the verification layer (evaluate). */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { canonicalJson, verifyBytes } from "../lib/integrity/manifest.mjs";
import { assessResult } from "../lib/fix/result-v3.mjs";
import { parseAgentPaste } from "../lib/fix/agent-result.mjs";
import { evaluate } from "../lib/fix/verify.mjs";

const PWSH = [process.env.PWSH, "/opt/pwsh/pwsh", "pwsh"].filter(Boolean).find((p) => { try { return spawnSync(p, ["-NoProfile", "-Command", "1"], { env: { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" } }).status === 0; } catch { return false; } });
const scenarios = JSON.parse(fs.readFileSync("agent/endpoint/tests/scenarios.json", "utf8"));
const root = fs.mkdtempSync(path.join(os.tmpdir(), "vd-scn-"));
const cache = {};
function run(id) {
  if (cache[id]) return cache[id];
  const dir = path.join(root, id), sc = scenarios.find((s) => s.id === id);
  const r = spawnSync(PWSH, ["-NoProfile", "-File", "agent/endpoint/tests/Run-AgentScenario.ps1", "-Id", id, "-OutDir", dir], { encoding: "utf8", env: { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" } });
  const sum = JSON.parse(fs.readFileSync(path.join(dir, "summary.json"), "utf8"));
  const raw = fs.existsSync(path.join(dir, "result.json")) ? JSON.parse(fs.readFileSync(path.join(dir, "result.json"), "utf8")) : null;
  const pem = fs.readFileSync(path.join(dir, "pub.pem"), "utf8");
  const svc = Object.fromEntries(sum.services.map((s) => [s.name, s.state]));
  return (cache[id] = { sc, sum, raw, pem, svc, trace: sum.trace, stdout: r.stdout + r.stderr });
}
const need = (t) => { if (PWSH) return false; if (process.env.VELODESK_REQUIRE_PWSH === "1") assert.fail("pwsh required but not found"); t.skip("no pwsh available: scenarios did not run"); return true; };
const idx = (trace, what) => trace.findIndex((x) => x === what || x.startsWith(what));
/* the server's view of one scenario: signature, canonical file, parser, assessment */
function serverView(x) {
  const { sig, ...body } = x.raw; assert.equal(verifyBytes(canonicalJson(body), sig, x.pem), true, x.sc.id + ": signature verifies");
  assert.equal(fs.readFileSync(path.join(root, x.sc.id, "result.json"), "utf8"), canonicalJson(x.raw), x.sc.id + ": canonical file");
  const p = parseAgentPaste(JSON.stringify(x.raw)); assert.equal(p.ok, true, x.sc.id + JSON.stringify(p.errors));
  return assessResult(x.raw, { rule: x.sc.rule });
}
const EXPECT = { // exit code of the process, outcome in the signed result, the server's status, did it change anything
  S01: [0, "completed", "completed", true], S02: [4, "blocked_restore_point", "blocked_restore_point", false], S03: [0, "completed", "completed", true], S04: [4, "blocked_restore_point", "blocked_restore_point", false],
  S05: [4, "blocked_restore_point", "blocked_restore_point", false], S06: [1, "error", "error", true], S07: [1, "error", "error", true], S08: [1, "error", "error", true], S09: [1, "error", "error", true], S10: [1, "error", "error", true],
  S11: [3, "needs_admin", "needs_admin", false], S12: [2, "cancelled", "cancelled", false], S13: [0, "completed", "completed", true], S14: [1, "error", "error", false], S15: [0, "completed", "completed", true], S16: [0, "completed", "completed", true],
  S17: [null, "interrupted", "interrupted", true], S18: [4, "blocked_restore_point", "blocked_restore_point", false], S19: [0, "completed", "completed", true], S20: [2, "cancelled", "cancelled", false],
  S21: [0, "completed", "completed", true], S22: [0, "completed", "completed", true], S23: [1, "error", "error", true], S24: [0, "completed", "completed", true], S25: [1, "error", "error", true],
};
test("SC-00 the card is declared as written by the executor and lists what it does not know", () => {
  const c = JSON.parse(fs.readFileSync("agent/endpoint/tests/windows-card.json", "utf8")); assert.match(c._note, /WRITTEN BY THE EXECUTOR/); assert.match(c._note, /محاكاة تنفيذ/); assert.ok(c.unknowns.length >= 3);
  assert.deepEqual(scenarios.map((s) => s.id), Object.keys(EXPECT), "every scenario has an expectation and vice versa");
  const ps = fs.readFileSync("agent/endpoint/tests/Run-AgentScenario.ps1", "utf8"); assert.match(ps, /exactly three substitutions/); assert.match(ps, /substitution 1 not found/);
});
for (const id of Object.keys(EXPECT)) {
  test(`SC-${id.slice(1)} ${scenarios.find((s) => s.id === id).title} [محاكاة تنفيذ]`, (t) => {
    if (need(t)) return; const x = run(id), [exit, outcome, status, changes] = EXPECT[id];
    assert.ok(x.raw, "a signed result exists in every path: " + x.stdout.slice(-300));
    const a = serverView(x); assert.equal(x.raw.outcome, outcome); assert.equal(a.ok, true, JSON.stringify(a)); assert.equal(a.status, status); assert.equal(x.raw.changesApplied, changes);
    if (exit !== null) assert.equal(x.sum.exitCode, exit);
    assert.equal(x.trace.filter((e) => e === "prompt").length, id === "S11" ? 0 : 1, "the person is asked exactly once (never when Administrator is missing)");
    // per-scenario assertions
    const T = x.trace, has = (w) => idx(T, w) >= 0;
    if (id === "S01") { assert.ok(idx(T, "Checkpoint-Computer") < idx(T, "sfc"), "restore point BEFORE the repair"); assert.equal(x.raw.restorePoint.status, "created"); assert.deepEqual(x.raw.after, ["Exit class sfc: ok"]); assert.equal(evaluate("sfc", null, x.raw.after).status, "partial"); }
    if (id === "S02") { assert.equal(x.raw.restorePoint.status, "skipped_throttled"); assert.ok(!has("sfc"), "nothing ran"); assert.deepEqual(x.raw.steps, []); }
    if (id === "S03") { assert.equal(x.raw.restorePoint.status, "skipped_throttled"); assert.equal(x.raw.restorePoint.override, true, "the override is visible in the evidence"); assert.equal(a.restoreVia, "override_logged"); assert.equal(assessResult(x.raw, { rule: "block" }).ok, false, "the same result is NOT acceptable without the signed rule"); assert.equal(x.svc.Spooler, "Running"); }
    if (id === "S21") { const sp = x.raw.services.find((z) => z.name === "Spooler"); assert.deepEqual([sp.originalState, sp.finalState, sp.restartAttempted], ["stopped", "running", true], "both states are reported, not hidden"); assert.equal(x.svc.Spooler, "Running"); assert.equal(a.problems.length, 0); }
    if (id === "S22") { const sp = x.raw.services.find((z) => z.name === "Spooler"); assert.deepEqual([sp.originalState, sp.finalState], ["running", "running"]); }
    if (id === "S23") { const sp = x.raw.services.find((z) => z.name === "Spooler"); assert.equal(sp.originalState, "stopped"); assert.equal(sp.finalState, "stopped", "the failure to start is visible in the final state"); assert.equal(x.svc.Spooler, "Stopped"); }
    if (id === "S24") { for (const n of ["wuauserv", "bits"]) { const z = x.raw.services.find((q) => q.name === n); assert.deepEqual([z.originalState, z.finalState, z.restartAttempted], ["stopped", "running", true], n); } }
    if (id === "S25") { const sp = x.raw.services.find((z) => z.name === "Spooler"); assert.deepEqual([sp.originalState, sp.finalState, sp.restartAttempted], ["stopped", "stopped", true], "the final state is READ: a start that returned no error but did nothing is an error"); assert.equal(x.svc.Spooler, "Stopped"); }
    if (id === "S04") { assert.ok(!has("Stop-Service"), "the Spooler was never touched"); assert.equal(x.svc.Spooler, "Running"); }
    if (id === "S05") { assert.equal(x.raw.restorePoint.status, "failed"); assert.ok(!has("ipconfig") && !has("netsh"), "a high-risk fix is never overridable: nothing ran"); }
    if (id === "S06") { assert.ok(idx(T, "Stop-Service Spooler") < idx(T, "Remove-Item") && idx(T, "Remove-Item") < idx(T, "Start-Service Spooler"), "the guard restarts the service after the failed step"); assert.equal(x.svc.Spooler, "Running"); assert.deepEqual(x.raw.services, [{ name: "Spooler", originalState: "running", finalState: "running", restartAttempted: true }]); }
    if (id === "S07") { assert.equal(x.svc.Audiosrv, "Running", "the guard brought the service back"); assert.ok(has("Start-Service Audiosrv")); assert.equal(x.raw.services[0].finalState, "running"); }
    if (id === "S08") { assert.equal(x.svc.wuauserv, "Stopped", "the guard could not restore it: that is reported, not hidden"); const w = x.raw.services.find((s) => s.name === "wuauserv"), b = x.raw.services.find((s) => s.name === "bits"); assert.equal(w.finalState, "stopped"); assert.equal(w.originalState, "running"); assert.equal(b.restartAttempted, false, "bits was never reached: no attempt is claimed"); assert.ok(!has("Restart-Service bits")); }
    if (id === "S09") { assert.equal(x.raw.steps[0].exitCode, 3010); assert.equal(a.steps[0].class, "failed", "an unlisted code for sfc fails closed"); assert.equal(evaluate("sfc", null, x.raw.after).status, "not_verified"); }
    if (id === "S10") { assert.equal(evaluate("sfc", null, x.raw.after).status, "not_verified"); }
    if (id === "S11") { assert.equal(x.raw.adminRun, false); assert.equal(x.raw.restorePoint.status, "not_attempted"); assert.ok(!has("Checkpoint-Computer") && !has("sfc")); }
    if (id === "S12") { assert.equal(x.raw.restorePoint.status, "not_attempted"); assert.ok(!has("ipconfig")); }
    if (id === "S13") { assert.ok(!has("Checkpoint-Computer"), "dns needs no restore point: none attempted"); assert.ok(has("ipconfig /flushdns")); }
    if (id === "S14") { assert.ok(!has("Stop-Service"), "an untouchable service state blocks before any change"); assert.equal(x.svc.Spooler, "Paused"); assert.deepEqual(x.raw.steps, []); }
    if (id === "S15") { assert.deepEqual(x.raw.after, ["Process explorer: running"]); assert.equal(evaluate("explorer", null, x.raw.after).status, "partial"); }
    if (id === "S16") { assert.deepEqual(x.raw.after, ["Process explorer: stopped"]); assert.equal(evaluate("explorer", null, x.raw.after).status, "not_verified", "the command succeeded but the shell is gone: the verification layer says so"); }
    if (id === "S17") { assert.equal(x.svc.Spooler, "Running", "a stop signal in the middle still ends with the Spooler running"); assert.ok(idx(T, "Remove-Item") < idx(T, "Start-Service Spooler")); assert.equal(x.raw.services[0].finalState, "running"); assert.equal(x.raw.services[0].restartAttempted, true); }
    if (id === "S18") { assert.equal(x.raw.restorePoint.status, "failed"); assert.ok(!has("Remove-Item"), "slow needs a restore point: blocked, nothing deleted"); }
    if (id === "S20") { assert.ok(!has("ipconfig"), "only the exact word YES runs anything"); }
    if (id === "S19") { assert.ok(!has("Checkpoint-Computer"), "a throttled restore point is irrelevant for a fix that needs none"); assert.equal(x.svc.Audiosrv, "Running"); }
  });
}
test("SC-99 non-vacuity: the scenarios cover every outcome and both a blocked and an overridden restore point", (t) => {
  if (need(t)) return; const outs = new Set(Object.keys(EXPECT).map((id) => run(id).raw.outcome));
  for (const o of ["completed", "error", "cancelled", "needs_admin", "blocked_restore_point", "interrupted"]) assert.ok(outs.has(o), o);
  assert.ok(Object.keys(EXPECT).some((id) => run(id).raw.restorePoint.override === true)); assert.ok(Object.keys(EXPECT).some((id) => run(id).raw.restorePoint.status === "created"));
});
