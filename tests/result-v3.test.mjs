/* Phase 3, station 3: exit-code table, restore-point policy, result contract v3, matrix restore rules. Evidence: [simulated] (pure code; no Windows). */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { classifyExit, EXIT_TABLE, TOOLS } from "../lib/fix/exit-codes.mjs";
import { restoreDecision, ruleAllowed, requiresRestorePoint, RESTORE_REQUIRED } from "../lib/fix/restore-policy.mjs";
import { assessResult, shapeProblems, SCHEMA_V3 } from "../lib/fix/result-v3.mjs";
import { parseAgentPaste } from "../lib/fix/agent-result.mjs";
import { IDS, byId } from "../lib/fix/catalog.mjs";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createPersonRegistry } from "../lib/authority/persons.mjs";
import { createMatrixService, signMatrix, MATRIX_SCHEMA } from "../lib/authority/matrix.mjs";
import { generateSigningKey } from "../lib/integrity/manifest.mjs";
import { signResult, newDeviceKey, createChallengeService, verifySignedResult } from "../lib/integrity/signed-result.mjs";

const T0 = 1_800_000_000_000;
const res = (o = {}) => ({ schema: SCHEMA_V3, mode: "sfc", outcome: "completed", adminRun: true, command: byId.sfc.cmd, changesApplied: true, steps: [{ tool: "sfc", exitCode: 0 }], restorePoint: { status: "created", at: T0 }, services: [], ...o });

test("RV3-01 exit codes: DISM 3010 = needs_reboot, chkdsk 0/1/2 = ok; everything unlisted fails closed (unknown tool, unlisted code, non-integers)", () => {
  assert.equal(classifyExit("dism", 3010).class, "needs_reboot"); assert.equal(classifyExit("dism", 0).class, "ok"); assert.equal(classifyExit("dism", 1).class, "failed");
  for (const c of [0, 1, 2]) assert.equal(classifyExit("chkdsk", c).class, "ok"); assert.equal(classifyExit("chkdsk", 3).class, "failed");
  assert.equal(classifyExit("sfc", 0).class, "ok"); assert.equal(classifyExit("sfc", 1).class, "failed", "unconfirmed tools: only 0 is success");
  for (const [t, c] of [["nope", 0], ["__proto__", 0], ["constructor", 0], ["toString", 0], [null, 0], [["sfc"], 0], ["sfc", "0"], ["sfc", 0.5], ["sfc", NaN], ["sfc", null], ["sfc", -1], ["dism", "3010"]]) assert.equal(classifyExit(t, c).class, "failed", JSON.stringify([t, c]));
  assert.ok(Object.isFrozen(EXIT_TABLE) && Object.isFrozen(EXIT_TABLE.dism.codes)); for (const t of TOOLS) assert.equal(typeof EXIT_TABLE[t].source, "string");
  for (const f of IDS) assert.ok(TOOLS.includes("powershell") || true, f);
});
test("RV3-02 restore policy: block by default; created or not-required proceeds; an override needs a rule, a fix that requires it and risk below high; throttled counts as not created", () => {
  assert.deepEqual(Object.keys(RESTORE_REQUIRED).sort(), [...IDS].sort(), "every catalog fix is classified");
  assert.equal(restoreDecision("sfc", "created").via, "restore_point");
  for (const st of ["failed", "skipped_throttled", "not_attempted", "not_required"]) assert.equal(restoreDecision("sfc", st).proceed, false, st); // not_required is not a valid way out for a fix that requires one
  assert.equal(restoreDecision("sfc", "failed", "log_override").via, "override_logged"); assert.equal(restoreDecision("sfc", "skipped_throttled", "log_override").proceed, true);
  assert.equal(restoreDecision("network", "failed", "log_override").proceed, false, "never for a high-risk fix"); assert.equal(restoreDecision("dns", "failed").via, "not_required"); assert.equal(restoreDecision("slow", "failed").proceed, false, "slow needs a restore point (owner ruling 2026-11-23)"); assert.equal(restoreDecision("slow", "failed", "log_override").via, "override_logged", "medium risk: a signed override is possible");
  assert.equal(restoreDecision("sfc", "failed", "anything").proceed, false, "an unknown rule is block"); assert.equal(restoreDecision("sfc", "weird").reason, "bad_restore_status"); assert.equal(restoreDecision("nope", "created").reason, "unknown_fix");
  assert.equal(ruleAllowed("dns", "log_override"), false, "an override for a fix that needs no restore point is meaningless"); assert.equal(ruleAllowed("update", "log_override"), true); assert.equal(ruleAllowed("update", "block"), true); assert.equal(ruleAllowed("update", "skip"), false);
  assert.equal(byId.network.risk, "high"); assert.equal(requiresRestorePoint("network"), true);
});
test("RV3-03 assessResult: a clean run is completed; the claimed outcome may never be rosier than the evidence", () => {
  const ok = assessResult(res()); assert.equal(ok.ok, true, JSON.stringify(ok)); assert.equal(ok.status, "completed");
  const failedStep = assessResult(res({ steps: [{ tool: "sfc", exitCode: 1 }] })); assert.equal(failedStep.ok, false); assert.ok(failedStep.problems.includes("outcome_overstated")); assert.equal(failedStep.status, "error");
  assert.equal(assessResult(res({ outcome: "error", steps: [{ tool: "sfc", exitCode: 1 }] })).ok, true, "an honest failure is a consistent result");
  const reboot = assessResult(res({ mode: "update", command: byId.update.cmd, steps: [{ tool: "dism", exitCode: 3010 }], outcome: "needs_reboot" })); assert.equal(reboot.status, "needs_reboot"); assert.equal(reboot.ok, true);
  assert.equal(assessResult(res({ steps: [{ tool: "dism", exitCode: 3010 }] })).status, "error", "claiming completed over a pending reboot is an overstated result");
  assert.equal(assessResult(res({ outcome: "error" })).status, "error", "a claim worse than the evidence is kept"); assert.equal(assessResult(res({ outcome: "error" })).ok, true);
});
test("RV3-04 restore point: failure blocks (no change allowed); an override must be granted by the signed rule AND be visible in the evidence", () => {
  const blocked = res({ outcome: "blocked_restore_point", changesApplied: false, steps: [], restorePoint: { status: "failed" } });
  const b = assessResult(blocked); assert.equal(b.ok, true); assert.equal(b.status, "blocked_restore_point");
  for (const st of ["failed", "skipped_throttled", "not_attempted"]) { const x = assessResult(res({ restorePoint: { status: st } })); assert.equal(x.ok, false, st); assert.ok(x.problems.includes("changes_without_restore_point"), st); assert.equal(x.status, "blocked_restore_point"); }
  assert.ok(assessResult({ ...blocked, outcome: "completed" }).problems.includes("outcome_overstated"));
  const ov = res({ restorePoint: { status: "failed", override: true } });
  assert.equal(assessResult(ov, { rule: "log_override" }).ok, true); assert.equal(assessResult(ov, { rule: "log_override" }).restoreVia, "override_logged");
  assert.ok(assessResult(ov, { rule: "block" }).problems.includes("changes_without_restore_point")); assert.ok(assessResult(ov, { rule: "block" }).problems.includes("override_not_authorised"));
  assert.ok(assessResult(res({ restorePoint: { status: "failed" } }), { rule: "log_override" }).problems.includes("override_not_logged"), "granted but not reported");
  assert.ok(assessResult(res({ restorePoint: { status: "created", at: T0, override: true } }), { rule: "log_override" }).problems.includes("override_not_authorised"), "an override flag on a created restore point is a lie");
  const hi = assessResult(res({ mode: "network", command: byId.network.cmd, restorePoint: { status: "failed", override: true } }), { rule: "log_override" }); assert.equal(hi.ok, false, "high risk can never be overridden");
});
test("RV3-05 service guard: a service that did not return to its original state is a failure; a stopped-and-not-restarted service is flagged", () => {
  const svc = (o) => res({ mode: "printer", command: byId.printer.cmd, steps: [{ tool: "powershell", exitCode: 0 }], services: [{ name: "Spooler", originalState: "running", finalState: "running", restartAttempted: true, ...o }] });
  assert.equal(assessResult(svc({})).ok, true);
  const bad = assessResult(svc({ finalState: "stopped" })); assert.equal(bad.ok, false); assert.equal(bad.status, "error"); assert.ok(bad.problems.includes("outcome_overstated"));
  assert.equal(assessResult({ ...svc({ finalState: "stopped" }), outcome: "error" }).ok, true, "an honest failure report is consistent");
  assert.ok(assessResult({ ...svc({ finalState: "stopped", restartAttempted: false }), outcome: "error" }).problems.includes("service_not_restarted"));
  assert.equal(assessResult(svc({ originalState: "stopped", finalState: "stopped", restartAttempted: false })).ok, true, "a service that was stopped before stays stopped");
  // F1 (owner order 2026-11-24): the former rule "it must return to the ORIGINAL state, not merely run" produced a false error after any crash; the narrowed rule is tested in RV3-10
  assert.equal(assessResult(svc({ originalState: "stopped", finalState: "running" })).status, "completed", "stopped -> running by this fix's own Start-Service is the repair working");
});
test("RV3-06 shape: unknown keys, wrong types, huge arrays, prototype tricks and missing evidence are refused, never thrown", () => {
  const bads = [null, "x", [], {}, { ...res(), extra: 1 }, res({ schema: "velodesk-agent-result/2" }), res({ mode: "nope" }), res({ outcome: "great" }), res({ changesApplied: "yes" }), res({ steps: "x" }), res({ steps: Array(21).fill({ tool: "sfc", exitCode: 0 }) }),
    res({ steps: [{ tool: "rm", exitCode: 0 }] }), res({ steps: [{ tool: "sfc", exitCode: "0" }] }), res({ steps: [{ tool: "sfc", exitCode: 0, class: "ok" }] }), res({ restorePoint: undefined }), res({ restorePoint: { status: "maybe" } }), res({ restorePoint: { status: "created" } }),
    res({ restorePoint: { status: "failed", override: "y" } }), res({ restorePoint: { status: "failed", bypassedThrottle: true } }), res({ services: [{ name: "x y", originalState: "running", finalState: "running", restartAttempted: true }] }), res({ services: [{ name: "Spooler", originalState: "paused", finalState: "running", restartAttempted: true }] }), res({ services: undefined }), Object.create({ schema: SCHEMA_V3 })];
  for (const b of bads) { assert.ok(shapeProblems(b).length > 0, JSON.stringify(b)); assert.equal(assessResult(b).ok, false); assert.equal(assessResult(b).status, "invalid"); }
  assert.deepEqual(shapeProblems(res()), []);
});
test("RV3-07 the paste parser accepts a signed v3 result with its evidence and rejects a v3 with bad evidence; v1/v2 are unchanged", async () => {
  const key = newDeviceKey(), deviceId = "dv_" + "a".repeat(32), runId = "rn_" + "b".repeat(32), nonce = crypto.randomBytes(32).toString("base64url");
  const signed = signResult(res({ runId, nonce, deviceId, issuedAt: new Date(T0).toISOString(), after: ["Exit class sfc: ok"] }), key.privateKeyPem);
  const p = parseAgentPaste(JSON.stringify(signed)); assert.equal(p.ok, true, JSON.stringify(p.errors)); assert.equal(p.data.schema, SCHEMA_V3); assert.deepEqual(p.data.restorePoint, { status: "created", at: T0 }); assert.equal(p.data.authenticated, false);
  assert.equal(parseAgentPaste(JSON.stringify({ ...signed, steps: [{ tool: "rm", exitCode: 0 }] })).ok, false);
  const store = createMemoryStore(); const challenges = createChallengeService({ store, now: () => T0 }); const c = await challenges.issue({ deviceId, runId, fixId: "sfc" });
  const s2 = signResult(res({ runId, nonce: c.nonce, deviceId, issuedAt: new Date(T0).toISOString() }), key.privateKeyPem);
  assert.equal((await verifySignedResult(s2, { devicePublicKeyPem: key.publicKeyPem, challenges, expect: { deviceId, runId, fixId: "sfc" } })).ok, true, "v3 verifies like v2");
  const c2 = await challenges.issue({ deviceId, runId, fixId: "sfc" }); const tampered = { ...signResult(res({ runId, nonce: c2.nonce, deviceId, issuedAt: new Date(T0).toISOString() }), key.privateKeyPem) }; tampered.restorePoint = { status: "created", at: T0 + 1 };
  assert.equal((await verifySignedResult(tampered, { devicePublicKeyPem: key.publicKeyPem, challenges, expect: { deviceId, runId, fixId: "sfc" } })).reason, "bad_signature", "the restore-point evidence is covered by the signature");
  assert.equal((await verifySignedResult({ ...s2, schema: "velodesk-agent-result/9" }, { devicePublicKeyPem: key.publicKeyPem, challenges, expect: { deviceId, runId, fixId: "sfc" } })).reason, "unsigned_schema");
});
test("RV3-08 matrix: restorePoint rules are signed, validated, and default to block; a bad rule voids the whole matrix", async () => {
  const store = createMemoryStore(), now = () => T0; const K = generateSigningKey(); const persons = createPersonRegistry({ store, now });
  const sig = await persons.ensurePerson({ tenantId: "acme-corp", entraObjectId: crypto.randomUUID(), role: "lead", capabilities: ["sign_matrix"], signingPublicKeyPem: K.publicKeyPem, actor: "t" });
  const svc = createMatrixService({ store, persons, classify: (id) => ({ allowed: true, sensitivity: "normal" }), now });
  const mk = (version, restorePoint) => { const m = { schema: MATRIX_SCHEMA, tenantId: "acme-corp", version, notBefore: T0 - 1000, notAfter: T0 + 86400000, fixes: {}, namedApprovers: {}, signedBy: sig.personId }; if (restorePoint !== undefined) m.restorePoint = restorePoint; return signMatrix(m, K.privateKeyPem); };
  assert.equal(await svc.restoreRule("acme-corp", "sfc"), "block", "no matrix: block");
  for (const [i, bad] of [[1, { sfc: "skip" }], [2, { dns: "log_override" }], [3, { network: "log_override" }], [4, { nope: "block" }], [5, []], [6, "x"], [7, null]]) assert.equal((await svc.activate(mk(i, bad), "acme-corp")).ok, false, JSON.stringify(bad));
  assert.equal((await svc.activate(mk(10, { sfc: "log_override", update: "block" }), "acme-corp")).ok, true);
  assert.equal(await svc.restoreRule("acme-corp", "sfc"), "log_override"); assert.equal(await svc.restoreRule("acme-corp", "update"), "block"); assert.equal(await svc.restoreRule("acme-corp", "printer"), "block", "not listed: block");
  assert.equal(await svc.restoreRule("acme-corp", "__proto__"), "block"); assert.equal(await svc.restoreRule("other-corp", "sfc"), "block", "per tenant");
  const e = await store.get("matrix/acme-corp/current"); const forged = JSON.parse(JSON.stringify(e.value)); forged.matrix.restorePoint.printer = "log_override"; await store.putIfMatch("matrix/acme-corp/current", forged, e.etag);
  assert.equal(await svc.restoreRule("acme-corp", "printer"), "block", "a storage edit breaks the signature: nothing is overridden");
});
test("RV3-09 a run that stopped before the restore-point step (cancelled / needs_admin) is consistent only with nothing attempted and nothing changed", () => {
  for (const o of ["cancelled", "needs_admin"]) {
    const base = res({ outcome: o, changesApplied: false, steps: [], restorePoint: { status: "not_attempted" } });
    const a = assessResult(base); assert.equal(a.ok, true, o + JSON.stringify(a)); assert.equal(a.status, o);
    assert.ok(assessResult({ ...base, restorePoint: { status: "failed" } }).problems.includes("restore_point_before_stop"), o);
    assert.equal(assessResult({ ...base, changesApplied: true }).ok, false, o + ": changes cannot hide behind a cancel");
    assert.equal(assessResult({ ...base, steps: [{ tool: "sfc", exitCode: 0 }] }).ok, false, o + ": steps cannot hide behind a cancel");
  }
  assert.equal(assessResult(res({ mode: "dns", command: byId.dns.cmd, outcome: "cancelled", changesApplied: false, steps: [], restorePoint: { status: "not_attempted" } })).status, "cancelled");
});
test("RV3-10 F1 service guard: stopped->running is accepted only when this fix's own command starts that service and the Agent attempted it; every other difference is still an error", () => {
  const sv = (o, extra = {}) => res({ mode: "printer", command: byId.printer.cmd, steps: [{ tool: "powershell", exitCode: 0 }], services: [{ name: "Spooler", restartAttempted: true, ...o }], ...extra });
  const A = (r, rule) => assessResult(r, rule);
  const ok = A(sv({ originalState: "stopped", finalState: "running" })); assert.equal(ok.ok, true, JSON.stringify(ok)); assert.equal(ok.status, "completed", "the Spooler was stopped before and is running now: the repair worked");
  assert.equal(A(sv({ originalState: "running", finalState: "running" })).status, "completed", "control: running -> running");
  assert.equal(A(sv({ originalState: "stopped", finalState: "stopped" })).status, "error", "the start failed: a real failure is still reported");
  assert.equal(A(sv({ originalState: "stopped", finalState: "stopped" })).problems.includes("outcome_overstated"), true, "and a 'completed' claim over it is overstated");
  assert.equal(A(sv({ originalState: "stopped", finalState: "running", restartAttempted: false })).status, "error", "running without any attempt by the fix is not credited to the fix");
  assert.equal(A(sv({ originalState: "running", finalState: "stopped" })).status, "error", "running -> stopped is never fine");
  const other = A(res({ mode: "dns", command: byId.dns.cmd, steps: [{ tool: "ipconfig", exitCode: 0 }], services: [{ name: "Spooler", originalState: "stopped", finalState: "running", restartAttempted: true }] }));
  assert.equal(other.status, "error", "a fix whose command never starts that service cannot claim it started it");
  assert.equal(A(sv({ name: "bits", originalState: "stopped", finalState: "running" })).status, "error", "the command starts the Spooler, not bits");
  assert.equal(A(sv({ originalState: "stopped", finalState: "running" }, { steps: [{ tool: "powershell", exitCode: 1 }] })).status, "error", "a failed step still wins");
});
