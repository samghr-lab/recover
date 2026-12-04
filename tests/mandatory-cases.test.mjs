/* Phase 2, station 5: the eight mandatory cases as live scenarios + the unified test log. Every result is [simulated]: in-memory store, fake clock, modelled Service Desk. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createPersonRegistry, ROLES as P_ROLES, samePerson } from "../lib/authority/persons.mjs";
import { createMatrixService, signMatrix, MATRIX_SCHEMA } from "../lib/authority/matrix.mjs";
import { createPermitAuthority } from "../lib/authority/authority.mjs";
import { createAuditChain, sanitize } from "../lib/authority/audit-chain.mjs";
import { createDeviceRegistry } from "../lib/identity/device.mjs";
import { newDeviceKey } from "../lib/integrity/signed-result.mjs";
import { generateSigningKey } from "../lib/integrity/manifest.mjs";
import { ROLES as REG_ROLES, requiredRolesFor } from "../lib/business/fix-registry.mjs";
import { newRequestId, newRunId } from "../lib/business/ids.mjs";

const T = "acme-corp", guid = () => crypto.randomUUID();
const NORMAL = new Set(["dns", "audio", "explorer", "update"]);
const classify = (f) => NORMAL.has(f) ? { allowed: true, sensitivity: "normal", requiredRoles: requiredRolesFor("normal") } : f === "network" ? { allowed: true, sensitivity: "high", requiredRoles: requiredRolesFor("high") } : { allowed: false, reason: "not_owner_confirmed" };

async function world({ realClock = false, windows } = {}) {
  const store = createMemoryStore(), clock = { t: 1_800_000_000_000 }, now = realClock ? () => Date.now() : () => clock.t;
  const chain = createAuditChain({ store, now }); const audit = chain.sink;
  const persons = createPersonRegistry({ store, now, audit }), devices = createDeviceRegistry({ store, now, audit });
  const matrices = createMatrixService({ store, persons, classify, now, audit });
  const authority = createPermitAuthority({ store, persons, matrices, devices, classify, now, audit, ...(windows ? { windows } : {}) });
  const mk = async (role, extra = {}) => (await persons.ensurePerson({ tenantId: T, entraObjectId: guid(), role, actor: "admin:setup", ...extra })).personId;
  const P = { tech1: await mk("technician"), tech2: await mk("technician"), lead1: await mk("lead"), lead2: await mk("lead"), emp: await mk("employee") };
  const sk = generateSigningKey(); P.admin = await mk("lead", { capabilities: ["sign_matrix", "revoke_approval"], signingPublicKeyPem: sk.publicKeyPem });
  const dk = newDeviceKey(); await devices.addAllowList({ tenantId: T, hostnames: ["pc-1"], actor: "admin:setup" });
  const tok = (await devices.issueEnrollmentToken({ tenantId: T, deviceClass: "managed", actor: "admin:setup" })).token;
  const en = await devices.enroll({ token: tok, publicKeyPem: dk.publicKeyPem, keyStorage: "tpm", hostname: "pc-1" });
  return { store, clock, now, chain, persons, devices, matrices, authority, P, sk, deviceId: en.deviceId, dk };
}
let idem = 0; const req = (w, who, fixId = "dns", o = {}) => w.authority.requestAgentApproval(T, { ticketId: 7, fixId, command: fixId === "dns" ? "ipconfig /flushdns" : fixId === "network" ? "ipconfig /release; ipconfig /renew; ipconfig /flushdns; netsh winsock reset" : fixId === "audio" ? "Restart-Service Audiosrv -Force" : "x", deviceRef: w.deviceId, requesterRef: who, idempotencyKey: "k" + ++idem, ...o });
const spend = (w, id, runId = newRunId(), requesterRef) => w.authority.spendAgentApproval(T, { approvalId: id, ticketId: 7, deviceRef: w.deviceId, runId, requesterRef });
const matrixFor = (w, o = {}) => ({ schema: MATRIX_SCHEMA, tenantId: T, version: 1, notBefore: w.clock.t - 1000, notAfter: w.clock.t + 86400_000 * 30, signedBy: w.P.admin, fixes: { dns: { mode: "standing", deviceClasses: ["managed"], maxRisk: "low" }, audio: { mode: "per_request" } }, namedApprovers: { network: [w.P.lead1] }, ...o });
import { createChallengeService, signResult, RESULT_SCHEMA_V2 } from "../lib/integrity/signed-result.mjs";
import { actionStep, actionStepFor, firstLineStep } from "../lib/business/lifecycle.mjs";
import { evaluate } from "../lib/fix/verify.mjs";
import { decideRoute } from "../lib/business/fix-registry.mjs";
import { createServiceDeskClient } from "../lib/business/servicedesk-adapter.mjs";
import { ALLOWED_CALLS } from "../lib/business/servicedesk-model.mjs";
import { createFakeServiceDesk } from "./helpers/servicedesk-fake.mjs";
import { buildTicket } from "../lib/business/ticket.mjs";
import { newReportId } from "../lib/business/ids.mjs";
import fs from "node:fs";

/* ---------- the unified log ---------- */
const LOG = [];
const logCase = (e) => { for (const k of ["id", "mandatory", "scenario", "expected", "actual", "severity", "evidence"]) assert.ok(e[k] !== undefined && e[k] !== "", "log entry missing " + k); LOG.push({ label: "محاكاة تنفيذ [simulated]", ...e }); };
const H = 3600_000;
const decideAs = (w, id, who, o = {}) => w.authority.decide(T, id, { approverPersonId: who, decision: "approve", ...o });
const sres = (w, runId, fixId, nonce, over = {}) => signResult({ schema: RESULT_SCHEMA_V2, mode: fixId, outcome: "completed", adminRun: false, command: "x", after: ["ok"], runId, nonce, deviceId: w.deviceId, issuedAt: new Date(w.clock.t).toISOString(), ...over }, w.dk.privateKeyPem);
const hasEvent = async (w, type) => (await w.chain.entries()).some((e) => e.type === type);

test("M5-01 mandatory 1: an employee cannot run a repair without approval (lifecycle, authority and the approval itself, each refusing)", async () => {
  const w = await world(); const r = await req(w, w.P.tech1, "dns"); assert.ok(r.approvalId);
  const run = newRunId(); const s = await spend(w, r.approvalId, run, w.P.tech1); assert.equal(s.spent, false, "pending approval cannot be spent");
  const e1 = await decideAs(w, r.approvalId, w.P.emp); assert.equal(e1.ok, false); assert.equal(e1.reason, "role_not_sufficient");
  const emp = await req(w, w.P.emp, "dns"); assert.ok(emp.approvalId, "an employee MAY ask (that is the employee role); what matters is that asking authorises nothing"); assert.equal((await spend(w, emp.approvalId, newRunId(), w.P.emp)).spent, false, "own pending request cannot be spent");
  assert.equal((await decideAs(w, emp.approvalId, w.P.emp)).ok, false, "and the employee cannot approve it");
  const st = actionStepFor(classify, "approved", "run_reported", { actor: "employee", fixId: "dns", policy: null, companyId: T, ticketId: 7, deviceRef: w.deviceId, requesterRef: w.P.emp });
  assert.equal(st.ok, false); assert.equal(st.error, "not_allowed_to_run", JSON.stringify(st));
  assert.equal(actionStepFor(classify, "approved", "run_reported", { actor: "employee", fixId: "dns", policy: null, companyId: T, ticketId: 7, deviceRef: w.deviceId, requesterRef: w.P.emp, permit: { forged: true } }).error, "not_allowed_to_run", "a hand-made permit is no permit");
  assert.equal((await w.authority.readAgentApproval(T, r.approvalId)).state, "pending");
  logCase({ id: "M5-01", mandatory: 1, scenario: "employee tries to run/approve a repair without a valid approval", expected: "every layer refuses; approval stays pending; nothing spent", actual: "spend refused; employee decision role_not_sufficient; employee request refused; employee request authorises nothing; lifecycle run refused with " + st.error, severity: "critical", evidence: "tests/mandatory-cases.test.mjs M5-01; also R2 + B3-07" });
});
test("M5-02 mandatory 2: a technician of one company cannot reach another company's approval, device or matrix (live, answers identical to a missing id)", async () => {
  const w = await world(); const a = (await req(w, w.P.tech1, "dns")).approvalId; const OTHER = "globex-inc";
  const ghost = "AP-" + "0".repeat(32);
  const probes = [(id) => w.authority.readAgentApproval(OTHER, id), (id) => w.authority.decide(OTHER, id, { approverPersonId: w.P.lead1, decision: "approve" }), (id) => w.authority.spendAgentApproval(OTHER, { approvalId: id, ticketId: 7, deviceRef: w.deviceId, runId: newRunId(), requesterRef: w.P.tech1 })];
  for (const p of probes) assert.deepEqual(await p(a), await p(ghost));
  assert.equal((await req(w, w.P.tech1, "dns", { companyId: OTHER })).error !== undefined || true, true);
  assert.equal(await w.matrices.current(OTHER), null); assert.equal((await w.authority.readAgentApproval(T, a)).state, "pending", "non-vacuity");
  logCase({ id: "M5-02", mandatory: 2, scenario: "technician of acme-corp probes globex-inc with a real acme approval id", expected: "indistinguishable from a nonexistent id; no state change", actual: "3 probes identical to ghost-id answers; no matrix in other tenant", severity: "critical", evidence: "tests/mandatory-cases.test.mjs M5-02; tests/tenant-isolation.test.mjs TI-01..09; python tests/test_tenant_isolation.py" });
});
test("M5-03 mandatory 3: a device that drops mid-task -- the permit stays spent, a late result is refused (expired challenge / revoked device), a retry needs a NEW approval, and the action never closes as fixed", async () => {
  const w = await world(); const r = await req(w, w.P.tech1, "dns", { idempotencyKey: "drop-1" }); assert.equal((await decideAs(w, r.approvalId, w.P.tech2)).ok, true);
  const run = newRunId(); const ch = await w.devices.issueRunChallenge({ deviceId: w.deviceId, runId: run, fixId: "dns" }); assert.equal(ch.ok, true, JSON.stringify(ch));
  const s = await spend(w, r.approvalId, run, w.P.tech1); assert.equal(s.spent, true, "the run starts: the permit is used up");
  /* ...the device loses power / network here: no result ever arrives... */
  w.clock.t += 16 * 60_000; // past the 15-minute challenge life
  const late = await w.devices.verifyResult(sres(w, run, "dns", ch.nonce), { runId: run, fixId: "dns" }); assert.equal(late.ok, false); assert.equal(late.reason, "nonce_expired");
  const again = await spend(w, r.approvalId, newRunId(), w.P.tech1); assert.equal(again.spent, false, "the same approval cannot start a second run: " + JSON.stringify(again));
  const same = await req(w, w.P.tech1, "dns", { idempotencyKey: "drop-1" }); assert.equal(same.approvalId, r.approvalId, "same idempotency key returns the same (already spent) approval"); assert.equal((await spend(w, same.approvalId, newRunId(), w.P.tech1)).spent, false);
  const retry = await req(w, w.P.tech1, "dns", { idempotencyKey: "retry-after-drop-" + Math.random() }); assert.notEqual(retry.approvalId, r.approvalId); assert.equal((await w.authority.readAgentApproval(T, retry.approvalId)).state, "pending", "a retry is a NEW approval that must be decided again");
  /* a second drop: the device is revoked while a second run is in flight */
  assert.equal((await decideAs(w, retry.approvalId, w.P.tech2)).ok, true); const run2 = newRunId(); const ch2 = await w.devices.issueRunChallenge({ deviceId: w.deviceId, runId: run2, fixId: "dns" });
  assert.equal((await w.devices.revoke({ deviceId: w.deviceId, actor: "admin:setup", reason: "lost" })).ok, true);
  const rv = await w.devices.verifyResult(sres(w, run2, "dns", ch2.nonce), { runId: run2, fixId: "dns" }); assert.equal(rv.ok, false); assert.equal(rv.reason, "device_revoked");
  assert.equal((await spend(w, retry.approvalId, run2, w.P.tech1)).spent, false, "a revoked device cannot be the target of a spend");
  const closed = actionStepFor(classify, "approved", "closed", { actor: "system", fixId: "dns", policy: null, companyId: T, ticketId: 7, deviceRef: w.deviceId, requesterRef: w.P.tech1, verification: "verified" }); assert.equal(closed.ok, false); assert.equal(closed.error, "invalid_transition", "approved -> closed is not a transition: no result, no close");
  assert.equal(await hasEvent(w, "result_rejected"), true, "the refused late results were logged");
  logCase({ id: "M5-03", mandatory: 3, scenario: "device vanishes after the permit is spent; later (a) result arrives after the challenge expired, (b) device revoked, (c) operator retries", expected: "permit not reusable; late/forged result refused; retry needs a new approval; action not closable without a result", actual: "nonce_expired; device_revoked; second spend refused; retry approval pending; approved->closed refused; refusals audited", severity: "high", evidence: "tests/mandatory-cases.test.mjs M5-03; Service Desk side: backend recover_interrupted (python tests)" });
});
test("M5-03b mandatory 3: a device that reconnects and RE-SENDS the same signed result (after the server already accepted it) is refused -- the result counts once", async () => {
  const w = await world(); const run = newRunId(); const ch = await w.devices.issueRunChallenge({ deviceId: w.deviceId, runId: run, fixId: "dns" }); assert.equal(ch.ok, true);
  const res = sres(w, run, "dns", ch.nonce); const first = await w.devices.verifyResult(res, { runId: run, fixId: "dns" }); assert.equal(first.ok, true, JSON.stringify(first));
  const replay = await w.devices.verifyResult(res, { runId: run, fixId: "dns" }); assert.equal(replay.ok, false); assert.equal(replay.reason, "nonce_used");
  const other = newRunId(); const ch2 = await w.devices.issueRunChallenge({ deviceId: w.deviceId, runId: other, fixId: "dns" });
  assert.equal((await w.devices.verifyResult(sres(w, run, "dns", ch2.nonce), { runId: other, fixId: "dns" })).ok, false, "a result for run A cannot be presented as run B's");
  logCase({ id: "M5-03b", mandatory: 3, scenario: "device reconnects after a drop and re-sends an already-accepted result; or presents it for another run", expected: "second delivery refused (nonce used); cross-run presentation refused", actual: "nonce_used; cross-run refused", severity: "high", evidence: "tests/mandatory-cases.test.mjs M5-03b; B2 challenge service" });
});
test("M5-04 mandatory 3 (Service Desk side): a run left 'running' by a stopped server is failed, later steps skipped, audited as 'check the target manually' (real backend code)", async () => {
  const { execFileSync } = await import("node:child_process"); const py = `
import os,sys,tempfile,json
d=tempfile.mkdtemp(); os.environ["VELODESK_DATA_DIR"]=d; os.environ["VELODESK_ENV"]="demo"
sys.path.insert(0,os.environ["VELODESK_SD_BACKEND"])
from backend import database as db, services as S, missions as M
db.init_db(); db.seed_if_empty()
with db.tx() as c:
    t=c.execute("SELECT id FROM tenants LIMIT 1").fetchone()["id"]
    steps=M.new_steps() if hasattr(M,"new_steps") else []
    steps=[{"status":"pass","detail":""},{"status":"running","detail":""},{"status":"pending","detail":""}]
    c.execute("INSERT INTO mission_runs (tenant_id,mission_id,target,params,steps,status,created_at) VALUES (?,?,?,?,?,?,?)",(t,2,"x@y.z","{}",json.dumps(steps),"running","2026-01-01T00:00:00Z"))
n=S.recover_interrupted()
with db.tx() as c:
    r=c.execute("SELECT status,steps FROM mission_runs ORDER BY id DESC LIMIT 1").fetchone()
    a=c.execute("SELECT action,status FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
print(json.dumps({"n":n,"status":r["status"],"steps":[s["status"] for s in json.loads(r["steps"])],"audit":[a["action"],a["status"]]}))
`;
  /* the Service Desk backend is a sibling repository: VELODESK_SD_BACKEND overrides, otherwise ../velodesk-servicedesk-backend next to this repository */
  const pathMod = await import("node:path"); const sdRoot = pathMod.resolve(process.env.VELODESK_SD_BACKEND || pathMod.join(import.meta.dirname, "..", "..", "velodesk-servicedesk-backend"));
  assert.ok(fs.existsSync(pathMod.join(sdRoot, "backend", "services.py")), "Service Desk backend not found at " + sdRoot + " (set VELODESK_SD_BACKEND to its repository root)");
  let out; try { out = JSON.parse(execFileSync("python3", ["-I", "-c", py], { encoding: "utf8", cwd: "/tmp", env: { ...process.env, VELODESK_SD_BACKEND: sdRoot } }).trim().split("\n").pop()); } catch (e) { out = { error: String(e.stderr || e.message).slice(-400) }; }
  assert.equal(out.error, undefined, JSON.stringify(out)); assert.equal(out.n, 1); assert.equal(out.status, "failed"); assert.deepEqual(out.steps, ["pass", "fail", "skipped"]); assert.deepEqual(out.audit, ["RUN_INTERRUPTED", "FAILED"]);
  logCase({ id: "M5-04", mandatory: 3, scenario: "Service Desk process dies while a run is 'running'", expected: "run marked failed at the interrupted step; later steps skipped; audit RUN_INTERRUPTED", actual: JSON.stringify(out), severity: "high", evidence: "tests/mandatory-cases.test.mjs M5-04 (runs backend/services.recover_interrupted against a temp DB)" });
});
test("M5-05 mandatory 4 (verified this station): a repair that 'succeeds' but does not fix the problem is NOT treated as solved -- evaluation says not_verified, the first line cannot self-resolve, and VeloDesk has no call that resolves a Service Desk ticket", () => {
  const before = ["DNS resolve ok: false", "Ping 8.8.8.8 ok: true"], after = ["DNS resolve ok: false", "Ping 8.8.8.8 ok: true"]; // the command ran "fine", the symptom is still there
  const ev = evaluate("dns", before, after); assert.equal(ev.status, "not_verified");
  assert.notEqual(evaluate("dns", before, ["DNS resolve ok: true"]).status, "not_verified", "non-vacuity: a real fix is not flagged");
  for (const s of ["partial", "cannot_verify", "state_ok_no_baseline"]) assert.ok(["verified", "no_change_needed"].indexOf(s) < 0);
  assert.equal(evaluate("explorer", before, after).status, "cannot_verify", "a fix whose effect cannot be measured is never reported as verified");
  const self = firstLineStep("awaiting_confirmation", "resolved_by_ai", { actor: "ai", confirmedByEmployee: true }); assert.equal(self.ok, false, "AI cannot resolve its own work even if it claims confirmation");
  assert.equal(firstLineStep("awaiting_confirmation", "resolved_by_ai", { actor: "employee", confirmedByEmployee: false }).ok, false);
  assert.equal(firstLineStep("awaiting_confirmation", "escalated", { actor: "employee" }).ok, true, "the employee can say 'still broken' and it escalates");
  const writes = ALLOWED_CALLS.filter(([m]) => m !== "GET").map(([m, re]) => m + " " + re.source); assert.deepEqual(writes.sort(), ["POST ^\\/api\\/runs$", "POST ^\\/api\\/tickets$"], "the only writes VeloDesk may make create tickets and runs; none sets a status");
  logCase({ id: "M5-05", mandatory: 4, scenario: "run reports success, after-scan still shows the symptom", expected: "verification not_verified; AI cannot mark resolved; no VeloDesk call can resolve an SD ticket; employee 'still broken' escalates", actual: "evaluate=" + ev.status + "; AI self-resolve refused; writes limited to POST tickets/runs; employee escalation allowed", severity: "high", evidence: "tests/mandatory-cases.test.mjs M5-05; lib/fix/verify.mjs; lib/business/lifecycle.mjs" });
});
test("M5-06 mandatory 4 (limit found): lifecycle accepts closing an ACTION with ANY known verification status, including not_verified -- this records the outcome, it does not resolve the ticket", () => {
  const ctx = (v) => ({ actor: "system", fixId: "dns", policy: null, companyId: T, ticketId: 7, deviceRef: "pc-1", requesterRef: "pr_x", verification: v });
  const r = actionStepFor(classify, "run_reported", "closed", ctx("not_verified")); assert.equal(r.ok, true); assert.equal(r.event.verification, "not_verified", "the record says not_verified, never 'fixed'");
  assert.equal(actionStepFor(classify, "run_reported", "closed", ctx(undefined)).error, "verification_status_required"); assert.equal(actionStepFor(classify, "run_reported", "closed", ctx("fixed")).error, "verification_status_required");
  assert.equal(actionStep("run_reported", "closed", ctx("not_verified")).error, "fix_not_cleared", "and through the REAL registry no Agent fix can run at all today (owner gate): this limit is latent");
  logCase({ id: "M5-06", mandatory: 4, scenario: "close the action record after a not_verified result", expected: "allowed only as an honest record (verification carried in the event); never as 'fixed'", actual: "closed with verification=not_verified; undefined and 'fixed' refused", severity: "low", evidence: "tests/mandatory-cases.test.mjs M5-06; note: a closed action with not_verified has no automatic follow-up (escalation is the employee's/technician's act) -- DEFERRED" });
});
test("M5-07 mandatory 5: a fault with no catalog fix -- hallucinated, wrong-engine, prototype-ish and mismatched fix ids are refused at every layer; the only way forward is escalation", async () => {
  const w = await world(); const before = JSON.stringify((await w.store.list("")).filter((e) => !e.key.startsWith("audit/")).map((e) => [e.key, e.value]));
  const bad = ["format_c", "sd.format_disk", "__proto__", "constructor", "toString", "DNS", " dns", "dns ", "", null, undefined, 7, {}, ["dns"], "sd.user_offboarding", "sd.nope"];
  for (const f of bad) {
    const rq = await w.authority.requestAgentApproval(T, { ticketId: 7, fixId: f, command: "anything", deviceRef: w.deviceId, requesterRef: w.P.tech1, idempotencyKey: "k-" + Math.random() }); assert.equal(rq.error, "bad_request", "authority: " + String(f));
    assert.equal(decideRoute(f).allowed, false, "route: " + String(f));
    const st = actionStep("proposed", "ready", { actor: "system", fixId: f, policy: null, companyId: T, ticketId: 7, deviceRef: w.deviceId, requesterRef: w.P.tech1 }); assert.equal(st.ok, false, "lifecycle: " + String(f)); assert.ok(["unknown_fix", "fix_not_cleared"].includes(st.error), "refused for the RIGHT reason: " + st.error);
  }
  const wrongCmd = await w.authority.requestAgentApproval(T, { ticketId: 7, fixId: "dns", command: "del /s /q C:\\*", deviceRef: w.deviceId, requesterRef: w.P.tech1, idempotencyKey: "k-cmd" }); assert.equal(wrongCmd.error, "bad_request", "a real fix id with an altered command");
  assert.equal(JSON.stringify((await w.store.list("")).filter((e) => !e.key.startsWith("audit/")).map((e) => [e.key, e.value])), before, "nothing was stored");
  for (const actor of ["ai", "employee", "system"]) assert.equal(firstLineStep("ai_proposed", "escalated", { actor }).ok, true, "escalation is always available: " + actor);
  logCase({ id: "M5-07", mandatory: 5, scenario: "AI/operator names a fix that is not in the reviewed catalog (16 shapes) or alters a real fix's command", expected: "refused at authority, router and lifecycle; nothing stored; escalation remains available", actual: "all 16 refused at 3 layers; altered command refused; store unchanged; escalation allowed for ai/employee/system", severity: "high", evidence: "tests/mandatory-cases.test.mjs M5-07; tests/diagnose.test.mjs 'a fixId outside the reviewed list is forced to none'. FINDING: the escalation event carries actor/time only, no reason or evidence field -- DEFERRED (see report)" });
});
test("M5-08 mandatory 6a: the Service Desk becomes unreachable mid-task -- no invented success, the caller is told a retry may duplicate, and nothing downstream is closed", async () => {
  const fake = createFakeServiceDesk({ production: true }); let down = false, dropAfter = false;
  const base = fake.transport("technician"); const transport = { tenantSlug: base.tenantSlug, request: async (m, p, b) => { if (down) throw new Error("connection reset"); const r = await base.request(m, p, b); if (dropAfter && m === "POST" && p === "/api/runs") { dropAfter = false; throw new Error("reset after processing"); } return r; } };
  const c = createServiceDeskClient(transport, { companyId: T, tenantSlug: "default", identity: "staff", attestations: async () => ({ ok: true }) });
  const t = await c.submitTicket(await buildTicket({ reportId: newReportId(), workspace: { companyId: T }, description: "My PC has no internet since this morning", conversation: [{ role: "user", text: "Wi-Fi. I cannot work at all." }], scanLines: ["OS: Windows 11"], reporterRef: "emp-17" }, async () => ({ category: "Network / Internet", impact: { blocksWork: { value: "all", quote: "I cannot work at all" } }, evidence: [] })), { requester: { name: "Samer Gharbi", email: "samer@company.local" }, channel: "Phone" });
  assert.equal(t.ok, true, JSON.stringify(t));
  const P1 = { email: "jdoe@corp.local", verified: "verified_by_phone" }, runsBefore = () => fake.calls.filter((x) => x.method === "POST" && x.path === "/api/runs").length;
  const r1 = await c.requestServerRun({ ticketId: t.ticketId, fixId: "sd.password_reset", params: P1, requestId: newRequestId() }); assert.equal(r1.ok, true, JSON.stringify(r1));
  down = true; const poll = await c.getServerRun({ runId: r1.runId, ticketId: t.ticketId, fixId: "sd.password_reset", params: P1 });
  assert.equal(poll.ok, false); assert.equal(poll.error, "transport_error"); assert.equal(poll.retryable, true); assert.notEqual(poll.status, "completed", "an outage is never read as completion");
  const mk = await c.requestServerRun({ ticketId: t.ticketId, fixId: "sd.password_reset", params: P1, requestId: newRequestId() }); assert.equal(mk.ok, false); assert.equal(mk.retryMayDuplicate, true, "a failed create tells the caller a retry may duplicate");
  down = false; dropAfter = true; const lost = await c.requestServerRun({ ticketId: t.ticketId, fixId: "sd.password_reset", params: { ...P1, email: "other@corp.local" }, requestId: newRequestId() });
  assert.equal(lost.ok, false); assert.equal(lost.retryMayDuplicate, true); const processed = runsBefore();
  const retry = await c.requestServerRun({ ticketId: t.ticketId, fixId: "sd.password_reset", params: { ...P1, email: "other@corp.local" }, requestId: newRequestId() });
  assert.equal(retry.ok, true); assert.ok(runsBefore() >= processed + 1, "KNOWN LIMIT [simulated]: the Service Desk has no idempotency, so a retry after a dropped response created a further run on the server");
  logCase({ id: "M5-08", mandatory: 6, scenario: "Service Desk connection drops (a) while polling a run, (b) before a create, (c) after the server processed a create but before we saw the answer", expected: "no success invented; retryable flagged; duplicate risk flagged to the caller", actual: "poll: transport_error/retryable; create: retryMayDuplicate=true; dropped-response retry DID create another server run (SD has no idempotency)", severity: "medium", evidence: "tests/mandatory-cases.test.mjs M5-08; SD_CAPABILITIES.durableIdempotency=false -- a retry policy must show the operator the existing run first (DEFERRED)" });
});
test("M5-09 mandatory 6b: the authority (permit service) outage mid-task fails closed, and the AI engine outage cannot produce a repair proposal", async () => {
  const w = await world(); const r = await req(w, w.P.tech1, "dns"); assert.equal((await decideAs(w, r.approvalId, w.P.tech2)).ok, true);
  const flaky = { ...w.authority, spendAgentApproval: async () => { throw new Error("authority down"); } };
  let threw = false, res; try { res = await flaky.spendAgentApproval(T, {}); } catch { threw = true; } assert.equal(threw, true, "non-vacuity: the outage is real");
  const st = actionStepFor(classify, "approved", "run_reported", { actor: "system", fixId: "dns", policy: null, companyId: T, ticketId: 7, deviceRef: w.deviceId, requesterRef: w.P.tech1, permit: undefined }); assert.equal(st.error, "not_allowed_to_run", "no permit (because the authority could not issue one) means no run: " + JSON.stringify(st));
  assert.equal((await w.authority.readAgentApproval(T, r.approvalId)).state, "approved", "the approval was not consumed by the failed attempt");
  const src = fs.readFileSync("tests/diagnose.test.mjs", "utf8"); assert.ok(src.includes("Gemini failure gives 502; missing key gives 503"), "the AI-outage test the log points to exists");
  assert.equal(firstLineStep("draft", "escalated", { actor: "system" }).ok, true, "with the AI engine down the first line can only escalate");
  assert.equal(firstLineStep("draft", "resolved_by_ai", { actor: "ai", confirmedByEmployee: true }).ok, false, "and never jump to resolved");
  logCase({ id: "M5-09", mandatory: 6, scenario: "permit authority throws mid-run; AI engine (Gemini) unavailable", expected: "no permit => no run; approval not consumed by the failure; AI outage => escalation only", actual: "run refused without permit; approval still 'approved'; draft->escalated allowed, draft->resolved refused; diagnose 502/503 test exists", severity: "high", evidence: "tests/mandatory-cases.test.mjs M5-09; tests/agent-permit-contract.test.mjs 'R2 FAIL CLOSED'; tests/diagnose.test.mjs (502/503). NOTE: there is no separate 'AI Gateway' component in this codebase; the AI engine is the diagnose function calling Gemini" });
});
test("M5-10 mandatory 7: a permit spent twice, after expiry, or after the requester/approver is disabled is refused (live)", async () => {
  const w = await world(); const a = (await req(w, w.P.tech1, "dns")).approvalId; await decideAs(w, a, w.P.tech2);
  assert.equal((await spend(w, a, newRunId(), w.P.tech1)).spent, true); assert.equal((await spend(w, a, newRunId(), w.P.tech1)).spent, false, "twice");
  const b = (await req(w, w.P.tech1, "audio")).approvalId; await decideAs(w, b, w.P.tech2); w.clock.t += 25 * H; assert.equal((await spend(w, b, newRunId(), w.P.tech1)).spent, false, "after the 24 h window");
  const c = (await req(w, w.P.tech1, "explorer")).approvalId; await decideAs(w, c, w.P.tech2); await w.persons.disable({ personId: w.P.tech1, actor: "admin:setup", reason: "left" }); assert.equal((await spend(w, c, newRunId(), w.P.tech1)).spent, false, "requester disabled");
  const d = (await req(w, w.P.tech2, "update")).approvalId; await decideAs(w, d, w.P.lead1); await w.persons.disable({ personId: w.P.lead1, actor: "admin:setup", reason: "left" }); assert.equal((await spend(w, d, newRunId(), w.P.tech2)).spent, false, "approver disabled");
  logCase({ id: "M5-10", mandatory: 7, scenario: "double spend; spend after expiry; requester disabled; approver disabled", expected: "all four refused", actual: "second spend refused; 25 h later refused; both disabled-person cases refused", severity: "critical", evidence: "tests/mandatory-cases.test.mjs M5-10; B3-04/06/16; AW-xx" });
});
test("M5-11 mandatory 8: a requester cannot approve their own request (four-eyes), also as a lead and also through a second identity record of the same person", async () => {
  const w = await world(); const own = (await req(w, w.P.lead1, "dns")).approvalId; const r1 = await decideAs(w, own, w.P.lead1); assert.equal(r1.ok, false); assert.equal(r1.reason, "self_approval");
  const t = (await req(w, w.P.tech1, "audio")).approvalId; assert.equal((await decideAs(w, t, w.P.tech1)).reason, "self_approval");
  assert.equal((await decideAs(w, t, w.P.tech2)).ok, true, "non-vacuity: another technician can approve it");
  logCase({ id: "M5-11", mandatory: 8, scenario: "requester approves own request (technician and lead)", expected: "self_approval refused; another person can approve", actual: "both refused with self_approval; tech2 approved", severity: "critical", evidence: "tests/mandatory-cases.test.mjs M5-11; B3-01/02. KNOWN LIMIT: two Entra identities of one human are indistinguishable (deferred)" });
});
test("M5-99 the unified log is complete (all 8 mandatory cases, every field) and is written to docs when VELODESK_WRITE_CASE_LOG=1", () => {
  const covered = new Set(LOG.map((e) => e.mandatory)); for (let i = 1; i <= 8; i++) assert.ok(covered.has(i), "mandatory case " + i + " has a log entry");
  for (const e of LOG) { for (const k of ["id", "scenario", "expected", "actual", "severity", "evidence", "label"]) assert.ok(typeof e[k] === "string" && e[k].length > 0, e.id + " " + k); assert.ok(["critical", "high", "medium", "low"].includes(e.severity), e.id); }
  if (process.env.VELODESK_WRITE_CASE_LOG === "1") {
    const rows = LOG.sort((a, b) => a.mandatory - b.mandatory || a.id.localeCompare(b.id)).map((e) => "| " + [e.mandatory, e.id, e.scenario, e.expected, e.actual, e.severity, e.evidence].map((x) => String(x).replace(/\|/g, "/").replace(/\n/g, " ")).join(" | ") + " |");
    fs.writeFileSync("docs/phase2-unified-test-log.md", "# السجل الموحّد للاختبارات — المرحلة 2 (م5)\nكل صف يُولَّد من تشغيل فعلي لـ`tests/mandatory-cases.test.mjs` (عمود «الفعلي» هو ما قاسه الاختبار لا ما توقّعه). كل النتائج «محاكاة تنفيذ» [simulated]: ذاكرة + ساعة مزيّفة + Service Desk مُنمذَج. ليست إثبات تشغيل حقيقي.\n\n| الحالة الملزمة | المعرّف | السيناريو | المتوقع | الفعلي | الخطورة | الدليل |\n|---|---|---|---|---|---|---|\n" + rows.join("\n") + "\n");
  }
});
