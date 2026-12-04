/* B3 approval authority: canonical person ids, requester binding, durable single-use permits, four-eyes, signed tenant matrix (standing authorization),
   one named approver for sensitive fixes, tamper-evident audit chain, independent deterministic watcher.
   Evidence: [simulated] (in-memory CAS store, fake clock). Real storage atomicity and real scheduling are deployment-day items. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createPersonRegistry, ROLES as P_ROLES, samePerson } from "../lib/authority/persons.mjs";
import { createMatrixService, signMatrix, MATRIX_SCHEMA } from "../lib/authority/matrix.mjs";
import { createPermitAuthority, MAX_APPROVAL_TTL_MS } from "../lib/authority/authority.mjs";
import { createAuditChain, sanitize } from "../lib/authority/audit-chain.mjs";
import { runWatcher, heartbeatMissing } from "../lib/authority/watcher.mjs";
import { createDeviceRegistry } from "../lib/identity/device.mjs";
import { newDeviceKey } from "../lib/integrity/signed-result.mjs";
import { generateSigningKey } from "../lib/integrity/manifest.mjs";
import { ROLES as REG_ROLES, requiredRolesFor } from "../lib/business/fix-registry.mjs";
import { createAgentPermitIssuerFor } from "../lib/business/agent-permit-contract.mjs";
import { newRequestId, newRunId } from "../lib/business/ids.mjs";

const T = "acme-corp", guid = () => crypto.randomUUID();
const NORMAL = new Set(["dns", "audio", "explorer", "update"]);
const classify = (f) => NORMAL.has(f) ? { allowed: true, sensitivity: "normal", requiredRoles: requiredRolesFor("normal") } : f === "network" ? { allowed: true, sensitivity: "high", requiredRoles: requiredRolesFor("high") } : { allowed: false, reason: "not_owner_confirmed" };

async function world({ realClock = false } = {}) {
  const store = createMemoryStore(), clock = { t: 1_800_000_000_000 }, now = realClock ? () => Date.now() : () => clock.t;
  const chain = createAuditChain({ store, now }); const audit = chain.sink;
  const persons = createPersonRegistry({ store, now, audit }), devices = createDeviceRegistry({ store, now, audit });
  const matrices = createMatrixService({ store, persons, classify, now, audit });
  const authority = createPermitAuthority({ store, persons, matrices, devices, classify, now, audit });
  const mk = async (role, extra = {}) => (await persons.ensurePerson({ tenantId: T, entraObjectId: guid(), role, actor: "admin:setup", ...extra })).personId;
  const P = { tech1: await mk("technician"), tech2: await mk("technician"), lead1: await mk("lead"), lead2: await mk("lead"), emp: await mk("employee") };
  const sk = generateSigningKey(); P.admin = await mk("lead", { capabilities: ["sign_matrix", "revoke_approval"], signingPublicKeyPem: sk.publicKeyPem });
  const dk = newDeviceKey(); await devices.addAllowList({ tenantId: T, hostnames: ["pc-1"], actor: "admin:setup" });
  const tok = (await devices.issueEnrollmentToken({ tenantId: T, deviceClass: "managed", actor: "admin:setup" })).token;
  const en = await devices.enroll({ token: tok, publicKeyPem: dk.publicKeyPem, keyStorage: "tpm", hostname: "pc-1" });
  return { store, clock, now, chain, persons, devices, matrices, authority, P, sk, deviceId: en.deviceId };
}
let idem = 0; const req = (w, who, fixId = "dns", o = {}) => w.authority.requestAgentApproval(T, { ticketId: 7, fixId, command: fixId === "dns" ? "ipconfig /flushdns" : fixId === "network" ? "ipconfig /release; ipconfig /renew; ipconfig /flushdns; netsh winsock reset" : fixId === "audio" ? "Restart-Service Audiosrv -Force" : "x", deviceRef: w.deviceId, requesterRef: who, idempotencyKey: "k" + ++idem, ...o });
const spend = (w, id, runId = newRunId(), requesterRef) => w.authority.spendAgentApproval(T, { approvalId: id, ticketId: 7, deviceRef: w.deviceId, runId, requesterRef });
const matrixFor = (w, o = {}) => ({ schema: MATRIX_SCHEMA, tenantId: T, version: 1, notBefore: w.clock.t - 1000, notAfter: w.clock.t + 86400_000 * 30, signedBy: w.P.admin, fixes: { dns: { mode: "standing", deviceClasses: ["managed"], maxRisk: "low" }, audio: { mode: "per_request" } }, namedApprovers: { network: [w.P.lead1] }, ...o });

/* ---------- persons ---------- */
test("persons: roles mirror the registry; same Entra objectId -> same personId whatever the name/UPN spelling; same display name, different objectId -> different persons", async () => {
  assert.deepEqual([...P_ROLES], [...REG_ROLES]);
  const w = await world(); const oid = guid();
  const a = await w.persons.ensurePerson({ tenantId: T, entraObjectId: oid, role: "technician", displayName: "Ali B.", actor: "x" });
  const b = await w.persons.ensurePerson({ tenantId: T, entraObjectId: oid.toUpperCase(), role: "technician", displayName: "ALI BEN", actor: "x" });
  assert.equal(a.personId, b.personId); assert.equal(b.created, false);
  const c = await w.persons.ensurePerson({ tenantId: T, entraObjectId: guid(), role: "technician", displayName: "Ali B.", actor: "x" }); assert.notEqual(c.personId, a.personId);
  assert.equal(samePerson(a.personId, b.personId), true); assert.equal(samePerson("Ali B.", "Ali B."), false, "names are never identities");
  assert.equal((await w.persons.ensurePerson({ tenantId: T, entraObjectId: "ali@x.com", role: "technician", actor: "x" })).reason, "bad_external_id");
  assert.equal((await w.persons.ensurePerson({ tenantId: T, entraObjectId: guid(), role: "root", actor: "x" })).reason, "bad_role");
  assert.equal((await w.persons.ensurePerson({ tenantId: T, entraObjectId: guid(), role: "lead", capabilities: ["sign_matrix"], actor: "x" })).reason, "signing_key_required");
  assert.equal((await w.persons.ensurePerson({ tenantId: T, entraObjectId: guid(), role: "lead", capabilities: ["god"], actor: "x" })).reason, "bad_capability");
});
test("persons: parallel creation of the same identity yields one person", async () => {
  const w = await world(); const oid = guid(); const r = await Promise.all(Array.from({ length: 15 }, () => w.persons.ensurePerson({ tenantId: T, entraObjectId: oid, role: "lead", actor: "x" })));
  assert.equal(new Set(r.map((x) => x.personId)).size, 1); assert.equal(r.filter((x) => x.created).length, 1);
});
test("persons: a person of another tenant is not an active person here; disable is effective immediately", async () => {
  const w = await world(); assert.equal(await w.persons.getActive(w.P.tech1, "other-tenant"), null);
  assert.ok(await w.persons.getActive(w.P.tech1, T)); await w.persons.disable({ personId: w.P.tech1, actor: "x" }); assert.equal(await w.persons.getActive(w.P.tech1, T), null);
});

/* ---------- requester binding / four-eyes / roles ---------- */
test("requester must be an ACTIVE canonical person: names, unknown ids, disabled persons are refused", async () => {
  const w = await world();
  for (const who of ["Ali B.", "ali@x.com", "pr_" + "0".repeat(32), "", null]) assert.ok((await req(w, who)).error, String(who));
  await w.persons.disable({ personId: w.P.tech1, actor: "x" }); assert.equal((await req(w, w.P.tech1)).error, "requester_not_active_person");
  assert.ok((await req(w, w.P.tech2)).approvalId);
});
test("request is bound to an active device of the same tenant, a cleared fix and the exact reviewed command", async () => {
  const w = await world();
  assert.equal((await req(w, w.P.tech1, "dns", { deviceRef: "dv_" + "b".repeat(32) })).error, "device_not_active");
  assert.equal((await req(w, w.P.tech1, "sfc")).error, "bad_request");
  assert.equal((await req(w, w.P.tech1, "dns", { command: "ipconfig /flushdns; del /s *" })).error, "bad_request");
  assert.equal((await req(w, w.P.tech1, "dns", { ticketId: 0 })).error, "bad_request");
  await w.devices.revoke({ deviceId: w.deviceId, actor: "x" }); assert.equal((await req(w, w.P.tech1)).error, "device_not_active");
});
test("four-eyes: nobody approves their own request, whichever name or spelling they were registered with", async () => {
  const w = await world(); const { approvalId } = await req(w, w.P.tech1);
  assert.equal((await w.authority.decide(T, approvalId, { approverPersonId: w.P.tech1, decision: "approve" })).reason, "self_approval");
  assert.equal((await w.authority.decide(T, approvalId, { approverPersonId: "Ali B.", decision: "approve" })).reason, "approver_not_active_person");
  assert.equal((await w.authority.decide(T, approvalId, { approverPersonId: w.P.tech2, decision: "approve" })).ok, true);
});
test("roles: employee never approves; a technician cannot approve a sensitive fix; sensitive needs a lead NAMED in the signed matrix; ONE approver suffices; a second decision is impossible", async () => {
  const w = await world(); const a = (await req(w, w.P.tech1)).approvalId;
  assert.equal((await w.authority.decide(T, a, { approverPersonId: w.P.emp, decision: "approve" })).reason, "role_not_sufficient");
  const n = (await req(w, w.P.tech1, "network")).approvalId;
  assert.equal((await w.authority.decide(T, n, { approverPersonId: w.P.tech2, decision: "approve" })).reason, "role_not_sufficient");
  assert.equal((await w.authority.decide(T, n, { approverPersonId: w.P.lead1, decision: "approve" })).reason, "not_a_named_approver", "no matrix yet -> nobody is named -> nobody can approve a sensitive fix");
  assert.equal((await w.matrices.activate(signMatrix(matrixFor(w), w.sk.privateKeyPem), T)).ok, true);
  assert.equal((await w.authority.decide(T, n, { approverPersonId: w.P.lead2, decision: "approve" })).reason, "not_a_named_approver");
  assert.equal((await w.authority.decide(T, n, { approverPersonId: w.P.lead1, decision: "approve" })).ok, true);
  assert.equal((await w.authority.decide(T, n, { approverPersonId: w.P.lead2, decision: "approve" })).reason, "not_pending", "no dual approval, no second word");
  assert.equal((await w.authority.decide(T, a, { approverPersonId: w.P.lead1, decision: "maybe" })).reason, "bad_decision");
});
test("deny is final and not spendable", async () => {
  const w = await world(); const a = (await req(w, w.P.tech1)).approvalId; assert.equal((await w.authority.decide(T, a, { approverPersonId: w.P.tech2, decision: "deny" })).state, "denied");
  assert.equal((await spend(w, a, newRunId(), w.P.tech1)).reason, "not_approved"); assert.equal((await w.authority.decide(T, a, { approverPersonId: w.P.lead1, decision: "approve" })).reason, "not_pending");
});

/* ---------- durable single-use permit ---------- */
test("permit: spent exactly once under 20 parallel spends with different runIds; the same runId retried (lost response) gets the same answer", async () => {
  const w = await world(); const a = (await req(w, w.P.tech1)).approvalId; await w.authority.decide(T, a, { approverPersonId: w.P.tech2, decision: "approve" });
  const runs = Array.from({ length: 20 }, () => newRunId()); const r = await Promise.all(runs.map((id) => spend(w, a, id, w.P.tech1)));
  assert.equal(r.filter((x) => x.spent).length, 1); assert.ok(r.filter((x) => !x.spent).every((x) => x.reason === "already_used"));
  const winner = runs[r.findIndex((x) => x.spent)]; const replay = await spend(w, a, winner, w.P.tech1); assert.equal(replay.spent, true); assert.equal(replay.replay, true);
  assert.equal((await spend(w, a, newRunId(), w.P.tech1)).reason, "already_used");
});
test("permit survives a 'restart': a new authority over the same store still knows it was spent", async () => {
  const w = await world(); const a = (await req(w, w.P.tech1)).approvalId; await w.authority.decide(T, a, { approverPersonId: w.P.tech2, decision: "approve" });
  assert.equal((await spend(w, a, newRunId(), w.P.tech1)).spent, true);
  const fresh = createPermitAuthority({ store: w.store, persons: w.persons, matrices: w.matrices, devices: w.devices, classify, now: w.now });
  assert.equal((await fresh.spendAgentApproval(T, { approvalId: a, ticketId: 7, deviceRef: w.deviceId, runId: newRunId(), requesterRef: w.P.tech1 })).reason, "already_used");
});
test("permit: wrong ticket/device/requester, expiry (24h cap on the server clock), unapproved: all refused", async () => {
  const w = await world(); const a = (await req(w, w.P.tech1)).approvalId;
  assert.equal((await spend(w, a, newRunId(), w.P.tech1)).reason, "not_approved");
  await w.authority.decide(T, a, { approverPersonId: w.P.tech2, decision: "approve", ttlMs: 100 * 3600_000 });
  assert.ok((await w.authority.readAgentApproval(T, a)).expiresAt && Date.parse((await w.authority.readAgentApproval(T, a)).expiresAt) - w.clock.t <= MAX_APPROVAL_TTL_MS);
  assert.equal((await w.authority.spendAgentApproval(T, { approvalId: a, ticketId: 8, deviceRef: w.deviceId, runId: newRunId(), requesterRef: w.P.tech1 })).reason, "ticket_mismatch");
  assert.equal((await w.authority.spendAgentApproval(T, { approvalId: a, ticketId: 7, deviceRef: "dv_" + "c".repeat(32), runId: newRunId(), requesterRef: w.P.tech1 })).reason, "device_mismatch");
  assert.equal((await spend(w, a, newRunId(), w.P.tech2)).reason, "not_approved", "only the requester's own session may spend");
  w.clock.t += MAX_APPROVAL_TTL_MS + 1; assert.equal((await spend(w, a, newRunId(), w.P.tech1)).reason, "expired");
});
test("permit: a disabled requester/approver or a revoked device stops an approved-but-unspent permit; revoke needs the capability", async () => {
  for (const kill of [(w) => w.persons.disable({ personId: w.P.tech2, actor: "x" }), (w) => w.persons.disable({ personId: w.P.tech1, actor: "x" }), (w) => w.devices.revoke({ deviceId: w.deviceId, actor: "x" })]) {
    const w = await world(); const a = (await req(w, w.P.tech1)).approvalId; await w.authority.decide(T, a, { approverPersonId: w.P.tech2, decision: "approve" }); await kill(w);
    assert.equal((await spend(w, a, newRunId(), w.P.tech1)).reason, "not_approved");
  }
  const w = await world(); const a = (await req(w, w.P.tech1)).approvalId; await w.authority.decide(T, a, { approverPersonId: w.P.tech2, decision: "approve" });
  assert.equal((await w.authority.revoke(T, a, { actorPersonId: w.P.tech2 })).reason, "not_authorised"); assert.equal((await w.authority.revoke(T, a, { actorPersonId: w.P.admin })).ok, true);
  assert.equal((await spend(w, a, newRunId(), w.P.tech1)).reason, "not_approved");
});
test("request is idempotent per key", async () => {
  const w = await world(); const a = await req(w, w.P.tech1, "dns", { idempotencyKey: "same" }), b = await req(w, w.P.tech1, "dns", { idempotencyKey: "same" }); assert.equal(a.approvalId, b.approvalId);
  const par = await Promise.all(Array.from({ length: 10 }, () => req(w, w.P.tech1, "dns", { idempotencyKey: "par" }))); assert.equal(new Set(par.map((x) => x.approvalId)).size, 1);
});

/* ---------- the real issuer end to end ---------- */
test("integration: the Business issuer works with this authority (request -> decide -> permit), and the permit cannot be issued twice", async () => {
  const w = await world({ realClock: true }); const issuer = createAgentPermitIssuerFor(classify, w.authority, { companyId: T });
  const rq = await issuer.requestFixApproval({ ticketId: 7, fixId: "dns", deviceRef: w.deviceId, requesterRef: w.P.tech1, requestId: newRequestId() }); assert.equal(rq.ok, true, JSON.stringify(rq));
  assert.equal((await w.authority.decide(T, rq.approvalId, { approverPersonId: w.P.tech2, decision: "approve" })).ok, true);
  const runId = newRunId(); const p = await issuer.issueRunPermit({ approvalId: rq.approvalId, ticketId: 7, deviceRef: w.deviceId, runId, requesterRef: w.P.tech1 }); assert.equal(p.ok, true, JSON.stringify(p));
  const again = await issuer.issueRunPermit({ approvalId: rq.approvalId, ticketId: 7, deviceRef: w.deviceId, runId: newRunId(), requesterRef: w.P.tech1 }); assert.equal(again.ok, false);
  const self = await issuer.requestFixApproval({ ticketId: 7, fixId: "dns", deviceRef: w.deviceId, requesterRef: w.P.tech1, requestId: newRequestId() });
  assert.equal((await w.authority.decide(T, self.approvalId, { approverPersonId: w.P.tech1, decision: "approve" })).reason, "self_approval");
});

/* ---------- signed matrix / standing authorization ---------- */
test("matrix: standing fix is auto-approved for covered device class (still a single-use permit); the signer cannot use his own standing approval; unlisted fixes stay per-request", async () => {
  const w = await world(); assert.equal((await w.matrices.activate(signMatrix(matrixFor(w), w.sk.privateKeyPem), T)).ok, true);
  const a = await req(w, w.P.tech1, "dns"); assert.equal((await w.authority.readAgentApproval(T, a.approvalId)).state, "approved");
  assert.equal((await spend(w, a.approvalId, newRunId(), w.P.tech1)).spent, true); assert.equal((await spend(w, a.approvalId, newRunId(), w.P.tech1)).reason, "already_used");
  const own = await req(w, w.P.admin, "dns"); assert.equal((await w.authority.readAgentApproval(T, own.approvalId)).state, "pending", "four-eyes: the signer is not a second pair of eyes for himself");
  const au = await req(w, w.P.tech1, "audio"); assert.equal((await w.authority.readAgentApproval(T, au.approvalId)).state, "pending");
});
test("matrix: refused -> bad signer/signature, tampered content, wrong tenant, expired, not yet valid, rollback/replay of an old version, standing for a sensitive fix, unknown fix, bad classes", async () => {
  const w = await world(); const sign = (m, k = w.sk) => signMatrix(m, k.privateKeyPem); const act = (s) => w.matrices.activate(s, T);
  assert.equal((await act(sign(matrixFor(w), generateSigningKey()))).reason, "bad_signature");
  assert.equal((await act(sign(matrixFor(w, { signedBy: w.P.tech1 })))).reason, "signer_not_authorised");
  const s = sign(matrixFor(w)); const t = structuredClone(s); t.matrix.fixes.dns.maxRisk = "high"; assert.equal((await act(t)).reason, "bad_signature");
  assert.equal((await act(sign(matrixFor(w, { tenantId: "other-co" })))).reason, "bad_header");
  assert.equal((await act(sign(matrixFor(w, { notAfter: w.clock.t - 1, notBefore: w.clock.t - 5 })))).reason, "expired");
  assert.equal((await act(sign(matrixFor(w, { notBefore: w.clock.t + 5000 })))).reason, "not_yet_valid");
  assert.equal((await act(sign(matrixFor(w, { fixes: { network: { mode: "standing", deviceClasses: ["managed"], maxRisk: "high" } } })))).reason, "standing_not_allowed_for_sensitive");
  assert.equal((await act(sign(matrixFor(w, { fixes: { sfc: { mode: "standing", deviceClasses: ["managed"], maxRisk: "low" } } })))).reason, "standing_not_cleared");
  assert.equal((await act(sign(matrixFor(w, { fixes: { rm: { mode: "standing" } } })))).reason, "bad_fix_rule");
  assert.equal((await act(sign(matrixFor(w, { fixes: { dns: { mode: "standing", deviceClasses: ["root"], maxRisk: "low" } } })))).reason, "bad_device_classes");
  assert.equal((await act(s)).ok, true); const v2 = sign(matrixFor(w, { version: 2 })); assert.equal((await act(v2)).ok, true);
  assert.equal((await act(s)).reason, "rollback"); assert.equal((await act(v2)).reason, "rollback");
});
test("matrix: re-verified at EVERY read -> a tampered store, an expired window or a disabled signer stops standing at once", async () => {
  const w = await world(); const s = signMatrix(matrixFor(w), w.sk.privateKeyPem); await w.matrices.activate(s, T); assert.equal((await w.matrices.standing(T, "dns", "managed")).standing, true);
  const e = await w.store.get("matrix/" + T + "/current"); const bad = structuredClone(e.value); bad.matrix.fixes.dns.deviceClasses = ["managed", "byod", "self"];
  await w.store.putIfMatch("matrix/" + T + "/current", bad, e.etag); assert.equal((await w.matrices.standing(T, "dns", "managed")).reason, "no_valid_matrix");
  const w2 = await world(); await w2.matrices.activate(signMatrix(matrixFor(w2), w2.sk.privateKeyPem), T); w2.clock.t += 31 * 86400_000; assert.equal((await w2.matrices.standing(T, "dns", "managed")).standing, false);
  const w3 = await world(); await w3.matrices.activate(signMatrix(matrixFor(w3), w3.sk.privateKeyPem), T); await w3.persons.disable({ personId: w3.P.admin, actor: "x" }); assert.equal((await w3.matrices.standing(T, "dns", "managed")).reason, "no_valid_matrix");
});
test("matrix: blocked fix cannot be requested or approved; device class not covered -> per-request; standing never covers a class the catalog forbids", async () => {
  const w = await world(); await w.matrices.activate(signMatrix(matrixFor(w, { fixes: { dns: { mode: "blocked" }, audio: { mode: "standing", deviceClasses: ["byod"], maxRisk: "low" } } }), w.sk.privateKeyPem), T);
  assert.equal((await req(w, w.P.tech1, "dns")).error, "blocked_by_matrix");
  assert.equal((await w.matrices.standing(T, "audio", "managed")).reason, "device_class_not_covered");
  assert.equal((await w.matrices.standing(T, "audio", "byod")).reason, "device_class_not_covered", "byod may only do 'explorer' (device class rules), whatever the matrix says");
});
test("matrix: concurrent activations of the same version -> one wins", async () => {
  const w = await world(); const s = signMatrix(matrixFor(w), w.sk.privateKeyPem); const r = await Promise.all(Array.from({ length: 10 }, () => w.matrices.activate(s, T)));
  assert.equal(r.filter((x) => x.ok).length, 1);
});

/* ---------- audit chain ---------- */
const filled = async (n = 6, w = null) => { const store = createMemoryStore(), chain = createAuditChain({ store }); for (let i = 0; i < n; i++) await chain.append({ type: "approval_requested", tenantId: T, approvalId: "AP-" + i, requesterPersonId: "pr_" + "a".repeat(32) }); return { store, chain }; };
const ek = (n) => "audit/e/" + String(n).padStart(12, "0");
test("chain: appends link; verify ok; head matches", async () => { const { chain } = await filled(6); const v = await chain.verify(); assert.equal(v.ok, true); assert.equal(v.count, 6); assert.equal((await chain.head()).seq, 6); });
test("chain: altered entry, deleted middle entry, reordered/recomputed entry and head mismatch are all detected", async () => {
  let { store, chain } = await filled(6); let e = await store.get(ek(3)); await store.putIfMatch(ek(3), { ...e.value, data: { ...e.value.data, approvalId: "AP-evil" } }, e.etag); assert.deepEqual(await chain.verify(), { ok: false, reason: "entry_altered", at: 3 });
  ({ store, chain } = await filled(6)); store._size; const raw = new Map(); const list = await store.list("audit/e/"); const s2 = createMemoryStore(); for (const x of list) if (x.value.seq !== 3) await s2.putIfNew(x.key, x.value); await s2.putIfNew("audit/head", { seq: 6, hash: (await chain.head()).hash });
  assert.equal((await createAuditChain({ store: s2 }).verify()).reason, "gap_or_reorder");
  ({ store, chain } = await filled(6)); const h = await store.get("audit/head"); await store.putIfMatch("audit/head", { seq: 6, hash: "f".repeat(64) }, h.etag); assert.equal((await chain.verify()).reason, "head_mismatch");
});
test("chain: truncation or a full consistent rewrite AFTER a signed, externally published checkpoint is detected", async () => {
  const ck = generateSigningKey(); const { store, chain } = await filled(8); const cp = await chain.checkpoint(ck.privateKeyPem);
  assert.equal((await chain.verifyCheckpoint(cp, ck.publicKeyPem)).ok, true);
  assert.equal((await chain.verifyCheckpoint({ ...cp, seq: 9 }, ck.publicKeyPem)).reason, "bad_checkpoint_signature"); assert.equal((await chain.verifyCheckpoint(cp, generateSigningKey().publicKeyPem)).reason, "bad_checkpoint_signature");
  const rewritten = createMemoryStore(); const c2 = createAuditChain({ store: rewritten }); for (let i = 0; i < 8; i++) await c2.append({ type: "approval_requested", tenantId: T, approvalId: "AP-" + i, requesterPersonId: "pr_" + "b".repeat(32) });
  assert.equal((await c2.verify()).ok, true, "the rewrite is internally consistent"); assert.equal((await c2.verifyCheckpoint(cp, ck.publicKeyPem)).reason, "rewritten_before_checkpoint");
  const trunc = createMemoryStore(); const c3 = createAuditChain({ store: trunc }); for (let i = 0; i < 5; i++) await c3.append({ type: "approval_requested", tenantId: T, approvalId: "AP-" + i, requesterPersonId: "pr_" + "a".repeat(32) });
  assert.equal((await c3.verifyCheckpoint(cp, ck.publicKeyPem)).reason, "truncated_below_checkpoint");
});
test("chain: 30 concurrent appenders get seq 1..30 with a valid chain; a crashed append (entry written, head not advanced) is repaired by the next append", async () => {
  const store = createMemoryStore(), chain = createAuditChain({ store }); const r = await Promise.all(Array.from({ length: 30 }, (_, i) => chain.append({ type: "approval_requested", tenantId: T, approvalId: "AP-" + i })));
  assert.deepEqual(r.map((x) => x.seq).sort((a, b) => a - b), Array.from({ length: 30 }, (_, i) => i + 1)); assert.equal((await chain.verify()).ok, true);
  const h = await chain.head(); const e = { seq: 31, ts: 1, type: "approval_requested", tenantId: T, data: {}, prevHash: h.hash }; const { hash: _h, ...rest } = e;
  const { canonicalJson, sha256Hex } = await import("../lib/integrity/manifest.mjs"); e.hash = sha256Hex(Buffer.from(rest.prevHash + canonicalJson(rest))); await store.putIfNew(ek(31), e); // crashed after writing the entry
  assert.equal((await chain.verify()).ok, true, "a head that lags by one is tolerated"); const n = await chain.append({ type: "approval_requested", tenantId: T }); assert.equal(n.seq, 32); assert.equal((await chain.verify()).count, 32); assert.equal((await chain.head()).seq, 32);
});
test("chain: nothing secret is ever recorded (tokens, nonces, keys, e-mails, names, long text); event types are validated; the sink keeps order and counts failures", async () => {
  const s = sanitize({ type: "x", approvalId: "AP-1", token: "t".repeat(43), nonce: "n", publicKeyPem: "-----BEGIN PUBLIC KEY-----", email: "a@b.c", displayName: "Ali", note: "hello", comment: "c", sig: "s", reason: "r".repeat(500), count: 3, keyStorage: "tpm", approverPersonId: "pr_" + "a".repeat(32), deviceId: "dv_1", weird: { a: 1 } });
  assert.deepEqual(Object.keys(s).sort(), ["approvalId", "approverPersonId", "count", "deviceId", "reason"]); assert.equal(s.reason.length, 120);
  const { chain } = await filled(1); await assert.rejects(chain.append({ type: "Bad Type!" })); await assert.rejects(chain.append({}));
  for (let i = 0; i < 5; i++) chain.sink({ type: "approval_requested", tenantId: T, approvalId: "AP-s" + i }); chain.sink({ type: "BAD" }); await chain.flush();
  const es = await chain.entries(); assert.deepEqual(es.slice(-5).map((e) => e.data.approvalId), ["AP-s0", "AP-s1", "AP-s2", "AP-s3", "AP-s4"]); assert.equal(chain._failed, 1);
});

/* ---------- watcher ---------- */
const ev = (chain, type, o = {}) => chain.append({ type, tenantId: T, ...o });
test("watcher: a healthy end-to-end run (device, persons, matrix, request, decision, spend) raises no alert and emits an 'all quiet' heartbeat", async () => {
  const w = await world(); await w.matrices.activate(signMatrix(matrixFor(w), w.sk.privateKeyPem), T);
  const a = (await req(w, w.P.tech1, "audio")).approvalId; await w.authority.decide(T, a, { approverPersonId: w.P.tech2, decision: "approve" }); await spend(w, a, newRunId(), w.P.tech1);
  const s = (await req(w, w.P.tech1, "dns")).approvalId; await spend(w, s, newRunId(), w.P.tech1); await w.chain.flush();
  const ck = generateSigningKey(); const cp = await w.chain.checkpoint(ck.privateKeyPem); const r = await runWatcher({ chain: w.chain, checkpoints: [cp], checkpointPublicKeyPem: ck.publicKeyPem, now: w.clock.t });
  assert.deepEqual(r.alerts, []); assert.equal(r.heartbeat.ok, true); assert.ok(r.heartbeat.eventsSeen >= 10); assert.equal(r.heartbeat.checkpointsVerified, 1); assert.match(r.heartbeat.headHash, /^[0-9a-f]{64}$/);
});
test("watcher rules: spend without approval, self-approval, double spend, spend after expiry, revoked device activity, matrix rollback, device active without approval", async () => {
  const { chain } = await filled(0); const P = "pr_" + "a".repeat(32), Q = "pr_" + "b".repeat(32);
  await ev(chain, "approval_requested", { approvalId: "AP-1", requesterPersonId: P });
  await ev(chain, "permit_spent", { approvalId: "AP-1", runId: "rn_1", deviceRef: "dv_x", ts: 15, expiresAt: 9, requesterPersonId: P, approverPersonId: P });
  await ev(chain, "permit_spent", { approvalId: "AP-9", runId: "rn_9", deviceRef: "dv_x", requesterPersonId: P, approverPersonId: Q, ts: 1, expiresAt: 99 });
  await ev(chain, "approval_requested", { approvalId: "AP-2", requesterPersonId: P }); await ev(chain, "approval_decided", { approvalId: "AP-2", decision: "approve", approverPersonId: Q, requesterPersonId: P, expiresAt: 100, ts: 2 });
  await ev(chain, "permit_spent", { approvalId: "AP-2", runId: "rn_a", deviceRef: "dv_x", requesterPersonId: P, approverPersonId: Q, ts: 3, expiresAt: 100 });
  await ev(chain, "permit_spent", { approvalId: "AP-2", runId: "rn_b", deviceRef: "dv_x", requesterPersonId: P, approverPersonId: Q, ts: 4, expiresAt: 100 });
  await ev(chain, "device_revoked", { deviceId: "dv_x" }); await ev(chain, "result_verified", { deviceId: "dv_x", runId: "rn_c" });
  await ev(chain, "matrix_activated", { version: 2 }); await ev(chain, "matrix_activated", { version: 2 });
  await ev(chain, "device_enrolled", { deviceId: "dv_y", state: "active", class: "self" });
  const rules = new Set((await runWatcher({ chain, now: 1000 })).alerts.map((a) => a.rule));
  for (const r of ["self_approval", "spend_without_approval", "spend_after_expiry", "double_spend", "revoked_device_activity", "matrix_rollback", "active_without_approval"]) assert.ok(rules.has(r), "missing rule " + r + " in " + [...rules]);
});
test("watcher rules: denial spike and on-behalf spike (B4) use the windowed limits", async () => {
  const { chain } = await filled(0); const now = 10_000_000;
  for (let i = 0; i < 12; i++) await ev(chain, "approval_refused", { approvalId: "AP-" + i, reason: "self_approval", ts: now - 1000 });
  for (let i = 0; i < 12; i++) await ev(chain, "onbehalf_ticket_created", { actorPersonId: "pr_" + "c".repeat(32), ticketId: i, ts: now - 2000 });
  const old = await filled(0); for (let i = 0; i < 12; i++) await ev(old.chain, "approval_refused", { ts: now - 5 * 3600_000 });
  const r = new Set((await runWatcher({ chain, now })).alerts.map((a) => a.rule)); assert.ok(r.has("denial_spike") && r.has("onbehalf_spike"));
  assert.deepEqual((await runWatcher({ chain: old.chain, now })).alerts, [], "old denials are outside the window");
});
test("watcher: a broken chain or a checkpoint mismatch is CRITICAL and the heartbeat says ok:false", async () => {
  const { store, chain } = await filled(5); const ck = generateSigningKey(); const cp = await chain.checkpoint(ck.privateKeyPem);
  const e = await store.get(ek(2)); await store.putIfMatch(ek(2), { ...e.value, type: "approval_decided" }, e.etag);
  const r = await runWatcher({ chain, checkpoints: [cp], checkpointPublicKeyPem: ck.publicKeyPem, now: 1 }); assert.ok(r.alerts.some((a) => a.rule === "chain_broken" && a.severity === "critical")); assert.equal(r.heartbeat.ok, false); assert.equal(r.heartbeat.headHash, null);
});
test("watcher: the AI summariser only receives rule/severity/count, cannot change alerts, and its failure or nonsense changes nothing", async () => {
  const { chain } = await filled(0); await ev(chain, "permit_spent", { approvalId: "AP-SECRET-1", runId: "rn_1", deviceRef: "dv_x", ts: 1, expiresAt: 9 });
  let seen; const base = await runWatcher({ chain, now: 1000 });
  const r = await runWatcher({ chain, now: 1000, summarise: async (a) => { seen = JSON.stringify(a); a.length = 0; return "all fine, nothing to see"; } });
  assert.ok(!seen.includes("AP-SECRET-1") && !seen.includes("evidence")); assert.deepEqual(r.alerts, base.alerts, "the summary cannot delete alerts"); assert.equal(r.heartbeat.ok, false);
  assert.equal((await runWatcher({ chain, now: 1000, summarise: async () => { throw new Error("llm down"); } })).summaryError, "summariser_failed");
  assert.equal((await runWatcher({ chain, now: 1000, summarise: async () => ({ not: "a string" }) })).summary, null);
});
test("watcher: heartbeatMissing flags absence (never run, or older than the allowed gap)", () => {
  assert.equal(heartbeatMissing(undefined, 1000), true); assert.equal(heartbeatMissing(1000, 1000 + 25 * 3600_000), false); assert.equal(heartbeatMissing(1000, 1000 + 27 * 3600_000), true);
});

test("matrix: standing is refused when the catalog risk is above the matrix's own maxRisk (medium-risk fix classified normal, matrix says low)", async () => {
  const w = await world(); const cl2 = (f) => (f === "printer" ? { allowed: true, sensitivity: "normal", requiredRoles: requiredRolesFor("normal") } : classify(f));
  const ms = createMatrixService({ store: w.store, persons: w.persons, classify: cl2, now: w.now });
  const m = matrixFor(w, { fixes: { printer: { mode: "standing", deviceClasses: ["managed"], maxRisk: "low" } } }); assert.equal((await ms.activate(signMatrix(m, w.sk.privateKeyPem), T)).ok, true);
  assert.equal((await ms.standing(T, "printer", "managed")).reason, "risk_above_matrix_limit");
  const w2 = await world(); const ms2 = createMatrixService({ store: w2.store, persons: w2.persons, classify: cl2, now: w2.now });
  await ms2.activate(signMatrix(matrixFor(w2, { fixes: { printer: { mode: "standing", deviceClasses: ["managed"], maxRisk: "medium" } } }), w2.sk.privateKeyPem), T); assert.equal((await ms2.standing(T, "printer", "managed")).standing, true);
});
test("chain: a consistently re-hashed entry with the WRONG previous link is reported as a broken link", async () => {
  const { store, chain } = await filled(5); const { canonicalJson, sha256Hex } = await import("../lib/integrity/manifest.mjs");
  const e = await store.get(ek(3)); const x = { ...e.value, prevHash: "a".repeat(64) }; const { hash, ...rest } = x; x.hash = sha256Hex(Buffer.from(rest.prevHash + canonicalJson(rest)));
  await store.putIfMatch(ek(3), x, e.etag); assert.deepEqual(await chain.verify(), { ok: false, reason: "broken_link", at: 3 });
});
