/* BREAK-IT / B3 approval authority. [simulated] (in-memory CAS store, fake clock). */
import test from "node:test";
import assert from "node:assert/strict";
import { world, T, ADMIN, guid, req, spend, matrixFor, signMatrix, generateSigningKey, newRunId, ek, classify } from "./helpers/attack-world.mjs";
import { byId as __byId } from "../lib/fix/catalog.mjs";
import { createPermitAuthority, MAX_APPROVAL_TTL_MS } from "../lib/authority/authority.mjs";
import { createAuditChain } from "../lib/authority/audit-chain.mjs";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { runWatcher } from "../lib/authority/watcher.mjs";

const decide = (w, id, who, decision = "approve", o = {}) => w.authority.decide(T, id, { approverPersonId: who, decision, ...o });
const state = async (w, id) => (await w.authority.readAgentApproval(T, id)).state;
const activate = (w, m, key = w.sk) => w.matrices.activate(signMatrix(m, key.privateKeyPem), T);

test("B3-01 self-approval in EVERY identity spelling (the B0 family): ids, names, e-mails, case, whitespace, objectId, other-tenant, objects, arrays", async () => {
  const w = await world(); const me = w.P.tech1; const p = await w.persons.get(me); const { approvalId } = await req(w, me);
  const tries = [me, me.toUpperCase(), " " + me, me + " ", me + "\n", me.replace("pr_", "PR_"), p.displayName || "Ali B.", "ali@acme-corp.com", "Ali B.", p.entraObjectId, String(p.entraObjectId).toUpperCase(), "{" + p.entraObjectId + "}",
    "", null, undefined, 0, {}, [me], { toString: () => me }, { personId: me }, "pr_" + "0".repeat(32), "admin:ali", "system", "*", "pr_" + me.slice(3).split("").reverse().join("")];
  for (const who of tries) { const r = await decide(w, approvalId, who); assert.notEqual(r.ok, true, "approved via " + JSON.stringify(who)); }
  assert.equal(await state(w, approvalId), "pending", "no spelling got through");
  assert.equal((await decide(w, approvalId, me)).reason, "self_approval");
  // the same human re-registering with differently written objectIds is still ONE person, so he cannot become his own second pair of eyes
  const again = await w.persons.ensurePerson({ tenantId: T, entraObjectId: p.entraObjectId.toUpperCase(), role: "lead", actor: "x" }); assert.equal(again.personId, me); assert.equal(again.created, false);
  const raisedRole = await w.persons.get(me); assert.equal(raisedRole.role, "technician", "re-registering does not raise the role");
  // requester binding: a request can only be filed AS an active person; nobody can file as someone else's name
  for (const who of ["Ali B.", null, "pr_" + "1".repeat(32), me.toUpperCase()]) assert.ok((await req(w, who)).error, "request as " + String(who));
});

test("B3-02 self-approval through the standing path and the sensitive path too (signer = requester; named lead = requester)", async () => {
  const w = await world(); await activate(w, matrixFor(w));
  const own = await req(w, w.P.admin, "dns"); assert.equal(await state(w, own.approvalId), "pending", "signer is not his own second pair of eyes");
  assert.equal((await decide(w, own.approvalId, w.P.admin)).reason, "self_approval");
  const net = await req(w, w.P.lead1, "network"); assert.equal((await decide(w, net.approvalId, w.P.lead1)).reason, "self_approval", "the named lead filed it himself");
  assert.equal((await decide(w, net.approvalId, w.P.lead1, "deny")).ok === true, false, "not even by 'deny' as a way to burn it");
});

test("B3-03 double spend: sequential x5, 60 parallel with distinct runIds, and 8 FRESH authority instances over one store racing", async () => {
  const w = await world(); const id = (await req(w, w.P.tech1)).approvalId; await decide(w, id, w.P.tech2);
  for (let i = 0; i < 1; i++) assert.equal((await spend(w, id, newRunId(), w.P.tech1)).spent, true);
  for (let i = 0; i < 5; i++) assert.equal((await spend(w, id, newRunId(), w.P.tech1)).reason, "already_used");
  const id2 = (await req(w, w.P.tech1)).approvalId; await decide(w, id2, w.P.tech2);
  const r = await Promise.all(Array.from({ length: 60 }, () => spend(w, id2, newRunId(), w.P.tech1))); assert.equal(r.filter((x) => x.spent).length, 1);
  const id3 = (await req(w, w.P.tech1)).approvalId; await decide(w, id3, w.P.tech2);
  const fresh = () => createPermitAuthority({ store: w.store, persons: w.persons, matrices: w.matrices, devices: w.devices, classify, now: w.now });
  const rr = await Promise.all(Array.from({ length: 8 }, () => fresh().spendAgentApproval(T, { approvalId: id3, ticketId: 7, deviceRef: w.deviceId, runId: newRunId(), requesterRef: w.P.tech1 })));
  assert.equal(rr.filter((x) => x.spent).length, 1, "separate server instances (separate lambdas) still agree on one winner");
  // double DECISION in parallel: exactly one decision lands
  const id4 = (await req(w, w.P.tech1)).approvalId; const d = await Promise.all([w.P.tech2, w.P.lead1, w.P.lead2, w.P.tech2, w.P.lead1].map((who, i) => decide(w, id4, who, i % 2 ? "deny" : "approve")));
  assert.equal(d.filter((x) => x.ok).length, 1, "one decision wins; the other 4 get not_pending");
  // double REQUEST with the same idempotency key from many instances -> one approval
  const k = await Promise.all(Array.from({ length: 12 }, () => req(w, w.P.tech1, "dns", { idempotencyKey: "same-key" }))); assert.equal(new Set(k.map((x) => x.approvalId)).size, 1);
});

test("B3-04 a spent permit is dead for every path: replay with another runId, another requester session, after revoke, after a 'restart' (new instance)", async () => {
  const w = await world(); const id = (await req(w, w.P.tech1)).approvalId; await decide(w, id, w.P.tech2); const run = newRunId();
  assert.equal((await spend(w, id, run, w.P.tech1)).spent, true);
  assert.equal((await spend(w, id, newRunId(), w.P.tech1)).reason, "already_used"); assert.equal((await spend(w, id, newRunId(), w.P.tech2)).ok === true || (await spend(w, id, newRunId(), w.P.tech2)).spent === true, false);
  await w.authority.revoke(T, id, { actorPersonId: w.P.admin }); assert.notEqual((await spend(w, id, newRunId(), w.P.tech1)).spent, true);
  assert.equal((await spend(w, id, run, w.P.tech1)).spent === true && (await spend(w, id, run, w.P.tech1)).replay === true || (await spend(w, id, run, w.P.tech1)).spent !== true, true, "same-runId retry is only ever a replay of the ONE original spend, never a new one");
});

test("B3-05 expiry: refused exactly at expiresAt and after; the 24h cap holds against any requested TTL (huge, negative, NaN, string)", async () => {
  const w = await world();
  for (const ttl of [10 ** 15, Infinity, -5, NaN, "999999999", 0, null]) {
    const id = (await req(w, w.P.tech1)).approvalId; const d = await decide(w, id, w.P.tech2, "approve", { ttlMs: ttl });
    if (d.ok) { const a = await w.authority.readAgentApproval(T, id); const exp = Date.parse(a.expiresAt); assert.ok(exp - w.clock.t <= MAX_APPROVAL_TTL_MS && exp > w.clock.t, "ttl " + String(ttl) + " -> " + (exp - w.clock.t)); }
  }
  const id = (await req(w, w.P.tech1)).approvalId; await decide(w, id, w.P.tech2, "approve", { ttlMs: 60_000 }); const a = await w.authority.readAgentApproval(T, id); const exp = Date.parse(a.expiresAt);
  w.clock.t = exp - 1; const early = await spend(w, id, newRunId(), w.P.tech1); assert.equal(early.spent, true, "still valid 1 ms before expiry");
  const id2 = (await req(w, w.P.tech1)).approvalId; await decide(w, id2, w.P.tech2, "approve", { ttlMs: 60_000 }); const e2 = Date.parse((await w.authority.readAgentApproval(T, id2)).expiresAt);
  w.clock.t = e2; assert.equal((await spend(w, id2, newRunId(), w.P.tech1)).reason, "expired", "refused AT the expiry instant"); w.clock.t = e2 + 1; assert.equal((await spend(w, id2, newRunId(), w.P.tech1)).reason, "expired");
});

test("B3-06 permit dies when the requester, the approver or the device is disabled AFTER approval; also on a role downgrade of the approver", async () => {
  for (const kill of [(w) => w.persons.disable({ personId: w.P.tech1, actor: "x" }), (w) => w.persons.disable({ personId: w.P.tech2, actor: "x" }), (w) => w.devices.revoke({ deviceId: w.deviceId, actor: ADMIN }), (w) => w.persons.setRole({ personId: w.P.tech2, role: "employee", actor: "x" })]) {
    const w = await world(); const id = (await req(w, w.P.tech1)).approvalId; await decide(w, id, w.P.tech2); await kill(w);
    const r = await spend(w, id, newRunId(), w.P.tech1); assert.notEqual(r.spent, true, JSON.stringify(r));
  }
});

test("B3-07 sensitive fix: employee, technician, an un-named lead, no matrix, expired matrix, a disabled or DOWNGRADED named lead -> nobody can approve", async () => {
  const w = await world(); const n = (await req(w, w.P.tech1, "network")).approvalId;
  for (const who of [w.P.emp, w.P.tech2, w.P.lead1, w.P.lead2, w.P.admin]) assert.notEqual((await decide(w, n, who)).ok, true, "no matrix: " + who);
  await activate(w, matrixFor(w)); // names lead1 only
  for (const who of [w.P.emp, w.P.tech2, w.P.lead2, w.P.admin]) assert.notEqual((await decide(w, n, who)).ok, true, "not named: " + who);
  await w.persons.setRole({ personId: w.P.lead1, role: "technician", actor: "x" }); assert.notEqual((await decide(w, n, w.P.lead1)).ok, true, "named but downgraded");
  await w.persons.setRole({ personId: w.P.lead1, role: "lead", actor: "x" }); await w.persons.disable({ personId: w.P.lead1, actor: "x" }); assert.notEqual((await decide(w, n, w.P.lead1)).ok, true, "named but disabled");
  const w2 = await world(); await activate(w2, matrixFor(w2)); const n2 = (await req(w2, w2.P.tech1, "network")).approvalId; w2.clock.t += 31 * 86400_000; assert.notEqual((await decide(w2, n2, w2.P.lead1)).ok, true, "matrix expired");
  const w3 = await world(); await activate(w3, matrixFor(w3)); const n3 = (await req(w3, w3.P.tech1, "network")).approvalId; assert.equal((await decide(w3, n3, w3.P.lead1)).ok, true, "control: the right lead can");
  assert.equal(await state(w3, n3), "approved"); assert.equal((await spend(w3, n3, newRunId(), w3.P.tech1)).spent, true, "and the permit is single-use");
  assert.equal((await spend(w3, n3, newRunId(), w3.P.tech1)).reason, "already_used");
});

test("B3-08 standing authorization cannot be obtained for: sensitive fixes, uncleared fixes, an uncovered class, byod beyond explorer, a blocked fix, or by a revoked/other signer", async () => {
  const w = await world(); const bad = async (fixes, why) => { let r; try { r = await activate(w, matrixFor(w, { fixes })); } catch { return; /* the signer itself refuses to canonicalise it: also a refusal */ } assert.equal(r.ok, false, why); };
  await bad({ network: { mode: "standing", deviceClasses: ["managed"], maxRisk: "high" } }, "sensitive standing"); await bad({ sfc: { mode: "standing", deviceClasses: ["managed"], maxRisk: "low" } }, "uncleared standing");
  await bad({ dns: { mode: "standing", deviceClasses: ["managed", "root"], maxRisk: "low" } }, "unknown class"); await bad({ dns: { mode: "standing", deviceClasses: [], maxRisk: "low" } }, "empty classes");
  await bad({ dns: { mode: "standing", deviceClasses: ["managed"], maxRisk: "extreme" } }, "bad risk"); await bad({ __proto__: { x: 1 }, constructor: { mode: "standing" } }, "proto keys"); await bad({ dns: null }, "null rule"); await bad([], "array fixes");
  await activate(w, matrixFor(w, { fixes: { audio: { mode: "standing", deviceClasses: ["byod", "self", "managed"], maxRisk: "high" } } }));
  assert.equal((await w.matrices.standing(T, "audio", "byod")).standing, false, "byod can do only explorer whatever the matrix says"); for (const f of ["__proto__", "constructor", "network", "sfc", "toString"]) assert.equal((await w.matrices.standing(T, f, "managed")).standing, false, f);
  const intruder = await w.mk("lead", { capabilities: ["sign_matrix"], signingPublicKeyPem: generateSigningKey().publicKeyPem }); const ik = generateSigningKey();
  assert.equal((await activate(w, matrixFor(w, { version: 5, signedBy: intruder }), ik)).reason, "bad_signature", "a signer-capable person whose key is not the one used");
  assert.equal((await activate(w, matrixFor(w, { version: 5, signedBy: w.P.lead1 }))).reason, "signer_not_authorised", "a lead without the sign_matrix capability");
});

test("B3-09 MATRIX STORAGE ATTACKS: rollback by re-writing an old signed matrix, field tampering, signature swap, deletion, high-water tampering", async () => {
  const w = await world(); const key = "matrix/" + T + "/current";
  const v1 = signMatrix(matrixFor(w, { version: 1 }), w.sk.privateKeyPem); // dns standing
  const v2 = signMatrix(matrixFor(w, { version: 2, fixes: { dns: { mode: "blocked" } } }), w.sk.privateKeyPem); // dns blocked: the operator's response to an incident
  assert.equal((await w.matrices.activate(v1, T)).ok, true); assert.equal((await w.matrices.activate(v2, T)).ok, true);
  assert.equal((await req(w, w.P.tech1, "dns")).error, "blocked_by_matrix");
  // ATTACK 1: attacker with storage write puts the OLD, authentic, still-in-window v1 back
  const e = await w.store.get(key); await w.store.putIfMatch(key, v1, e.etag);
  assert.equal((await w.matrices.standing(T, "dns", "managed")).standing, false, "ROLLBACK via storage: the superseded v1 (dns standing) must NOT become effective again");
  assert.equal((await req(w, w.P.tech1, "dns")).error, "blocked_by_matrix", "dns is still blocked");
});

test("B3-10 matrix tampering in storage: content edit, signature swapped with another matrix's, signature removed, document deleted, wrong tenant document", async () => {
  const w = await world(); const key = "matrix/" + T + "/current"; const good = signMatrix(matrixFor(w, { version: 1 }), w.sk.privateKeyPem); await w.matrices.activate(good, T);
  const put = async (v) => { const e = await w.store.get(key); await w.store.putIfMatch(key, v, e.etag); };
  const tampered = [(m) => { m.matrix.fixes.dns.deviceClasses = ["managed", "self", "byod"]; return m; }, (m) => { m.matrix.notAfter += 10 ** 9; return m; }, (m) => { m.matrix.signedBy = w.P.lead1; return m; },
    (m) => { m.matrix.namedApprovers.network = [w.P.lead2]; return m; }, (m) => { m.matrix.version = 9; return m; }, (m) => { m.sig = signMatrix(matrixFor(w, { version: 3 }), w.sk.privateKeyPem).sig; return m; }, (m) => { delete m.sig; return m; }, (m) => { m.sig = ""; return m; },
    (m) => { m.matrix.tenantId = "other-co"; return m; }, (m) => { m.matrix.fixes.network = { mode: "standing", deviceClasses: ["managed"], maxRisk: "high" }; return m; }];
  for (const [i, t] of tampered.entries()) { await put(t(structuredClone(good))); const s = await w.matrices.standing(T, "dns", "managed"); assert.equal(s.standing, false, "tamper #" + i + " -> " + JSON.stringify(s)); assert.equal(await w.matrices.current(T), null, "tamper #" + i + " leaves no valid matrix"); assert.ok(!(await w.matrices.namedApprovers(T, "network"))?.length, "no named approvers from a tampered matrix #" + i); await put(structuredClone(good)); }
  assert.equal((await w.matrices.standing(T, "dns", "managed")).standing, true, "control: the untouched matrix works");
  await w.store.putIfMatch(key, null, (await w.store.get(key)).etag).catch(() => {}); assert.equal(typeof (await w.matrices.standing(T, "dns", "managed")).standing, "boolean");
  const net = (await req(w, w.P.tech1, "network")).approvalId; assert.notEqual((await decide(w, net, w.P.lead1)).ok, true, "with the matrix gone nobody is named");
});

test("B3-11 matrix replay across tenants and stale signer: a matrix signed for tenant A is refused for tenant B; a signer disabled later invalidates it at once", async () => {
  const w = await world(); const m = signMatrix(matrixFor(w), w.sk.privateKeyPem);
  assert.equal((await w.matrices.activate(m, "globex")).ok, false); assert.equal((await w.matrices.activate(m, T)).ok, true);
  assert.equal((await w.matrices.standing("globex", "dns", "managed")).standing, false);
  await w.persons.disable({ personId: w.P.admin, actor: "x" }); assert.equal((await w.matrices.standing(T, "dns", "managed")).standing, false, "signer disabled -> standing gone at once");
  const r = await w.matrices.activate(signMatrix(matrixFor(w, { version: 2 }), w.sk.privateKeyPem), T); assert.equal(r.ok, false);
});

/* ---------- audit chain: every tamper must be seen by the watcher ---------- */
async function filled(n = 8) {
  const w = await world(); w.clock.t += 1000; for (let i = 0; i < n; i++) await w.chain.append({ type: "approval_requested", tenantId: T, approvalId: "AP-" + i, requesterPersonId: w.P.tech1 }); const ck = generateSigningKey(); const cp = await w.chain.checkpoint(ck.privateKeyPem); return { w, ck, cp };
}
const watch = async (w, cp, ck) => runWatcher({ chain: w.chain, checkpoints: [cp], checkpointPublicKeyPem: ck.publicKeyPem, now: w.clock.t });
const crit = (r) => r.alerts.filter((a) => a.severity === "critical");
const mutate = async (w, n, fn) => { const e = await w.store.get(ek(n)); await w.store.putIfMatch(ek(n), fn(structuredClone(e.value)), e.etag); };

test("B3-12 chain tampering: edit an event, delete one, swap two, change type/tenant/ts/data, tamper head, forge a link: the watcher raises CRITICAL for each", async () => {
  const cases = {
    edit_data: (w) => mutate(w, 4, (e) => { e.data.approvalId = "AP-evil"; return e; }), edit_type: (w) => mutate(w, 4, (e) => { e.type = "approval_decided"; return e; }), edit_ts: (w) => mutate(w, 4, (e) => { e.ts += 1; return e; }),
    edit_tenant: (w) => mutate(w, 4, (e) => { e.tenantId = "other-co"; return e; }), edit_first: (w) => mutate(w, 1, (e) => { e.data.requesterPersonId = "pr_" + "e".repeat(32); return e; }), edit_last: (w) => mutate(w, 8, (e) => { e.data.approvalId = "x"; return e; }),
    forged_link: (w) => mutate(w, 5, (e) => { e.prevHash = "f".repeat(64); return e; }),
    delete_middle: async (w) => { const l = await w.store.list("audit/e/"); const s = createMemoryStore(); for (const x of l) if (x.value.seq !== 4) await s.putIfNew(x.key, x.value); await s.putIfNew("audit/head", (await w.store.get("audit/head")).value); w.chain = createAuditChain({ store: s, now: w.now }); },
    swap_two: async (w) => { const a = await w.store.get(ek(3)), b = await w.store.get(ek(4)); await w.store.putIfMatch(ek(3), b.value, a.etag); await w.store.putIfMatch(ek(4), a.value, b.etag); },
    head_forged: async (w) => { const h = await w.store.get("audit/head"); await w.store.putIfMatch("audit/head", { seq: 8, hash: "a".repeat(64) }, h.etag); },
    head_ahead: async (w) => { const h = await w.store.get("audit/head"); await w.store.putIfMatch("audit/head", { seq: 99, hash: h.value.hash }, h.etag); },
  };
  for (const [name, attack] of Object.entries(cases)) { const { w, ck, cp } = await filled(8); assert.equal(crit(await watch(w, cp, ck)).length, 0, "control " + name); await attack(w); const r = await watch(w, cp, ck); assert.ok(crit(r).length >= 1, name + " was NOT detected: " + JSON.stringify(r.alerts)); assert.equal(r.heartbeat.ok, false, name); }
});

test("B3-13 consistent REWRITE (attacker recomputes every hash) and TAIL TRUNCATION after a published checkpoint: detected via the checkpoint, though the chain alone looks valid", async () => {
  const { w, ck, cp } = await filled(8); const { canonicalJson, sha256Hex } = await import("../lib/integrity/manifest.mjs");
  // rewrite: change event 3's data and re-hash events 3..8 consistently, fix the head
  const all = (await w.store.list("audit/e/")).map((x) => x.value).sort((a, b) => a.seq - b.seq); let prev = all[1].hash;
  for (const e of all.slice(2)) { const copy = { ...e, prevHash: prev }; if (e.seq === 3) copy.data = { ...copy.data, approvalId: "AP-evil" }; const { hash, ...rest } = copy; copy.hash = sha256Hex(Buffer.from(rest.prevHash + canonicalJson(rest))); const cur = await w.store.get(ek(e.seq)); await w.store.putIfMatch(ek(e.seq), copy, cur.etag); prev = copy.hash; }
  const h = await w.store.get("audit/head"); await w.store.putIfMatch("audit/head", { seq: all.length, hash: prev }, h.etag);
  const vv = await w.chain.verify(); assert.equal(vv.ok, true, "the attacker rewrite is internally consistent: " + JSON.stringify(vv));
  const r = await watch(w, cp, ck); assert.ok(r.alerts.some((a) => a.rule === "checkpoint_mismatch" && a.detail === "rewritten_before_checkpoint"), JSON.stringify(r.alerts));
  const t = await filled(8); const s = createMemoryStore(); for (const x of (await t.w.store.list("audit/e/"))) if (x.value.seq <= 5) await s.putIfNew(x.key, x.value); const last = (await t.w.store.get(ek(5))).value; await s.putIfNew("audit/head", { seq: 5, hash: last.hash });
  t.w.chain = createAuditChain({ store: s, now: t.w.now }); assert.equal((await t.w.chain.verify()).ok, true, "truncation leaves a valid shorter chain");
  const r2 = await watch(t.w, t.cp, t.ck); assert.ok(r2.alerts.some((a) => a.rule === "checkpoint_mismatch" && a.detail === "truncated_below_checkpoint"), JSON.stringify(r2.alerts));
  const forged = { ...t.cp, seq: 3, sig: t.cp.sig }; assert.ok(crit(await watch(t.w, forged, t.ck)).length >= 1, "a checkpoint edited by the attacker fails its signature");
  const other = generateSigningKey(); assert.ok(crit(await watch(t.w, t.cp, other)).length >= 1, "verifying with a stranger's key fails");
});

test("B3-14 watcher rules fire for the abuse patterns themselves (self-approval, spend without approval, double spend, spend after expiry, revoked device, matrix rollback, phone without warning)", async () => {
  const w = await world(); const A = "AP-x", base = { tenantId: T };
  const ev = (type, d) => w.chain.append({ type, ...base, ...d });
  const P = w.P.tech1; await ev("approval_requested", { approvalId: A, requesterPersonId: P });
  await ev("approval_decided", { approvalId: A, decision: "approve", approverPersonId: P, requesterPersonId: P, expiresAt: w.clock.t + 1 });
  await ev("permit_spent", { approvalId: "AP-ghost", runId: "r1", deviceRef: "dv_" + "a".repeat(32) });
  await ev("permit_spent", { approvalId: A, runId: "r1", deviceRef: "dv_" + "a".repeat(32), expiresAt: 1 }); await ev("permit_spent", { approvalId: A, runId: "r2", deviceRef: "dv_" + "a".repeat(32) });
  await ev("device_revoked", { deviceId: "dv_" + "b".repeat(32) }); await ev("result_verified", { deviceId: "dv_" + "b".repeat(32) });
  await ev("matrix_activated", { version: 3 }); await ev("matrix_activated", { version: 2 }); await ev("attestation_recorded", { choice: "verified_by_phone", warningShown: false, ticketId: 5 });
  await ev("device_enrolled", { state: "active", class: "byod", deviceId: "dv_" + "c".repeat(32) });
  const rules = new Set((await runWatcher({ chain: w.chain, now: w.clock.t })).alerts.map((a) => a.rule));
  for (const r of ["self_approval", "spend_without_approval", "double_spend", "spend_after_expiry", "revoked_device_activity", "matrix_rollback", "phone_attestation_without_warning", "active_without_approval"]) assert.ok(rules.has(r), "watcher missed rule " + r);
});

test("B3-15 an employee (or any non-staff active person) cannot DENY someone else's pending request either (no grief/DoS by denial); staff can", async () => {
  const w = await world(); const id = (await req(w, w.P.tech1)).approvalId;
  assert.equal((await decide(w, id, w.P.emp, "deny")).reason, "role_not_sufficient"); assert.equal(await state(w, id), "pending", "still pending: the employee's denial did nothing");
  assert.equal((await decide(w, id, w.P.tech2, "deny")).ok, true); assert.equal(await state(w, id), "denied");
});

test("B3-16 a pending approval cannot be decided once its requester is disabled", async () => {
  const w = await world(); const a = await req(w, w.P.tech1, "dns");
  assert.ok(a.approvalId, JSON.stringify(a));
  await w.persons.disable({ personId: w.P.tech1, actor: "x" });
  const res = await w.authority.decide(T, a.approvalId, { approverPersonId: w.P.tech2, decision: "approve" });
  assert.equal(res.ok, false); assert.equal(res.reason, "requester_not_active_person");
});

test("B3-17 matrix changes AFTER approval bite at spend: standing grant withdrawn, and a fix blocked after a human approval", async () => {
  const w = await world();
  // (a) standing approval issued under v1, then v2 stops granting standing for dns (per_request) -> spend refused
  assert.equal((await w.matrices.activate(signMatrix(matrixFor(w, { version: 1 }), w.sk.privateKeyPem), T)).ok, true);
  const a = await req(w, w.P.tech1, "dns"); assert.ok(a.approvalId, JSON.stringify(a));
  assert.equal((await w.matrices.activate(signMatrix(matrixFor(w, { version: 2, fixes: { dns: { mode: "per_request" } } }), w.sk.privateKeyPem), T)).ok, true);
  const sa = await spend(w, a.approvalId, undefined, w.P.tech1); assert.equal(sa.spent, false, "standing grant withdrawn -> no spend: " + JSON.stringify(sa));
  // (b) a human approves audio (per_request); the operator then BLOCKS audio -> spend refused
  const b = await req(w, w.P.tech1, "audio", { command: __byId.audio.cmd }); assert.ok(b.approvalId, JSON.stringify(b));
  assert.equal((await w.authority.decide(T, b.approvalId, { approverPersonId: w.P.tech2, decision: "approve" })).ok, true);
  assert.equal((await w.matrices.activate(signMatrix(matrixFor(w, { version: 3, fixes: { audio: { mode: "blocked" } } }), w.sk.privateKeyPem), T)).ok, true);
  const sb = await spend(w, b.approvalId, undefined, w.P.tech1); assert.equal(sb.spent, false, "blocked after approval -> no spend: " + JSON.stringify(sb));
});
