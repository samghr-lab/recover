/* BREAK-IT / concurrency: every "exactly one wins" invariant, hammered in parallel (and across separate service instances over ONE store, like several lambdas). [simulated] CAS store. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { world, T, ADMIN, enrolled, signMatrix, matrixFor, newDeviceKey, newRunId, req, classify } from "./helpers/attack-world.mjs";
import { createDeviceRegistry } from "../lib/identity/device.mjs";
import { createMatrixService } from "../lib/authority/matrix.mjs";
import { createAuditChain } from "../lib/authority/audit-chain.mjs";
import { createAttestationService, WARNING } from "../lib/business/attestation.mjs";
import { createMemoryStore } from "../lib/store/cas-store.mjs";

const pid = () => "pr_" + crypto.randomBytes(16).toString("hex");
const wins = (rs, f = (x) => x.ok) => rs.filter(f).length;

test("R-01 enrolment token with maxUses=N: N+15 parallel enrolments over 3 registry instances -> exactly N devices; nothing over the limit, no duplicate keys", async () => {
  const w = await world(); for (const N of [1, 3, 7]) {
    const mkReg = () => createDeviceRegistry({ store: w.store, now: w.now, audit: w.chain.sink });
    const regs = [mkReg(), mkReg(), mkReg()]; await w.devices.addAllowList({ tenantId: T, hostnames: Array.from({ length: N + 15 }, (_, i) => "n" + N + "-" + i), actor: ADMIN });
    const tok = (await w.devices.issueEnrollmentToken({ tenantId: T, deviceClass: "managed", maxUses: N, actor: ADMIN })).token;
    const rs = await Promise.all(Array.from({ length: N + 15 }, (_, i) => regs[i % 3].enroll({ token: tok, publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "tpm", hostname: "n" + N + "-" + i })));
    assert.equal(wins(rs), N, "N=" + N + " " + JSON.stringify(rs.map((r) => r.reason || "ok")));
  }
});

test("R-02 the same hostname from many parallel enrolments: one device per hostname per allow-list entry", async () => {
  const w = await world(); await w.devices.addAllowList({ tenantId: T, hostnames: ["dup-host"], actor: ADMIN }); const toks = await Promise.all(Array.from({ length: 10 }, async () => (await w.devices.issueEnrollmentToken({ tenantId: T, deviceClass: "managed", actor: ADMIN })).token));
  const rs = await Promise.all(toks.map((t) => w.devices.enroll({ token: t, publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "tpm", hostname: "dup-host" }))); assert.equal(wins(rs), 1, JSON.stringify(rs.map((r) => r.reason || "ok")));
});

test("R-03 parallel revoke / approve / decide / challenge-issue: single transition each; a device revoked in the middle of a flood never verifies afterwards", async () => {
  const w = await world(); const d = await enrolled(w, "managed"); const rv = await Promise.all(Array.from({ length: 12 }, () => w.devices.revoke({ deviceId: d.r.deviceId, actor: ADMIN }))); assert.equal(wins(rv), 1);
  const w2 = await world(); const e = await enrolled(w2, "managed"); const flood = []; let revokedAt = null;
  for (let i = 0; i < 60; i++) { if (i === 30) { flood.push(w2.devices.revoke({ deviceId: e.r.deviceId, actor: ADMIN }).then(() => { revokedAt = i; })); } flood.push(w2.devices.issueRunChallenge({ deviceId: e.r.deviceId, runId: newRunId(), fixId: "dns" })); }
  await Promise.all(flood); const after = await Promise.all(Array.from({ length: 20 }, () => w2.devices.issueRunChallenge({ deviceId: e.r.deviceId, runId: newRunId(), fixId: "dns" }))); assert.equal(wins(after), 0, "no challenge is issued once the revoke has completed"); assert.notEqual(revokedAt, null);
});

test("R-04 parallel matrix activation: same version from 10 callers -> one; v2 and v3 racing -> the stored version never goes backwards", async () => {
  const w = await world(); const insts = [0, 1, 2].map(() => createMatrixService({ store: w.store, persons: w.persons, classify, now: w.now, audit: w.chain.sink }));
  const same = signMatrix(matrixFor(w, { version: 1 }), w.sk.privateKeyPem); const a = await Promise.all(Array.from({ length: 10 }, (_, i) => insts[i % 3].activate(same, T))); assert.equal(wins(a), 1);
  const m2 = signMatrix(matrixFor(w, { version: 2 }), w.sk.privateKeyPem), m3 = signMatrix(matrixFor(w, { version: 3 }), w.sk.privateKeyPem);
  await Promise.all([insts[0].activate(m3, T), insts[1].activate(m2, T), insts[2].activate(m3, T), insts[0].activate(m2, T)]); const cur = await w.matrices.current(T); assert.equal(cur.version, 3, "v3 won whichever order they landed");
  assert.equal((await w.matrices.activate(m2, T)).reason, "rollback");
});

test("R-05 audit chain: 120 parallel direct appends from 4 instances never corrupt or silently lose: the chain is valid and holds EXACTLY the appends that reported success (a refused append is visible, not silent); the production sink path loses nothing", async () => {
  const store = createMemoryStore(); const chains = [0, 1, 2, 3].map(() => createAuditChain({ store }));
  const rs = await Promise.allSettled(Array.from({ length: 120 }, (_, i) => chains[i % 4].append({ type: "approval_requested", tenantId: T, approvalId: "AP-" + i })));
  const ok = rs.filter((r) => r.status === "fulfilled").length, v = await chains[0].verify(); assert.equal(v.ok, true, JSON.stringify(v)); assert.equal(v.count, ok, "chain holds exactly the successful appends"); assert.ok(rs.every((r) => r.status === "fulfilled" || /contention/.test(r.reason.message)), "the only failure mode is an explicit contention error");
  assert.equal(new Set((await chains[1].entries()).map((e) => e.data.approvalId)).size, ok, "no duplicates");
  const s2 = createMemoryStore(); const c2 = [0, 1, 2, 3].map(() => createAuditChain({ store: s2 })); for (let i = 0; i < 120; i++) c2[i % 4].sink({ type: "approval_requested", tenantId: T, approvalId: "AP-" + i }); await Promise.all(c2.map((c) => c.flush()));
  const v2 = await c2[0].verify(); assert.equal(v2.ok, true); assert.equal(v2.count, 120, "the per-instance queue (production path) lost nothing: " + v2.count); assert.equal(c2.reduce((n, c) => n + c._failed, 0), 0);
});

test("R-06 warning confirmation: 20 parallel -> one 'firstTime'; attestation + on-behalf under parallel load keep their single-winner / rate invariants across instances", async () => {
  const store = createMemoryStore(), clock = { t: 1_800_000_000_000 }, mk = () => createAttestationService({ store, now: () => clock.t }); const svcs = [mk(), mk(), mk()]; const T1 = pid(), S1 = pid();
  const ws = await Promise.all(Array.from({ length: 20 }, (_, i) => svcs[i % 3].warningSeen({ ticketId: 9, attestorPersonId: T1, warningVersion: WARNING.version }))); assert.equal(wins(ws, (x) => x.ok && x.firstTime), 1); assert.equal(wins(ws), 20, "all idempotent successes");
  const at = await Promise.all(Array.from({ length: 20 }, (_, i) => svcs[i % 3].attest({ ticketId: 9, subjectPersonId: S1, subjectAccount: "a@b.co", attestorPersonId: T1, choice: i % 2 ? "verified_by_phone" : "verified_in_person" }))); assert.equal(wins(at), 1);
  const ob = await Promise.all(Array.from({ length: 50 }, (_, i) => svcs[i % 3].markOnBehalf({ ticketId: 500 + i, createdByPersonId: T1, subjectPersonId: pid(), channel: "phone" }))); assert.equal(wins(ob), 10, "10/h holds across 3 instances");
});

test("R-07 four-eyes under load: 40 parallel decisions by 5 different people on 10 requests -> every request ends with exactly one decision, never by its requester", async () => {
  const w = await world(); const ids = []; for (let i = 0; i < 10; i++) ids.push((await req(w, i % 2 ? w.P.tech1 : w.P.lead1, "dns", { idempotencyKey: "r7-" + i })).approvalId);
  const who = [w.P.tech1, w.P.tech2, w.P.lead1, w.P.lead2, w.P.emp]; const calls = []; for (const id of ids) for (let k = 0; k < 4; k++) calls.push(w.authority.decide(T, id, { approverPersonId: who[(k + ids.indexOf(id)) % 5], decision: k % 2 ? "deny" : "approve" }));
  await Promise.all(calls); for (const id of ids) { const a = await w.authority.readAgentApproval(T, id); assert.ok(["approved", "denied"].includes(a.state), id + " " + a.state); const full = (await w.store.list("")).map((e) => e.value).find((v) => v && v.approvalId === id && v.requesterPersonId); assert.ok(full && full.approverPersonId, "stored decision has an approver"); assert.notEqual(full.approverPersonId, full.requesterPersonId); assert.ok((await w.store.list("")).filter((e) => e.key.includes(id)).length >= 1); }
  await w.chain.flush(); const decided = (await w.chain.entries()).filter((e) => e.type === "approval_decided"); const per = {}; for (const e of decided) per[e.data.approvalId] = (per[e.data.approvalId] || 0) + 1; for (const id of ids) assert.equal(per[id], 1, "exactly one approval_decided event for " + id);
});
