/* Approval window parameter (owner decision 2026-11-21). */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createPersonRegistry, ROLES as P_ROLES, samePerson } from "../lib/authority/persons.mjs";
import { createMatrixService, signMatrix, MATRIX_SCHEMA } from "../lib/authority/matrix.mjs";
import { createPermitAuthority, MAX_APPROVAL_TTL_MS } from "../lib/authority/authority.mjs";
import { createApprovalWindows, windowsFromEnv, approvalWindowMs, DEFAULT_WINDOWS, HARD_CEILING_MS } from "../lib/limits/approval-window.mjs";
import { approvalCheckFor } from "../lib/business/policy.mjs";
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
  return { store, clock, now, chain, persons, devices, matrices, authority, P, sk, deviceId: en.deviceId };
}
let idem = 0; const req = (w, who, fixId = "dns", o = {}) => w.authority.requestAgentApproval(T, { ticketId: 7, fixId, command: fixId === "dns" ? "ipconfig /flushdns" : fixId === "network" ? "ipconfig /release; ipconfig /renew; ipconfig /flushdns; netsh winsock reset" : fixId === "audio" ? "Restart-Service Audiosrv -Force" : "x", deviceRef: w.deviceId, requesterRef: who, idempotencyKey: "k" + ++idem, ...o });
const spend = (w, id, runId = newRunId(), requesterRef) => w.authority.spendAgentApproval(T, { approvalId: id, ticketId: 7, deviceRef: w.deviceId, runId, requesterRef });
const matrixFor = (w, o = {}) => ({ schema: MATRIX_SCHEMA, tenantId: T, version: 1, notBefore: w.clock.t - 1000, notAfter: w.clock.t + 86400_000 * 30, signedBy: w.P.admin, fixes: { dns: { mode: "standing", deviceClasses: ["managed"], maxRisk: "low" }, audio: { mode: "per_request" } }, namedApprovers: { network: [w.P.lead1] }, ...o });

/* Approval window parameter. Owner decision 2026-11-21: sensitive 2 h, normal 24 h. Evidence: [simulated] (memory store, fake clock). */
const H = 3600_000;
const decideAs = (w, id, who, o = {}) => w.authority.decide(T, id, { approverPersonId: who, decision: "approve", ...o });
const exp = async (w, id) => Date.parse((await w.authority.readAgentApproval(T, id)).expiresAt) - w.clock.t;
const sensitive = async (w) => { assert.equal((await w.matrices.activate(signMatrix(matrixFor(w), w.sk.privateKeyPem), T)).ok, true); const r = await req(w, w.P.tech1, "network"); assert.ok(r.approvalId, JSON.stringify(r)); return r.approvalId; };

test("AW-01 defaults are the owner's decision: sensitive 2 h, normal 24 h; both frozen, both within the B3 ceiling", () => {
  assert.deepEqual({ ...DEFAULT_WINDOWS }, { high: 2 * H, normal: 24 * H }); assert.ok(Object.isFrozen(DEFAULT_WINDOWS));
  assert.equal(HARD_CEILING_MS, 24 * H); assert.equal(MAX_APPROVAL_TTL_MS, HARD_CEILING_MS);
  assert.equal(approvalWindowMs("high"), 2 * H); assert.equal(approvalWindowMs("normal"), 24 * H);
});
test("AW-02 unknown / missing / odd sensitivity has NO window (null): the caller must refuse", () => {
  for (const s of [undefined, null, "", "HIGH", "low", "critical", 1, {}, ["high"]]) assert.equal(approvalWindowMs(s), null, String(s));
  assert.equal(approvalWindowMs("high", { high: "7200000", normal: 1 }), null, "a non-integer window is no window");
  assert.equal(approvalWindowMs("high", null), null);
});
test("AW-03 configuration: valid overrides work; EVERY malformed one throws (never a silent default)", () => {
  assert.deepEqual({ ...createApprovalWindows({ high: 30 * 60_000 }) }, { high: 30 * 60_000, normal: 24 * H });
  assert.deepEqual({ ...createApprovalWindows({ high: 4 * H, normal: 8 * H }) }, { high: 4 * H, normal: 8 * H });
  for (const bad of [{ high: 25 * H }, { normal: 24 * H + 1 }, { high: 0 }, { high: 59_999 }, { high: -1 }, { high: 1.5 }, { high: NaN }, { high: Infinity }, { high: "7200000" }, { high: null },
    { high: 3 * H, normal: 2 * H }, { low: H }, { high: 2 * H, extra: 1 }, [], null, "x", 5]) assert.throws(() => createApprovalWindows(bad), /approval windows/, JSON.stringify(bad));
});
test("AW-04 env loader: absent = defaults; plain integers accepted; anything else throws; the ceiling holds", () => {
  assert.deepEqual({ ...windowsFromEnv({}) }, { ...DEFAULT_WINDOWS }); assert.deepEqual({ ...windowsFromEnv({ VELODESK_APPROVAL_WINDOW_HIGH_MS: "" }) }, { ...DEFAULT_WINDOWS });
  assert.deepEqual({ ...windowsFromEnv({ VELODESK_APPROVAL_WINDOW_HIGH_MS: "3600000" }) }, { high: H, normal: 24 * H });
  for (const v of ["1e6", "-1", "2h", " 7200000", "7200000 ", "0x10", "99999999999999999", String(25 * H)]) assert.throws(() => windowsFromEnv({ VELODESK_APPROVAL_WINDOW_HIGH_MS: v }), /approval windows/, v);
  assert.throws(() => windowsFromEnv({ VELODESK_APPROVAL_WINDOW_NORMAL_MS: String(25 * H) }), /approval windows/);
});
test("AW-05 the authority refuses to start with a bad window", async () => {
  await assert.rejects(world({ windows: { high: 30 * H } }), /approval windows/); await assert.rejects(world({ windows: { high: 3 * H, normal: 2 * H } }), /approval windows/);
});
test("AW-06 a NORMAL fix approved by a person lives 24 h by default; the caller can shorten it but never lengthen it", async () => {
  const w = await world(); const a = (await req(w, w.P.tech1, "dns")).approvalId;
  assert.equal((await decideAs(w, a, w.P.tech2)).ok, true); assert.equal(await exp(w, a), 24 * H);
  const b = (await req(w, w.P.tech1, "dns")).approvalId; await decideAs(w, b, w.P.tech2, { ttlMs: 10 * 60_000 }); assert.equal(await exp(w, b), 10 * 60_000);
  const c = (await req(w, w.P.tech1, "dns")).approvalId; await decideAs(w, c, w.P.tech2, { ttlMs: 1000 * H }); assert.equal(await exp(w, c), 24 * H, "asking for more is clamped to the window");
  const d = (await req(w, w.P.tech1, "dns")).approvalId; await decideAs(w, d, w.P.tech2, { ttlMs: 5 }); assert.equal(await exp(w, d), 60_000, "and never below the one-minute floor");
  for (const bad of [NaN, Infinity, -Infinity, "99999999", null, undefined, {}]) { const x = (await req(w, w.P.tech1, "dns")).approvalId; assert.equal((await decideAs(w, x, w.P.tech2, { ttlMs: bad })).ok, true); const e = await exp(w, x); assert.ok(e > 0 && e <= 24 * H, String(bad)); }
});
test("AW-07 a SENSITIVE fix lives 2 h by default and can never be given more", async () => {
  const w = await world(); const a = await sensitive(w);
  assert.equal((await decideAs(w, a, w.P.lead1, { ttlMs: 20 * H })).ok, true); assert.equal(await exp(w, a), 2 * H, "20 h asked, 2 h given");
  w.clock.t += 2 * H - 1; assert.equal((await spend(w, a, newRunId(), w.P.tech1)).spent, true, "one millisecond before the end it still works");
  const w2 = await world(); const b = await sensitive(w2); await decideAs(w2, b, w2.P.lead1);
  w2.clock.t += 2 * H; assert.equal((await spend(w2, b, newRunId(), w2.P.tech1)).reason, "expired", "exactly at 2 h it is dead");
  const w3 = await world(); const c = await sensitive(w3); await decideAs(w3, c, w3.P.lead1); w3.clock.t += 2 * H + 1; assert.equal((await spend(w3, c, newRunId(), w3.P.tech1)).reason, "expired");
});
test("AW-08 a NORMAL fix is still usable after 3 h (the sensitive window is not applied to it) and dead after 24 h", async () => {
  const w = await world(); const a = (await req(w, w.P.tech1, "dns")).approvalId; await decideAs(w, a, w.P.tech2);
  w.clock.t += 3 * H; assert.equal((await spend(w, a, newRunId(), w.P.tech1)).spent, true);
  const b = (await req(w, w.P.tech1, "dns")).approvalId; await decideAs(w, b, w.P.tech2); w.clock.t += 24 * H; assert.equal((await spend(w, b, newRunId(), w.P.tech1)).reason, "expired");
});
test("AW-09 a STANDING approval (normal fixes only) gets the normal window", async () => {
  const w = await world(); await w.matrices.activate(signMatrix(matrixFor(w), w.sk.privateKeyPem), T);
  const a = await req(w, w.P.tech1, "dns"); assert.equal((await w.authority.readAgentApproval(T, a.approvalId)).state, "approved"); assert.equal(await exp(w, a.approvalId), 24 * H);
});
test("AW-10 custom windows are honoured per class (sensitive 30 min, normal 4 h) and still bounded by the ceiling", async () => {
  const w = await world({ windows: { high: 30 * 60_000, normal: 4 * H } });
  const a = await sensitive(w); await decideAs(w, a, w.P.lead1, { ttlMs: 10 * H }); assert.equal(await exp(w, a), 30 * 60_000);
  const b = (await req(w, w.P.tech1, "dns")).approvalId; await decideAs(w, b, w.P.tech2, { ttlMs: 10 * H }); assert.equal(await exp(w, b), 4 * H);
});
test("AW-11 SHORTENING the window takes effect at once on approvals already issued (the current window also bounds the old ones)", async () => {
  const store = createMemoryStore(), w1 = await world(); const a = (await req(w1, w1.P.tech1, "dns")).approvalId; await decideAs(w1, a, w1.P.tech2); assert.equal(await exp(w1, a), 24 * H);
  const tight = createPermitAuthority({ store: w1.store, persons: w1.persons, matrices: w1.matrices, devices: w1.devices, classify, now: w1.now, audit: w1.chain.sink, windows: { high: H, normal: 2 * H } });
  w1.clock.t += 3 * H;
  assert.equal((await tight.spendAgentApproval(T, { approvalId: a, ticketId: 7, deviceRef: w1.deviceId, runId: newRunId(), requesterRef: w1.P.tech1 })).reason, "expired", "3 h old, new normal window is 2 h");
  assert.equal((await w1.authority.spendAgentApproval(T, { approvalId: a, ticketId: 7, deviceRef: w1.deviceId, runId: newRunId(), requesterRef: w1.P.tech1 })).spent, true, "the authority that still has the old window accepts it");
});
test("AW-12 a stored approval with an unknown sensitivity can neither be approved nor spent", async () => {
  const w = await world(); const a = (await req(w, w.P.tech1, "dns")).approvalId; const key = "apv/" + T + "/" + a; const e = await w.store.get(key);
  await w.store.putIfMatch(key, { ...e.value, sensitivity: "weird" }, e.etag);
  assert.equal((await decideAs(w, a, w.P.tech2)).reason, "sensitivity_unknown");
  const b = (await req(w, w.P.tech1, "dns")).approvalId; await decideAs(w, b, w.P.tech2); const k2 = "apv/" + T + "/" + b, e2 = await w.store.get(k2); await w.store.putIfMatch(k2, { ...e2.value, sensitivity: "weird" }, e2.etag);
  assert.equal((await spend(w, b, newRunId(), w.P.tech1)).reason, "expired");
});
test("AW-13 end to end through the Business issuer: a sensitive permit is refused after 2 h, a normal one is not", async () => {
  const w = await world(); /* sensitive() activates the matrix once: activating the same version twice is refused as a rollback */
  const issuer = createAgentPermitIssuerFor(classify, w.authority, { companyId: T });
  const run = (id) => issuer.issueRunPermit({ approvalId: id, ticketId: 7, deviceRef: w.deviceId, runId: newRunId(), requesterRef: w.P.tech1, now: new Date(w.clock.t).toISOString() });
  const s = await sensitive(w); await decideAs(w, s, w.P.lead1);
  const n = (await req(w, w.P.tech1, "audio")).approvalId; await decideAs(w, n, w.P.tech2);
  w.clock.t += 2 * H + 1; const rs = await run(s), rn = await run(n);
  assert.equal(rs.ok, false); assert.match(JSON.stringify(rs), /expired/); assert.equal(rn.ok, true, JSON.stringify(rn) + " | s=" + JSON.stringify(rs));
});
test("AW-14 the Business policy check rejects an approval whose own lifetime exceeds its class window, even if the authority were lenient", async () => {
  const w = await world(); const mk = (sens, ttl) => { const dec = Date.now(); return { dec, ttl }; };
  const base = { approvalId: "AP-x", companyId: T, ticketId: 7, deviceRef: w.deviceId, fixId: "dns", command: "ipconfig /flushdns", state: "approved", requesterRef: "u1", approverRef: "u2", approverRole: "technician" };
  const { issueApproval } = await import("../lib/business/policy.mjs"); const t0 = Date.now();
  const ap = (ttl) => issueApproval({ ...base, decidedAt: new Date(t0).toISOString(), expiresAt: new Date(t0 + ttl).toISOString() }, classify);
  const ok = (a, windows) => approvalCheckFor(classify, { approval: a, fixId: "dns", companyId: T, ticketId: 7, deviceRef: w.deviceId, now: new Date(t0 + 1000).toISOString(), windows }).allowed;
  assert.equal(ok(ap(24 * H)), true); assert.equal(ok(ap(24 * H), { high: H, normal: 2 * H }), false, "a 24 h approval is refused when the normal window is 2 h"); assert.equal(ok(ap(2 * H), { high: H, normal: 2 * H }), true);
  assert.equal(ok(ap(24 * H + 1)), false);
});
test("AW-15 the Business contract refuses, with its OWN error, an approval whose lifetime exceeds its class window (a tampered/lenient store), before any spend", async () => {
  const w = await world(); const a = await sensitive(w); await decideAs(w, a, w.P.lead1);
  const key = "apv/" + T + "/" + a, e = await w.store.get(key); await w.store.putIfMatch(key, { ...e.value, expiresAt: e.value.decidedAt + 20 * H }, e.etag);
  const issuer = createAgentPermitIssuerFor(classify, w.authority, { companyId: T });
  const r = await issuer.issueRunPermit({ approvalId: a, ticketId: 7, deviceRef: w.deviceId, runId: newRunId(), requesterRef: w.P.tech1, now: new Date(w.clock.t).toISOString() });
  assert.deepEqual([r.ok, r.error], [false, "approval_without_valid_expiry"]);
  assert.equal((await w.authority.readAgentApproval(T, a)).state, "approved", "nothing was spent");
});
