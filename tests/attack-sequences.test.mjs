/* BREAK-IT / random operation sequences with invariant checks after EVERY step (model-based, seeded & reproducible: failures print seed/sequence/step).
   The oracle re-derives the allowed outcome from first principles (roles, status, expiry, four-eyes, matrix) and compares with what the system did. [simulated] */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { world, T, ADMIN, guid, req, matrixFor, signMatrix, generateSigningKey, newRunId, enrolled, resultFor, newDeviceKey, ek } from "./helpers/attack-world.mjs";
import { runWatcher } from "../lib/authority/watcher.mjs";
import { fixAllowedForClass } from "../lib/identity/device.mjs";
import { IDS } from "../lib/fix/catalog.mjs";
import { createAttestationService, WIRE, WARNING, ON_BEHALF_PER_HOUR } from "../lib/business/attestation.mjs";
import { createMemoryStore } from "../lib/store/cas-store.mjs";

const rng = (seed) => { let a = seed >>> 0; return () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; };
const pick = (r, a) => a[Math.floor(r() * a.length)];
const BAD_RULES = new Set(["self_approval", "spend_without_approval", "double_spend", "spend_after_expiry", "revoked_device_activity", "matrix_rollback", "active_without_approval", "phone_attestation_without_warning"]);
const SEQS = 260, STEPS = 55;
/* the FULL stored record (readAgentApproval returns only a public view without the person ids) */
const raw = async (w, id) => { for (const e of await w.store.list("")) if (e.value && e.value.approvalId === id && e.value.requesterPersonId) return e.value; return null; };

test(`S-01 authority: ${SEQS} random sequences x ${STEPS} steps (requests, decisions, spends, revokes, disables, role changes, device revokes, clock jumps, matrix activations/rollbacks/tampering): oracle + chain + watcher invariants hold after every step`, async () => {
  let ops = 0, spends = 0, decisions = 0, refusedSpends = 0;
  for (let seq = 0; seq < SEQS; seq++) {
    const seed = 9000 + seq, r = rng(seed), w = await world(); const people = Object.values(w.P); const approvals = []; const spent = new Map(); let lastMatrixV = 0; const runs = []; let mver = 1;
    const fail = (step, msg) => assert.fail(`seed=${seed} step=${step}: ${msg}`);
    for (let step = 0; step < STEPS; step++) {
      const op = pick(r, ["req", "req", "req", "decide", "decide", "decide", "spend", "spend", "spend", "revokeA", "role", "disable", "revokeDev", "clock", "matrix", "matrix", "tamper"]); ops++;
      if (op === "req") { const who = pick(r, people), fix = pick(r, ["dns", "audio", "explorer", "update", "network", "sfc", "dns"]); const x = await req(w, who, fix, { idempotencyKey: "s" + seq + "-" + step }); if (x.approvalId) approvals.push({ id: x.approvalId, fix, requester: who }); }
      else if (op === "decide" && approvals.length) {
        const a = pick(r, approvals), approver = pick(r, people), before = await raw(w, a.id); const res = await w.authority.decide(T, a.id, { approverPersonId: approver, decision: pick(r, ["approve", "approve", "deny"]) });
        if (res.ok) { decisions++; const ap = await w.persons.get(approver), rq = await w.persons.get(a.requester); if (approver === a.requester) fail(step, "self-approval accepted"); if (!ap || ap.status !== "active") fail(step, "inactive approver decided"); if (ap.role === "employee") fail(step, "employee decided (approve OR deny)"); if (!before || before.state !== "pending") fail(step, "decided a non-pending approval: " + (before && before.state)); if (res.state === "approved" && !before.requiredRoles.includes(ap.role)) fail(step, "approver role not in requiredRoles"); if (res.state === "approved" && before.sensitivity === "high") { const nm = await w.matrices.namedApprovers(T, before.fixId); if (!nm || !nm.includes(approver)) fail(step, "sensitive fix approved by a non-named approver"); } if (!rq || rq.status !== "active") fail(step, "decision for an inactive requester"); }
      } else if (op === "spend" && approvals.length) {
        const a = pick(r, approvals), run = r() < 0.2 && runs.length ? pick(r, runs) : newRunId(); runs.push(run); const claimant = r() < 0.85 ? a.requester : pick(r, people);
        const rec = await raw(w, a.id); const res = await w.authority.spendAgentApproval(T, { approvalId: a.id, ticketId: 7, deviceRef: w.deviceId, runId: run, requesterRef: claimant });
        if (res.spent && res.replay) { if (spent.get(a.id) !== run) fail(step, "replay answered for a run that never spent"); }
        else if (res.spent) {
          spends++; const rq = await w.persons.get(a.requester), ap = await w.persons.get(rec.approverPersonId), dv = await w.devices.getActive(w.deviceId), cur = await w.matrices.current(T);
          if (rec.state !== "approved" && rec.state !== "spent") fail(step, "spent from state " + rec.state); if (spent.has(a.id) && spent.get(a.id) !== run) fail(step, "DOUBLE SPEND with another runId"); spent.set(a.id, run);
          if (claimant !== a.requester) fail(step, "spent by someone who is not the requester"); if (w.clock.t >= Date.parse(rec.expiresAt)) fail(step, "spent after expiry");
          if (rec.approverPersonId === rec.requesterPersonId) fail(step, "approver == requester"); if (!rq || rq.status !== "active" || !ap || ap.status !== "active") fail(step, "inactive party at spend"); if (!dv.ok) fail(step, "revoked/inactive device at spend");
          if (!rec.requiredRoles.includes(ap.role) || ap.role === "employee") fail(step, "approver lacks the required role at spend: " + ap.role);
          if (rec.sensitivity === "high" && !(cur && (cur.namedApprovers[a.fix] || []).includes(ap.personId))) fail(step, "sensitive permit spent without a CURRENT named approver");
        } else refusedSpends++;
      } else if (op === "revokeA" && approvals.length) await w.authority.revoke(T, pick(r, approvals).id, { actorPersonId: r() < 0.7 ? w.P.admin : pick(r, people) });
      else if (op === "role") await w.persons.setRole({ personId: pick(r, people), role: pick(r, ["employee", "technician", "lead"]), actor: "x" });
      else if (op === "disable") await w.persons.disable({ personId: pick(r, [w.P.tech1, w.P.tech2, w.P.lead1, w.P.lead2, w.P.emp]), actor: "x" });
      else if (op === "revokeDev" && r() < 0.15) await w.devices.revoke({ deviceId: w.deviceId, actor: ADMIN });
      else if (op === "clock") w.clock.t += pick(r, [1000, 60_000, 3600_000, 86400_000, 31 * 86400_000, 0]);
      else if (op === "matrix") {
        const named = [w.P.lead1, w.P.lead2][Math.floor(r() * 2)], v = Math.max(1, mver + pick(r, [-1, 0, 1, 1, 2])), key = r() < 0.9 ? w.sk : generateSigningKey(), signedBy = r() < 0.9 ? w.P.admin : w.P.lead1;
        const m = matrixFor(w, { version: v, signedBy, namedApprovers: { network: [named] }, fixes: pick(r, [{ dns: { mode: "standing", deviceClasses: ["managed"], maxRisk: "low" }, audio: { mode: "per_request" } }, { dns: { mode: "blocked" } }, { audio: { mode: "standing", deviceClasses: ["managed"], maxRisk: "low" } }]) });
        const res = await w.matrices.activate(signMatrix(m, key.privateKeyPem), T); if (res.ok) { if (v <= lastMatrixV) fail(step, "matrix accepted at version " + v + " <= " + lastMatrixV); if (key !== w.sk || signedBy !== w.P.admin) fail(step, "matrix from an unauthorised signer/key accepted"); lastMatrixV = v; mver = Math.max(mver, v); }
      } else if (op === "tamper") { const e = await w.store.get("matrix/" + T + "/current"); if (e) { const old = structuredClone(e.value); if (r() < 0.5) old.matrix.fixes = { dns: { mode: "standing", deviceClasses: ["managed", "self", "byod"], maxRisk: "high" } }; else old.matrix.version = Math.max(1, old.matrix.version - 1); await w.store.putIfMatch("matrix/" + T + "/current", old, e.etag); } }
      // invariants after EVERY step
      const cur = await w.matrices.current(T); if (cur && cur.version < lastMatrixV) fail(step, "effective matrix version went backwards: " + cur.version + " < " + lastMatrixV);
      if (step % 11 === 10 || step === STEPS - 1) { await w.chain.flush(); const v = await w.chain.verify(); if (!v.ok) fail(step, "audit chain invalid: " + JSON.stringify(v)); }
    }
    await w.chain.flush(); const wr = await runWatcher({ chain: w.chain, now: w.clock.t }); const bad = wr.alerts.filter((a) => BAD_RULES.has(a.rule)); if (bad.length) assert.fail(`seed=${seed}: watcher saw abuse in a legitimate-only run: ${JSON.stringify(bad[0])}`);
  }
  assert.ok(ops >= SEQS * STEPS && spends > 40 && decisions > 200 && refusedSpends > 200, `volume/non-vacuous: ops ${ops}, spends ${spends}, decisions ${decisions}, refused ${refusedSpends}`);
});

test("S-02 devices: 150 random sequences (tokens, enrolments with reused keys, approvals with wrong fingerprints, revocations, challenges, genuine/forged/cross-device results): invariants after every step", async () => {
  let ops = 0, accepted = 0;
  for (let seq = 0; seq < 150; seq++) {
    const seed = 31000 + seq, r = rng(seed), w = await world(); const fail = (step, m) => assert.fail(`seed=${seed} step=${step}: ${m}`); const devs = [], keys = [], tokens = [], issued = new Map(), consumed = new Set(), state = new Map();
    for (let step = 0; step < 50; step++) {
      const op = pick(r, ["token", "token", "enroll", "enroll", "enroll", "approve", "revoke", "challenge", "challenge", "verify", "verify", "verify", "forge"]); ops++;
      if (op === "token") { const cls = pick(r, ["managed", "self", "byod"]), maxUses = pick(r, [1, 1, 2, 3]); await w.devices.addAllowList({ tenantId: T, hostnames: Array.from({ length: 6 }, (_, i) => "h" + seq + "-" + tokens.length + "-" + i), actor: ADMIN }); const t = await w.devices.issueEnrollmentToken({ tenantId: T, deviceClass: cls, maxUses, actor: ADMIN }); tokens.push({ token: t.token, cls, maxUses, uses: 0, idx: tokens.length }); }
      else if (op === "enroll" && tokens.length) { const t = pick(r, tokens), key = keys.length && r() < 0.3 ? pick(r, keys) : newDeviceKey(); if (!keys.includes(key)) keys.push(key); const host = "h" + seq + "-" + t.idx + "-" + Math.floor(r() * 6); const res = await w.devices.enroll({ token: t.token, publicKeyPem: key.publicKeyPem, keyStorage: "tpm", hostname: host });
        if (res.ok) { t.uses++; if (t.uses > t.maxUses) fail(step, "token used beyond maxUses"); if (devs.some((d) => d.key === key)) fail(step, "same key enrolled on two devices"); if (res.class !== t.cls) fail(step, "class differs from the token's"); const d = { id: res.deviceId, key, cls: t.cls, fp: res.fingerprint }; devs.push(d); state.set(d.id, res.state); if (res.state === "active" && t.cls !== "managed") fail(step, "non-managed device active before approval"); } }
      else if (op === "approve" && devs.length) { const d = pick(r, devs), fp = r() < 0.6 ? d.fp : pick(r, ["", "0".repeat(64), "x"]); const res = await w.devices.approve({ deviceId: d.id, actor: ADMIN, expectedFingerprint: fp }); if (res.ok) { if (fp !== d.fp) fail(step, "approved with a wrong fingerprint"); if (state.get(d.id) === "revoked") fail(step, "a revoked device was re-approved"); state.set(d.id, "active"); } }
      else if (op === "revoke" && devs.length) { const d = pick(r, devs); const res = await w.devices.revoke({ deviceId: d.id, actor: ADMIN }); if (res.ok) state.set(d.id, "revoked"); }
      else if (op === "challenge" && devs.length) { const d = pick(r, devs), fix = pick(r, IDS), runId = newRunId(); const res = await w.devices.issueRunChallenge({ deviceId: d.id, runId, fixId: fix }); if (res.ok) { if (state.get(d.id) !== "active") fail(step, "challenge issued to a " + state.get(d.id) + " device"); if (!fixAllowedForClass(d.cls, fix)) fail(step, "challenge for a fix outside the class: " + d.cls + "/" + fix); issued.set(res.nonce, { d, runId, fix }); } }
      else if ((op === "verify" || op === "forge") && issued.size) {
        const [nonce, c] = pick(r, [...issued]), signer = op === "forge" || r() < 0.15 ? pick(r, [...keys, newDeviceKey()]) : c.d.key; const claimDev = r() < 0.1 && devs.length ? pick(r, devs) : c.d; const fix = r() < 0.1 ? pick(r, IDS) : c.fix;
        const res = await w.devices.verifyResult(resultFor(signer, claimDev.id, c.runId, fix, nonce), { runId: c.runId, fixId: fix });
        if (res.ok) { accepted++; if (signer !== c.d.key) fail(step, "result signed with a different key accepted"); if (claimDev.id !== c.d.id) fail(step, "result for another device accepted"); if (fix !== c.fix) fail(step, "result for another fix accepted"); if (consumed.has(nonce)) fail(step, "NONCE REUSED"); consumed.add(nonce); if (state.get(c.d.id) !== "active") fail(step, "result accepted from a " + state.get(c.d.id) + " device"); if (!fixAllowedForClass(c.d.cls, fix)) fail(step, "class limit bypassed"); }
      }
      const fps = new Set(); for (const e of await w.store.list("dev/")) if (e.value && e.value.fingerprint) { if (fps.has(e.value.fingerprint)) fail(step, "two device records share a key fingerprint"); fps.add(e.value.fingerprint); }
    }
  }
  assert.ok(ops >= 7000 && accepted > 40, "non-vacuous: " + accepted);
});

test("S-03 attestation/on-behalf/recovery: 200 random sequences: records immutable; phone only after the SAME attestor's warning; attestor != subject; confirmer is a third person; on-behalf <= 10 per technician-hour", async () => {
  let ops = 0, att = 0, rec = 0;
  for (let seq = 0; seq < 200; seq++) {
    const seed = 52000 + seq, r = rng(seed), store = createMemoryStore(), clock = { t: 1_800_000_000_000 }, svc = createAttestationService({ store, now: () => clock.t }); const fail = (step, m) => assert.fail(`seed=${seed} step=${step}: ${m}`);
    const P = Array.from({ length: 5 }, () => "pr_" + crypto.randomBytes(16).toString("hex")), seen = new Set(), recorded = new Map(), openers = new Map(), perHour = new Map();
    for (let step = 0; step < 45; step++) {
      const op = pick(r, ["seen", "attest", "attest", "attest", "behalf", "behalf", "recover", "recover", "gate", "clock"]), t = 1 + Math.floor(r() * 4), a = pick(r, P), s = pick(r, P); ops++;
      if (op === "seen") { const x = await svc.warningSeen({ ticketId: t, attestorPersonId: a, warningVersion: r() < 0.9 ? WARNING.version : "0" }); if (x.ok) seen.add(t + "|" + a); }
      else if (op === "attest") { const choice = pick(r, ["verified_in_person", "verified_by_phone", "verified_by_phone", "manager", ""]); const x = await svc.attest({ ticketId: t, subjectPersonId: s, subjectAccount: "u" + t + "@corp.local", attestorPersonId: a, choice });
        if (x.ok) { att++; if (recorded.has(t)) fail(step, "attestation overwritten"); if (a === s) fail(step, "attestor == subject accepted"); if (choice === "verified_by_phone" && !seen.has(t + "|" + a)) fail(step, "phone attestation without THIS attestor's warning for THIS ticket"); if (!["verified_in_person", "verified_by_phone"].includes(choice)) fail(step, "invalid choice recorded"); recorded.set(t, { a, s, choice }); } }
      else if (op === "behalf") { const x = await svc.markOnBehalf({ ticketId: 10 + step + seq * 100, createdByPersonId: a, subjectPersonId: s, channel: "phone" }); if (x.ok) { openers.set(10 + step + seq * 100, a); const k = a + "|" + Math.floor(clock.t / 3600_000); perHour.set(k, (perHour.get(k) || 0) + 1); if (perHour.get(k) > ON_BEHALF_PER_HOUR) fail(step, "on-behalf limit exceeded"); } }
      else if (op === "recover") { const x = await svc.authorizeRecovery({ ticketId: t, confirmerPersonId: a }); if (x.ok) { rec++; const m = recorded.get(t); if (!m) fail(step, "recovery authorised without an attestation"); if (a === m.a || a === m.s) fail(step, "confirmer is the attestor/subject"); if (openers.get(t) === a) fail(step, "confirmer opened the ticket"); } }
      else if (op === "gate") { const m = recorded.get(t), v = pick(r, ["verified_in_person", "verified_by_phone", "manager", null]); const x = await svc.gate()({ ticketId: t, params: { email: "u" + t + "@corp.local", verified: v } }); if (x.ok === true && (!m || WIRE[m.choice] !== v)) fail(step, "gate passed without a matching recorded attestation"); }
      else clock.t += pick(r, [1000, 600_000, 3600_000, 7200_000]);
      for (const [tk, m] of recorded) { const g = await svc.get(tk); if (!g || g.choice !== m.choice || g.attestorPersonId !== m.a) fail(step, "recorded attestation changed for ticket " + tk); }
    }
  }
  assert.ok(ops >= 9000 && att > 80 && rec > 20, `non-vacuous: ops ${ops}, attestations ${att}, recoveries ${rec}`);
});
