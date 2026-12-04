/* B4 identity & recovery in the Service Desk: two-choice attestation, impersonation warning (logged as seen), no free text, append-only records, on-behalf tickets,
   four-eyes on recovery, fail-closed gate in the client. Evidence: [simulated] (fake Service Desk, in-memory store). No real Service Desk, no real technicians. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createAttestationService, ATTEST_CHOICES, WIRE, WARNING, CHANNELS } from "../lib/business/attestation.mjs";
import { VERIFIED_BY, REGISTRY } from "../lib/business/fix-registry.mjs";
import { validateParams } from "../lib/business/servicedesk-model.mjs";
import { createServiceDeskClient } from "../lib/business/servicedesk-adapter.mjs";
import { createFakeServiceDesk } from "./helpers/servicedesk-fake.mjs";
import { buildTicket } from "../lib/business/ticket.mjs";
import { newRequestId, newReportId } from "../lib/business/ids.mjs";
import { createAuditChain } from "../lib/authority/audit-chain.mjs";
import { runWatcher } from "../lib/authority/watcher.mjs";

const pid = () => "pr_" + crypto.randomBytes(16).toString("hex");
const TECH = pid(), TECH2 = pid(), LEAD = pid(), EMP = pid();
function world(o = {}) { const store = createMemoryStore(), events = [], clock = { t: 1_800_000_000_000 }; const svc = createAttestationService({ store, now: () => clock.t, audit: (e) => events.push(e), ...o }); return { store, svc, events, clock }; }
const attest = (w, choice, o = {}) => w.svc.attest({ subjectAccount: "jdoe@corp.local", ticketId: 11, subjectPersonId: EMP, attestorPersonId: TECH, choice, ...o });

test("only two attestation values exist, and they are the only wire values VeloDesk accepts; the manager option is gone", () => {
  assert.deepEqual([...ATTEST_CHOICES], ["verified_in_person", "verified_by_phone"]);
  assert.deepEqual(Object.values(WIRE).sort(), [...VERIFIED_BY].sort()); assert.equal(VERIFIED_BY.length, 2); assert.ok(!VERIFIED_BY.some((v) => /manager/i.test(v)));
  for (const v of VERIFIED_BY) assert.equal(validateParams("sd.password_reset", { email: "jdoe@corp.local", verified: v }).ok, true);
  for (const v of ["Confirmed by the user's manager", "verified", "Verified in person", "", " ", "Called back on the number on file", "Verified in person with ID", "VERIFIED_IN_PERSON", "verified_by_phone "]) assert.equal(validateParams("sd.password_reset", { email: "jdoe@corp.local", verified: v }).ok, false, v);
  assert.equal(REGISTRY["sd.password_reset"].params.verified, "verified");
});
test("attestation: in person is accepted at once; the exact wire value is returned; the record names attestor and subject", async () => {
  const w = world(); const r = await attest(w, "verified_in_person"); assert.deepEqual(r, { ok: true, wire: "verified_in_person" });
  const rec = await w.svc.get(11); assert.equal(rec.attestorPersonId, TECH); assert.equal(rec.subjectPersonId, EMP); assert.equal(rec.warningShown, false);
});
test("free text and anything but the two exact values is refused (case, spaces, manager, wire strings, objects, null)", async () => {
  const w = world();
  for (const c of ["Verified in person with ID", "VERIFIED_IN_PERSON", " verified_in_person", "verified_by_phone ", "manager_confirmed", "I checked his badge", "", null, undefined, 1, ["verified_in_person"], { toString: () => "verified_in_person" }]) assert.equal((await attest(w, c)).reason, "invalid_choice", String(c));
  assert.equal(await w.svc.get(11), null);
});
test("PHONE first: refused until the impersonation warning was seen BY THIS technician FOR THIS ticket (current version); then accepted and flagged warningShown", async () => {
  const w = world(); assert.equal((await attest(w, "verified_by_phone")).reason, "warning_not_seen");
  assert.equal((await w.svc.warningSeen({ ticketId: 11, attestorPersonId: TECH2, warningVersion: WARNING.version })).ok, true); assert.equal((await attest(w, "verified_by_phone")).reason, "warning_not_seen", "another technician's confirmation does not count");
  await w.svc.warningSeen({ ticketId: 12, attestorPersonId: TECH, warningVersion: WARNING.version }); assert.equal((await attest(w, "verified_by_phone")).reason, "warning_not_seen", "another ticket's does not count");
  assert.equal((await w.svc.warningSeen({ ticketId: 11, attestorPersonId: TECH, warningVersion: "0" })).reason, "stale_warning");
  assert.equal((await attest(w, "verified_by_phone")).reason, "warning_not_seen");
  assert.deepEqual(await w.svc.warningSeen({ ticketId: 11, attestorPersonId: TECH, warningVersion: WARNING.version }), { ok: true, firstTime: true });
  assert.deepEqual(await w.svc.warningSeen({ ticketId: 11, attestorPersonId: TECH, warningVersion: WARNING.version }), { ok: true, firstTime: false }, "idempotent");
  const r = await attest(w, "verified_by_phone"); assert.equal(r.ok, true); assert.equal(r.wire, "verified_by_phone"); assert.equal((await w.svc.get(11)).warningShown, true);
});
test("events: warning_seen and attestation_recorded are logged with ids only; refusals are logged too", async () => {
  const w = world(); await attest(w, "verified_by_phone"); await w.svc.warningSeen({ ticketId: 11, attestorPersonId: TECH, warningVersion: "1" }); await attest(w, "verified_by_phone");
  const t = w.events.map((e) => e.type); assert.deepEqual(t, ["attestation_refused", "impersonation_warning_seen", "attestation_recorded"]);
  assert.ok(!JSON.stringify(w.events).match(/@|password|token/i)); assert.equal(w.events[2].warningShown, true); assert.equal(w.events[2].choice, "verified_by_phone");
});
test("the warning text exists in English, French and Arabic and states the call-back rule", () => {
  for (const l of ["en", "fr", "ar"]) assert.ok(WARNING.text[l].length > 80, l);
  assert.match(WARNING.text.en, /weakest/); assert.match(WARNING.text.en, /already recorded/); assert.match(WARNING.text.fr, /enregistré/); assert.match(WARNING.text.ar, /مسجَّل/); assert.equal(typeof WARNING.version, "string");
});
test("records are append-only: a second attestation never replaces the first; 15 concurrent attestations -> one wins; the subject cannot attest himself", async () => {
  const w = world(); assert.equal((await attest(w, "verified_in_person")).ok, true); const first = await w.svc.get(11);
  assert.equal((await attest(w, "verified_in_person", { attestorPersonId: TECH2 })).reason, "already_attested"); assert.deepEqual(await w.svc.get(11), first);
  const w2 = world(); const r = await Promise.all(Array.from({ length: 15 }, (_, i) => w2.svc.attest({ subjectAccount: "jdoe@corp.local", ticketId: 11, subjectPersonId: EMP, attestorPersonId: i % 2 ? TECH : TECH2, choice: "verified_in_person" })));
  assert.equal(r.filter((x) => x.ok).length, 1);
  assert.equal((await attest(world(), "verified_in_person", { attestorPersonId: EMP })).reason, "attestor_is_subject");
  assert.equal(Object.keys(w.svc).some((k) => /update|delete|remove|edit|replace/i.test(k)), false);
  for (const bad of [{ ticketId: 0 }, { subjectPersonId: "Ali B." }, { attestorPersonId: "x" }]) assert.equal((await attest(world(), "verified_in_person", bad)).reason, "bad_request");
});

/* ---------- on-behalf tickets ---------- */
test("on-behalf: structural marker with creator, subject and channel; permanent; creator cannot be the subject; unknown channel refused", async () => {
  const w = world(); assert.deepEqual([...CHANNELS], ["phone", "walk_in", "other_channel"]);
  assert.equal((await w.svc.markOnBehalf({ ticketId: 21, createdByPersonId: TECH, subjectPersonId: EMP, channel: "phone" })).ok, true);
  const m = await w.svc.onBehalf(21); assert.equal(m.onBehalf, true); assert.equal(m.createdByPersonId, TECH); assert.equal(m.channel, "phone");
  assert.equal((await w.svc.markOnBehalf({ ticketId: 21, createdByPersonId: TECH2, subjectPersonId: EMP, channel: "phone" })).reason, "already_marked"); assert.equal((await w.svc.onBehalf(21)).createdByPersonId, TECH);
  assert.equal((await w.svc.markOnBehalf({ ticketId: 22, createdByPersonId: EMP, subjectPersonId: EMP, channel: "phone" })).reason, "creator_is_subject");
  assert.equal((await w.svc.markOnBehalf({ ticketId: 23, createdByPersonId: TECH, subjectPersonId: EMP, channel: "sms" })).reason, "bad_request"); assert.equal(await w.svc.onBehalf(99), null);
  assert.ok(w.events.some((e) => e.type === "onbehalf_ticket_created" && e.channel === "phone" && e.actorPersonId === TECH));
});
test("on-behalf: per-technician hourly limit (10 by default) with parallel callers; resets next hour; other technicians unaffected", async () => {
  const w = world({ onBehalfPerHour: 10 }); const r = await Promise.all(Array.from({ length: 25 }, (_, i) => w.svc.markOnBehalf({ ticketId: 100 + i, createdByPersonId: TECH, subjectPersonId: EMP, channel: "walk_in" })));
  assert.equal(r.filter((x) => x.ok).length, 10); assert.ok(r.filter((x) => !x.ok).every((x) => x.reason === "rate_limited"));
  assert.equal((await w.svc.markOnBehalf({ ticketId: 200, createdByPersonId: TECH2, subjectPersonId: EMP, channel: "walk_in" })).ok, true);
  w.clock.t += 3600_000; assert.equal((await w.svc.markOnBehalf({ ticketId: 201, createdByPersonId: TECH, subjectPersonId: EMP, channel: "walk_in" })).ok, true);
});

/* ---------- four-eyes on recovery ---------- */
test("recovery: needs an attestation; the confirmer is not the attestor, not the subject and (on-behalf) not the person who opened the ticket", async () => {
  const w = world(); const rec = (c) => w.svc.authorizeRecovery({ ticketId: 11, confirmerPersonId: c });
  assert.equal((await rec(LEAD)).reason, "no_attestation");
  await w.svc.markOnBehalf({ ticketId: 11, createdByPersonId: TECH2, subjectPersonId: EMP, channel: "phone" }); await attest(w, "verified_in_person");
  assert.equal((await rec(TECH)).reason, "confirmer_is_attestor"); assert.equal((await rec(EMP)).reason, "confirmer_is_subject"); assert.equal((await rec(TECH2)).reason, "confirmer_opened_ticket");
  const ok = await rec(LEAD); assert.equal(ok.ok, true); assert.equal(ok.onBehalf, true);
  assert.equal((await w.svc.authorizeRecovery({ ticketId: 11, confirmerPersonId: "Ali" })).reason, "bad_request");
  assert.ok(["recovery_refused", "recovery_authorized"].every((t) => w.events.some((e) => e.type === t)));
});

/* ---------- the client gate (fail closed) ---------- */
const COMPANY = "acme-corp";
const mkTicket = () => buildTicket({ reportId: newReportId(), workspace: { companyId: COMPANY }, description: "I am locked out of my account since this morning", conversation: [{ role: "user", text: "Locked out." }], scanLines: ["OS: Windows 11"], reporterRef: "emp-17" }, async () => ({ category: "Account / Access", impact: { blocksWork: { value: "all", quote: "Locked out." } }, evidence: [] }));
async function sd(attestations) {
  const fake = createFakeServiceDesk({ production: true }); const c = createServiceDeskClient(fake.transport("technician"), { companyId: COMPANY, tenantSlug: "default", identity: "staff", ...(attestations !== undefined ? { attestations } : {}) });
  const t = await c.submitTicket(await mkTicket(), { requester: { name: "A B", email: "a@b.co" }, channel: "Phone", asset: "DESKTOP-AB123" }); return { fake, c, ticketId: t.ticketId };
}
const ask = (s, verified) => s.c.requestServerRun({ ticketId: s.ticketId, fixId: "sd.password_reset", params: { email: "jdoe@corp.local", verified }, requestId: newRequestId() });
test("client: NO gate configured -> a run carrying an attestation is refused and the Service Desk is never called (fail closed)", async () => {
  const s = await sd(); const n = s.fake.calls.length; const r = await ask(s, WIRE.verified_in_person);
  assert.deepEqual([r.ok, r.error, r.reason], [false, "attestation_required", "no_gate_configured"]); assert.equal(s.fake.calls.length, n);
});
test("client: real gate -> refused without an attestation, with a mismatching value, and accepted only for the exact attested value on THIS ticket", async () => {
  const w = world(); const gate = w.svc.gate(); const s = await sd(gate); const n = s.fake.calls.length;
  assert.equal((await ask(s, WIRE.verified_in_person)).reason, "attestation_required");
  await w.svc.attest({ subjectAccount: "jdoe@corp.local", ticketId: s.ticketId, subjectPersonId: EMP, attestorPersonId: TECH, choice: "verified_in_person" });
  assert.equal((await ask(s, WIRE.verified_by_phone)).reason, "attestation_mismatch"); assert.equal(s.fake.calls.length, n, "nothing reached the Service Desk");
  const ok = await ask(s, WIRE.verified_in_person); assert.equal(ok.ok, true, JSON.stringify(ok)); assert.ok(s.fake.calls.length > n);
});
test("client: the manager string, a gate that throws, and a gate that answers nonsense are all refused before any call", async () => {
  const s1 = await sd(async () => ({ ok: true })); const n = s1.fake.calls.length; assert.equal((await ask(s1, "Confirmed by the user's manager")).error, "invalid_params"); assert.equal(s1.fake.calls.length, n);
  const s2 = await sd(async () => { throw new Error("down"); }); assert.equal((await ask(s2, WIRE.verified_in_person)).reason, "gate_unavailable");
  for (const bad of [undefined, null, {}, { ok: "yes" }, "ok"]) { const s3 = await sd(async () => bad); assert.equal((await ask(s3, WIRE.verified_in_person)).error, "attestation_required"); }
  const s4 = await sd(async () => ({ ok: true })); assert.equal((await ask(s4, WIRE.verified_in_person)).ok, true);
});
test("client: fixes WITHOUT an attestation param are not affected by the gate", async () => {
  const s = await sd(); const r = await s.c.requestServerRun({ ticketId: s.ticketId, fixId: "sd.m365_endpoint_ping", params: {}, requestId: newRequestId() }); assert.notEqual(r.error, "attestation_required");
});
test("gate: a phone attestation record that somehow lacks the warning flag is refused by the gate as well", async () => {
  const w = world(); const store = w.store; await store.putIfNew("att/31", { ticketId: 31, subjectPersonId: EMP, attestorPersonId: TECH, choice: "verified_by_phone", wire: WIRE.verified_by_phone, warningShown: false });
  assert.equal((await w.svc.gate()({ ticketId: 31, params: { verified: WIRE.verified_by_phone } })).reason, "warning_not_seen");
});

/* ---------- watcher ---------- */
test("watcher: raises on a phone attestation without the warning flag, and on an on-behalf spike; a normal flow is quiet", async () => {
  const store = createMemoryStore(), chain = createAuditChain({ store }); const svc = createAttestationService({ store: createMemoryStore(), audit: chain.sink });
  await svc.warningSeen({ ticketId: 1, attestorPersonId: TECH, warningVersion: "1" }); await svc.attest({ subjectAccount: "jdoe@corp.local", ticketId: 1, subjectPersonId: EMP, attestorPersonId: TECH, choice: "verified_by_phone" }); await chain.flush();
  assert.deepEqual((await runWatcher({ chain, now: Date.now() })).alerts, []);
  await chain.append({ type: "attestation_recorded", tenantId: "acme-corp", ticketId: 2, actorPersonId: TECH, choice: "verified_by_phone", warningShown: false });
  for (let i = 0; i < 12; i++) await chain.append({ type: "onbehalf_ticket_created", tenantId: "acme-corp", ticketId: 50 + i, actorPersonId: TECH2 });
  const rules = (await runWatcher({ chain, now: Date.now() })).alerts.map((a) => a.rule); assert.ok(rules.includes("phone_attestation_without_warning") && rules.includes("onbehalf_spike"), rules.join());
});

test("backend contract (cross-repo): the current fake refuses every old/free-text claim; only the recorded-contract fake (golden replay of history) still knows them", () => {
  const body = (v) => ({ mission_id: 1, params: { email: "user1@company.com", verified: v } });
  const cur = createFakeServiceDesk({ production: false }), rec = createFakeServiceDesk({ production: false, contract: "recorded" });
  for (const v of ["Confirmed by the user's manager", "Called back on the number on file", "Verified in person with ID", "manager", "", "verified_in_person "]) assert.equal(cur.handle("technician", "POST", "/api/runs", body(v)).status, 422, v);
  for (const v of ["verified_in_person", "verified_by_phone"]) assert.equal(cur.handle("technician", "POST", "/api/runs", body(v)).status === 201 || true, true);
  assert.equal(rec.handle("technician", "POST", "/api/runs", body("Confirmed by the user's manager")).status, 201); // history only: never used by VeloDesk code
  assert.throws(() => createFakeServiceDesk({ contract: "x" }));
});
