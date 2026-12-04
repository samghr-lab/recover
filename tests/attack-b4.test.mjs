/* BREAK-IT / B4 identity attestation + on-behalf + recovery. [simulated] (fake Service Desk, in-memory store). */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createAttestationService, WIRE, WARNING, ON_BEHALF_PER_HOUR } from "../lib/business/attestation.mjs";
import { createServiceDeskClient } from "../lib/business/servicedesk-adapter.mjs";
import { createFakeServiceDesk } from "./helpers/servicedesk-fake.mjs";
import { buildTicket } from "../lib/business/ticket.mjs";
import { newRequestId, newReportId } from "../lib/business/ids.mjs";

const pid = () => "pr_" + crypto.randomBytes(16).toString("hex");
const TECH = pid(), TECH2 = pid(), EMP = pid(), OTHER = pid();
const mk = (o = {}) => { const store = createMemoryStore(), clock = { t: 1_800_000_000_000 }, events = []; return { store, clock, events, svc: createAttestationService({ store, now: () => clock.t, audit: (e) => events.push(e), ...o }) }; };
const att = (w, choice, o = {}) => w.svc.attest({ ticketId: 11, subjectPersonId: EMP, subjectAccount: "jdoe@corp.local", attestorPersonId: TECH, choice, ...o });
const seen = (w, o = {}) => w.svc.warningSeen({ ticketId: 11, attestorPersonId: TECH, warningVersion: WARNING.version, ...o });
const COMPANY = "acme-corp";
const mkTicket = () => buildTicket({ reportId: newReportId(), workspace: { companyId: COMPANY }, description: "I am locked out of my account since this morning", conversation: [{ role: "user", text: "Locked out." }], scanLines: ["OS: Windows 11"], reporterRef: "emp-17" }, async () => ({ category: "Account / Access", impact: { blocksWork: { value: "all", quote: "Locked out." } }, evidence: [] }));
async function sd(gate, opts = {}) {
  const fake = createFakeServiceDesk({ production: true, ...opts }); const c = createServiceDeskClient(fake.transport("technician"), { companyId: COMPANY, tenantSlug: "default", identity: "staff", ...(gate !== undefined ? { attestations: gate } : {}) });
  const t = await c.submitTicket(await mkTicket(), { requester: { name: "J Doe", email: "jdoe@corp.local" }, channel: "Phone", asset: "DESKTOP-AB123" }); return { fake, c, ticketId: t.ticketId };
}
const run = (s, params) => s.c.requestServerRun({ ticketId: s.ticketId, fixId: "sd.password_reset", params, requestId: newRequestId() });
const posts = (s) => s.fake.calls.filter((c) => c.method === "POST" && c.path === "/api/runs").length;

test("B4-01 direct 'manager' / old-text claim through the client: refused before the Service Desk is called, with a recorded attestation present too", async () => {
  const w = mk(); const s = await sd(w.svc.gate()); await w.svc.attest({ ticketId: s.ticketId, subjectPersonId: EMP, subjectAccount: "jdoe@corp.local", attestorPersonId: TECH, choice: "verified_in_person" });
  for (const v of ["Confirmed by the user's manager", "Verified in person with ID", "Called back on the number on file", "manager", "", " ", null, undefined, 1, true, [], {}, "VERIFIED_IN_PERSON", "verified_in_person ", " verified_in_person", "verified_in_person\n", "verified_in_person\0", "verified_by_phone"]) {
    const n = posts(s), r = await run(s, { email: "jdoe@corp.local", verified: v }); assert.equal(r.ok, false, JSON.stringify(v)); assert.equal(posts(s), n, "nothing reached the Service Desk for " + JSON.stringify(v));
  }
  assert.equal((await run(s, { email: "jdoe@corp.local", verified: WIRE.verified_in_person })).ok, true, "control: the exact attested key passes");
});

test("B4-02 phone attestation WITHOUT a logged warning confirmation: refused; confirmation by another technician, for another ticket, a stale version, or a forged record does not count", async () => {
  const w = mk(); assert.equal((await att(w, "verified_by_phone")).reason, "warning_not_seen");
  assert.equal((await seen(w, { attestorPersonId: TECH2 })).ok, true); assert.equal((await att(w, "verified_by_phone")).reason, "warning_not_seen", "someone else read it");
  assert.equal((await seen(w, { ticketId: 12 })).ok, true); assert.equal((await att(w, "verified_by_phone")).reason, "warning_not_seen", "the OTHER ticket's confirmation");
  for (const v of ["0", "", null, undefined, 1, "1 ", "2"]) assert.equal((await seen(w, { warningVersion: v })).ok, false, "version " + String(v));
  assert.equal((await att(w, "verified_by_phone")).reason, "warning_not_seen");
  for (const bad of [{ ticketId: 0 }, { ticketId: -1 }, { ticketId: 1.5 }, { ticketId: "11" }, { attestorPersonId: "Ali" }, { attestorPersonId: TECH.toUpperCase() }, { attestorPersonId: null }]) assert.equal((await seen(w, bad)).ok, false, JSON.stringify(bad));
  assert.equal((await att(w, "verified_by_phone")).reason, "warning_not_seen", "garbage confirmations recorded nothing");
  await seen(w); const ok = await att(w, "verified_by_phone"); assert.equal(ok.ok, true);
  assert.ok(w.events.some((e) => e.type === "impersonation_warning_seen") && w.events.some((e) => e.type === "attestation_recorded" && e.warningShown === true));
  // a record that bypasses the service (storage write, no flag) is still refused by the gate
  const w2 = mk(); await w2.store.putIfNew("att/31", { ticketId: 31, subjectPersonId: EMP, subjectAccount: "jdoe@corp.local", attestorPersonId: TECH, choice: "verified_by_phone", wire: WIRE.verified_by_phone });
  assert.equal((await w2.svc.gate()({ ticketId: 31, params: { email: "jdoe@corp.local", verified: WIRE.verified_by_phone } })).reason, "warning_not_seen");
});

test("B4-03 value mismatch at the gate: every wrong value, other choice, old string, case/space variant, non-string -> refused; and a gate that throws / returns junk / is absent fails CLOSED", async () => {
  const w = mk(); await att(w, "verified_in_person"); const g = w.svc.gate();
  for (const v of [WIRE.verified_by_phone, "Verified in person with ID", "VERIFIED_IN_PERSON", "verified_in_person ", null, undefined, 0, {}, ["verified_in_person"], { toString: () => "verified_in_person" }]) assert.equal((await g({ ticketId: 11, params: { email: "jdoe@corp.local", verified: v } })).ok, false, JSON.stringify(v));
  for (const t of [0, -1, 1.5, "11", null, undefined, 99999]) assert.equal((await g({ ticketId: t, params: { email: "jdoe@corp.local", verified: WIRE.verified_in_person } })).ok, false);
  for (const p of [null, undefined, "x", [], 5]) assert.equal((await g({ ticketId: 11, params: p })).ok, false);
  const bads = { throws: async () => { throw new Error("boom"); }, undef: async () => undefined, nul: async () => null, truthy_not_true: async () => ({ ok: "true" }), one: async () => ({ ok: 1 }), arr: async () => [{ ok: true }], str: async () => "ok", rejects: () => Promise.reject(new Error("x")), notfn: { ok: true }, num: 1 };
  for (const [name, gate] of Object.entries(bads)) { const s = await sd(gate); const n = posts(s); const r = await run(s, { email: "jdoe@corp.local", verified: WIRE.verified_in_person }); assert.equal(r.ok, false, name); assert.equal(r.error, "attestation_required", name); assert.equal(posts(s), n, name + " -> no POST"); }
  const none = await sd(); assert.equal((await run(none, { email: "jdoe@corp.local", verified: WIRE.verified_in_person })).reason, "no_gate_configured");
});

test("B4-04 attest once, then reset SOMEONE ELSE's account on the same ticket (the CEO): refused at the gate; nothing reaches the Service Desk", async () => {
  const w = mk(); const s = await sd(w.svc.gate()); await w.svc.attest({ ticketId: s.ticketId, subjectPersonId: EMP, subjectAccount: "jdoe@corp.local", attestorPersonId: TECH, choice: "verified_in_person" });
  for (const target of ["ceo@corp.local", "admin@corp.local", "jdoe@corp.local.evil.com", "jdoe2@corp.local", "xjdoe@corp.local", "", null, undefined, 5, ["jdoe@corp.local"]]) { const n = posts(s); const r = await run(s, { email: target, verified: WIRE.verified_in_person }); assert.equal(r.ok, false, String(target)); assert.equal(posts(s), n); }
  assert.equal((await run(s, { email: "JDoe@Corp.Local", verified: WIRE.verified_in_person })).ok, true, "the requester's own account (any letter case) works");
  for (const bad of [undefined, null, "", "no-at-sign", "a@b@c", "a b@c.d", "<x>@y.z", "x".repeat(300) + "@y.z"]) assert.equal((await att(mk(), "verified_in_person", { subjectAccount: bad })).reason, "bad_subject_account", String(bad));
});

test("B4-05 on-behalf flood: exactly 10 per technician-hour sequentially AND under 60 parallel calls; other technicians unaffected; resets next hour; no duplicate marker per ticket", async () => {
  const w = mk(); let ok = 0; for (let i = 0; i < 30; i++) if ((await w.svc.markOnBehalf({ ticketId: 100 + i, createdByPersonId: TECH, subjectPersonId: pid(), channel: "phone" })).ok) ok++;
  assert.equal(ok, ON_BEHALF_PER_HOUR); assert.equal((await w.svc.markOnBehalf({ ticketId: 999, createdByPersonId: TECH, subjectPersonId: EMP, channel: "phone" })).reason, "rate_limited");
  assert.equal((await w.svc.markOnBehalf({ ticketId: 998, createdByPersonId: TECH2, subjectPersonId: EMP, channel: "phone" })).ok, true, "another technician has his own budget");
  w.clock.t += 3600_000; assert.equal((await w.svc.markOnBehalf({ ticketId: 997, createdByPersonId: TECH, subjectPersonId: EMP, channel: "phone" })).ok, true, "next hour");
  const w2 = mk(); const r = await Promise.all(Array.from({ length: 60 }, (_, i) => w2.svc.markOnBehalf({ ticketId: 200 + i, createdByPersonId: TECH, subjectPersonId: pid(), channel: "phone" }))); assert.equal(r.filter((x) => x.ok).length, ON_BEHALF_PER_HOUR, "parallel burst cannot exceed the limit");
  const w3 = mk(); const d = await Promise.all(Array.from({ length: 8 }, () => w3.svc.markOnBehalf({ ticketId: 5, createdByPersonId: TECH, subjectPersonId: EMP, channel: "phone" }))); assert.equal(d.filter((x) => x.ok).length, 1, "one marker per ticket");
  for (const bad of [{ channel: "carrier-pigeon" }, { channel: null }, { createdByPersonId: EMP }, { ticketId: 0 }, { subjectPersonId: "x" }]) assert.equal((await mk().svc.markOnBehalf({ ticketId: 7, createdByPersonId: TECH, subjectPersonId: EMP, channel: "phone", ...bad })).ok, false, JSON.stringify(bad));
  const w4 = mk({ onBehalfPerHour: 3 }); let o4 = 0; for (let i = 0; i < 9; i++) if ((await w4.svc.markOnBehalf({ ticketId: 300 + i, createdByPersonId: TECH, subjectPersonId: pid(), channel: "phone" })).ok) o4++; assert.equal(o4, 3, "the limit is the configured one");
});

test("B4-06 the attestor confirms his OWN attestation / the subject confirms / the on-behalf opener confirms: all refused; only a third person authorises; races give one attestation", async () => {
  const w = mk(); await att(w, "verified_in_person"); await w.svc.markOnBehalf({ ticketId: 11, createdByPersonId: TECH2, subjectPersonId: EMP, channel: "phone" });
  for (const [who, why] of [[TECH, "confirmer_is_attestor"], [EMP, "confirmer_is_subject"], [TECH2, "confirmer_opened_ticket"]]) assert.equal((await w.svc.authorizeRecovery({ ticketId: 11, confirmerPersonId: who })).reason, why);
  for (const bad of [null, "", "x", TECH.toUpperCase(), 5, {}, [TECH2]]) assert.equal((await w.svc.authorizeRecovery({ ticketId: 11, confirmerPersonId: bad })).ok, false, JSON.stringify(bad));
  assert.equal((await w.svc.authorizeRecovery({ ticketId: 12, confirmerPersonId: OTHER })).reason, "no_attestation"); assert.equal((await w.svc.authorizeRecovery({ ticketId: 11, confirmerPersonId: OTHER })).ok, true);
  const w2 = mk(); const r = await Promise.all(Array.from({ length: 20 }, (_, i) => att(w2, "verified_in_person", { attestorPersonId: i % 2 ? TECH : TECH2 }))); assert.equal(r.filter((x) => x.ok).length, 1, "20 parallel attestations: one");
  const w3 = mk(); await seen(w3); const m = await Promise.all([att(w3, "verified_in_person"), att(w3, "verified_by_phone")]); assert.equal(m.filter((x) => x.ok).length, 1, "two different choices racing: one wins, the other is already_attested");
  const first = await w3.svc.get(11); assert.equal((await att(w3, first.choice === "verified_in_person" ? "verified_by_phone" : "verified_in_person")).reason, "already_attested"); assert.deepEqual(await w3.svc.get(11), first, "the record never changed");
  assert.equal((await att(mk(), "verified_in_person", { attestorPersonId: EMP })).reason, "attestor_is_subject");
  for (const c of ["manager", "Confirmed by the user's manager", "", null, undefined, 1, {}, [], "verified_in_person​", "verifiedіn_person"]) assert.equal((await att(mk(), c)).ok, false, JSON.stringify(c)); // incl. zero-width and Cyrillic look-alike
});

test("B4-07 the Service Desk contract itself refuses old claims for every client (the fake mirrors the patched backend); the recorded-contract fake exists ONLY for replaying history", async () => {
  const cur = createFakeServiceDesk({ production: true }); const body = (v) => ({ mission_id: 1, params: { email: "user1@company.com", verified: v } });
  for (const v of ["Confirmed by the user's manager", "Called back on the number on file", "Verified in person with ID", "x", "", "verified_in_person "]) assert.equal(cur.handle("technician", "POST", "/api/runs", body(v)).status, 422, v);
});
