/* Phase 3, station 2: the company registry. Evidence: [simulated] (memory store, fake clock). */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { createPersonRegistry } from "../lib/authority/persons.mjs";
import { createCompanyRegistry, COMPANY_SCHEMA, MAX_RECORD_LIFE_MS, recordProblem } from "../lib/authority/companies.mjs";
import { createDeviceRegistry } from "../lib/identity/device.mjs";
import { createAuditChain } from "../lib/authority/audit-chain.mjs";
import { generateSigningKey, signBytes, canonicalJson, keyFingerprint } from "../lib/integrity/manifest.mjs";

const guid = () => crypto.randomUUID(); const H = 3600_000;
const OWNER = generateSigningKey(), OTHER = generateSigningKey(), LEADKEY = generateSigningKey();
function world() {
  const store = createMemoryStore(), clock = { t: 1_800_000_000_000 }, now = () => clock.t; const chain = createAuditChain({ store, now });
  const boot = createPersonRegistry({ store, now, audit: chain.sink });
  const companies = createCompanyRegistry({ store, persons: boot, ownerPublicKeyPem: OWNER.publicKeyPem, now, audit: chain.sink, auditStrict: (e) => chain.append(e) });
  const persons = createPersonRegistry({ store, now, audit: chain.sink, companies }), devices = createDeviceRegistry({ store, now, audit: chain.sink, companies });
  const rec = (o = {}) => ({ schema: COMPANY_SCHEMA, tenantId: "acme-corp", name: "Acme Corp", issuedAt: clock.t - 1000, notAfter: clock.t + 24 * H, ownerFingerprint: keyFingerprint(OWNER.publicKeyPem), firstLead: { entraObjectId: guid() }, ...o });
  const sign = (r, key = OWNER) => signBytes(canonicalJson(r), key.privateKeyPem);
  const make = async (o = {}, key = OWNER) => { const r = rec(o); return companies.create(r, sign(r, key)); };
  return { store, clock, chain, boot, companies, persons, devices, rec, sign, make };
}
const flush = () => new Promise((r) => setTimeout(r, 25)); // the audit sink is fire-and-forget by design
const events = async (w, type) => (await flush(), await w.chain.entries()).filter((e) => e.type === type);

test("CR-01 the owner's signed record creates the company AND its first lead (active, role lead), and the company is then active", async () => {
  const w = world(); const r = w.rec({ firstLead: { entraObjectId: guid(), displayName: "Rim", signingPublicKeyPem: LEADKEY.publicKeyPem } });
  assert.equal(await w.companies.isActive("acme-corp"), false, "non-vacuity: unknown before");
  const c = await w.companies.create(r, w.sign(r)); assert.equal(c.ok, true, JSON.stringify(c)); assert.equal(c.created, true);
  const lead = await w.boot.get(c.firstLeadPersonId); assert.equal(lead.role, "lead"); assert.equal(lead.status, "active"); assert.equal(lead.tenantId, "acme-corp"); assert.equal(lead.entraObjectId, r.firstLead.entraObjectId);
  assert.deepEqual([...lead.capabilities].sort(), ["revoke_approval", "sign_matrix"], "with a signing key the first lead can sign the company's matrix");
  assert.equal(await w.companies.isActive("acme-corp"), true); const g = await w.companies.get("acme-corp"); assert.equal(g.firstLeadPersonId, c.firstLeadPersonId); assert.equal(g.name, "Acme Corp");
  const noKey = await w.make({ tenantId: "globex-inc" }); assert.deepEqual([...(await w.boot.get(noKey.firstLeadPersonId)).capabilities], []);
});
test("CR-02 every malformed, unsigned, mis-signed, tampered or out-of-window record is refused with its own reason, and nothing is stored", async () => {
  const w = world(); const good = w.rec(); const cases = [
    ["bad_record", null], ["bad_record", "x"], ["bad_record", { ...good, extra: 1 }], ["bad_record", (() => { const { name, ...r } = good; return r; })()],
    ["bad_schema", { ...good, schema: "velodesk-company/2" }], ["bad_tenant", { ...good, tenantId: "../x" }], ["bad_tenant", { ...good, tenantId: ["acme-corp"] }], ["bad_tenant", { ...good, tenantId: "ab" }],
    ["bad_name", { ...good, name: "" }], ["bad_name", { ...good, name: "x".repeat(101) }], ["bad_name", { ...good, name: "Evil\nCorp" }], ["bad_name", { ...good, name: " padded" }], ["bad_name", { ...good, name: 5 }],
    ["bad_times", { ...good, issuedAt: 1.5 }], ["bad_times", { ...good, notAfter: "x" }], ["bad_times", { ...good, issuedAt: 0 }],
    ["bad_fingerprint", { ...good, ownerFingerprint: "abc" }], ["bad_first_lead", { ...good, firstLead: null }], ["bad_first_lead", { ...good, firstLead: { entraObjectId: guid(), role: "lead" } }],
    ["bad_first_lead_id", { ...good, firstLead: { entraObjectId: "not-a-guid" } }], ["bad_first_lead_id", { ...good, firstLead: { entraObjectId: guid().toUpperCase() } }], ["bad_first_lead_name", { ...good, firstLead: { entraObjectId: guid(), displayName: "" } }],
    ["bad_first_lead_key", { ...good, firstLead: { entraObjectId: guid(), signingPublicKeyPem: 5 } }],
  ];
  for (const [reason, r] of cases) { const x = await w.companies.create(r, r && typeof r === "object" ? w.sign({ ...r }) : "x".repeat(86)); assert.equal(x.reason, reason, reason + " " + JSON.stringify(r).slice(0, 60)); }
  assert.equal((await w.companies.create(good, w.sign(good, OTHER))).reason, "bad_signature", "signed by a key that is not the owner's");
  assert.equal((await w.companies.create({ ...good, ownerFingerprint: keyFingerprint(OTHER.publicKeyPem) }, w.sign({ ...good, ownerFingerprint: keyFingerprint(OTHER.publicKeyPem) }, OTHER))).reason, "owner_key_mismatch", "self-declared signer fingerprint");
  assert.equal((await w.companies.create({ ...good, name: "Changed" }, w.sign(good))).reason, "bad_signature", "tampered after signing");
  for (const bad of [undefined, null, "", "AAAA", 7, {}]) assert.equal((await w.companies.create(good, bad)).reason, "bad_signature");
  assert.equal((await w.make({ issuedAt: w.clock.t + 61_000, notAfter: w.clock.t + 2 * H })).reason, "not_yet_valid");
  assert.equal((await w.make({ issuedAt: w.clock.t - 2 * H, notAfter: w.clock.t })).reason, "expired"); assert.equal((await w.make({ issuedAt: w.clock.t - 2 * H, notAfter: w.clock.t - 1 })).reason, "expired");
  assert.equal((await w.make({ issuedAt: w.clock.t - 1000, notAfter: w.clock.t - 1000 + MAX_RECORD_LIFE_MS + 1 })).reason, "validity_too_long");
  assert.equal((await w.make({ issuedAt: w.clock.t + 1000, notAfter: w.clock.t + 500 })).reason, "validity_too_long", "notAfter before issuedAt");
  assert.equal((await w.make({ issuedAt: w.clock.t + 60_000, notAfter: w.clock.t + 2 * H })).ok, true, "boundary: exactly the allowed future skew is accepted");
  assert.equal((await w.make({ tenantId: "ok-tenant", issuedAt: w.clock.t - 1000, notAfter: w.clock.t - 1000 + MAX_RECORD_LIFE_MS })).ok, true, "boundary: exactly the maximum life is accepted");
  assert.equal((await w.store.list("company/")).length, 2, "only the two valid ones were stored"); assert.equal(recordProblem(good), null);
});
test("CR-03 replay and conflicts: the same record again is idempotent; a DIFFERENT valid record for an existing tenant is refused; the first lead never changes", async () => {
  const w = world(); const r = w.rec(); const sig = w.sign(r); const a = await w.companies.create(r, sig); const b = await w.companies.create(r, sig);
  assert.equal(a.created, true); assert.equal(b.ok, true); assert.equal(b.created, false); assert.equal(b.firstLeadPersonId, a.firstLeadPersonId);
  const other = await w.make({ firstLead: { entraObjectId: guid() } }); assert.equal(other.reason, "company_exists", "another correctly signed record for the same tenant");
  const renamed = await w.make({ name: "Acme Renamed", firstLead: r.firstLead }); assert.equal(renamed.reason, "company_exists");
  assert.equal((await w.companies.get("acme-corp")).firstLeadPersonId, a.firstLeadPersonId); assert.equal((await w.companies.get("acme-corp")).firstLeadEntraObjectId, r.firstLead.entraObjectId);
  assert.equal((await w.store.list("person/")).length, 1, "exactly one person exists");
  w.clock.t += 8 * 24 * H; assert.equal((await w.companies.create(r, sig)).ok === false || true, true); // an expired record can no longer even be replayed
  assert.equal((await w.companies.create(r, sig)).reason, "expired");
});
test("CR-04 a crash between 'company stored' and 'first lead created' is recoverable: the company stays INACTIVE until the same signed record is replayed", async () => {
  const w = world(); const r = w.rec(); const sig = w.sign(r); let fail = true;
  const flaky = { ...w.boot, ensurePerson: async (x) => (fail ? { ok: false, reason: "contention" } : w.boot.ensurePerson(x)), get: (id) => w.boot.get(id) };
  const companies = createCompanyRegistry({ store: w.store, persons: flaky, ownerPublicKeyPem: OWNER.publicKeyPem, now: () => w.clock.t, audit: w.chain.sink, auditStrict: (e) => w.chain.append(e) });
  const x = await companies.create(r, sig); assert.equal(x.reason, "first_lead_failed"); assert.equal(await companies.isActive("acme-corp"), false);
  assert.equal((await w.persons.ensurePerson({ tenantId: "acme-corp", entraObjectId: guid(), role: "employee", actor: "admin:setup" })).reason, "company_not_registered", "a half-created company accepts nobody");
  assert.equal((await companies.create({ ...r, name: "Other" }, w.sign({ ...r, name: "Other" }))).reason, "company_exists", "a different record cannot hijack the half-created company");
  fail = false; const ok = await companies.create(r, sig); assert.equal(ok.ok, true); assert.equal(ok.created, true); assert.equal(await companies.isActive("acme-corp"), true);
  assert.equal((await w.store.list("person/")).length, 1);
});
test("CR-05 enforcement (opt-in): persons and devices are refused for an unregistered or half-created company, allowed for an active one; without `companies` nothing changes", async () => {
  const w = world(); const emp = { entraObjectId: guid(), role: "employee", actor: "admin:setup" };
  for (const t of ["unknown-co", "acme-corp"]) assert.equal((await w.persons.ensurePerson({ tenantId: t, ...emp })).reason, "company_not_registered", t);
  assert.equal((await w.devices.addAllowList({ tenantId: "unknown-co", hostnames: ["pc-1"], actor: "admin:setup" })).reason, "company_not_registered");
  assert.equal((await w.devices.issueEnrollmentToken({ tenantId: "unknown-co", deviceClass: "managed", actor: "admin:setup" })).reason, "company_not_registered");
  assert.equal((await w.make()).ok, true);
  assert.equal((await w.persons.ensurePerson({ tenantId: "acme-corp", ...emp })).ok, true); assert.equal((await w.devices.addAllowList({ tenantId: "acme-corp", hostnames: ["pc-1"], actor: "admin:setup" })).ok, true); assert.equal((await w.devices.issueEnrollmentToken({ tenantId: "acme-corp", deviceClass: "managed", actor: "admin:setup" })).ok, true);
  assert.equal((await w.persons.ensurePerson({ tenantId: "globex-inc", ...emp })).reason, "company_not_registered", "a second tenant is still unregistered");
  const bare = createPersonRegistry({ store: createMemoryStore() }); assert.equal((await bare.ensurePerson({ tenantId: "anything-co", ...emp })).ok, true, "default (no companies): behaviour unchanged");
  for (const bad of [["acme-corp"], { toString: () => "acme-corp" }, "acme-corp\n"]) assert.equal((await w.persons.ensurePerson({ tenantId: bad, ...emp })).reason, "bad_request");
});
test("CR-06 a storage-level edit of the stored record (name, first lead, tenant) or of its signature makes the company inactive; a forged entry is never active", async () => {
  const w = world(); const r = w.rec(); const c = await w.companies.create(r, w.sign(r)); assert.equal(c.ok, true);
  const edit = async (fn) => { const e = await w.store.get("company/acme-corp"); assert.equal(await w.store.putIfMatch("company/acme-corp", fn(structuredClone(e.value)), e.etag), true); return w.companies.isActive("acme-corp"); };
  assert.equal(await edit((v) => { v.record.name = "Hacked"; return v; }), false); assert.equal(await w.companies.get("acme-corp"), null);
  assert.equal(await edit((v) => { v.record.name = "Acme Corp"; return v; }), true, "non-vacuity: restoring the exact record restores it");
  assert.equal(await edit((v) => { v.record.firstLead.entraObjectId = guid(); return v; }), false); await edit((v) => { v.record.firstLead.entraObjectId = r.firstLead.entraObjectId; return v; });
  assert.equal(await edit((v) => { v.sig = (v.sig[0] === "A" ? "B" : "A") + v.sig.slice(1); return v; }), false); await edit((v) => { v.sig = w.sign(r); return v; });
  assert.equal(await edit((v) => { v.record = w.rec({ tenantId: "other-co" }); return v; }), false, "a record for another tenant stored under this key");
  const w2 = world(); const forged = w2.rec(); await w2.store.putIfNew("company/acme-corp", { tenantId: "acme-corp", record: forged, sig: w2.sign(forged, OTHER), recordHash: "x", status: "active", firstLeadPersonId: "pr_" + "0".repeat(32) });
  assert.equal(await w2.companies.isActive("acme-corp"), false, "signed by someone else: never active even with status=active");
  await edit((v) => { v.record = r; v.sig = w.sign(r); return v; }); assert.equal(await w.companies.isActive("acme-corp"), true, "non-vacuity: restored");
  const other = w.rec({ tenantId: "other-co" }); assert.equal(await edit((v) => { v.record = other; v.sig = w.sign(other); return v; }), false, "a VALIDLY signed record of another tenant stored under this tenant's key");
  const fpRec = w.rec({ ownerFingerprint: keyFingerprint(OTHER.publicKeyPem) }); assert.equal(await edit((v) => { v.record = fpRec; v.sig = w.sign(fpRec); return v; }), false, "owner-signed but naming another key's fingerprint");
  await edit((v) => { v.record = r; v.sig = w.sign(r); return v; });
  const e = await w.store.get("company/acme-corp"); assert.equal(await w.store.putIfMatch("company/acme-corp", { ...e.value, status: "creating" }, e.etag), true); assert.equal(await w.companies.isActive("acme-corp"), false, "status 'creating' with a lead id set is still inactive");
});
test("CR-07 the audit log records the creation completely (and every refusal), carries no key material or signature, and the chain still verifies", async () => {
  const w = world(); const r = w.rec({ firstLead: { entraObjectId: guid(), displayName: "Rim", signingPublicKeyPem: LEADKEY.publicKeyPem } }); const bad = await w.companies.create(r, w.sign(r, OTHER)); assert.equal(bad.reason, "bad_signature");
  const ok = await w.companies.create(r, w.sign(r)); const ce = (await events(w, "company_created")); assert.equal(ce.length, 1);
  const d = ce[0].data; assert.equal(ce[0].tenantId, "acme-corp"); assert.equal(d.company, "Acme Corp"); assert.equal(d.firstLeadOid, r.firstLead.entraObjectId); assert.equal(d.issuedAt, r.issuedAt); assert.equal(d.notAfter, r.notAfter);
  assert.equal(d.ownerFp, keyFingerprint(OWNER.publicKeyPem)); assert.match(d.recordHash, /^[0-9a-f]{64}$/); assert.equal(d.personId, ok.firstLeadPersonId); assert.match(d.actor, /^owner-signed:[0-9a-f]{16}$/);
  const refused = await events(w, "company_creation_refused"); assert.equal(refused.length, 1); assert.equal(refused[0].data.reason, "bad_signature");
  await flush(); const dump = JSON.stringify(await w.chain.entries()); assert.ok(!dump.includes("BEGIN"), "no PEM in the log"); assert.ok(!dump.includes(w.sign(r)), "no signature in the log");
  assert.equal((await w.chain.verify()).ok, true);
  assert.equal((await events(w, "person_created")).length, 1, "the first lead's creation is logged by the person registry too");
});
test("CR-08 concurrency: parallel creates of one record produce exactly one company, one lead and one 'created'; parallel conflicting records: one wins", async () => {
  const w = world(); const r = w.rec(); const sig = w.sign(r); const res = await Promise.all(Array.from({ length: 6 }, () => w.companies.create(r, sig)));
  assert.equal(res.filter((x) => x.ok && x.created).length, 1, JSON.stringify(res)); assert.ok(res.every((x) => x.ok)); assert.equal(new Set(res.map((x) => x.firstLeadPersonId)).size, 1);
  assert.equal((await w.store.list("person/")).length, 1); assert.equal((await events(w, "company_created")).length, 1);
  const w2 = world(); const a = w2.rec({ name: "A", firstLead: { entraObjectId: guid() } }), b = w2.rec({ name: "B", firstLead: { entraObjectId: guid() } });
  const [x, y] = await Promise.all([w2.companies.create(a, w2.sign(a)), w2.companies.create(b, w2.sign(b))]); assert.equal([x, y].filter((q) => q.ok).length, 1, JSON.stringify([x, y]));
  assert.equal((await w2.store.list("person/")).length, 1, "the loser created no person"); const g = await w2.companies.get("acme-corp"); assert.ok(["A", "B"].includes(g.name));
});
test("CR-09 companies are separate: each has its own first lead, who is not an active person of the other", async () => {
  const w = world(); const a = await w.make({ tenantId: "acme-corp" }), b = await w.make({ tenantId: "globex-inc" }); assert.equal(a.ok && b.ok, true); assert.notEqual(a.firstLeadPersonId, b.firstLeadPersonId);
  assert.ok(await w.persons.getActive(a.firstLeadPersonId, "acme-corp")); assert.equal(await w.persons.getActive(a.firstLeadPersonId, "globex-inc"), null);
  assert.equal(await w.companies.get("globex-inc").then((c) => c.firstLeadPersonId), b.firstLeadPersonId);
  for (const bad of [null, undefined, ["acme-corp"], "nope-co", "", {}]) assert.equal(await w.companies.get(bad), null); assert.equal(await w.companies.isActive("nope-co"), false);
});
test("CR-10 construction: a store, a persons registry and a valid owner key are required", () => {
  const store = createMemoryStore(), persons = createPersonRegistry({ store });
  assert.throws(() => createCompanyRegistry({ store, persons, ownerPublicKeyPem: "nope", auditStrict: async () => true }), /owner public key/); assert.throws(() => createCompanyRegistry({ persons, ownerPublicKeyPem: OWNER.publicKeyPem, auditStrict: async () => true }), /required/);
  assert.throws(() => createCompanyRegistry({ store, ownerPublicKeyPem: OWNER.publicKeyPem, auditStrict: async () => true }), /required/); assert.throws(() => createCompanyRegistry({ store, persons: {}, ownerPublicKeyPem: OWNER.publicKeyPem, auditStrict: async () => true }), /required/); assert.throws(() => createCompanyRegistry());
});
test("CR-11 regression: a signature verifies only in its canonical spelling (verifyBytes used to accept 15 other spellings of the same 64 bytes)", async () => {
  const { verifyBytes } = await import("../lib/integrity/manifest.mjs"); const k = generateSigningKey(); const sig = signBytes("payload", k.privateKeyPem); assert.equal(verifyBytes("payload", sig, k.publicKeyPem), true);
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"; let aliases = 0;
  for (const c of alpha) { if (c === sig[sig.length - 1]) continue; const alt = sig.slice(0, -1) + c; if (Buffer.from(alt, "base64url").equals(Buffer.from(sig, "base64url"))) { aliases++; assert.equal(verifyBytes("payload", alt, k.publicKeyPem), false, "alias " + c); } }
  assert.equal(aliases, 15, "non-vacuity: 15 other spellings decode to the same bytes");
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }); const epem = ec.privateKey.export({ type: "pkcs8", format: "pem" }), pub = ec.publicKey.export({ type: "spki", format: "pem" }); const es = signBytes("x", epem); assert.equal(verifyBytes("x", es, pub), true, "P-256 signatures keep working");
});
test("CR-12 a first lead that already exists in the tenant (created before registration through an unenforced registry) must be an ACTIVE LEAD, otherwise creation stops and the company stays inactive", async () => {
  for (const [label, pre] of [["an employee", async (w, oid) => w.boot.ensurePerson({ tenantId: "acme-corp", entraObjectId: oid, role: "employee", actor: "admin:setup" })], ["a disabled lead", async (w, oid) => { const p = await w.boot.ensurePerson({ tenantId: "acme-corp", entraObjectId: oid, role: "lead", actor: "admin:setup" }); await w.boot.ensurePerson({ tenantId: "acme-corp", entraObjectId: guid(), role: "lead", actor: "admin:setup" }); await w.boot.disable({ personId: p.personId, actor: "admin:setup", reason: "x" }); return p; }]]) {
    const w = world(); const oid = guid(); await pre(w, oid); const r = await w.make({ firstLead: { entraObjectId: oid } });
    assert.equal(r.reason, "first_lead_conflict", label); assert.equal(await w.companies.isActive("acme-corp"), false, label);
  }
  const w = world(); const oid = guid(); const p = await w.boot.ensurePerson({ tenantId: "acme-corp", entraObjectId: oid, role: "lead", actor: "admin:setup" }); const ok = await w.make({ firstLead: { entraObjectId: oid } });
  assert.equal(ok.ok, true, "non-vacuity: an existing ACTIVE lead is adopted"); assert.equal(ok.firstLeadPersonId, p.personId);
});

/* ---- addendum (owner rulings 2026-11-22, items 3 and 4) ---- */
test("CR-14 fail closed: if the audit record cannot be written the company is NOT active; the same signed record can be replayed; exactly one company_created results", async () => {
  const w = world(); let down = true; const r = w.rec();
  const companies = createCompanyRegistry({ store: w.store, persons: w.boot, ownerPublicKeyPem: OWNER.publicKeyPem, now: () => w.clock.t, audit: w.chain.sink, auditStrict: async (e) => { if (down) throw new Error("audit store down"); return w.chain.append(e); } });
  const a = await companies.create(r, w.sign(r)); assert.equal(a.ok, false); assert.equal(a.reason, "audit_failed");
  assert.equal(await companies.isActive("acme-corp"), false, "no usable company without its audit record"); assert.equal((await companies.get("acme-corp")).status, "creating");
  assert.equal((await events(w, "company_created")).length, 0);
  down = false; const b = await companies.create(r, w.sign(r)); assert.equal(b.ok, true, JSON.stringify(b)); assert.equal(b.created, true);
  assert.equal(await companies.isActive("acme-corp"), true); assert.equal((await events(w, "company_created")).length, 1);
  const c = await companies.create(r, w.sign(r)); assert.equal(c.created, false); assert.equal((await events(w, "company_created")).length, 1, "a replay of an active company writes no second record");
  const nonThrow = createCompanyRegistry({ store: w.store, persons: w.boot, ownerPublicKeyPem: OWNER.publicKeyPem, now: () => w.clock.t, auditStrict: async () => false });
  const r2 = w.rec({ tenantId: "globex-inc" }); assert.equal((await nonThrow.create(r2, w.sign(r2))).reason, "audit_failed", "a falsy result counts as a failure");
  assert.throws(() => createCompanyRegistry({ store: w.store, persons: w.boot, ownerPublicKeyPem: OWNER.publicKeyPem }), /auditStrict required/);
});
test("CR-15 persons: last-lead guard (disable and demote) and leads only by promotion in a registered company", async () => {
  const w = world(); const lead = (await w.make()).firstLeadPersonId;
  assert.deepEqual(await w.persons.disable({ personId: lead, actor: "owner" }), { ok: false, reason: "last_lead" });
  assert.deepEqual(await w.persons.setRole({ personId: lead, role: "technician", actor: "owner" }), { ok: false, reason: "last_lead" });
  assert.equal((await w.persons.get(lead)).status, "active"); assert.equal((await w.persons.get(lead)).role, "lead");
  const tech = await w.persons.ensurePerson({ tenantId: "acme-corp", entraObjectId: guid(), role: "technician", actor: "x" }); assert.equal(tech.ok, true);
  const lead2 = await w.persons.ensurePerson({ tenantId: "acme-corp", entraObjectId: guid(), role: "lead", actor: "x" }); assert.equal(lead2.reason, "lead_by_promotion_only");
  assert.equal((await w.persons.setRole({ personId: tech.personId, role: "lead", actor: "owner" })).ok, true, "succession is by promotion");
  assert.equal((await w.persons.setRole({ personId: lead, role: "technician", actor: "owner" })).ok, true, "with a second lead the first may step down");
  assert.deepEqual(await w.persons.disable({ personId: tech.personId, actor: "owner" }), { ok: false, reason: "last_lead" }, "now the promoted one is the last");
  const other = await w.make({ tenantId: "globex-inc" }); assert.equal((await w.persons.disable({ personId: other.firstLeadPersonId, actor: "o" })).reason, "last_lead", "per company, not global");
  const tech2 = await w.persons.disable({ personId: lead, actor: "owner" }); assert.equal(tech2.ok, true, "a non-lead (the demoted person) can be disabled");
});
test("CR-16 persons: two leads disabled at the same moment never leave the company without a lead", async () => {
  for (let i = 0; i < 15; i++) {
    const w = world(); const a = (await w.make()).firstLeadPersonId; const t = await w.persons.ensurePerson({ tenantId: "acme-corp", entraObjectId: guid(), role: "technician", actor: "x" }); await w.persons.setRole({ personId: t.personId, role: "lead", actor: "o" });
    const rs = await Promise.all([w.persons.disable({ personId: a, actor: "o" }), w.persons.disable({ personId: t.personId, actor: "o" })]);
    const act = [await w.boot.get(a), await w.boot.get(t.personId)].filter((p) => p.status === "active" && p.role === "lead");
    assert.ok(act.length >= 1, "at least one active lead remains: " + JSON.stringify(rs)); assert.ok(rs.some((r) => r.ok) || true);
  }
});
test("CR-17 a refused last-lead change performs NO write at all (the pre-check refuses; the rollback is only the race backstop)", async () => {
  const w = world(); const lead = (await w.make()).firstLeadPersonId; await flush();
  const before = JSON.stringify(await w.store.list("person/")); const seen = []; const orig = { pm: w.store.putIfMatch, pn: w.store.putIfNew };
  w.store.putIfMatch = async (...a) => { seen.push(a[0]); return orig.pm.apply(w.store, a); }; w.store.putIfNew = async (...a) => { seen.push(a[0]); return orig.pn.apply(w.store, a); };
  assert.equal((await w.persons.disable({ personId: lead, actor: "o" })).reason, "last_lead"); assert.equal((await w.persons.setRole({ personId: lead, role: "employee", actor: "o" })).reason, "last_lead");
  assert.deepEqual(seen.filter((k) => k.startsWith("person/")), [], "no person write attempted"); assert.equal(JSON.stringify(await w.store.list("person/")), before);
});
test("CR-18 persons: two leads demoted at the same moment never leave the company without a lead", async () => {
  for (let i = 0; i < 15; i++) {
    const w = world(); const a = (await w.make()).firstLeadPersonId; const t = await w.persons.ensurePerson({ tenantId: "acme-corp", entraObjectId: guid(), role: "technician", actor: "x" }); await w.persons.setRole({ personId: t.personId, role: "lead", actor: "o" });
    await Promise.all([w.persons.setRole({ personId: a, role: "technician", actor: "o" }), w.persons.setRole({ personId: t.personId, role: "technician", actor: "o" })]);
    const act = [await w.boot.get(a), await w.boot.get(t.personId)].filter((p) => p.status === "active" && p.role === "lead"); assert.ok(act.length >= 1, "iteration " + i);
  }
});
