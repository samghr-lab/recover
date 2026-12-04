/* B2 machine identity: enrolment (bulk allow-list / self + explicit approval / BYOD), key rules, challenge-response, revocation, class limits.
   Evidence: [simulated] (in-memory CAS store, Node crypto standing in for the device). Not run on Windows, Intune or Blobs. */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createDeviceRegistry, fixAllowedForClass, parsePublicKey, TENANT_RE, CLASSES } from "../lib/identity/device.mjs";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { signResult, newDeviceKey, RESULT_SCHEMA_V2 } from "../lib/integrity/signed-result.mjs";
import { COMPANY_ID_RE } from "../lib/business/ticket.mjs";
import { newRunId } from "../lib/business/ids.mjs";
import { IDS } from "../lib/fix/catalog.mjs";

const T = "acme-corp", ADMIN = "admin:ali";
function world() { const store = createMemoryStore(), events = []; const clock = { t: 1_800_000_000_000 }; const reg = createDeviceRegistry({ store, now: () => clock.t, audit: (e) => events.push(e) }); return { store, reg, events, clock }; }
async function enrolled(w, cls = "self", host = "pc-" + crypto.randomBytes(3).toString("hex")) {
  const key = newDeviceKey(); let tok;
  if (cls === "managed") { await w.reg.addAllowList({ tenantId: T, hostnames: [host], actor: ADMIN }); }
  tok = (await w.reg.issueEnrollmentToken({ tenantId: T, deviceClass: cls, actor: ADMIN })).token;
  const r = await w.reg.enroll({ token: tok, publicKeyPem: key.publicKeyPem, keyStorage: "tpm", hostname: host, osBuild: "26100" });
  return { key, host, r };
}
const result = (key, deviceId, runId, fixId, nonce, over = {}) => signResult({ schema: RESULT_SCHEMA_V2, mode: fixId, outcome: "completed", adminRun: false, command: "x", after: ["ok"], runId, nonce, deviceId, issuedAt: "2026-11-15T10:00:00Z", ...over }, key.privateKeyPem);

test("tenant id shape equals the Service Desk company id (no drift)", () => { assert.equal(TENANT_RE.source, COMPANY_ID_RE.source); });

test("managed: allow-listed hostname enrols straight to active; others are refused; each allow-list entry works once", async () => {
  const w = world(); const { r } = await enrolled(w, "managed", "pc-01"); assert.equal(r.ok, true); assert.equal(r.state, "active"); assert.equal(r.class, "managed");
  await w.reg.addAllowList({ tenantId: T, hostnames: ["pc-02"], actor: ADMIN });
  const tok = (await w.reg.issueEnrollmentToken({ tenantId: T, deviceClass: "managed", maxUses: 5, actor: ADMIN })).token;
  const k = () => newDeviceKey().publicKeyPem;
  assert.equal((await w.reg.enroll({ token: tok, publicKeyPem: k(), keyStorage: "tpm", hostname: "rogue-pc" })).reason, "not_on_allowlist");
  assert.equal((await w.reg.enroll({ token: tok, publicKeyPem: k(), keyStorage: "tpm", hostname: "pc-02" })).ok, true);
  assert.equal((await w.reg.enroll({ token: tok, publicKeyPem: k(), keyStorage: "tpm", hostname: "pc-02" })).reason, "allowlist_used");
});
test("a failed enrolment gives back the token use and the allow-list slot (a legitimate retry still works)", async () => {
  const w = world(); const key = newDeviceKey(); await w.reg.addAllowList({ tenantId: T, hostnames: ["pc-9"], actor: ADMIN });
  const tok = (await w.reg.issueEnrollmentToken({ tenantId: T, deviceClass: "managed", actor: ADMIN })).token;
  assert.equal((await w.reg.enroll({ token: tok, publicKeyPem: key.publicKeyPem, keyStorage: "tpm", hostname: "pc-9" })).ok, true);
  // same key again on a second token+host: refused AND the second token/slot are returned
  await w.reg.addAllowList({ tenantId: T, hostnames: ["pc-10"], actor: ADMIN });
  const tok2 = (await w.reg.issueEnrollmentToken({ tenantId: T, deviceClass: "managed", actor: ADMIN })).token;
  assert.equal((await w.reg.enroll({ token: tok2, publicKeyPem: key.publicKeyPem, keyStorage: "tpm", hostname: "pc-10" })).reason, "key_already_enrolled");
  assert.equal((await w.reg.enroll({ token: tok2, publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "tpm", hostname: "pc-10" })).ok, true);
});
test("self-install and BYOD stay PENDING until an admin approves; approval needs the fingerprint that was compared", async () => {
  for (const cls of ["self", "byod"]) {
    const w = world(); const { r } = await enrolled(w, cls); assert.equal(r.state, "pending");
    assert.equal((await w.reg.getActive(r.deviceId)).reason, "device_pending");
    assert.equal((await w.reg.issueRunChallenge({ deviceId: r.deviceId, runId: newRunId(), fixId: "explorer" })).reason, "device_pending");
    const list = await w.reg.listPending(T); assert.equal(list.length, 1); assert.ok(!JSON.stringify(list).includes("BEGIN PUBLIC KEY"));
    assert.equal((await w.reg.approve({ deviceId: r.deviceId, actor: ADMIN, expectedFingerprint: "0".repeat(64) })).reason, "fingerprint_mismatch");
    assert.equal((await w.reg.approve({ deviceId: r.deviceId, actor: "bad actor!", expectedFingerprint: r.fingerprint })).ok, false);
    assert.equal((await w.reg.approve({ deviceId: r.deviceId, actor: ADMIN, expectedFingerprint: r.fingerprint })).ok, true);
    assert.equal((await w.reg.getActive(r.deviceId)).ok, true);
    assert.equal((await w.reg.approve({ deviceId: r.deviceId, actor: ADMIN, expectedFingerprint: r.fingerprint })).reason, "not_pending");
  }
});
test("enrolment tokens: single-use under 20 parallel calls -> one device; maxUses=3 -> exactly 3; expired/unknown/malformed refused; stored only as a hash", async () => {
  const w = world(); const tok = (await w.reg.issueEnrollmentToken({ tenantId: T, deviceClass: "self", actor: ADMIN })).token;
  const rs = await Promise.all(Array.from({ length: 20 }, (_, i) => w.reg.enroll({ token: tok, publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "software", hostname: "h" + i })));
  assert.equal(rs.filter((x) => x.ok).length, 1); assert.ok(rs.filter((x) => !x.ok).every((x) => x.reason === "token_used"));
  const t3 = (await w.reg.issueEnrollmentToken({ tenantId: T, deviceClass: "self", maxUses: 3, actor: ADMIN })).token;
  const r3 = await Promise.all(Array.from({ length: 10 }, (_, i) => w.reg.enroll({ token: t3, publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "software", hostname: "g" + i })));
  assert.equal(r3.filter((x) => x.ok).length, 3);
  const t4 = (await w.reg.issueEnrollmentToken({ tenantId: T, deviceClass: "self", ttlMs: 3_600_000, actor: ADMIN })).token; w.clock.t += 3_600_001;
  assert.equal((await w.reg.enroll({ token: t4, publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "software", hostname: "x" })).reason, "token_expired");
  assert.equal((await w.reg.enroll({ token: crypto.randomBytes(32).toString("base64url"), publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "software", hostname: "x" })).reason, "unknown_token");
  assert.equal((await w.reg.enroll({ token: "short", publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "software", hostname: "x" })).reason, "bad_token");
  assert.ok(!JSON.stringify(await w.store.list("")).includes(tok));
});
test("token issuing limits: ttl capped at 24h, byod/self batches <= 50, managed <= 500, class must be known", async () => {
  const w = world(); const i = await w.reg.issueEnrollmentToken({ tenantId: T, deviceClass: "self", ttlMs: 10 * 24 * 3_600_000, actor: ADMIN });
  assert.ok(Date.parse(i.expiresAt) - w.clock.t <= 24 * 3_600_000);
  assert.equal((await w.reg.issueEnrollmentToken({ tenantId: T, deviceClass: "self", maxUses: 51, actor: ADMIN })).reason, "bad_max_uses");
  assert.equal((await w.reg.issueEnrollmentToken({ tenantId: T, deviceClass: "managed", maxUses: 501, actor: ADMIN })).reason, "bad_max_uses");
  assert.equal((await w.reg.issueEnrollmentToken({ tenantId: T, deviceClass: "admin", actor: ADMIN })).reason, "bad_request");
  assert.equal((await w.reg.issueEnrollmentToken({ tenantId: "x", deviceClass: "self", actor: ADMIN })).reason, "bad_request");
  assert.equal((await w.reg.issueEnrollmentToken({ tenantId: T, deviceClass: "self", actor: "" })).reason, "bad_request");
});
test("keys: private key, RSA, garbage and a repeated public key are refused; P-256 and Ed25519 are accepted; the device class cannot be chosen by the device", async () => {
  const w = world(); const tok = async () => (await w.reg.issueEnrollmentToken({ tenantId: T, deviceClass: "self", maxUses: 20, actor: ADMIN })).token; const t = await tok();
  const e = (pem, host = "hh") => w.reg.enroll({ token: t, publicKeyPem: pem, keyStorage: "software", hostname: host });
  const k = newDeviceKey(); assert.equal((await e(k.privateKeyPem)).reason, "bad_public_key");
  assert.equal((await e(crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "pem" }))).reason, "bad_public_key");
  assert.equal((await e(crypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" }).publicKey.export({ type: "spki", format: "pem" }))).reason, "bad_public_key");
  assert.equal((await e("not a key")).reason, "bad_public_key"); assert.equal((await e(null)).reason, "bad_public_key");
  assert.equal((await e(k.publicKeyPem, "h1")).ok, true); assert.equal((await e(k.publicKeyPem, "h2")).reason, "key_already_enrolled");
  assert.equal((await e(newDeviceKey("ed25519").publicKeyPem, "h3")).ok, true);
  const bad = await w.reg.enroll({ token: t, publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "cloud", hostname: "h4" }); assert.equal(bad.reason, "bad_key_storage");
  assert.equal((await w.reg.enroll({ token: t, publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "tpm", hostname: "Bad Host!" })).reason, "bad_hostname");
  const r = await w.reg.enroll({ token: t, publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "tpm", hostname: "h5", class: "managed", deviceClass: "managed" }); assert.equal(r.class, "self", "class comes from the token, never from the device");
  assert.equal(parsePublicKey(k.publicKeyPem).type, "ec");
});
test("challenge-response: an active device signs a result for its challenge; accepted once; replay refused; key never appears in any stored record", async () => {
  const w = world(); const { key, r } = await enrolled(w, "managed"); const runId = newRunId();
  const c = await w.reg.issueRunChallenge({ deviceId: r.deviceId, runId, fixId: "dns" }); assert.equal(c.ok, true);
  const res = result(key, r.deviceId, runId, "dns", c.nonce);
  const v = await w.reg.verifyResult(res, { runId, fixId: "dns" }); assert.equal(v.ok, true); assert.equal(v.class, "managed");
  assert.equal((await w.reg.verifyResult(res, { runId, fixId: "dns" })).reason, "nonce_used");
  const dump = JSON.stringify(await w.store.list("")); assert.ok(!dump.includes("PRIVATE")); assert.ok(!dump.includes(c.nonce));
});
test("another device cannot use or forge: wrong key for the id, other device's nonce, unknown device", async () => {
  const w = world(); const A = await enrolled(w, "managed"), B = await enrolled(w, "managed"); const runId = newRunId();
  const c = await w.reg.issueRunChallenge({ deviceId: A.r.deviceId, runId, fixId: "dns" });
  assert.equal((await w.reg.verifyResult(result(B.key, A.r.deviceId, runId, "dns", c.nonce), { runId, fixId: "dns" })).reason, "bad_signature");
  assert.equal((await w.reg.verifyResult(result(B.key, B.r.deviceId, runId, "dns", c.nonce), { runId, fixId: "dns" })).reason, "challenge_mismatch");
  assert.equal((await w.reg.verifyResult(result(B.key, "dv_" + "a".repeat(32), runId, "dns", c.nonce), { runId, fixId: "dns" })).reason, "unknown_device");
  assert.equal((await w.reg.verifyResult(result(A.key, A.r.deviceId, runId, "dns", c.nonce), { runId, fixId: "dns" })).ok, true, "failed forgeries did not burn A's nonce");
});
test("revocation is immediate: outstanding nonce is useless, no new challenge, revoked is terminal, same key cannot re-enrol", async () => {
  const w = world(); const { key, r } = await enrolled(w, "managed"); const runId = newRunId();
  const c = await w.reg.issueRunChallenge({ deviceId: r.deviceId, runId, fixId: "dns" });
  assert.equal((await w.reg.revoke({ deviceId: r.deviceId, actor: ADMIN, reason: "stolen laptop" })).ok, true);
  assert.equal((await w.reg.verifyResult(result(key, r.deviceId, runId, "dns", c.nonce), { runId, fixId: "dns" })).reason, "device_revoked");
  assert.equal((await w.reg.issueRunChallenge({ deviceId: r.deviceId, runId: newRunId(), fixId: "dns" })).reason, "device_revoked");
  assert.equal((await w.reg.revoke({ deviceId: r.deviceId, actor: ADMIN })).reason, "already_revoked");
  assert.equal((await w.reg.approve({ deviceId: r.deviceId, actor: ADMIN, expectedFingerprint: r.fingerprint })).reason, "not_pending");
  const tok = (await w.reg.issueEnrollmentToken({ tenantId: T, deviceClass: "self", actor: ADMIN })).token;
  assert.equal((await w.reg.enroll({ token: tok, publicKeyPem: key.publicKeyPem, keyStorage: "tpm", hostname: "again" })).reason, "key_already_enrolled");
});
test("a pending device can be revoked before it is ever approved", async () => {
  const w = world(); const { r } = await enrolled(w, "self"); assert.equal((await w.reg.revoke({ deviceId: r.deviceId, actor: ADMIN })).ok, true);
  assert.equal((await w.reg.approve({ deviceId: r.deviceId, actor: ADMIN, expectedFingerprint: r.fingerprint })).reason, "not_pending");
});
test("device classes limit what can be repaired (derived from the catalog)", () => {
  const set = (c) => IDS.filter((f) => fixAllowedForClass(c, f));
  assert.deepEqual(set("managed"), IDS); assert.deepEqual(set("byod"), ["explorer"]); assert.deepEqual(set("self"), IDS.filter((f) => f !== "network"));
  assert.equal(fixAllowedForClass("byod", "dns"), false); assert.equal(fixAllowedForClass("unknown", "dns"), false); assert.equal(fixAllowedForClass("managed", "nope"), false); assert.deepEqual([...CLASSES], ["managed", "self", "byod"]);
});
test("class limits are enforced at challenge time AND when the result arrives (BYOD asking for dns; self asking for network)", async () => {
  const w = world(); const B = await enrolled(w, "byod"); await w.reg.approve({ deviceId: B.r.deviceId, actor: ADMIN, expectedFingerprint: B.r.fingerprint });
  assert.equal((await w.reg.issueRunChallenge({ deviceId: B.r.deviceId, runId: newRunId(), fixId: "dns" })).reason, "fix_not_allowed_for_class");
  assert.equal((await w.reg.issueRunChallenge({ deviceId: B.r.deviceId, runId: newRunId(), fixId: "explorer" })).ok, true);
  const S = await enrolled(w, "self"); await w.reg.approve({ deviceId: S.r.deviceId, actor: ADMIN, expectedFingerprint: S.r.fingerprint });
  assert.equal((await w.reg.issueRunChallenge({ deviceId: S.r.deviceId, runId: newRunId(), fixId: "network" })).reason, "fix_not_allowed_for_class");
  assert.equal((await w.reg.verifyResult(result(S.key, S.r.deviceId, newRunId(), "network", "x".repeat(43)), { runId: newRunId(), fixId: "network" })).reason, "fix_not_allowed_for_class");
});
test("25 parallel submissions of one valid result -> exactly one accepted", async () => {
  const w = world(); const { key, r } = await enrolled(w, "managed"); const runId = newRunId(); const c = await w.reg.issueRunChallenge({ deviceId: r.deviceId, runId, fixId: "audio" });
  const res = result(key, r.deviceId, runId, "audio", c.nonce); const all = await Promise.all(Array.from({ length: 25 }, () => w.reg.verifyResult(res, { runId, fixId: "audio" })));
  assert.equal(all.filter((x) => x.ok).length, 1);
});
test("audit events exist for every state change and never carry keys, tokens or nonces; a failing audit sink changes no decision", async () => {
  const w = world(); const { key, r } = await enrolled(w, "managed"); const runId = newRunId(); const c = await w.reg.issueRunChallenge({ deviceId: r.deviceId, runId, fixId: "dns" });
  await w.reg.verifyResult(result(key, r.deviceId, runId, "dns", c.nonce), { runId, fixId: "dns" }); await w.reg.revoke({ deviceId: r.deviceId, actor: ADMIN });
  const types = w.events.map((e) => e.type); for (const t of ["allowlist_added", "enrollment_token_issued", "device_enrolled", "challenge_issued", "result_verified", "device_revoked"]) assert.ok(types.includes(t), t);
  const dump = JSON.stringify(w.events); assert.ok(!dump.includes(c.nonce) && !dump.includes("PUBLIC KEY") && !dump.includes("PRIVATE"));
  const store = createMemoryStore(); const reg = createDeviceRegistry({ store, audit: () => { throw new Error("sink down"); } });
  assert.equal((await reg.issueEnrollmentToken({ tenantId: T, deviceClass: "self", actor: ADMIN })).ok, true);
});
