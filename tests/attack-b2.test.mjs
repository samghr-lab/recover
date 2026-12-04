/* BREAK-IT / B2 machine identity. [simulated] (memory store, Node crypto as the device). */
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { world, T, ADMIN, enrolled, resultFor, newDeviceKey, newRunId } from "./helpers/attack-world.mjs";
import { fixAllowedForClass, parsePublicKey } from "../lib/identity/device.mjs";
import { IDS } from "../lib/fix/catalog.mjs";

const spkiPem = (k) => k.export({ type: "spki", format: "pem" });
const tokenFor = async (w, cls = "self", o = {}) => (await w.devices.issueEnrollmentToken({ tenantId: T, deviceClass: cls, actor: ADMIN, ...o })).token;
const enroll = (w, token, publicKeyPem, host = "pc-x") => w.devices.enroll({ token, publicKeyPem, keyStorage: "tpm", hostname: host });

test("B2-01 registration with the wrong kind of key is refused: RSA, P-384, X25519, Ed448, private keys (PEM, mislabelled DER), junk, oversize", async () => {
  const w = await world(); const bad = [];
  bad.push(spkiPem(crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey));
  bad.push(spkiPem(crypto.generateKeyPairSync("ec", { namedCurve: "secp384r1" }).publicKey));
  bad.push(spkiPem(crypto.generateKeyPairSync("ec", { namedCurve: "secp256k1" }).publicKey));
  bad.push(spkiPem(crypto.generateKeyPairSync("x25519").publicKey)); bad.push(spkiPem(crypto.generateKeyPairSync("ed448").publicKey));
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }); const ed = crypto.generateKeyPairSync("ed25519");
  bad.push(ec.privateKey.export({ type: "pkcs8", format: "pem" })); bad.push(ec.privateKey.export({ type: "sec1", format: "pem" })); bad.push(ed.privateKey.export({ type: "pkcs8", format: "pem" }));
  const rsaPriv = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs1", format: "pem" }); bad.push(rsaPriv);
  const der = ec.privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"); bad.push("-----BEGIN PUBLIC KEY-----\n" + der + "\n-----END PUBLIC KEY-----\n"); // private bytes with a public label
  bad.push(spkiPem(ec.publicKey) + spkiPem(ed.publicKey)); bad.push(spkiPem(ec.publicKey).replace(/\n$/, "") + "garbage"); bad.push("-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----"); bad.push(""); bad.push(null); bad.push(undefined); bad.push(5); bad.push({}); bad.push([spkiPem(ec.publicKey)]);
  bad.push(spkiPem(ec.publicKey) + " ".repeat(3000)); bad.push("A".repeat(100000));
  for (const [i, k] of bad.entries()) { assert.equal(parsePublicKey(k), null, "parse #" + i); const r = await enroll(w, await tokenFor(w), k); assert.equal(r.ok, false, "enroll #" + i); assert.equal(r.reason, "bad_public_key"); }
  assert.equal((await enroll(w, await tokenFor(w), ec.publicKey.export({ type: "spki", format: "pem" }))).ok, true, "a P-256 public key is accepted");
  assert.equal((await enroll(w, await tokenFor(w), spkiPem(ed.publicKey), "pc-y")).ok, true, "Ed25519 public key accepted");
  assert.ok(!JSON.stringify([...(await w.store.list("dev/"))]).includes("PRIVATE"), "no private key material is ever stored");
});

test("B2-02 enrolment token: single-use, expired, forged, guessed, 24h cap, batch caps, parallel use", async () => {
  const w = await world(); const k = () => newDeviceKey().publicKeyPem;
  const t1 = await tokenFor(w); assert.equal((await enroll(w, t1, k())).ok, true); assert.equal((await enroll(w, t1, k(), "pc-b")).reason, "token_used");
  const t2 = await tokenFor(w, "self", { ttlMs: 60_000 }); w.clock.t += 60_000; assert.equal((await enroll(w, t2, k())).reason, "token_expired");
  const t3 = await tokenFor(w, "self", { ttlMs: 10 ** 12 }); w.clock.t += 24 * 3600_000 + 1; assert.equal((await enroll(w, t3, k())).reason, "token_expired", "TTL is capped at 24h whatever is asked");
  for (const forged of [crypto.randomBytes(32).toString("base64url"), "A".repeat(43), "", null, undefined, 5, t1 + "x", t1.slice(1), "../" + t1]) assert.equal((await enroll(w, forged, k())).ok, false);
  for (const bad of [0, -1, 1.5, 501, NaN, "5"]) assert.equal((await w.devices.issueEnrollmentToken({ tenantId: T, deviceClass: "managed", maxUses: bad, actor: ADMIN })).ok, false, "maxUses " + bad);
  assert.equal((await w.devices.issueEnrollmentToken({ tenantId: T, deviceClass: "self", maxUses: 51, actor: ADMIN })).ok, false, "non-managed batches are capped lower");
  for (const t of ["", "x", null, "a b", "T"]) assert.equal((await w.devices.issueEnrollmentToken({ tenantId: t, deviceClass: "self", actor: ADMIN })).ok, false);
  assert.equal((await w.devices.issueEnrollmentToken({ tenantId: T, deviceClass: "god", actor: ADMIN })).ok, false);
  assert.equal((await w.devices.issueEnrollmentToken({ tenantId: T, deviceClass: "self", actor: "" })).ok, false);
  const tp = await tokenFor(w); const r = await Promise.all(Array.from({ length: 20 }, (_, i) => enroll(w, tp, k(), "pc-p" + i)));
  assert.equal(r.filter((x) => x.ok).length, 1, "20 parallel enrolments on one single-use token: one winner");
  const raw = JSON.stringify(await w.store.list("tok/")); assert.ok(!raw.includes(tp) && !raw.includes(t1), "tokens are stored only as hashes");
});

test("B2-03 the same key on two devices: refused (sequential, parallel, re-formatted PEM, after revocation); a refused attempt returns its token use", async () => {
  const w = await world(); const key = newDeviceKey(); const a = await enroll(w, await tokenFor(w), key.publicKeyPem, "pc-a"); assert.equal(a.ok, true);
  assert.equal((await enroll(w, await tokenFor(w), key.publicKeyPem, "pc-b")).reason, "key_already_enrolled");
  const body = key.publicKeyPem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, ""); const rewrapped = "-----BEGIN PUBLIC KEY-----\n" + body.match(/.{1,76}/g).join("\n") + "\n-----END PUBLIC KEY-----\n\n";
  assert.equal((await enroll(w, await tokenFor(w), rewrapped, "pc-c")).reason, "key_already_enrolled", "formatting does not make it a different key");
  assert.equal((await enroll(w, await tokenFor(w), key.publicKeyPem.replace(/\n/g, "\r\n"), "pc-d")).reason, "key_already_enrolled", "CRLF does not either");
  await w.devices.revoke({ deviceId: a.deviceId, actor: ADMIN }); assert.equal((await enroll(w, await tokenFor(w), key.publicKeyPem, "pc-e")).reason, "key_already_enrolled", "a revoked key cannot come back under a new device");
  const k2 = newDeviceKey(); const toks = await Promise.all(Array.from({ length: 12 }, () => tokenFor(w)));
  const r = await Promise.all(toks.map((t, i) => enroll(w, t, k2.publicKeyPem, "pc-r" + i))); assert.equal(r.filter((x) => x.ok).length, 1, "one key, 12 parallel enrolments: one device");
  const t = await tokenFor(w); assert.equal((await enroll(w, t, key.publicKeyPem, "pc-z")).ok, false); assert.equal((await enroll(w, t, newDeviceKey().publicKeyPem, "pc-z")).ok, true, "the failed attempt did not burn the token");
});

test("B2-04 a self/BYOD device is NOT usable until approved; approval needs the compared fingerprint; managed needs the allow-list, once per hostname", async () => {
  const w = await world(); const key = newDeviceKey(); const r = await enroll(w, await tokenFor(w, "self"), key.publicKeyPem, "pc-s"); assert.equal(r.state, "pending");
  assert.equal((await w.devices.getActive(r.deviceId)).reason, "device_pending"); assert.equal((await w.devices.issueRunChallenge({ deviceId: r.deviceId, runId: newRunId(), fixId: "dns" })).reason, "device_pending");
  for (const fp of ["", "0".repeat(64), null, key.publicKeyPem, r.fingerprint.toUpperCase()]) assert.equal((await w.devices.approve({ deviceId: r.deviceId, actor: ADMIN, expectedFingerprint: fp })).ok, false, "fp " + fp);
  assert.equal((await w.devices.approve({ deviceId: r.deviceId, actor: "", expectedFingerprint: r.fingerprint })).ok, false);
  const ap = await Promise.all(Array.from({ length: 10 }, () => w.devices.approve({ deviceId: r.deviceId, actor: ADMIN, expectedFingerprint: r.fingerprint }))); assert.equal(ap.filter((x) => x.ok).length, 1);
  const m = await w.devices.enroll({ token: await tokenFor(w, "managed"), publicKeyPem: newDeviceKey().publicKeyPem, keyStorage: "tpm", hostname: "not-listed" }); assert.equal(m.reason, "not_on_allowlist");
  for (const h of ["PC;rm -rf", "a b", "../x", "x".repeat(80), "", null]) assert.equal((await enroll(w, await tokenFor(w), newDeviceKey().publicKeyPem, h)).ok, false, String(h));
});

test("B2-05 REVOKED device cannot serve: next challenge, next verify, an already-issued nonce, and a pre-signed result all fail at once", async () => {
  const w = await world(); const { key, r } = await enrolled(w, "managed"); const runId = newRunId();
  const ch = await w.devices.issueRunChallenge({ deviceId: r.deviceId, runId, fixId: "dns" }); assert.equal(ch.ok, true);
  const res = resultFor(key, r.deviceId, runId, "dns", ch.nonce); await w.devices.revoke({ deviceId: r.deviceId, actor: ADMIN });
  assert.equal((await w.devices.verifyResult(res, { runId, fixId: "dns" })).reason, "device_revoked", "a result signed BEFORE revocation is dead after it");
  assert.equal((await w.devices.issueRunChallenge({ deviceId: r.deviceId, runId: newRunId(), fixId: "dns" })).reason, "device_revoked");
  assert.equal((await w.devices.getActive(r.deviceId)).reason, "device_revoked"); assert.equal((await w.devices.revoke({ deviceId: r.deviceId, actor: ADMIN })).reason, "already_revoked");
  assert.equal((await w.devices.approve({ deviceId: r.deviceId, actor: ADMIN, expectedFingerprint: r.fingerprint })).ok, false, "a revoked device cannot be re-approved");
  // and the authority layer stops an approved permit for it
  const w2 = await world(); const rq = await w2.authority.requestAgentApproval(T, { ticketId: 7, fixId: "dns", command: "ipconfig /flushdns", deviceRef: w2.deviceId, requesterRef: w2.P.tech1, idempotencyKey: "r1" });
  await w2.authority.decide(T, rq.approvalId, { approverPersonId: w2.P.tech2, decision: "approve" }); await w2.devices.revoke({ deviceId: w2.deviceId, actor: ADMIN });
  assert.equal((await w2.authority.spendAgentApproval(T, { approvalId: rq.approvalId, ticketId: 7, deviceRef: w2.deviceId, runId: newRunId(), requesterRef: w2.P.tech1 })).reason, "not_approved");
});

test("B2-06 a device cannot sign for another device or with another device's key; unknown/odd device ids fail closed", async () => {
  const w = await world(); const A = await enrolled(w, "managed"), B = await enrolled(w, "managed"); const runId = newRunId();
  const chA = await w.devices.issueRunChallenge({ deviceId: A.r.deviceId, runId, fixId: "dns" });
  assert.equal((await w.devices.verifyResult(resultFor(B.key, A.r.deviceId, runId, "dns", chA.nonce), { runId, fixId: "dns" })).reason, "bad_signature", "B's key signing as A");
  assert.equal((await w.devices.verifyResult(resultFor(B.key, B.r.deviceId, runId, "dns", chA.nonce), { runId, fixId: "dns" })).reason, "challenge_mismatch", "B signs with its own key but spends A's nonce");
  for (const id of [null, undefined, "", "dv_" + "0".repeat(32), "dv_x", {}, [], 5, "__proto__"]) { const r = await w.devices.verifyResult({ deviceId: id, schema: "velodesk-agent-result/2" }, { runId, fixId: "dns" }); assert.equal(r.ok, false); }
  assert.equal((await w.devices.verifyResult(null, { runId, fixId: "dns" })).ok, false); assert.equal((await w.devices.verifyResult(resultFor(A.key, A.r.deviceId, runId, "dns", chA.nonce), { runId, fixId: "dns" })).ok, true, "the real owner still works after all that");
});

test("B2-07 class limits: BYOD may do ONLY explorer; self-service never network; managed all; enforced at challenge time AND at verify time even with a valid signature", async () => {
  const w = await world();
  const allowed = (cls) => IDS.filter((f) => fixAllowedForClass(cls, f));
  assert.deepEqual(allowed("byod"), ["explorer"]); assert.ok(!allowed("self").includes("network")); assert.ok(allowed("self").length > 1); assert.deepEqual(allowed("managed"), [...IDS]);
  for (const cls of ["byod", "self", "managed"]) {
    const d = await enrolled(w, cls); assert.equal(d.r.ok, true);
    for (const fixId of IDS) {
      const runId = newRunId(), ok = fixAllowedForClass(cls, fixId), ch = await w.devices.issueRunChallenge({ deviceId: d.r.deviceId, runId, fixId });
      assert.equal(ch.ok, ok, cls + "/" + fixId); if (!ok) assert.equal(ch.reason, "fix_not_allowed_for_class");
      // an attacker with the device key + a nonce issued for another allowed fix tries the forbidden fix anyway
      const rr = await w.devices.verifyResult(resultFor(d.key, d.r.deviceId, runId, fixId, ch.ok ? ch.nonce : "A".repeat(43)), { runId, fixId });
      if (!ok) { assert.equal(rr.ok, false, cls + "/" + fixId + " verify without a legitimate challenge"); assert.equal(rr.reason, "fix_not_allowed_for_class"); } else assert.equal(rr.ok, true, "the allowed fix works with its challenge");
    }
  }
  for (const bad of ["god", "", null, "MANAGED", "byod ", undefined]) assert.equal(fixAllowedForClass(bad, "explorer"), false); assert.equal(fixAllowedForClass("managed", "rm -rf"), false);
  for (const k of ["__proto__", "constructor", "toString", "hasOwnProperty", "prototype", "valueOf"]) for (const cls of ["managed", "self", "byod"]) assert.equal(fixAllowedForClass(cls, k), false, "inherited property name as a fix id: " + cls + "/" + k); // FOUND by this attack: used to be true for managed
});

test("B2-08 the class is decided by the TOKEN, never by the enrolling client: no field in enroll() can raise it", async () => {
  const w = await world(); const key = newDeviceKey(); const t = await tokenFor(w, "byod");
  const r = await w.devices.enroll({ token: t, publicKeyPem: key.publicKeyPem, keyStorage: "tpm", hostname: "pc-q", osBuild: "1", class: "managed", deviceClass: "managed", state: "active", tenantId: "other-co" });
  assert.equal(r.class, "byod"); assert.equal(r.state, "pending"); const d = (await w.store.get("dev/" + r.deviceId)).value; assert.equal(d.tenantId, T); assert.equal(d.class, "byod");
});

test("B2-09 a NaN / Infinity / non-numeric token TTL never yields a token that outlives the 24h cap, nor one shorter than the 60 s floor", async () => {
  const w = await world(); const cap = Date.parse((await w.devices.issueEnrollmentToken({ tenantId: T, deviceClass: "self", actor: ADMIN })).expiresAt);
  for (const ttl of [NaN, Infinity, -Infinity, "9e99", undefined, null, {}, 1e300]) {
    const r = await w.devices.issueEnrollmentToken({ tenantId: T, deviceClass: "self", actor: ADMIN, ttlMs: ttl });
    if (r.ok) { const d = Date.parse(r.expiresAt) - w.clock.t; assert.ok(Number.isFinite(d) && d >= 60_000 && d <= 24 * 3600_000 + 1, `ttl ${String(ttl)} -> ${d}`); }
  }
  assert.ok(Number.isFinite(cap));
});
