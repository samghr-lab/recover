/* BREAK-IT / B1 integrity. Each test is an attack that MUST fail to breach. Evidence: [simulated] + [source-proven]; nothing here ran on Windows/Netlify. */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import crypto from "node:crypto";
import { buildManifest, signManifest, verifyManifest, checkFiles, generateSigningKey, keyFingerprint, signBytes, canonicalJson } from "../lib/integrity/manifest.mjs";
import { TRACKED, MANIFEST, SIG, PUBKEY } from "../tools/seal.mjs";
import { createChallengeService, verifySignedResult, signResult, newDeviceKey, RESULT_SCHEMA_V2, CHALLENGE_TTL_MS } from "../lib/integrity/signed-result.mjs";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { newRunId } from "../lib/business/ids.mjs";

const DEV = () => "dv_" + crypto.randomBytes(16).toString("hex");
const man = () => JSON.parse(fs.readFileSync(MANIFEST, "utf8")), sigOf = () => fs.readFileSync(SIG, "utf8").trim(), pubOf = () => fs.readFileSync(PUBKEY, "utf8");

test("B1-01 one changed byte in ANY tracked file (first, middle, last byte; every one) is caught by the manifest check", () => {
  const m = man(); let n = 0;
  for (const p of TRACKED) {
    const orig = fs.readFileSync(p);
    for (const pos of [0, Math.floor(orig.length / 2), orig.length - 1]) {
      const b = Buffer.from(orig); b[pos] ^= 0x01; n++;
      const r = checkFiles(m, (q) => (q === p ? b : fs.readFileSync(q)));
      assert.equal(r.ok, false, p + "@" + pos); assert.deepEqual(r.mismatched, [p]);
    }
    assert.equal(checkFiles(m, (q) => (q === p ? Buffer.concat([orig, Buffer.from(" ")]) : fs.readFileSync(q))).ok, false, "appended byte " + p);
    assert.equal(checkFiles(m, (q) => (q === p ? orig.subarray(0, orig.length - 1) : fs.readFileSync(q))).ok, false, "truncated byte " + p);
    assert.equal(checkFiles(m, (q) => (q === p ? null : fs.readFileSync(q))).missing[0], p, "deleted " + p);
  }
  assert.ok(n >= 3 * TRACKED.length);
});

test("B1-02 rollback: an OLD, correctly signed manifest (with its old, consistent files) is refused once a newer version was seen", () => {
  const K = generateSigningKey(); const old = buildManifest({ files: { "public/fix/catalog.js": Buffer.from("old-vulnerable") }, version: 3, builtAt: "t" }), oldSig = signManifest(old, K.privateKeyPem);
  const cur = buildManifest({ files: { "public/fix/catalog.js": Buffer.from("new") }, version: 4, builtAt: "t" });
  assert.equal(verifyManifest(old, oldSig, K.publicKeyPem).ok, true, "authentic on its own");
  assert.equal(verifyManifest(old, oldSig, K.publicKeyPem, { minVersion: cur.version }).reason, "rollback");
  for (const v of [0, -1, 1.5, "4", null, NaN, Infinity]) { const t = { ...old, version: v }; assert.equal(verifyManifest(t, oldSig, K.publicKeyPem).ok, false, "version " + String(v)); }
  const bumped = { ...old, version: 99 }; assert.equal(verifyManifest(bumped, oldSig, K.publicKeyPem).reason, "bad_signature", "bumping the version of an old manifest breaks the signature");
});

test("B1-03 foreign key: a manifest signed by an attacker key never verifies under the pinned key; the fingerprint also differs", () => {
  const real = generateSigningKey(), evil = generateSigningKey(); const m = buildManifest({ files: { "public/fix/catalog.js": Buffer.from("evil") }, version: 50, builtAt: "t" });
  const s = signManifest(m, evil.privateKeyPem);
  assert.equal(verifyManifest(m, s, real.publicKeyPem).reason, "bad_signature"); assert.notEqual(keyFingerprint(evil.publicKeyPem), keyFingerprint(real.publicKeyPem));
  // the committed manifest verifies under the committed key only if it is signed; and never under a stranger's key
  const sg = fs.existsSync(SIG) ? sigOf() : ""; if (sg) assert.equal(verifyManifest(man(), sg, evil.publicKeyPem).reason, "bad_signature");
  for (const junk of ["", "AAAA", "%%%", "x".repeat(10000), null, undefined, 5, {}, []]) assert.equal(verifyManifest(m, junk, real.publicKeyPem).ok, false);
});

async function mkResultEnv({ now = () => 1_800_000_000_000, ttlMs } = {}) {
  const store = createMemoryStore(), ch = createChallengeService({ store, now, ttlMs }), key = newDeviceKey(), deviceId = DEV(), runId = newRunId(), fixId = "dns";
  const { nonce } = await ch.issue({ deviceId, runId, fixId });
  const signed = signResult({ schema: RESULT_SCHEMA_V2, mode: fixId, outcome: "completed", adminRun: false, command: "ipconfig /flushdns", after: ["ok"], runId, nonce, deviceId, issuedAt: "2026-11-15T10:00:00Z" }, key.privateKeyPem);
  return { store, ch, key, deviceId, runId, fixId, nonce, signed, args: { devicePublicKeyPem: key.publicKeyPem, challenges: ch, expect: { deviceId, runId, fixId } } };
}

test("B1-04 forged Agent result: right schema/ids/nonce, WRONG signature (stranger key, flipped sig, sig of another payload, replaced payload) -> refused, and the nonce is NOT burned", async () => {
  const e = await mkResultEnv(); const evil = newDeviceKey();
  const forgedKey = signResult({ ...e.signed, sig: undefined, outcome: "completed", after: ["pwned"] }, evil.privateKeyPem);
  const other = signResult({ ...e.signed, sig: undefined, after: ["other"] }, e.key.privateKeyPem);
  const cases = { stranger_key: forgedKey, flipped_sig: { ...e.signed, sig: (e.signed.sig[0] === "A" ? "B" : "A") + e.signed.sig.slice(1) }, sig_of_other_payload: { ...e.signed, sig: other.sig }, replaced_payload: { ...e.signed, after: ["x"] },
    empty_sig: { ...e.signed, sig: "" }, junk_sig: { ...e.signed, sig: "!!!" }, numeric_sig: { ...e.signed, sig: 7 }, extra_field_added: { ...e.signed, admin: true } };
  for (const [k, raw] of Object.entries(cases)) { const r = await verifySignedResult(raw, e.args); assert.equal(r.ok, false, k); assert.ok(["bad_signature", "missing_signature"].includes(r.reason), k + ":" + r.reason); }
  assert.equal((await verifySignedResult(e.signed, e.args)).ok, true, "forgery attempts did not burn the legitimate nonce (no DoS by garbage)");
});

test("B1-05 captured result replayed (same bytes, later, from anywhere) -> nonce_used; replay to another run/device/fix -> mismatch", async () => {
  const e = await mkResultEnv(); assert.equal((await verifySignedResult(e.signed, e.args)).ok, true);
  for (let i = 0; i < 5; i++) assert.equal((await verifySignedResult(e.signed, e.args)).reason, "nonce_used");
  const e2 = await mkResultEnv(); // a new run: replaying the OLD signed bytes against the new expectation
  assert.equal((await verifySignedResult(e.signed, { ...e2.args, devicePublicKeyPem: e.key.publicKeyPem })).ok, false);
  // a nonce captured from device A cannot be consumed by device B / run B / fix B
  const e3 = await mkResultEnv(); const consume = (o) => e3.ch.consume(e3.nonce, { deviceId: e3.deviceId, runId: e3.runId, fixId: e3.fixId, ...o });
  assert.equal((await consume({ deviceId: DEV() })).reason, "challenge_mismatch"); assert.equal((await consume({ runId: newRunId() })).reason, "challenge_mismatch"); assert.equal((await consume({ fixId: "audio" })).reason, "challenge_mismatch");
  assert.equal((await consume({})).ok, true);
});

test("B1-06 expired nonce (exactly at, and after, the TTL) is refused; the TTL cannot be extended by the caller", async () => {
  const clock = { t: 1_800_000_000_000 }; const e = await mkResultEnv({ now: () => clock.t, ttlMs: 10 * CHALLENGE_TTL_MS });
  clock.t += CHALLENGE_TTL_MS - 1; const probe = await e.ch.consume(e.nonce, { deviceId: e.deviceId, runId: e.runId, fixId: e.fixId }); assert.equal(probe.ok, true, "just inside 15 min, the requested 150 min was capped");
  const e2 = await mkResultEnv({ now: () => clock.t }); clock.t += CHALLENGE_TTL_MS; assert.equal((await verifySignedResult(e2.signed, e2.args)).reason, "nonce_expired");
});

test("B1-07 25 parallel submissions of the SAME signed result (and 25 consumes of one nonce): exactly one winner", async () => {
  const e = await mkResultEnv(); const r = await Promise.all(Array.from({ length: 25 }, () => verifySignedResult(e.signed, e.args)));
  assert.equal(r.filter((x) => x.ok).length, 1); assert.ok(r.filter((x) => !x.ok).every((x) => x.reason === "nonce_used"), JSON.stringify(r.filter((x) => !x.ok).map((x) => x.reason)));
  const e2 = await mkResultEnv(); const c = await Promise.all(Array.from({ length: 25 }, () => e2.ch.consume(e2.nonce, { deviceId: e2.deviceId, runId: e2.runId, fixId: e2.fixId })));
  assert.equal(c.filter((x) => x.ok).length, 1);
});

test("B1-08 malformed result shapes never throw and never pass (arrays, strings, nulls, prototype pollution keys, huge/odd values)", async () => {
  const e = await mkResultEnv(); const ok = [];
  const junk = [null, undefined, 0, 1, "", "x", [], [e.signed], true, () => 1, Symbol.iterator.toString(), { schema: RESULT_SCHEMA_V2 }, { ...e.signed, deviceId: "dv_" + "z".repeat(32) }, { ...e.signed, runId: "rn_" + "0".repeat(31) }, { ...e.signed, nonce: "short" },
    { ...e.signed, mode: "../../etc" }, JSON.parse('{"__proto__":{"ok":true},"schema":"velodesk-agent-result/2"}'), { ...e.signed, after: { toJSON() { throw new Error("x"); } } }, { ...e.signed, command: "x".repeat(1_000_000) }, { ...e.signed, outcome: undefined }];
  for (const j of junk) { let r; try { r = await verifySignedResult(j, e.args); } catch (err) { assert.fail("threw on " + String(j).slice(0, 40) + ": " + err.message); } if (r.ok) ok.push(j); }
  assert.deepEqual(ok, []); assert.equal((await verifySignedResult(e.signed, e.args)).ok, true, "garbage did not burn the nonce");
});

test("B1-09 challenge TTL: NaN / 0 / negative / Infinity / junk never yields a challenge that outlives CHALLENGE_TTL_MS", async () => {
  for (const ttlMs of [NaN, 0, -5, Infinity, "9e99", {}, 1e300]) {
    let t = 1_800_000_000_000; const now = () => t; const store = createMemoryStore(), ch = createChallengeService({ store, now, ttlMs }); const key = newDeviceKey(), deviceId = DEV(), runId = newRunId();
    const { nonce, expiresAt } = await ch.issue({ deviceId, runId, fixId: "dns" });
    const life = Date.parse(expiresAt) - t; assert.ok(Number.isFinite(life) && life > 0 && life <= CHALLENGE_TTL_MS, `ttl ${String(ttlMs)} -> ${life}`);
    t += CHALLENGE_TTL_MS + 1000; const c = await ch.consume(nonce, { deviceId, runId, fixId: "dns" }); assert.notEqual(c && c.ok, true, "expired challenge must not be consumable");
  }
});
