/* B1 integrity & supply chain: sign-then-hash manifest, seal tool, browser verifier, signed Agent results (nonce + device binding).
   Evidence level: [source-proven] + [simulated] (fake store). Nothing here was run on Windows or Netlify; Authenticode signing is simulated by editing the file. */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import crypto from "node:crypto";
import { webcrypto } from "node:crypto";
import { canonicalJson, buildManifest, signManifest, verifyManifest, checkFiles, generateSigningKey, keyFingerprint } from "../lib/integrity/manifest.mjs";
import { seal, checkSeal, TRACKED, MANIFEST, SIG, PUBKEY } from "../tools/seal.mjs";
import { RUN_ID_RE as SR_RUN_RE, createChallengeService, signResult, verifySignedResult, newDeviceKey, RESULT_SCHEMA_V2 } from "../lib/integrity/signed-result.mjs";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { parseAgentPaste } from "../lib/fix/agent-result.mjs";
import { RUN_ID_RE } from "../lib/business/ids.mjs";
import { newRunId } from "../lib/business/ids.mjs";

/* ---------- manifest ---------- */
test("canonicalJson: key order does not matter; undefined/NaN are refused", () => {
  assert.equal(canonicalJson({ b: 1, a: { d: [1, { z: 1, y: 2 }], c: null } }), canonicalJson({ a: { c: null, d: [1, { y: 2, z: 1 }] }, b: 1 }));
  assert.throws(() => canonicalJson({ a: undefined })); assert.throws(() => canonicalJson({ a: NaN })); assert.throws(() => canonicalJson(new Date()));
});
const K = generateSigningKey(), K2 = generateSigningKey();
const mk = () => buildManifest({ files: { "public/fix/VeloDesk-Agent.ps1": Buffer.from("agent-v1"), "public/fix/catalog.js": Buffer.from("cat") }, version: 3, builtAt: "2026-11-15T00:00:00Z" });
test("manifest: valid signature passes; any change to the manifest fails; another key fails; rollback is refused", () => {
  const m = mk(), s = signManifest(m, K.privateKeyPem);
  assert.deepEqual(verifyManifest(m, s, K.publicKeyPem), { ok: true, version: 3 });
  const t = structuredClone(m); t.files["public/fix/catalog.js"].sha256 = "0".repeat(64);
  assert.equal(verifyManifest(t, s, K.publicKeyPem).reason, "bad_signature");
  const t2 = structuredClone(m); t2.version = 4; assert.equal(verifyManifest(t2, s, K.publicKeyPem).reason, "bad_signature");
  assert.equal(verifyManifest(m, s, K2.publicKeyPem).reason, "bad_signature");
  assert.equal(verifyManifest(m, (s[0] === "A" ? "B" : "A") + s.slice(1), K.publicKeyPem).reason, "bad_signature"); // first char: always a real change (the last char only carries 4 bits)
  assert.equal(verifyManifest(m, "", K.publicKeyPem).reason, "bad_signature");
  assert.equal(verifyManifest(m, s, K.publicKeyPem, { minVersion: 4 }).reason, "rollback");
  assert.equal(verifyManifest({ ...m, schema: "x" }, s, K.publicKeyPem).reason, "bad_schema");
});
test("manifest: path traversal and bad entries are refused", () => {
  assert.throws(() => buildManifest({ files: { "../x": Buffer.from("a") }, version: 1, builtAt: "t" }));
  const m = mk(); m.files["public/a"] = { sha256: "zz", size: 1 }; assert.equal(verifyManifest(m, "x", K.publicKeyPem).reason, "bad_entry");
});
test("checkFiles: one changed byte, a missing file and a size change are all caught", () => {
  const m = mk(), files = { "public/fix/VeloDesk-Agent.ps1": Buffer.from("agent-v1"), "public/fix/catalog.js": Buffer.from("cat") };
  assert.equal(checkFiles(m, (p) => files[p]).ok, true);
  assert.deepEqual(checkFiles(m, (p) => (p.endsWith("ps1") ? Buffer.from("agent-v2") : files[p])).mismatched, ["public/fix/VeloDesk-Agent.ps1"]);
  assert.deepEqual(checkFiles(m, (p) => (p.endsWith("ps1") ? null : files[p])).missing, ["public/fix/VeloDesk-Agent.ps1"]);
});

/* ---------- seal tool: sign-THEN-hash ---------- */
function tmpRoot() {
  const r = fs.mkdtempSync(path.join(os.tmpdir(), "vd-seal-"));
  for (const p of TRACKED) { fs.mkdirSync(path.dirname(path.join(r, p)), { recursive: true }); fs.copyFileSync(p, path.join(r, p)); }
  fs.mkdirSync(path.join(r, "public/assets"), { recursive: true }); return r;
}
test("seal: the repository's committed MANIFEST matches the committed files", () => {
  const r = checkSeal(); assert.equal(r.ok, true, JSON.stringify(r));
});
test("seal: Authenticode-style change AFTER sealing is detected; re-sealing after signing fixes it and bumps the version (the old flaw: hash of the unsigned file)", () => {
  const root = tmpRoot(); const a = seal({ root }); assert.equal(a.manifest.version, 1);
  const f = path.join(root, "public/fix/VeloDesk-Agent.ps1");
  fs.appendFileSync(f, "\r\n# SIG # Begin signature block\r\n# MIIFAKE\r\n# SIG # End signature block\r\n"); // what Set-AuthenticodeSignature does to the file
  const bad = checkSeal({ root }); assert.equal(bad.ok, false); assert.equal(bad.reason, "files_differ"); assert.deepEqual(bad.mismatched, ["public/fix/VeloDesk-Agent.ps1"]);
  const b = seal({ root }); assert.equal(b.manifest.version, 2); assert.equal(b.changed, true);
  assert.equal(checkSeal({ root }).ok, true);
  assert.equal(seal({ root }).manifest.version, 2, "unchanged content keeps the version (deterministic)");
  const sha = crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex");
  assert.equal(JSON.parse(fs.readFileSync(path.join(root, MANIFEST), "utf8")).files["public/fix/VeloDesk-Agent.ps1"].sha256, sha, "the manifest holds the hash of the FINAL (signed) bytes");
});
test("seal: signed manifest verifies; a tampered file, a swapped signature or a wrong public key fails", () => {
  const root = tmpRoot(); seal({ root, privateKeyPem: K.privateKeyPem }); fs.writeFileSync(path.join(root, PUBKEY), K.publicKeyPem);
  const ok = checkSeal({ root }); assert.equal(ok.ok, true); assert.equal(ok.signed, true); assert.equal(ok.fingerprint, keyFingerprint(K.publicKeyPem));
  fs.writeFileSync(path.join(root, PUBKEY), K2.publicKeyPem); assert.equal(checkSeal({ root }).reason, "bad_signature");
  fs.writeFileSync(path.join(root, PUBKEY), K.publicKeyPem); fs.appendFileSync(path.join(root, "public/fix/catalog.js"), " "); assert.equal(checkSeal({ root }).reason, "files_differ");
  const r2 = tmpRoot(); seal({ root: r2, privateKeyPem: K.privateKeyPem }); fs.rmSync(path.join(r2, PUBKEY), { force: true }); assert.equal(checkSeal({ root: r2 }).reason, "signature_without_public_key");
  const r3 = tmpRoot(); seal({ root: r3, privateKeyPem: K.privateKeyPem }); fs.writeFileSync(path.join(r3, PUBKEY), K.publicKeyPem);
  const m = JSON.parse(fs.readFileSync(path.join(r3, MANIFEST), "utf8")); m.version = 99; fs.writeFileSync(path.join(r3, MANIFEST), JSON.stringify(m)); assert.equal(checkSeal({ root: r3 }).reason, "bad_signature");
});
test("seal: generated catalog has no pre-signing hash, and build-fix no longer computes one", () => {
  assert.ok(!/agentSha/.test(fs.readFileSync("public/fix/catalog.js", "utf8")));
  assert.ok(!/agentSha/.test(fs.readFileSync("tools/build-fix.mjs", "utf8").replace(/\/\*[\s\S]*?\*\//g, "")));
  assert.ok(!/CAT\.agentSha|CAT\[["']agentSha/.test(fs.readFileSync("public/fix/app.js", "utf8")), "UI must not read a hash from the catalog");
  assert.ok(/VDIntegrity\.run\(\)/.test(fs.readFileSync("public/fix/app.js", "utf8")), "UI takes the hash from the sealed manifest");
});
test("seal: the private key cannot be generated inside the project", async () => {
  const { spawnSync } = await import("node:child_process");
  const r = spawnSync(process.execPath, ["tools/seal.mjs", "--gen-key", path.resolve("keys-test")], { encoding: "utf8" });
  assert.equal(r.status, 2); assert.ok(!fs.existsSync("keys-test"));
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "vd-key-")); const g = spawnSync(process.execPath, ["tools/seal.mjs", "--gen-key", out], { encoding: "utf8" });
  assert.equal(g.status, 0); assert.match(g.stdout, /fingerprint.*[0-9a-f]{64}/); assert.equal((fs.statSync(path.join(out, "velodesk-manifest-private.pem")).mode & 0o077), 0, "private key file is owner-only");
});

/* ---------- browser verifier (public/fix/integrity.js) run with real WebCrypto ---------- */
function loadVerifier() {
  const ctx = { TextEncoder, TextDecoder, atob, crypto: webcrypto, module: { exports: {} }, Uint8Array, Promise, JSON, Object, Array };
  vm.runInNewContext(fs.readFileSync("public/fix/integrity.js", "utf8"), ctx); return ctx.module.exports;
}
function site(files, { man, sig, pub }) {
  const map = { "/MANIFEST.json": JSON.stringify(man), "/MANIFEST.json.sig": sig, "/assets/VeloDesk-manifest-pub.pem": pub, ...files };
  return async (p) => (map[p] == null ? { ok: false } : { ok: true, text: map[p], bytes: Buffer.from(map[p]) });
}
test("browser verifier: valid manifest + signature + matching catalog; every tampering is flagged", async () => {
  const V = loadVerifier(); const cat = "window.VDFixCatalog={}";
  const m = buildManifest({ files: { "public/fix/VeloDesk-Agent.ps1": Buffer.from("A"), "public/fix/catalog.js": Buffer.from(cat) }, version: 5, builtAt: "t" }), s = signManifest(m, K.privateKeyPem);
  let r = await V.verify(site({ "/fix/catalog.js": cat }, { man: m, sig: s + "\n", pub: K.publicKeyPem }));
  assert.equal(r.signature, "valid"); assert.equal(r.catalogOk, true); assert.equal(r.agentSha, m.files["public/fix/VeloDesk-Agent.ps1"].sha256.toUpperCase()); assert.equal(r.fingerprint, keyFingerprint(K.publicKeyPem));
  r = await V.verify(site({ "/fix/catalog.js": cat + "x" }, { man: m, sig: s, pub: K.publicKeyPem })); assert.equal(r.catalogOk, false);
  r = await V.verify(site({ "/fix/catalog.js": cat }, { man: m, sig: s, pub: K2.publicKeyPem })); assert.equal(r.signature, "invalid");
  const m2 = structuredClone(m); m2.files["public/fix/VeloDesk-Agent.ps1"].sha256 = "1".repeat(64);
  r = await V.verify(site({ "/fix/catalog.js": cat }, { man: m2, sig: s, pub: K.publicKeyPem })); assert.equal(r.signature, "invalid");
  r = await V.verify(site({ "/fix/catalog.js": cat }, { man: m, sig: null, pub: null })); assert.equal(r.signature, "absent"); assert.equal(r.catalogOk, true);
  r = await V.verify(async () => ({ ok: false })); assert.equal(r.error, "manifest_unavailable"); assert.equal(r.agentSha, null);
});

/* ---------- signed Agent results ---------- */
const DEV = () => "dv_" + crypto.randomBytes(16).toString("hex");
async function setup({ now } = {}) {
  const store = createMemoryStore(), ch = createChallengeService({ store, now }), key = newDeviceKey(), deviceId = DEV(), runId = newRunId(), fixId = "dns";
  const { nonce } = await ch.issue({ deviceId, runId, fixId });
  const body = { schema: RESULT_SCHEMA_V2, mode: fixId, outcome: "completed", adminRun: true, command: "ipconfig /flushdns", startedAt: "2026-11-15T10:00:00Z", finishedAt: "2026-11-15T10:00:05Z", exitCodes: [0], after: ["ok"], runId, nonce, deviceId, issuedAt: "2026-11-15T10:00:06Z" };
  return { store, ch, key, deviceId, runId, fixId, nonce, body, signed: signResult(body, key.privateKeyPem), expect: { deviceId, runId, fixId } };
}
test("signed result: valid signature + fresh nonce is accepted exactly once (replay refused)", async () => {
  const s = await setup(); const args = { devicePublicKeyPem: s.key.publicKeyPem, challenges: s.ch, expect: s.expect };
  assert.deepEqual(await verifySignedResult(s.signed, args), { ok: true, deviceId: s.deviceId, runId: s.runId });
  assert.equal((await verifySignedResult(s.signed, args)).reason, "nonce_used");
});
test("signed result: negative cases (tamper, other key, other device, other run, other fix, missing/stripped signature, unsigned schema, unknown nonce)", async () => {
  const s = await setup(); const base = { devicePublicKeyPem: s.key.publicKeyPem, challenges: s.ch, expect: s.expect };
  assert.equal((await verifySignedResult({ ...s.signed, outcome: "error" }, base)).reason, "bad_signature");
  assert.equal((await verifySignedResult({ ...s.signed, after: ["ok", "x"] }, base)).reason, "bad_signature");
  assert.equal((await verifySignedResult(s.signed, { ...base, devicePublicKeyPem: newDeviceKey().publicKeyPem })).reason, "bad_signature");
  assert.equal((await verifySignedResult(s.signed, { ...base, expect: { ...s.expect, deviceId: DEV() } })).reason, "device_mismatch");
  assert.equal((await verifySignedResult(s.signed, { ...base, expect: { ...s.expect, runId: newRunId() } })).reason, "run_mismatch");
  assert.equal((await verifySignedResult(s.signed, { ...base, expect: { ...s.expect, fixId: "audio" } })).reason, "fix_mismatch");
  const { sig, ...nosig } = s.signed; assert.equal((await verifySignedResult(nosig, base)).reason, "missing_signature");
  assert.equal((await verifySignedResult({ ...s.signed, schema: "velodesk-agent-result/1" }, base)).reason, "unsigned_schema");
  assert.equal((await verifySignedResult(s.signed, { ...base, devicePublicKeyPem: null })).reason, "device_key_unknown");
  const other = signResult({ ...s.body, nonce: crypto.randomBytes(32).toString("base64url") }, s.key.privateKeyPem);
  assert.equal((await verifySignedResult(other, base)).reason, "unknown_nonce");
  assert.equal((await verifySignedResult(s.signed, base)).ok, true, "the failed attempts did not burn the nonce");
});
test("signed result: a nonce issued for device A cannot be used by device B even with B's valid signature", async () => {
  const s = await setup(); const kb = newDeviceKey(), devB = DEV();
  const forged = signResult({ ...s.body, deviceId: devB }, kb.privateKeyPem);
  assert.equal((await verifySignedResult(forged, { devicePublicKeyPem: kb.publicKeyPem, challenges: s.ch, expect: { ...s.expect, deviceId: devB } })).reason, "challenge_mismatch");
});
test("signed result: expired nonce refused; TTL is capped at 15 minutes", async () => {
  let t = 1_000_000; const s = await setup({ now: () => t }); t += 14 * 60_000;
  assert.equal((await verifySignedResult(s.signed, { devicePublicKeyPem: s.key.publicKeyPem, challenges: s.ch, expect: s.expect })).ok, true);
  const s2 = await setup({ now: () => t }); t += 15 * 60_000 + 1;
  assert.equal((await verifySignedResult(s2.signed, { devicePublicKeyPem: s2.key.publicKeyPem, challenges: s2.ch, expect: s2.expect })).reason, "nonce_expired");
  const store = createMemoryStore(), ch = createChallengeService({ store, now: () => t, ttlMs: 24 * 3600_000 }); const c = await ch.issue({ deviceId: DEV(), runId: newRunId(), fixId: "dns" });
  assert.ok(Date.parse(c.expiresAt) - t <= 15 * 60_000);
});
test("signed result: 25 parallel submissions of the same result -> exactly one accepted", async () => {
  const s = await setup(); const args = { devicePublicKeyPem: s.key.publicKeyPem, challenges: s.ch, expect: s.expect };
  const r = await Promise.all(Array.from({ length: 25 }, () => verifySignedResult(s.signed, args)));
  assert.equal(r.filter((x) => x.ok).length, 1); assert.ok(r.filter((x) => !x.ok).every((x) => x.reason === "nonce_used"));
});
test("signed result: only a HASH of the nonce is stored", async () => {
  const s = await setup(); const all = JSON.stringify(await s.store.list("")); assert.ok(!all.includes(s.nonce));
});
test("challenge issue: rejects malformed device/run/fix ids", async () => {
  const ch = createChallengeService({ store: createMemoryStore() });
  await assert.rejects(ch.issue({ deviceId: "laptop-1", runId: newRunId(), fixId: "dns" })); await assert.rejects(ch.issue({ deviceId: DEV(), runId: "x", fixId: "dns" })); await assert.rejects(ch.issue({ deviceId: DEV(), runId: newRunId(), fixId: "rm-rf" }));
});
test("agent-result parser: /2 shape is validated and stays unauthenticated; /1 is unchanged; scan cannot be /2", async () => {
  const s = await setup(); const ok = parseAgentPaste(JSON.stringify(s.signed));
  assert.equal(ok.ok, true, JSON.stringify(ok.errors)); assert.equal(ok.data.authenticated, false); assert.equal(ok.data.schema, RESULT_SCHEMA_V2);
  const bad = (o) => parseAgentPaste(JSON.stringify({ ...s.signed, ...o }));
  assert.equal(bad({ runId: "x" }).ok, false); assert.equal(bad({ nonce: "short" }).ok, false); assert.equal(bad({ deviceId: "d" }).ok, false); assert.equal(bad({ sig: "!" }).ok, false); assert.equal(bad({ issuedAt: "nope" }).ok, false); assert.equal(bad({ command: "del /s *" }).ok, false);
  assert.equal(parseAgentPaste(JSON.stringify({ schema: RESULT_SCHEMA_V2, mode: "scan", report: ["OS: x"], runId: s.runId, nonce: s.nonce, deviceId: s.deviceId, issuedAt: "2026-11-15T10:00:00Z", sig: s.signed.sig })).ok, false);
  const v1 = parseAgentPaste(JSON.stringify({ schema: "velodesk-agent-result/1", mode: "dns", outcome: "completed", adminRun: true, command: "ipconfig /flushdns", after: ["ok"] })); assert.equal(v1.ok, true); assert.equal(v1.data.authenticated, undefined);
});

test("signed-result keeps the same runId shape as the Business ids module (no import across the edition boundary)", () => { assert.equal(SR_RUN_RE.source, RUN_ID_RE.source); });
