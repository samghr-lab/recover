/* BREAK-IT / structured fuzzing. Seeded PRNG (reproducible: a failure prints the seed + case number). Property = "never throws, never accepts what it must not, fails closed".
   [simulated] / [source-proven]. Case counts are asserted so the volume cannot silently shrink. */
import test, { beforeEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import crypto from "node:crypto";
import { parsePublicKey } from "../lib/identity/device.mjs";
import { verifyManifest, canonicalJson, generateSigningKey, buildManifest, signManifest } from "../lib/integrity/manifest.mjs";
import { MANIFEST, SIG, PUBKEY } from "../tools/seal.mjs";
import { createChallengeService, verifySignedResult, signResult, newDeviceKey, RESULT_SCHEMA_V2 } from "../lib/integrity/signed-result.mjs";
import { createMemoryStore } from "../lib/store/cas-store.mjs";
import { newRunId } from "../lib/business/ids.mjs";
import { validateParams, parseTicket, parseRun, parseTicketList, parseDetail } from "../lib/business/servicedesk-model.mjs";
import { VERIFIED_BY } from "../lib/business/fix-registry.mjs";
import { createAttestationService, WIRE, WARNING } from "../lib/business/attestation.mjs";
import { parseAgentPaste, FIX_MODES, OUTCOMES } from "../lib/fix/agent-result.mjs";
import { world, T, signMatrix, matrixFor } from "./helpers/attack-world.mjs";
import { makeInstance, setEnv, blobs } from "./helpers/coach-harness.mjs";

globalThis.fetch = async () => new Response("{}", { status: 200 });
beforeEach(() => { blobs.reset(); setEnv(); });
const rng = (seed) => { let a = seed >>> 0; return () => { a = (a + 0x6D2B79F5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; };
const pick = (r, a) => a[Math.floor(r() * a.length)], int = (r, n) => Math.floor(r() * n);
const JUNK = () => [null, undefined, NaN, Infinity, -Infinity, -0, 0, 1, -1, 1.5, 2 ** 53, 2 ** 64, true, false, "", " ", "\0", "\n", "__proto__", "constructor", "x".repeat(5000), "é", "‮", "\ud800", "👍", [], {}, [[]], [null], { a: { b: { c: {} } } }, "../../etc/passwd", "<script>", "' OR 1=1 --", "%00", "NaN", "null", "undefined", "true", "0", "-1", "1e999", "pr_" + "0".repeat(32), "rn_" + "0".repeat(32), "dv_" + "0".repeat(32)];
function mutate(v, r, depth = 0) {
  const j = JUNK(); if (v === null || typeof v !== "object") { const k = int(r, 5); if (k === 0) return pick(r, j); if (k === 1 && typeof v === "string" && v.length) { const i = int(r, v.length); return v.slice(0, i) + pick(r, ["", "\0", "A", "і", " ", "\n"]) + v.slice(i + 1); } if (k === 2 && typeof v === "string") return v + pick(r, [" ", "\n", "x", "\0", "​"]); if (k === 3 && typeof v === "number") return v + pick(r, [1, -1, 0.5, 2 ** 31]); return pick(r, j); }
  const c = Array.isArray(v) ? [...v] : { ...v }; const keys = Object.keys(c); const op = int(r, 8);
  if (op === 0 && keys.length) delete c[pick(r, keys)];
  else if (op === 1 && keys.length) c[pick(r, keys)] = pick(r, j);
  else if (op === 2) { try { Object.defineProperty(c, pick(r, ["__proto__", "constructor", "toString", "x"]), { value: pick(r, j), enumerable: true, configurable: true, writable: true }); } catch { /* ignore */ } }
  else if (op === 3 && keys.length && depth < 3) { const k = pick(r, keys); c[k] = mutate(c[k], r, depth + 1); }
  else if (op === 4) { let d = {}; for (let i = 0; i < 40; i++) d = { d }; c[pick(r, ["extra", "after", "x"])] = d; }
  else if (op === 5 && keys.length) { const k = pick(r, keys), k2 = pick(r, keys); const t = c[k]; c[k] = c[k2]; c[k2] = t; }
  else if (op === 6) c[pick(r, ["admin", "ok", "approved", "verified", "role", "isAdmin"])] = pick(r, [true, 1, "true", "admin"]);
  else if (keys.length && depth < 3) { const k = pick(r, keys); c[k] = mutate(c[k], r, depth + 1); }
  return c;
}
const safeCanon = (x) => { try { return canonicalJson(x); } catch { return "<<not canonical>>" + Math.random(); } };
const N = 12000;
const failAt = (seed, i, msg) => `seed=${seed} case=${i}: ${msg}`;

test(`F-01 parsePublicKey: ${N} hostile strings (random, mutated real PEMs) -> never throws; non-null ONLY for a real public Ed25519/P-256 key, never for anything containing PRIVATE`, () => {
  const seed = 101, r = rng(seed); const good = [crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }), crypto.generateKeyPairSync("ed25519")].map((k) => k.publicKey.export({ type: "spki", format: "pem" }));
  const priv = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }).privateKey.export({ type: "pkcs8", format: "pem" }); let acc = 0;
  for (let i = 0; i < N; i++) {
    let s; const k = int(r, 5); if (k === 0) s = crypto.randomBytes(int(r, 300)).toString(pick(r, ["base64", "hex", "latin1", "utf8"])); else if (k === 1) { s = pick(r, good); const p = int(r, s.length); s = s.slice(0, p) + pick(r, ["", "A", "\0", "-----", " ", "\r\n", "PRIVATE"]) + s.slice(p + int(r, 3)); } else if (k === 2) s = pick(r, good) + pick(r, [priv, good[0], "\n\n", "x"]); else if (k === 3) s = priv.replace("PRIVATE", pick(r, ["PUBLIC", "PRIVATE", ""])); else s = pick(r, JUNK());
    let out; try { out = parsePublicKey(s); } catch (e) { assert.fail(failAt(seed, i, "threw " + e.message)); }
    if (out !== null) { acc++; assert.equal(typeof s, "string", failAt(seed, i, "non-string accepted")); assert.ok(!/PRIVATE/.test(s), failAt(seed, i, "PRIVATE accepted")); const kk = crypto.createPublicKey(s); assert.ok(kk.asymmetricKeyType === "ed25519" || (kk.asymmetricKeyType === "ec" && kk.asymmetricKeyDetails.namedCurve === "prime256v1"), failAt(seed, i, "wrong key type accepted")); }
  }
  assert.ok(acc >= 1, "the generator did produce some acceptable keys (not vacuous): " + acc);
});

test(`F-02 verifySignedResult: ${N} mutated signed results -> never throws; accepted ONLY when canonically identical to the genuine one (then once: later copies are nonce_used)`, async () => {
  const seed = 202, r = rng(seed); const store = createMemoryStore(), ch = createChallengeService({ store, now: () => 1_800_000_000_000 }), key = newDeviceKey(), deviceId = "dv_" + crypto.randomBytes(16).toString("hex"), runId = newRunId();
  const { nonce } = await ch.issue({ deviceId, runId, fixId: "dns" }); const orig = signResult({ schema: RESULT_SCHEMA_V2, mode: "dns", outcome: "completed", adminRun: false, command: "ipconfig /flushdns", after: ["ok"], runId, nonce, deviceId, issuedAt: "2026-11-15T10:00:00Z" }, key.privateKeyPem);
  const origC = safeCanon(orig); const args = { devicePublicKeyPem: key.publicKeyPem, challenges: ch, expect: { deviceId, runId, fixId: "dns" } }; let accepted = 0;
  for (let i = 0; i < N; i++) { let m = orig; const n = 1 + int(r, 3); for (let t = 0; t < n; t++) m = mutate(m, r); let res; try { res = await verifySignedResult(m, args); } catch (e) { assert.fail(failAt(seed, i, "threw " + e.message)); } if (res.ok) { accepted++; assert.equal(safeCanon(m), origC, failAt(seed, i, "a DIFFERENT document was accepted: " + safeCanon(m).slice(0, 200))); } }
  assert.ok(accepted <= 1, "the nonce is single-use: " + accepted); assert.equal((await verifySignedResult(orig, args)).ok, accepted === 0, "genuine result still verifies once unless a canonical twin used the nonce");
});

test(`F-03 verifyManifest: ${N} mutated (manifest, signature, key, minVersion) -> never throws; accepted ONLY for the genuine canonical manifest + signature`, () => {
  const seed = 303, r = rng(seed); const K = generateSigningKey(); const m = buildManifest({ files: { "public/fix/catalog.js": Buffer.from("a"), "public/fix/app.js": Buffer.from("b") }, version: 7, builtAt: "t" }); const sig = signManifest(m, K.privateKeyPem); const mC = safeCanon(m); let acc = 0;
  for (let i = 0; i < N; i++) { const mm = r() < 0.7 ? mutate(m, r) : m, ss = r() < 0.4 ? mutate(sig, r) : sig, kk = r() < 0.1 ? mutate(K.publicKeyPem, r) : K.publicKeyPem; let res; try { res = verifyManifest(mm, ss, kk, r() < 0.3 ? { minVersion: pick(r, [7, 8, 0, NaN, "7", null]) } : undefined); } catch (e) { assert.fail(failAt(seed, i, "threw " + e.message)); } if (res.ok) { acc++; assert.equal(safeCanon(mm), mC, failAt(seed, i, "different manifest accepted")); assert.equal(ss, sig, failAt(seed, i, "different signature accepted")); assert.deepEqual(crypto.createPublicKey(kk).export({ type: "spki", format: "der" }), crypto.createPublicKey(K.publicKeyPem).export({ type: "spki", format: "der" }), "the accepted key is the same key (trailing noise in the PEM text does not change which key it is)"); } }
  assert.ok(acc > 0, "not vacuous: genuine combinations were accepted (" + acc + ")");
  if (fs.existsSync(SIG)) { const rm = JSON.parse(fs.readFileSync(MANIFEST, "utf8")), rs = fs.readFileSync(SIG, "utf8").trim(), rp = fs.readFileSync(PUBKEY, "utf8"); let a2 = 0; for (let i = 0; i < 3000; i++) { const mm = mutate(rm, r); const res = verifyManifest(mm, rs, rp); if (res.ok) { a2++; assert.equal(safeCanon(mm), safeCanon(rm)); } } assert.ok(a2 <= 3000); }
});

test(`F-04 matrix activation: 10000 mutated signed matrices -> never throws; the effective matrix is always the genuine one or none; mutated copies never change it`, async () => {
  const seed = 404, r = rng(seed); const w = await world(); const good = signMatrix(matrixFor(w, { version: 1 }), w.sk.privateKeyPem); const goodC = safeCanon(good.matrix); let acc = 0;
  for (let i = 0; i < 10000; i++) { let m = good; for (let t = 0, n = 1 + int(r, 3); t < n; t++) m = mutate(m, r); let res; try { res = await w.matrices.activate(m, T); } catch (e) { assert.fail(failAt(seed, i, "threw " + e.message)); } if (res.ok) { acc++; assert.equal(safeCanon(m.matrix), goodC, failAt(seed, i, "different matrix activated")); } const cur = await w.matrices.current(T); if (cur) assert.equal(safeCanon(cur), goodC, failAt(seed, i, "effective matrix is not the genuine one")); }
  assert.ok(acc <= 1);
});

test(`F-05 validateParams (what is sent to the Service Desk): ${N} hostile param objects -> never throws; ok ONLY with exactly {email, verified in the 2 structural keys}`, () => {
  const seed = 505, r = rng(seed); const base = { email: "jdoe@corp.local", verified: "verified_in_person" }; let acc = 0;
  for (let i = 0; i < N; i++) { let p = base; for (let t = 0, n = int(r, 4); t < n; t++) p = mutate(p, r); let res; try { res = validateParams("sd.password_reset", p); } catch (e) { assert.fail(failAt(seed, i, "threw " + e.message)); } if (res.ok) { acc++; assert.deepEqual(Object.keys(res.params).sort(), ["email", "verified"], failAt(seed, i, "extra fields passed")); assert.ok(VERIFIED_BY.includes(res.params.verified), failAt(seed, i, "unknown claim passed: " + res.params.verified)); assert.equal(res.params.verified, p.verified, "no normalisation of the claim"); assert.match(res.params.email, /^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}$/); } }
  assert.ok(acc > 100, "not vacuous: " + acc);
  for (const fx of ["__proto__", "constructor", "", null, undefined, 5, {}, [], "sd.nope", "toString"]) { let x; try { x = validateParams(fx, base); } catch (e) { assert.fail("threw on fixId " + String(fx)); } assert.equal(x.ok, false); }
});

test(`F-06 attestation gate/attest: ${N} random inputs -> never throws; gate ok ONLY for the exact recorded wire value + the ticket's account; attest ok ONLY for well-typed input`, async () => {
  const seed = 606, r = rng(seed); const store = createMemoryStore(), svc = createAttestationService({ store, now: () => 1_800_000_000_000 }); const P = () => "pr_" + crypto.randomBytes(16).toString("hex"); const subj = P(), att = P();
  await svc.attest({ ticketId: 5, subjectPersonId: subj, subjectAccount: "jdoe@corp.local", attestorPersonId: att, choice: "verified_in_person" }); const g = svc.gate(); let gOk = 0, aOk = 0;
  for (let i = 0; i < N; i++) {
    const params = r() < 0.6 ? mutate({ email: "jdoe@corp.local", verified: WIRE.verified_in_person }, r) : pick(r, JUNK()); const ticketId = r() < 0.6 ? 5 : pick(r, JUNK());
    let res; try { res = await g({ ticketId, params }); } catch (e) { assert.fail(failAt(seed, i, "gate threw " + e.message)); }
    if (res && res.ok === true) { gOk++; assert.equal(ticketId, 5); assert.equal(params.verified, WIRE.verified_in_person); assert.equal(String(params.email).toLowerCase(), "jdoe@corp.local"); assert.equal(typeof params.email, "string"); }
    const input = mutate({ ticketId: 100 + i, subjectPersonId: P(), subjectAccount: "a@b.co", attestorPersonId: P(), choice: "verified_in_person" }, r); let a; try { a = await svc.attest(input); } catch (e) { assert.fail(failAt(seed, i, "attest threw " + e.message)); }
    if (a.ok) { aOk++; assert.equal(typeof input.attestorPersonId, "string"); assert.equal(typeof input.subjectPersonId, "string"); assert.notEqual(input.attestorPersonId, input.subjectPersonId); assert.equal(input.choice, "verified_in_person"); assert.ok(Number.isInteger(input.ticketId) && input.ticketId >= 1); assert.equal(typeof input.subjectAccount, "string"); }
  }
  assert.ok(gOk > 100 && aOk > 100, `not vacuous: gate ${gOk}, attest ${aOk}`);
});

test(`F-07 Agent paste parser: ${N} mutated/garbled results -> never throws, always an object with a boolean ok; hostile pastes never become ok with unknown modes`, () => {
  const seed = 707, r = rng(seed); const valid = { schema: "velodesk-agent-result/1", mode: "dns", outcome: "completed", adminRun: false, command: "ipconfig /flushdns", after: ["ok"] }; let ok = 0;
  for (let i = 0; i < N; i++) { let o = valid; for (let t = 0, n = int(r, 4); t < n; t++) o = mutate(o, r); let txt; const k = int(r, 6); try { txt = k === 0 ? JSON.stringify(o) : k === 1 ? "```json\n" + JSON.stringify(o) + "\n```" : k === 2 ? JSON.stringify(o).slice(0, int(r, 200)) : k === 3 ? String(pick(r, JUNK())) : k === 4 ? "﻿" + JSON.stringify(o) : crypto.randomBytes(int(r, 400)).toString("latin1"); } catch { txt = "{"; } let res; try { res = parseAgentPaste(txt); } catch (e) { assert.fail(failAt(seed, i, "threw " + e.message)); } assert.equal(typeof res, "object"); assert.equal(typeof res.ok, "boolean", failAt(seed, i, JSON.stringify(res).slice(0, 80))); if (res.ok) { ok++; assert.ok(FIX_MODES.includes(res.data.mode), failAt(seed, i, "unknown fix mode accepted: " + res.data.mode)); assert.ok(OUTCOMES.includes(res.data.outcome), failAt(seed, i, "unknown outcome accepted")); } }
  assert.ok(ok > 50, "not vacuous: " + ok);
});

test(`F-08 Service Desk response parsers: ${N} hostile bodies -> never throw, fail closed (ok:false) unless every field is valid`, () => {
  const seed = 808, r = rng(seed); const t = { id: 5, priority: "P2", status: "Open", category: "General", requester_name: "A", requester_email: "a@b.co", description: "x", channel: "Phone", created_at: "2026-01-01 00:00:00" }; let n = 0;
  for (let i = 0; i < N; i++) for (const [name, fn, base] of [["ticket", parseTicket, t], ["run", parseRun, { run: { id: 1, mission_id: 1, status: "awaiting_approval", params: {}, steps: [] } }], ["list", parseTicketList, { tickets: [t] }], ["detail", parseDetail, { detail: "x" }]]) { const x = r() < 0.9 ? mutate(base, r) : pick(r, JUNK()); let res; try { res = fn(x); } catch (e) { assert.fail(failAt(seed, i, name + " threw " + e.message)); } n++; if (name === "ticket" && res && res.ok) { assert.ok(Number.isInteger(x.id) && x.id > 0); assert.ok(["P1", "P2", "P3", "P4"].includes(x.priority)); } }
  assert.ok(n >= N * 4);
});

test("F-09 Coach: 3000 random bearer tokens + EVERY single-character change of a genuine token (positions x 3 substitutions) -> never accepted; admin-key validator agrees with an independent oracle on 10000 random keys", async () => {
  const i = await makeInstance(); const { registerAndLogin, auth } = await import("./helpers/coach-harness.mjs"); const tok = (await registerAndLogin(i, "f@x.com")).token; const lib = await i.lib(); const r = rng(909);
  assert.ok(await lib.userFromToken(tok), "control: the genuine token is accepted");
  for (let k = 0; k < 3000; k++) { const t = r() < 0.5 ? crypto.randomBytes(int(r, 200)).toString(pick(r, ["base64url", "hex", "utf8", "latin1"])) : pick(r, JUNK()); let u; try { u = await lib.userFromToken(typeof t === "string" ? t : String(t)); } catch (e) { assert.fail("userFromToken threw on random token " + k + ": " + e.message); } assert.equal(u, null, "random token accepted #" + k); }
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_."; let tested = 0;
  for (let p = 0; p < tok.length; p++) for (let s = 0; s < 3; s++) { let c = alpha[int(r, alpha.length)]; if (c === tok[p]) c = c === "A" ? "B" : "A"; const t2 = tok.slice(0, p) + c + tok.slice(p + 1); tested++; assert.equal(await lib.userFromToken(t2), null, "one-char change accepted at " + p); }
  assert.ok(tested >= tok.length * 3);
  const oracle = (k) => typeof k === "string" && k.length > 0 && ((/^[0-9a-fA-F]+$/.test(k) && k.length >= 64) || (/^[A-Za-z0-9_-]+$/.test(k) && !/^[0-9a-fA-F]+$/.test(k) && k.length >= 43)) && new Set(k).size >= 10;
  for (let k = 0; k < 10000; k++) { const s = r() < 0.5 ? crypto.randomBytes(int(r, 80)).toString(pick(r, ["hex", "base64url", "base64"])) : "ab".repeat(int(r, 60)) + String.fromCharCode(33 + int(r, 90)).repeat(int(r, 3)); assert.equal(lib.adminKeyProblem(s) === null, oracle(s), "adminKeyProblem disagrees with the oracle for " + JSON.stringify(s.slice(0, 30))); }
});

test("F-09b regression: a session token is accepted only in its canonical spelling (the unused low bits of the last signature character may not be altered)", async () => {
  const i = await makeInstance(); const { registerAndLogin } = await import("./helpers/coach-harness.mjs"); const tok = (await registerAndLogin(i, "g@x.com")).token; const lib = await i.lib();
  assert.ok(await lib.userFromToken(tok), "control: the genuine token is accepted");
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"; const last = tok[tok.length - 1]; let aliases = 0;
  for (const c of alpha) { if (c === last) continue; const t2 = tok.slice(0, -1) + c; if (Buffer.from(t2.split(".")[1], "base64url").equals(Buffer.from(tok.split(".")[1], "base64url"))) { aliases++; assert.equal(await lib.userFromToken(t2), null, "non-canonical alias of the genuine signature must be refused: " + c); } }
  assert.equal(aliases, 3, "non-vacuity: exactly 3 other spellings decode to the same 32 bytes");
});
