import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { createOidcClient, identityFromClaims, ALLOWED_ALGS } from "../lib/identity/oidc.mjs";

/* A REAL signing identity provider, in-process (RSA keys, RS256 signatures, PKCE checked, codes single-use). It is a simulation of an IdP, not Entra:
   nothing here proves how a real Entra tenant behaves. Every result is [simulated]. */
const ISS = "https://login.example.test/11111111-2222-3333-4444-555555555555/v2.0", CLIENT = "client-abc", REDIR = "https://app.example.test/cb";
const OID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", TID = "11111111-2222-3333-4444-555555555555";
const b64u = (x) => Buffer.from(x).toString("base64url");
const newKey = (kid, bits = 2048) => { const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: bits }); return { kid, privateKey, publicKey, jwk: { ...publicKey.export({ format: "jwk" }), kid, use: "sig", alg: "RS256" } }; };
const K1 = newKey("k1"), K2 = newKey("k2"), EVIL = newKey("k1"), SMALL = newKey("small", 1024);
function sign(key, claims, header = {}, { alg = "RS256", sigPatch } = {}) {
  const h = b64u(JSON.stringify({ alg, typ: "JWT", kid: key.kid, ...header })), p = b64u(JSON.stringify(claims)); const input = h + "." + p;
  let sig = alg === "RS256" ? crypto.sign("sha256", Buffer.from(input), key.privateKey) : alg === "none" ? Buffer.alloc(0) : crypto.createHmac("sha256", key.publicKey.export({ type: "spki", format: "pem" })).update(input).digest();
  const s = sig.toString("base64url"); return input + "." + (sigPatch ? sigPatch(s) : s);
}
function world(t0 = 1_800_000_000_000) {
  const clock = { t: t0 }, calls = { get: [], post: [] }; const idp = { keys: [K1], codes: new Map(), claimsOverride: {}, header: {}, signWith: K1 };
  const getJson = async (url) => { calls.get.push(url);
    if (url === ISS + "/.well-known/openid-configuration") return { issuer: idp.issuerDoc ?? ISS, authorization_endpoint: "https://login.example.test/authorize", token_endpoint: idp.tokenEndpoint ?? "https://login.example.test/token", jwks_uri: "https://login.example.test/keys", id_token_signing_alg_values_supported: ["RS256"] };
    if (url === "https://login.example.test/keys") return { keys: idp.keys.map((k) => k.jwk) };
    throw new Error("unexpected GET " + url); };
  const postForm = async (url, f) => { calls.post.push([url, f]);
    const rec = idp.codes.get(f.code); if (!rec) return { error: "invalid_grant" }; idp.codes.delete(f.code); // single-use at the IdP
    if (f.redirect_uri !== REDIR || f.client_id !== CLIENT) return { error: "invalid_grant" };
    if (crypto.createHash("sha256").update(f.code_verifier || "").digest("base64url") !== rec.challenge) return { error: "invalid_grant" }; // PKCE is really checked
    const now = Math.floor(clock.t / 1000);
    return { id_token: sign(idp.signWith, { iss: ISS, aud: CLIENT, sub: "sub-1", oid: OID, tid: TID, iat: now, exp: now + 3600, nonce: rec.nonce, ...idp.claimsOverride }, idp.header) }; };
  const client = createOidcClient({ issuer: ISS, clientId: CLIENT, redirectUri: REDIR, getJson, postForm, now: () => clock.t });
  const login = async () => { const b = await client.begin(); assert.equal(b.ok, true, JSON.stringify(b)); const u = new URL(b.url); const code = "code-" + crypto.randomBytes(6).toString("hex");
    idp.codes.set(code, { challenge: u.searchParams.get("code_challenge"), nonce: u.searchParams.get("nonce") }); return { b, u, code }; };
  const goodClaims = (extra = {}) => { const n = Math.floor(clock.t / 1000); return { iss: ISS, aud: CLIENT, sub: "sub-1", oid: OID, tid: TID, iat: n, exp: n + 3600, nonce: "N", ...extra }; };
  return { clock, calls, idp, client, login, goodClaims };
}
const verify = (w, jwt, nonce = "N") => w.client.verifyIdToken(jwt, { nonce });

test("OIDC-01 the full real flow: begin -> redirect -> code exchange with PKCE -> signed ID token verified -> identity", async () => {
  const w = world(); const { b, u, code } = await w.login();
  assert.equal(u.searchParams.get("code_challenge_method"), "S256"); assert.equal(u.searchParams.get("response_type"), "code"); assert.equal(u.searchParams.get("scope"), "openid");
  assert.notEqual(u.searchParams.get("code_challenge"), b.pending.codeVerifier, "the verifier itself is never sent to the authorize endpoint");
  const r = await w.client.complete(b.pending, { code, state: b.pending.state }); assert.equal(r.ok, true, JSON.stringify(r));
  const id = identityFromClaims(r.claims); assert.equal(id.ok, true); assert.equal(id.entraObjectId, OID); assert.equal(id.entraTenantId, TID);
  assert.deepEqual(ALLOWED_ALGS, ["RS256"]);
});
test("OIDC-02 the code is single-use at the provider, and a wrong PKCE verifier is really rejected", async () => {
  const w = world(); const a = await w.login(); const p = { code: a.code, state: a.b.pending.state };
  assert.equal((await w.client.complete(a.b.pending, p)).ok, true); const again = await w.client.complete(a.b.pending, p); assert.equal(again.ok, false); assert.equal(again.reason, "token_response_invalid");
  const c = await w.login(); const forged = { ...c.b.pending, codeVerifier: "x".repeat(60) }; assert.equal((await w.client.complete(forged, { code: c.code, state: c.b.pending.state })).reason, "token_response_invalid", "PKCE verifier mismatch: the provider refuses the code");
});
test("OIDC-03 callback refusals: wrong/missing state, provider error, expired or missing pending, missing code, endpoint down", async () => {
  const w = world(); const { b, code } = await w.login();
  assert.equal((await w.client.complete(b.pending, { code, state: "other" })).reason, "state_mismatch");
  assert.equal((await w.client.complete(b.pending, { code })).reason, "state_mismatch");
  assert.equal((await w.client.complete(b.pending, { error: "access_denied", state: b.pending.state })).reason, "provider_error");
  assert.equal((await w.client.complete(b.pending, { state: b.pending.state })).reason, "code_missing");
  assert.equal((await w.client.complete(null, { code, state: "x" })).reason, "no_pending_login"); assert.equal((await w.client.complete({ ...b.pending, nonce: "" }, { code, state: b.pending.state })).reason, "no_pending_login");
  assert.equal((await w.client.complete(b.pending, null)).reason, "bad_callback");
  w.clock.t += 10 * 60_000 + 1; assert.equal((await w.client.complete(b.pending, { code, state: b.pending.state })).reason, "pending_expired");
  const w2 = world(); const l = await w2.login(); w2.clock.t += 10 * 60_000; w2.idp.codes.clear(); assert.equal((await w2.client.complete(l.b.pending, { code: l.code, state: l.b.pending.state })).reason, "token_response_invalid", "at exactly the TTL the pending is still valid; the provider then refuses the cleared code");
  const w3 = world(); const m = await w3.login(); const c2 = createOidcClient({ issuer: ISS, clientId: CLIENT, redirectUri: REDIR, getJson: async () => { throw new Error("down"); }, postForm: async () => ({}), now: () => w3.clock.t }); assert.equal((await c2.complete(m.b.pending, { code: m.code, state: m.b.pending.state })).reason, "discovery_failed");
});
test("OIDC-04 attacks on the token: alg none, HS256 keyed with the public key, other algs, wrong key, tampered payload, truncated, junk", async () => {
  const w = world(); const C = w.goodClaims();
  assert.equal((await verify(w, sign(K1, C))).ok, true, "non-vacuity: the genuine token is accepted");
  assert.equal((await verify(w, sign(K1, C, {}, { alg: "none", sigPatch: () => "AAAA" }))).reason, "alg_not_allowed"); assert.equal((await verify(w, sign(K1, C, {}, { alg: "none" }))).ok, false, "alg none with an empty signature is refused too");
  assert.equal((await verify(w, sign(K1, C, {}, { alg: "HS256" }))).reason, "alg_not_allowed");
  for (const alg of ["RS384", "RS512", "ES256", "PS256", "rs256", "", "None"]) assert.equal((await verify(w, sign(K1, C, {}, { alg }))).reason, "alg_not_allowed", alg);
  assert.equal((await verify(w, sign(EVIL, C))).reason, "signature_invalid", "signed by a different key under the same kid");
  const t = sign(K1, C), [h, p, s] = t.split("."); const p2 = b64u(JSON.stringify({ ...C, sub: "admin" }));
  assert.equal((await verify(w, h + "." + p2 + "." + s)).reason, "signature_invalid");
  for (const bad of ["", "a.b", "a.b.c.d", "...", t.slice(0, -5), h + "." + p + ".", "not a jwt", null, undefined, 7, {}, "x".repeat(17000)]) assert.ok(["token_malformed", "alg_not_allowed"].includes((await verify(w, bad)).reason), String(bad).slice(0, 20));
});
test("OIDC-05 the signature must be in canonical base64url (altered spellings of one signature are refused)", async () => {
  const w = world(); const C = w.goodClaims(); const t = sign(K1, C), s = t.split(".")[2]; const last = s[s.length - 1]; let aliases = 0;
  for (const c of "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") { if (c === last) continue; const alt = s.slice(0, -1) + c; if (Buffer.from(alt, "base64url").equals(Buffer.from(s, "base64url"))) { aliases++; assert.equal((await verify(w, t.slice(0, -s.length) + alt)).reason, "token_malformed"); } }
  assert.ok(aliases >= 1 || s.length * 6 % 8 === 0, "non-vacuity: this signature length has spare bits"); assert.equal((await verify(w, t + "=")).reason, "token_malformed"); assert.equal((await verify(w, t.replace(/\.([^.]+)$/, ".$1\n"))).reason, "token_malformed");
});
test("OIDC-06 header attacks: jku/jwk/x5u/x5c/crit are refused and never followed; missing kid; unknown kid", async () => {
  const w = world(); const C = w.goodClaims(); await verify(w, sign(K1, C)); const gets = w.calls.get.length;
  for (const h of [{ jku: "https://evil.test/keys" }, { jwk: K1.jwk }, { x5u: "https://evil.test/c" }, { x5c: ["AAAA"] }, { crit: ["exp"] }]) assert.equal((await verify(w, sign(K1, C, h))).reason, "header_not_allowed", Object.keys(h)[0]);
  assert.equal(w.calls.get.length, gets, "a refused header causes no fetch");
  const noKid = sign(K1, C, { kid: undefined }); assert.equal((await verify(w, noKid)).reason, "kid_missing"); assert.equal((await verify(w, sign(K1, C, { kid: 5 }))).reason, "kid_missing");
  assert.equal((await verify(w, sign({ ...K1, kid: "ghost" }, C))).reason, "key_unknown");
});
test("OIDC-07 claims: iss, aud (string/array/azp), exp with skew boundary, iat future, too old, nbf, nonce, sub", async () => {
  const w = world(); const n = Math.floor(w.clock.t / 1000); const ok = (extra) => verify(w, sign(K1, w.goodClaims(extra)));
  assert.equal((await ok({ iss: ISS + "/" })).reason, "iss_mismatch"); assert.equal((await ok({ iss: undefined })).reason, "iss_mismatch");
  assert.equal((await ok({ aud: "other" })).reason, "aud_mismatch"); assert.equal((await ok({ aud: [] })).reason, "aud_mismatch"); assert.equal((await ok({ aud: undefined })).reason, "aud_mismatch"); assert.equal((await ok({ aud: [7] })).reason, "aud_mismatch");
  assert.equal((await ok({ aud: [CLIENT, "x"] })).reason, "azp_mismatch"); assert.equal((await ok({ aud: [CLIENT, "x"], azp: "x" })).reason, "azp_mismatch"); assert.equal((await ok({ aud: [CLIENT, "x"], azp: CLIENT })).ok, true); assert.equal((await ok({ aud: [CLIENT] })).ok, true);
  assert.equal((await ok({ azp: "someone-else" })).reason, "azp_mismatch");
  assert.equal((await ok({ exp: n - 59 })).ok, true, "expired 59 s ago: inside the 60 s skew"); assert.equal((await ok({ exp: n - 60 })).reason, "expired", "exactly at the skew edge: refused"); assert.equal((await ok({ exp: n - 3600 })).reason, "expired");
  assert.equal((await ok({ exp: "9999999999" })).reason, "expired"); assert.equal((await ok({ exp: undefined })).reason, "expired"); assert.equal((await ok({ exp: NaN })).reason, "expired");
  assert.equal((await ok({ iat: n + 59, exp: n + 3600 })).ok, true); assert.equal((await ok({ iat: n + 61 })).reason, "iat_in_future"); assert.equal((await ok({ iat: undefined })).reason, "iat_in_future");
  assert.equal((await ok({ iat: n - 86400 - 1, exp: n + 3600 })).reason, "token_too_old");
  assert.equal((await ok({ nbf: n + 59 })).ok, true); assert.equal((await ok({ nbf: n + 61 })).reason, "not_yet_valid"); assert.equal((await ok({ nbf: "x" })).reason, "not_yet_valid");
  assert.equal((await ok({ nonce: "other" })).reason, "nonce_mismatch"); assert.equal((await ok({ nonce: undefined })).reason, "nonce_mismatch"); assert.equal((await w.client.verifyIdToken(sign(K1, w.goodClaims()), { nonce: "" })).reason, "nonce_mismatch"); assert.equal((await w.client.verifyIdToken(sign(K1, w.goodClaims()), {})).reason, "nonce_mismatch"); assert.equal((await w.client.verifyIdToken(sign(K1, w.goodClaims()))).reason, "nonce_mismatch");
  assert.equal((await ok({ sub: undefined })).reason, "sub_missing"); assert.equal((await ok({ sub: "" })).reason, "sub_missing"); assert.equal((await ok({ sub: "s".repeat(256) })).reason, "sub_missing");
});
test("OIDC-08 key rotation: an unknown kid causes ONE rate-limited refetch; a rotated-in key then verifies; a withdrawn key stops verifying; hammering does not hammer the provider", async () => {
  const w = world(); const C = w.goodClaims(); assert.equal((await verify(w, sign(K1, C))).ok, true);
  w.idp.keys = [K1, K2]; assert.equal((await verify(w, sign(K2, C))).reason, "key_unknown", "inside the 30 s refetch limit the new key is not yet fetched");
  w.clock.t += 31_000; const C2 = w.goodClaims(); assert.equal((await verify(w, sign(K2, C2))).ok, true, "after the limit one refetch finds the rotated-in key");
  w.idp.keys = [K2]; w.clock.t += 31_000; assert.equal((await verify(w, sign(K1, w.goodClaims()))).ok, true, "inside the cache TTL a withdrawn key still verifies (bounded, documented)"); w.clock.t += 10 * 60_000; const C3 = w.goodClaims(); assert.equal((await verify(w, sign(K1, C3))).reason, "key_unknown", "the old key was withdrawn: refetched, gone, refused");
  const before = w.calls.get.filter((u) => u.endsWith("/keys")).length; for (let i = 0; i < 50; i++) await verify(w, sign({ ...K1, kid: "ghost" + i }, C3));
  assert.ok(w.calls.get.filter((u) => u.endsWith("/keys")).length - before <= 1, "50 unknown kids -> at most one refetch");
});
test("OIDC-09 weak or wrong keys in the key set are never used: RSA 1024, EC, wrong alg/use, malformed", async () => {
  const w = world(); const C = w.goodClaims();
  w.idp.keys = [SMALL, { kid: "ec", jwk: { kty: "EC", crv: "P-256", x: "AA", y: "AA", kid: "ec" } }, { kid: "enc", jwk: { ...K1.jwk, kid: "enc", use: "enc" } }, { kid: "alg", jwk: { ...K1.jwk, kid: "alg", alg: "RS512" } }, { kid: "bad", jwk: { kty: "RSA", n: "!!", e: "AQAB", kid: "bad" } }];
  for (const k of ["small", "ec", "enc", "alg", "bad"]) assert.equal((await verify(w, sign({ ...K1, kid: k }, C))).reason, "key_unknown", k);
  w.clock.t += 31_000; w.idp.keys = [{ kid: "kty", jwk: { ...K1.jwk, kid: "kty", kty: "EC" } }, { kid: "oct", jwk: { ...K1.jwk, kid: "oct", kty: "oct" } }];
  const C8 = w.goodClaims(); for (const k of ["kty", "oct"]) assert.equal((await verify(w, sign({ ...K1, kid: k }, C8))).reason, "key_unknown", "a JWK with RSA numbers but another kty is not an RSA key: " + k);
  const sk = { ...SMALL }; assert.equal((await verify(w, sign(sk, C))).reason, "key_unknown", "a genuinely signed token under a 1024-bit key is refused");
});
test("OIDC-09b size and audience edge cases: a validly signed oversize token is refused; an audience array that does not contain our client is refused", async () => {
  const w = world(); const big = sign(K1, w.goodClaims({ pad: "x".repeat(17000) })); assert.ok(big.length > 16384); assert.equal((await verify(w, big)).reason, "token_malformed");
  assert.equal((await verify(w, sign(K1, w.goodClaims({ aud: ["not-us"] })))).reason, "aud_mismatch"); assert.equal((await verify(w, sign(K1, w.goodClaims({ aud: ["a", "b"], azp: CLIENT })))).reason, "aud_mismatch");
  assert.equal((await verify(w, sign(K1, w.goodClaims()))).ok, true, "non-vacuity");
});
test("OIDC-10 discovery: issuer mismatch, non-https endpoints, unreachable provider and a provider that does not offer RS256 all fail closed", async () => {
  const w = world(); w.idp.issuerDoc = "https://evil.test/v2.0"; assert.equal((await w.client.begin()).reason, "discovery_failed");
  const w2 = world(); w2.idp.tokenEndpoint = "http://login.example.test/token"; assert.equal((await w2.client.begin()).reason, "discovery_failed");
  const mk = (doc) => createOidcClient({ issuer: ISS, clientId: CLIENT, redirectUri: REDIR, getJson: async () => doc, postForm: async () => ({}) });
  const ep = { authorization_endpoint: "https://a.test/a", token_endpoint: "https://a.test/t", jwks_uri: "https://a.test/k" };
  assert.equal((await mk({ issuer: ISS, ...ep }).begin()).ok, true, "non-vacuity");
  for (const bad of [null, "x", [], { issuer: ISS }, { issuer: ISS, ...ep, jwks_uri: "javascript:alert(1)" }, { issuer: ISS, ...ep, id_token_signing_alg_values_supported: ["ES256"] }, { issuer: ISS, ...ep, authorization_endpoint: "https://u:p@a.test/a" }]) assert.equal((await mk(bad).begin()).reason, "discovery_failed", JSON.stringify(bad));
  assert.equal((await createOidcClient({ issuer: ISS, clientId: CLIENT, redirectUri: REDIR, getJson: async () => { throw new Error("x"); }, postForm: async () => ({}) }).begin()).reason, "discovery_failed");
});
test("OIDC-11 token endpoint answers: errors, junk, non-object, thrown -> refused; and a token for another nonce/audience from the endpoint is refused", async () => {
  const w = world(); const { b, code } = await w.login();
  for (const resp of [null, "x", [], {}, { id_token: "" }, { id_token: 5 }, { error: "invalid_grant" }]) { const c = createOidcClient({ issuer: ISS, clientId: CLIENT, redirectUri: REDIR, getJson: w.client && (async (u) => (u.endsWith("keys") ? { keys: [K1.jwk] } : { issuer: ISS, authorization_endpoint: "https://a.test/a", token_endpoint: "https://a.test/t", jwks_uri: "https://a.test/keys" })), postForm: async () => resp, now: () => w.clock.t }); assert.equal((await c.complete(b.pending, { code, state: b.pending.state })).reason, "token_response_invalid", JSON.stringify(resp)); }
  const c = createOidcClient({ issuer: ISS, clientId: CLIENT, redirectUri: REDIR, getJson: async (u) => (u.endsWith("keys") ? { keys: [K1.jwk] } : { issuer: ISS, authorization_endpoint: "https://a.test/a", token_endpoint: "https://a.test/t", jwks_uri: "https://a.test/keys" }), postForm: async () => { throw new Error("net"); }, now: () => w.clock.t });
  assert.equal((await c.complete(b.pending, { code, state: b.pending.state })).reason, "token_endpoint_unreachable");
  w.idp.claimsOverride = { aud: "someone-else" }; const l = await w.login(); assert.equal((await w.client.complete(l.b.pending, { code: l.code, state: l.b.pending.state })).reason, "aud_mismatch", "a validly signed token for another audience, delivered through the real flow");
  w.idp.claimsOverride = {}; w.idp.signWith = EVIL; const l2 = await w.login(); assert.equal((await w.client.complete(l2.b.pending, { code: l2.code, state: l2.b.pending.state })).reason, "signature_invalid");
});
test("OIDC-12 identity: e-mail is never an identity; oid and tid must be GUIDs; configuration and limits are validated", async () => {
  assert.equal(identityFromClaims({ iss: ISS, sub: "s", email: "a@b.c" }).reason, "identity_claims_missing");
  for (const bad of [{ oid: "x", tid: TID }, { oid: OID, tid: "x" }, { oid: OID }, { tid: TID }, null, "x", { oid: OID + "0", tid: TID }]) assert.equal(identityFromClaims({ iss: ISS, sub: "s", ...bad }).reason, "identity_claims_missing");
  assert.equal(identityFromClaims({ iss: ISS, sub: "s", oid: OID.toUpperCase(), tid: TID }).entraObjectId, OID, "normalised to lower case");
  const base = { issuer: ISS, clientId: CLIENT, redirectUri: REDIR, getJson: async () => ({}), postForm: async () => ({}) };
  assert.doesNotThrow(() => createOidcClient(base));
  for (const bad of [{ issuer: "http://x.test/v2" }, { issuer: ISS + "/" }, { clientId: "" }, { redirectUri: "http://evil.test/cb" }, { getJson: null }, { postForm: undefined }, { limits: { clockSkewMs: -1 } }, { limits: { pendingTtlMs: 1.5 } }]) assert.throws(() => createOidcClient({ ...base, ...bad }), /oidc:/, JSON.stringify(Object.keys(bad)));
  assert.throws(() => createOidcClient(null), /oidc:/); assert.doesNotThrow(() => createOidcClient({ ...base, redirectUri: "http://localhost:3000/cb" }));
});
test("OIDC-13 the module is built on the side: nothing outside tests imports it, and it imports only node:crypto", async () => {
  const fs = await import("node:fs"), path = await import("node:path");
  const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => e.name === "node_modules" || e.name === ".git" || e.name === "tests" || e.name === "scenario-gym" || e.name === "docs" ? [] : e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]);
  const users = walk(".").filter((f) => /\.(m?js|html)$/.test(f) && !f.endsWith("lib/identity/oidc.mjs") && /(?:from\s*|import\s*\(\s*|require\s*\(\s*|import\s+)["'][^"']*oidc(?:\.m?js)?["']/i.test(fs.readFileSync(f, "utf8")));
  assert.deepEqual(users, [], "no production file imports the oidc module (mentions in comments are fine; imports are the wiring)");
  const src = fs.readFileSync("lib/identity/oidc.mjs", "utf8"); assert.deepEqual([...src.matchAll(/^import .* from "([^"]+)"/gm)].map((m) => m[1]), ["node:crypto"]);
});
