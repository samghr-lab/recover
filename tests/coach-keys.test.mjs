/* Signing key: COACH_SESSION_SECRET signs login tokens. COACH_RESET_SECRET is OBSOLETE since F2 (reset links are opaque stored tokens, nothing signed). Fake Blobs, no network.
   Proves the code's rules only; the real Netlify variables are set by the owner and must be checked on the deployment. */
import test, { beforeEach } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { makeInstance, setEnv, blobs, captureLogs, adminH, auth, registerAndLogin, login, AUTH_SECRET, SESSION_SECRET, RESET_SECRET, ADMIN_KEY } from "./helpers/coach-harness.mjs";

globalThis.fetch = async () => new Response("{}", { status: 200 });
beforeEach(() => { blobs.reset(); setEnv(); });
const PW = "correct horse battery";
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const signWith = (secret, o) => { const p = b64(o); return p + "." + crypto.createHmac("sha256", secret).update(p).digest("base64url"); };
const svOf = (t) => JSON.parse(Buffer.from(t.split(".")[0], "base64url").toString()).sv;
const sessionPayload = (email, sv) => ({ v: 2, email, sv, exp: Date.now() + 3600e3 });
const resetPayload = (hash, email = "a@x.com") => ({ t: "reset", email, h: String(hash).slice(0, 16), exp: Date.now() + 3600e3 });
const verifyStatus = async (i, token) => (await i.call("verify", { body: {}, headers: auth(token) })).status; // POST /api/verify
const progressStatus = async (i, token) => (await i.call("progress", { method: "GET", headers: auth(token) })).status;
const newResetLink = async (i, email = "a@x.com") => new URLSearchParams(new URL((await i.call("reset", { method: "GET", query: `?email=${email}&confirm=1`, headers: adminH() })).json.link).hash.slice(1)).get("reset");

test("signingKeyProblem: missing, weak or reused secrets are all refused", async () => {
  const { signingKeyProblem: p } = await (await makeInstance()).lib();
  assert.equal(p("session"), null);
  setEnv({ COACH_SESSION_SECRET: null }); assert.equal(p("session"), "missing");
  setEnv({ COACH_SESSION_SECRET: "short-secret" }); assert.equal(p("session"), "too_short");
  setEnv({ COACH_SESSION_SECRET: crypto.randomBytes(16).toString("hex") }); assert.equal(p("session"), "too_short", "only 16 bytes");
  setEnv({ COACH_SESSION_SECRET: "a".repeat(64) }); assert.equal(p("session"), "low_variety");
  setEnv({ COACH_SESSION_SECRET: AUTH_SECRET }); assert.equal(p("session"), "not_independent", "same as AUTH_SECRET");
  setEnv({ COACH_SESSION_SECRET: ADMIN_KEY }); assert.equal(p("session"), "not_independent", "same as ADMIN_KEY");
});

test("a SESSION token signed with the wrong key is rejected everywhere (obsolete reset key, AUTH_SECRET = the old key, admin key, random key)", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  const sv = svOf(l.token);
  for (const [label, key] of [["obsolete reset key", RESET_SECRET], ["AUTH_SECRET (old signing key)", AUTH_SECRET], ["ADMIN_KEY", ADMIN_KEY], ["random", crypto.randomBytes(32).toString("base64url")]]) {
    const t = signWith(key, sessionPayload("a@x.com", sv)); // a REAL session version, so only the signature can be what rejects it
    assert.equal(await progressStatus(i, t), 401, label + " /progress");
    assert.equal(await verifyStatus(i, t), 401, label + " /verify");
    assert.equal((await i.call("sessions", { body: { action: "logout_all" }, headers: auth(t) })).status, 401, label + " /sessions");
  }
  assert.equal(await progressStatus(i, signWith(SESSION_SECRET, sessionPayload("a@x.com", sv))), 200, "control: the right key works");
});
test("forged or unknown reset tokens are rejected and change nothing (old signed formats under any key, random 256-bit values, wrong shapes)", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "a@x.com");
  const hash = blobs.dump("users")["a@x.com"].hash;
  const snap = () => JSON.stringify([blobs.dump("users"), blobs.dump("resettok")]);
  const before = snap();
  const candidates = [
    signWith(SESSION_SECRET, resetPayload(hash)), signWith(AUTH_SECRET, resetPayload(hash)), signWith(RESET_SECRET, resetPayload(hash)),
    crypto.randomBytes(32).toString("base64url"), crypto.randomBytes(32).toString("hex"), "A".repeat(43), "", "short", 5, null, ["x"], { a: 1 },
    crypto.randomBytes(33).toString("base64url"), crypto.randomBytes(32).toString("base64url") + "=",
  ];
  for (const t of candidates) {
    const r = await i.call("reset-password", { body: { token: t, password: "a brand new password" } });
    assert.equal(r.status, 400, JSON.stringify(t));
  }
  assert.equal(snap(), before, "nothing written by any of them");
  assert.equal((await login(i, "a@x.com", PW)).status, 200, "the password was never changed by those attempts");
  assert.equal((await i.call("reset-password", { body: { token: await newResetLink(i), password: "a brand new password" } })).status, 200, "control: a real link works");
});

test("OLD password-reset links (signed with AUTH_SECRET before this change) fail; a new link works; the account is untouched", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "a@x.com");
  const usersBefore = JSON.stringify(blobs.dump("users"));
  const hash = blobs.dump("users")["a@x.com"].hash;
  const oldLink = signWith(AUTH_SECRET, resetPayload(hash)); // exactly the old format and the old key
  const r = await i.call("reset-password", { body: { token: oldLink, password: "a brand new password" } });
  assert.equal(r.status, 400); assert.match(r.json.error, /invalid, expired or already used/);
  assert.equal(JSON.stringify(blobs.dump("users")), usersBefore, "nothing written");
  const fresh = await newResetLink(i);
  assert.equal((await i.call("reset-password", { body: { token: fresh, password: "a brand new password" } })).status, 200);
});
test("OLD session tokens (AUTH_SECRET-signed, even with a valid v2 payload) fail on the /verify route and on the others", async () => {
  const i = await makeInstance(); const l0 = await registerAndLogin(i, "a@x.com");
  const old = signWith(AUTH_SECRET, sessionPayload("a@x.com", svOf(l0.token)));
  assert.equal(await verifyStatus(i, old), 401);
  const preV2 = signWith(AUTH_SECRET, { email: "a@x.com", exp: Date.now() + 3600e3 });
  assert.equal(await verifyStatus(i, preV2), 401);
  for (const ep of ["progress"]) assert.equal(await progressStatus(i, old), 401, ep);
});
test("/verify (POST) accepts a current session, rejects a revoked one, and rejects a reset token", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  assert.equal(await verifyStatus(i, l.token), 400, "authenticated: reaches the 'practice first' rule, not 401");
  assert.equal(await verifyStatus(i, await newResetLink(i)), 401, "a reset token is not a session");
  await i.call("sessions", { body: { action: "logout_all" }, headers: auth(l.token) });
  assert.equal(await verifyStatus(i, l.token), 401, "revoked");
  assert.equal((await i.call("verify", { method: "GET", query: "?id=VD-2026-AAAAAA" })).status, 404, "the public GET check needs no login and still works");
});

test("a reset token cannot authenticate as a user session, and a session token cannot be used as a reset token", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  const rt = await newResetLink(i);
  assert.equal(await progressStatus(i, rt), 401); assert.equal(await verifyStatus(i, rt), 401);
  assert.equal((await i.call("bonus", { body: { action: "x" }, headers: auth(rt) })).status, 401);
  assert.equal((await i.call("sessions", { body: { action: "logout_all" }, headers: auth(rt) })).status, 401);
  assert.equal((await i.call("reset-password", { body: { token: l.token, password: "a brand new password" } })).status, 400);
  assert.equal((await login(i, "a@x.com", PW)).status, 200, "still the old password");
});
test("a reset token and a session token never cross over, whatever key signs them", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  const hash = blobs.dump("users")["a@x.com"].hash;
  assert.equal(await progressStatus(i, signWith(SESSION_SECRET, resetPayload(hash))), 401, "reset payload under the session key is not a login");
  for (const key of [SESSION_SECRET, RESET_SECRET]) assert.equal((await i.call("reset-password", { body: { token: signWith(key, sessionPayload("a@x.com", svOf(l.token))), password: "a brand new password" } })).status, 400, "a session payload is not a reset token");
});

test("NO FALLBACK: without COACH_SESSION_SECRET nobody can log in or use a session, even if AUTH_SECRET is set", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  for (const bad of [null, "", "weak", AUTH_SECRET]) {
    setEnv({ COACH_SESSION_SECRET: bad });
    const { result: r, logs } = await captureLogs(() => i.call("login", { body: { email: "a@x.com", password: PW }, ip: "10.0.0." + Math.floor(Math.random() * 200) }));
    assert.equal(r.status, 500, String(bad)); assert.match(r.json.error, /ref [0-9a-f]{8}/);
    assert.ok(!/COACH_SESSION_SECRET|missing|too_short/.test(r.text), "the caller learns nothing about the configuration");
    assert.ok(logs.some((x) => /COACH_SESSION_SECRET is/.test(x)), "the log names the variable and the reason");
    assert.ok(!logs.join("\n").includes(AUTH_SECRET) && !logs.join("\n").includes(RESET_SECRET) && !logs.join("\n").includes(SESSION_SECRET));
    assert.equal(await progressStatus(i, l.token), 401, "an already-issued token is not accepted while the key is unusable");
    assert.equal(await progressStatus(i, signWith(AUTH_SECRET, sessionPayload("a@x.com", svOf(l.token)))), 401, "no fallback to AUTH_SECRET");
  }
  setEnv(); assert.equal(await progressStatus(i, l.token), 200, "once the key is right again the same token works");
});
test("COACH_RESET_SECRET is OBSOLETE: reset links work whether it is missing, weak, equal to other secrets or still set; rotating the session key does not touch pending links", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  const link = await newResetLink(i);
  for (const v of [null, "weak", AUTH_SECRET, SESSION_SECRET, crypto.randomBytes(32).toString("base64url")]) {
    setEnv({ COACH_RESET_SECRET: v });
    const made = await i.call("reset", { method: "GET", query: "?email=a@x.com&confirm=1", headers: adminH() });
    assert.equal(made.status, 200, String(v)); assert.match(made.json.link, /\/coach\/#reset=[A-Za-z0-9_-]{43}$/);
  }
  setEnv();
  assert.equal(await progressStatus(i, l.token), 200, "sessions unaffected by the old variable");
  setEnv({ COACH_SESSION_SECRET: crypto.randomBytes(32).toString("base64url") });
  assert.equal(await progressStatus(i, l.token), 401, "sessions end after a session-key rotation");
  assert.equal((await i.call("reset-password", { body: { token: link, password: "a brand new password" } })).status, 200, "a pending reset link is independent of the session key");
  assert.equal((await login(i, "a@x.com", "a brand new password")).status, 200, "and the user can log in with the new password under the new key");
});

test("MIGRATION keeps every account and all stored user data byte-identical, and users can simply log in again", async () => {
  const i = await makeInstance();
  const l = await registerAndLogin(i, "a@x.com"); await registerAndLogin(i, "b@x.com", PW, "198.51.100.2");
  blobs.put("userdata", "a@x.com", { sessions: [{ ts: "2026-01-01", role: "IT", tech: 7 }], usage: { date: "d", count: 2 }, bonus: { facebook: true }, bonusPending: {}, reports: [{ id: "VD-2026-AAAAAA" }] });
  blobs.put("reports", "VD-2026-AAAAAA", { id: "VD-2026-AAAAAA", name: "Test a" });
  const snap = () => JSON.stringify(["users", "userdata", "reports"].map((s) => blobs.dump(s)));
  const before = snap();
  const oldTokenFromBeforeTheDeploy = signWith(AUTH_SECRET, { email: "a@x.com", exp: Date.now() + 3600e3 }); // old format and old key
  assert.equal(await progressStatus(i, oldTokenFromBeforeTheDeploy), 401);
  assert.equal(await progressStatus(i, signWith(AUTH_SECRET, sessionPayload("a@x.com", svOf(l.token)))), 401);
  await i.call("reset-password", { body: { token: signWith(AUTH_SECRET, resetPayload(blobs.dump("users")["a@x.com"].hash)), password: "a brand new password" } });
  assert.equal(snap(), before, "rejected old tokens and links change nothing");
  const again = await login(i, "a@x.com"); assert.equal(again.status, 200);
  assert.equal(snap(), before, "logging in again changes no account data either");
  assert.equal(await progressStatus(i, again.token), 200);
  assert.equal(JSON.stringify(blobs.dump("users")["a@x.com"]).includes("secret"), false);
  assert.ok(l.token);
});

test("health (owner only) reports whether the signing key is usable and whether storage is atomic, never a secret value", async () => {
  const i = await makeInstance();
  let r = await i.call("health", { method: "GET", headers: adminH() });
  assert.equal(r.json.session_secret, "ok"); assert.equal(r.json.atomic_storage, "ok"); assert.ok(!("reset_secret" in r.json), "the obsolete variable is no longer reported");
  setEnv({ COACH_SESSION_SECRET: "weak" });
  r = await i.call("health", { method: "GET", headers: adminH() });
  assert.equal(r.json.session_secret, "too_short");
  for (const s of [SESSION_SECRET, RESET_SECRET, AUTH_SECRET, ADMIN_KEY]) assert.ok(!r.text.includes(s));
  assert.deepEqual((await i.call("health", { method: "GET" })).json, { ok: true, atomic_storage: "ok" }, "without the admin header only the coarse storage state is revealed");
});
test("the signing keys never appear in any response or log, and redact() hides them by name", async () => {
  const i = await makeInstance();
  const { result, logs } = await captureLogs(async () => {
    const out = []; const l = await registerAndLogin(i, "a@x.com");
    out.push(await i.call("login", { body: { email: "a@x.com", password: "bad bad bad bad" }, ip: "10.9.9.9" }));
    out.push(await i.call("reset-password", { body: { token: await newResetLink(i), password: "short" } }));
    setEnv({ COACH_SESSION_SECRET: "weak" }); out.push(await i.call("login", { body: { email: "a@x.com", password: PW }, ip: "10.9.9.8" })); setEnv();
    out.push(await i.call("progress", { method: "GET", headers: auth(l.token) }));
    return out;
  });
  for (const k of [SESSION_SECRET, RESET_SECRET, AUTH_SECRET]) { for (const r of result) assert.ok(!r.text.includes(k)); assert.ok(!logs.join("\n").includes(k)); }
  const { redact } = await i.lib();
  setEnv({ COACH_RESET_SECRET: RESET_SECRET }); // an owner who has not yet deleted the obsolete variable: its value must still be hidden
  const o = redact(`x ${SESSION_SECRET} y ${RESET_SECRET}`);
  assert.ok(o.includes("[redacted:COACH_SESSION_SECRET]") && o.includes("[redacted:COACH_RESET_SECRET]") && !o.includes(SESSION_SECRET));
});
test("STATIC: no function reads AUTH_SECRET to sign or verify a token", async () => {
  const fs = await import("node:fs");
  const lib = fs.readFileSync("netlify/functions/_lib.js", "utf8");
  const code = lib.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
  const lines = code.split("\n").filter((l) => /AUTH_SECRET/.test(l));
  const allowed = [/if \(\[process\.env\.AUTH_SECRET, process\.env\.ADMIN_KEY\]\.some\(/, /const s = process\.env\.AUTH_SECRET && process\.env\.AUTH_SECRET\.length >= 16/]; // independence check, counter-name hashing
  for (const l of lines) assert.ok(allowed.some((r) => r.test(l)), "unexpected use of AUTH_SECRET: " + l.trim());
  assert.equal(lines.length, 2);
  for (const fn of ["signToken", "verifyToken"]) {
    const m = code.match(new RegExp("(?:export function " + fn + "|const " + fn + " = )[\\s\\S]*?\\n(?:}|};)\\n"));
    assert.ok(m, fn + " found"); assert.ok(!/AUTH_SECRET/.test(m[0]), fn + " must not touch AUTH_SECRET");
  }
});
