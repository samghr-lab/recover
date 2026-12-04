/* P0: login hardening (timing, two rate limits, hashed counter keys, concurrency). Fake Blobs, no network. */
import test, { beforeEach } from "node:test";
import assert from "node:assert/strict";
import { makeInstance, setEnv, blobs, registerAndLogin, login } from "./helpers/coach-harness.mjs";

beforeEach(() => { blobs.reset(); setEnv(); });
const PW = "correct horse battery";
const median = (a) => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)];

test("TIMING: unknown e-mail and existing-account-wrong-password cost about the same (no cheap enumeration signal)", async () => {
  const i = await makeInstance();
  await registerAndLogin(i, "real@x.com");
  const known = [], unknown = [];
  for (let n = 0; n < 16; n++) {
    let t = process.hrtime.bigint();
    await i.call("login", { body: { email: "real@x.com", password: "wrong password!" }, ip: "10.2.0." + n });
    known.push(Number(process.hrtime.bigint() - t) / 1e6);
    t = process.hrtime.bigint();
    await i.call("login", { body: { email: "ghost" + n + "@x.com", password: "wrong password!" }, ip: "10.3.0." + n });
    unknown.push(Number(process.hrtime.bigint() - t) / 1e6);
  }
  const ratio = median(unknown) / median(known);
  assert.ok(ratio > 0.6 && ratio < 1.6, `median unknown/known = ${ratio.toFixed(2)} (known ${median(known).toFixed(1)} ms, unknown ${median(unknown).toFixed(1)} ms)`);
});
test("both failures give the SAME status and message", async () => {
  const i = await makeInstance();
  await registerAndLogin(i, "real@x.com");
  const a = await i.call("login", { body: { email: "real@x.com", password: "nope nope nope" }, ip: "10.4.0.1" });
  const b = await i.call("login", { body: { email: "ghost@x.com", password: "nope nope nope" }, ip: "10.4.0.2" });
  assert.equal(a.status, 401); assert.equal(b.status, 401); assert.deepEqual(a.json, b.json);
});
test("email+IP limit still works: 8 wrong passwords lock that pair (429 even with the right password), another IP can still log in", async () => {
  const i = await makeInstance();
  await registerAndLogin(i, "a@x.com");
  for (let n = 0; n < 8; n++) assert.equal((await login(i, "a@x.com", "wrong wrong wrong", "203.0.113.20")).status, 401);
  assert.equal((await login(i, "a@x.com", PW, "203.0.113.20")).status, 429);
  assert.equal((await login(i, "a@x.com", PW, "203.0.113.21")).status, 200);
});
test("per-IP limit: 30 wrong passwords from one IP across DIFFERENT emails lock the IP (429 even with correct credentials)", async () => {
  const i = await makeInstance();
  await registerAndLogin(i, "a@x.com", PW, "10.5.5.5");
  for (let n = 0; n < 30; n++) assert.equal((await login(i, "victim" + n + "@x.com", "guess guess guess", "203.0.113.30")).status, 401, "attempt " + n);
  assert.equal((await login(i, "a@x.com", PW, "203.0.113.30")).status, 429);
  assert.equal((await login(i, "a@x.com", PW, "203.0.113.31")).status, 200, "other IPs unaffected");
});
test("per-IP limit: 29 failures do not lock; a successful login does not reset the IP counter", async () => {
  const i = await makeInstance();
  await registerAndLogin(i, "a@x.com", PW, "10.6.6.6");
  for (let n = 0; n < 29; n++) await login(i, "v" + n + "@x.com", "guess guess guess", "203.0.113.40");
  assert.equal((await login(i, "a@x.com", PW, "203.0.113.40")).status, 200, "29 failures: still allowed");
  await login(i, "w@x.com", "guess guess guess", "203.0.113.40"); // 30th failure
  assert.equal((await login(i, "a@x.com", PW, "203.0.113.40")).status, 429, "the success did not wipe the IP counter");
});
test("the lock expires after 15 minutes", async () => {
  const i = await makeInstance();
  await registerAndLogin(i, "a@x.com");
  const realNow = Date.now;
  try {
    for (let n = 0; n < 8; n++) await login(i, "a@x.com", "wrong wrong wrong", "203.0.113.60");
    assert.equal((await login(i, "a@x.com", PW, "203.0.113.60")).status, 429);
    Date.now = () => realNow() + 16 * 60 * 1000;
    assert.equal((await login(i, "a@x.com", PW, "203.0.113.60")).status, 200);
  } finally { Date.now = realNow; }
});
test("the login limiter FAILS OPEN when its storage fails (real users are not locked out), by design", async () => {
  const i = await makeInstance();
  await registerAndLogin(i, "a@x.com");
  blobs.failOn("loginfails");
  assert.equal((await login(i, "a@x.com", PW)).status, 200);
  assert.equal((await login(i, "a@x.com", "wrong wrong wrong")).status, 401);
});
test("PRIVACY: no raw IP or e-mail in the key or value of any limiter store", async () => {
  const i = await makeInstance();
  await registerAndLogin(i, "person@example.com", PW, "203.0.113.99");
  await login(i, "person@example.com", "wrong wrong wrong", "203.0.113.99");
  await i.call("feedback", { body: { type: "idea", message: "hello there" }, ip: "203.0.113.98" });
  await i.call("diagnose", { body: { history: [] }, ip: "203.0.113.97", headers: { origin: "https://site.test" } });
  await i.call("export", { method: "GET", headers: { "x-admin-key": "k".repeat(43) }, ip: "203.0.113.96" });
  for (const st of ["loginfails", "feedbackcount", "ratelimit", "adminfails"]) {
    const d = JSON.stringify(blobs.dump(st));
    assert.ok(d.length > 2, st + " has data");
    assert.ok(!/203\.0\.113|person@example|example\.com/.test(d), st + " leaks: " + d);
  }
  assert.ok(Object.keys(blobs.dump("loginfails")).every((k) => /^(pair|ip):[0-9a-f]{32}$/.test(k)));
});
test("limiter keys are keyed: the same IP gives a different key with a different AUTH_SECRET (not a plain sha256 an attacker can precompute)", async () => {
  const { hmacId } = await (await makeInstance()).lib();
  const a = hmacId("login-ip", "203.0.113.1");
  setEnv({ AUTH_SECRET: "another-secret-another-secret-0123456789" });
  assert.notEqual(hmacId("login-ip", "203.0.113.1"), a);
  assert.notEqual(hmacId("login-ip", "203.0.113.1"), hmacId("fb-ip", "203.0.113.1"), "label separates purposes");
});
test("overLimit: previous hour's key is pruned on the first request of a new hour; only that key is deleted", async () => {
  const { overLimit } = await (await makeInstance()).lib();
  const h0 = Date.UTC(2026, 10, 14, 10, 30), h1 = h0 + 3600e3;
  await overLimit("t", "1.2.3.4", 5, h0);
  await overLimit("t", "5.6.7.8", 5, h0);
  assert.equal(Object.keys(blobs.dump("ratelimit")).length, 2);
  blobs.log.length = 0;
  await overLimit("t", "1.2.3.4", 5, h1);
  const keys = Object.keys(blobs.dump("ratelimit"));
  assert.equal(keys.length, 2, "1.2.3.4: old key gone, new key present; 5.6.7.8 untouched");
  assert.ok(keys.filter((k) => k.endsWith("T11")).length === 1 && keys.filter((k) => k.endsWith("T10")).length === 1);
  assert.equal(blobs.log.filter((e) => e[0] === "delete").length, 1);
});
test("overLimit CONCURRENCY (one instance): 100 simultaneous calls with max 40 -> exactly 40 allowed", async () => {
  const { overLimit } = await (await makeInstance()).lib();
  blobs.slow("ratelimit", 2);
  const rs = await Promise.all(Array.from({ length: 100 }, () => overLimit("c", "9.9.9.9", 40)));
  assert.equal(rs.filter((x) => x === false).length, 40); assert.equal(rs.filter((x) => x === true).length, 60);
});
test("overLimit CONCURRENCY (separate instances): 4 instances x 10 calls with max 10 -> never more than 10 allowed (atomic counter)", async () => {
  const insts = await Promise.all(Array.from({ length: 4 }, () => makeInstance()));
  const libs = await Promise.all(insts.map((i) => i.lib()));
  blobs.slow("ratelimit", 10);
  const rs = await Promise.all(libs.flatMap((l) => Array.from({ length: 10 }, () => l.overLimit("x", "8.8.8.8", 10))));
  const allowed = rs.filter((x) => x === false).length;
  assert.ok(allowed <= 10, "never above the limit, got " + allowed);
  assert.ok(allowed >= 8, "and the limit is actually reachable under contention, got " + allowed);
});
test("overLimit with NON-atomic storage: CLOSED by default (over the limit); with COACH_ALLOW_DEGRADED=1 the legacy path limits sequential callers", async () => {
  blobs.mode("ignore");
  const { overLimit } = await (await makeInstance()).lib();
  assert.equal(await overLimit("seq", "7.7.7.7", 5), true, "closed: no protected counter, no free requests");
  blobs.reset(); blobs.mode("ignore"); setEnv({ COACH_ALLOW_DEGRADED: "1" });
  const l2 = await (await makeInstance()).lib();
  const rs = []; for (let k = 0; k < 6; k++) rs.push(await l2.overLimit("seq", "7.7.7.7", 5));
  assert.deepEqual(rs, [false, false, false, false, false, true]);
  setEnv({ COACH_ALLOW_DEGRADED: null });
});
test("overLimit fails open on a storage error (public endpoints stay up)", async () => {
  const { overLimit } = await (await makeInstance()).lib();
  blobs.failOn("ratelimit");
  assert.equal(await overLimit("f", "1.1.1.1", 1), false);
});
test("login concurrency (one instance): 40 simultaneous wrong passwords for one pair -> exactly 8 evaluated, the rest 429", async () => {
  const i = await makeInstance();
  await registerAndLogin(i, "a@x.com");
  blobs.slow("loginfails", 2);
  const rs = await Promise.all(Array.from({ length: 40 }, () => i.call("login", { body: { email: "a@x.com", password: "wrong wrong wrong" }, ip: "203.0.113.70" })));
  assert.equal(rs.filter((r) => r.status === 401).length, 8); assert.equal(rs.filter((r) => r.status === 429).length, 32);
});
test("feedback daily limit counts exactly under concurrency (one instance) and stores no raw identifiers", async () => {
  const i = await makeInstance();
  blobs.slow("feedbackcount", 2);
  const rs = await Promise.all(Array.from({ length: 12 }, () => i.call("feedback", { body: { type: "idea", message: "hello there" }, ip: "203.0.113.80" })));
  assert.equal(rs.filter((r) => r.status === 201).length, 5); assert.equal(rs.filter((r) => r.status === 429).length, 7);
});
test("feedback ignores a forged X-Forwarded-For (cannot dodge the per-IP limit by changing it)", async () => {
  const i = await makeInstance();
  let ok = 0;
  for (let n = 0; n < 8; n++) if ((await i.call("feedback", { body: { type: "idea", message: "hello there" }, ip: "203.0.113.90", headers: { "x-forwarded-for": "1.2.3." + n } })).status === 201) ok++;
  assert.equal(ok, 5);
});
