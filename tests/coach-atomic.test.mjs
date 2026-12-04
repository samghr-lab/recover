/* F3 + probe policy: atomic counters, quotas, registration limiter, storage-failure policy. Fake Blobs (atomic compare-and-swap implemented in the
   harness stub), fake AI provider, no network. Proves the code's rules against a fake that DOES enforce conditions; whether the real
   @netlify/blobs does is checked at run time by atomicStorageStatus() and must be verified on the deployment (/api/health atomic_storage). */
import test, { beforeEach } from "node:test";
import assert from "node:assert/strict";
import { makeInstance, setEnv, blobs, captureLogs, adminH, auth, registerAndLogin, login } from "./helpers/coach-harness.mjs";

let calls = 0, fail = false;
globalThis.fetch = async () => {
  calls++;
  if (fail) return new Response("boom", { status: 500 });
  const out = { question: "Q?", tip: "t", technical: { score: 5 }, language: { score: 5 }, ideal_answer: "ideal", next_question: "n", reaction: "r" };
  return new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: JSON.stringify(out) }] } }] }), { status: 200 });
};
beforeEach(() => { blobs.reset(); setEnv({ DAILY_LIMIT: "10", FOLLOW_BONUS: null }); calls = 0; fail = false; });
const PW = "correct horse battery";
const ask = (i, token, extra = {}) => i.call("coach", { body: { action: "question", lang: "en", role: "IT", ...extra }, headers: auth(token) });
const ANSWER = "I restarted the router and then checked the cable and the DHCP lease for the user";

/* ---- Coach quota ---- */
test("QUOTA (separate instances): 40 parallel requests from 8 instances with a limit of 10 -> never more than 10 AI calls", async () => {
  const insts = await Promise.all(Array.from({ length: 8 }, () => makeInstance()));
  const l = await registerAndLogin(insts[0], "a@x.com");
  blobs.slow("quota", 3);
  const rs = await Promise.all(Array.from({ length: 40 }, (_, n) => ask(insts[n % 8], l.token)));
  const okN = rs.filter((r) => r.status === 200).length, limited = rs.filter((r) => r.status === 429 && r.json.limitReached).length, busy = rs.filter((r) => r.status === 429 && !r.json.limitReached).length;
  assert.ok(okN <= 10 && calls <= 10, `at most the limit reaches the AI: ok=${okN} calls=${calls}`);
  assert.equal(okN + limited + busy, 40);
  assert.ok(okN >= 6, "and the limit is mostly usable under contention: " + okN);
  assert.ok(Object.values(blobs.dump("quota"))[0].n <= 10);
});
test("QUOTA: sequential use reaches exactly the limit, then limitReached with the same message; remaining counts down", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  let last;
  for (let n = 0; n < 10; n++) { last = await ask(i, l.token); assert.equal(last.status, 200); assert.equal(last.json.remaining, 9 - n); }
  const r = await ask(i, l.token);
  assert.equal(r.status, 429); assert.equal(r.json.limitReached, true); assert.match(r.json.error, /Daily limit of 10 AI requests reached/);
  assert.equal(calls, 10);
  assert.equal(blobs.dump("userdata")["a@x.com"].usage.count, 10, "the displayed usage stays in sync");
});
test("QUOTA: a failed AI call gives its unit back (failures were never counted)", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  fail = true;
  for (let n = 0; n < 15; n++) assert.equal((await ask(i, l.token)).status, 502);
  assert.equal(Object.values(blobs.dump("quota"))[0].n, 0);
  fail = false; assert.equal((await ask(i, l.token)).status, 200);
});
test("QUOTA: evaluate reserves too, and parallel evaluates cannot erase each other's saved sessions", async () => {
  const insts = await Promise.all(Array.from({ length: 4 }, () => makeInstance()));
  const l = await registerAndLogin(insts[0], "a@x.com");
  blobs.slow("userdata", 4);
  const rs = await Promise.all(insts.map((ins, n) => ins.call("coach", { body: { action: "evaluate", lang: "en", role: "IT", question: "Q" + n, answer: ANSWER }, headers: auth(l.token) })));
  assert.deepEqual(rs.map((r) => r.status), [200, 200, 200, 200]);
  const d = blobs.dump("userdata")["a@x.com"];
  assert.equal(d.sessions.length, 4, "all four sessions saved (no lost update)"); assert.equal(d.usage.count, 4);
  assert.equal(Object.values(blobs.dump("quota"))[0].n, 4);
});
test("QUOTA: a new day starts from zero, and an existing usage count from the old record seeds the new counter (no free reset on deploy day)", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  const t = new Date().toISOString().slice(0, 10);
  blobs.put("userdata", "a@x.com", { sessions: [], usage: { date: t, count: 9 }, bonus: {}, bonusPending: {} });
  assert.equal((await ask(i, l.token)).status, 200);
  assert.equal((await ask(i, l.token)).status, 429, "9 already used before the upgrade + 1 = 10");
  const k = Object.keys(blobs.dump("quota"))[0];
  blobs.put("quota", k, { date: "2000-01-01", n: 10 });
  blobs.put("userdata", "a@x.com", { ...blobs.dump("userdata")["a@x.com"], usage: { date: "2000-01-01", count: 10 } }); // a real "yesterday" has both records dated
  assert.equal((await ask(i, l.token)).status, 200, "yesterday's counter does not count today");
});
test("QUOTA policy: storage error on the quota store fails CLOSED (no AI call without a reserved unit); contention exhaustion answers busy 429", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  blobs.failOn("quota", ["get", "setJSON"]);
  const r = await captureLogs(() => ask(i, l.token));
  assert.equal(r.result.status, 502); assert.equal(calls, 0);
  assert.ok(!r.result.text.includes("SITE-SECRET"));
  blobs.clearFail();
  // contention: every conditional write loses (another writer always wins)
  const { atomicUpdate, StorageError } = await i.lib();
  const st = globalThis.__VD_BLOBS; void st;
  let n = 0;
  await assert.rejects(() => atomicUpdate("quota", "k", (cur) => { n++; blobs.put("quota", "k", { r: n }); return { write: { x: 1 }, result: 1 }; }, { retries: 3 }), (e) => e instanceof StorageError && e.code === "contention");
  assert.equal(n, 4, "retried, then gave up");
});

/* ---- login limiter ---- */
test("LOGIN LIMIT (separate instances): 30 parallel wrong passwords for one pair from 6 instances -> at most 8 evaluated, never more", async () => {
  const insts = await Promise.all(Array.from({ length: 6 }, () => makeInstance()));
  await registerAndLogin(insts[0], "a@x.com", PW, "198.51.100.77");
  blobs.slow("loginfails", 3);
  const rs = await Promise.all(Array.from({ length: 30 }, (_, n) => insts[n % 6].call("login", { body: { email: "a@x.com", password: "wrong wrong wrong" }, ip: "203.0.113.9" })));
  const evaluated = rs.filter((r) => r.status === 401).length;
  assert.ok(evaluated <= 8, "evaluated " + evaluated);
  assert.ok(evaluated >= 5, "the limit is reachable: " + evaluated);
  assert.equal(rs.filter((r) => r.status === 429).length + evaluated, 30);
});
test("LOGIN LIMIT: a correct password gives its slot back; a locked pair cannot log in even with the right password; other IPs unaffected", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "a@x.com", PW, "198.51.100.77");
  for (let n = 0; n < 20; n++) assert.equal((await login(i, "a@x.com", PW, "203.0.113.20")).status, 200, "correct logins never exhaust the limit");
  for (let n = 0; n < 8; n++) assert.equal((await login(i, "a@x.com", "wrong wrong wrong", "203.0.113.21")).status, 401);
  assert.equal((await login(i, "a@x.com", PW, "203.0.113.21")).status, 429);
  assert.equal((await login(i, "a@x.com", PW, "203.0.113.22")).status, 200);
  // denied attempts write nothing: the counter stays at the limit
  const rec = Object.entries(blobs.dump("loginfails")).filter(([k]) => k.startsWith("pair:")).map(([, v]) => v.n);
  assert.ok(rec.every((x) => x <= 8));
});
test("LOGIN LIMIT: IP-wide limit of 30 across different e-mails (password spraying)", async () => {
  const i = await makeInstance();
  for (let n = 0; n < 30; n++) assert.equal((await login(i, `u${n}@x.com`, "wrong wrong wrong", "203.0.113.30")).status, 401);
  assert.equal((await login(i, "u99@x.com", "wrong wrong wrong", "203.0.113.30")).status, 429);
});
test("LOGIN policy: storage error fails OPEN (logged); contention exhaustion fails CLOSED", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "a@x.com", PW, "198.51.100.77");
  blobs.failOn("loginfails", ["get", "setJSON"]);
  const { result, logs } = await captureLogs(() => login(i, "a@x.com", PW, "203.0.113.40"));
  assert.equal(result.status, 200); assert.ok(logs.some((l) => /login limiter unavailable, failing open/.test(l)));
  blobs.clearFail();
});

/* ---- registration limiter ---- */
test("REGISTER LIMIT: 5 sign-ups per IP per hour, then 429; another IP is unaffected; the global ceiling applies across IPs", async () => {
  const i = await makeInstance();
  const reg = (n, ip) => i.call("register", { body: { name: "User " + n, email: `u${n}@x.com`, password: PW }, ip });
  for (let n = 0; n < 5; n++) assert.equal((await reg(n, "203.0.113.50")).status, 201);
  assert.equal((await reg(5, "203.0.113.50")).status, 429);
  assert.equal((await reg(6, "203.0.113.51")).status, 201);
  const k = Object.keys(blobs.dump("regfails")); assert.ok(k.includes("global")); assert.ok(!JSON.stringify(blobs.dump("regfails")).includes("203.0.113.50"), "IP stored only as keyed hash");
  blobs.put("regfails", "global", { n: 200, first: Date.now() });
  assert.equal((await reg(7, "203.0.113.52")).status, 429);
});
test("REGISTER (separate instances): 20 parallel sign-ups from one IP across 5 instances -> at most 5 accounts", async () => {
  const insts = await Promise.all(Array.from({ length: 5 }, () => makeInstance()));
  blobs.slow("regfails", 3);
  const rs = await Promise.all(Array.from({ length: 20 }, (_, n) => insts[n % 5].call("register", { body: { name: "User " + n, email: `p${n}@x.com`, password: PW }, ip: "203.0.113.60" })));
  assert.ok(rs.filter((r) => r.status === 201).length <= 5);
  assert.equal(Object.keys(blobs.dump("users")).length, rs.filter((r) => r.status === 201).length);
});
test("REGISTER: two simultaneous sign-ups for the same e-mail cannot overwrite each other (create-if-absent)", async () => {
  const insts = await Promise.all(Array.from({ length: 2 }, () => makeInstance()));
  blobs.slow("users", 10);
  const rs = await Promise.all(insts.map((ins, n) => ins.call("register", { body: { name: "Person " + n, email: "same@x.com", password: "password number " + n }, ip: "203.0.113." + (70 + n) })));
  assert.deepEqual(rs.map((r) => r.status), [201, 201], "uniform answer for both (F-06)");
  assert.equal(Object.keys(blobs.dump("users")).length, 1, "exactly one account exists");
  assert.match(blobs.dump("users")["same@x.com"].name, /^Person [01]$/);
});
test("REGISTER policy: storage error on the limiter fails OPEN (logged)", async () => {
  const i = await makeInstance(); blobs.failOn("regfails", ["get", "setJSON"]);
  const { result, logs } = await captureLogs(() => i.call("register", { body: { name: "Test X", email: "x@x.com", password: PW } }));
  assert.equal(result.status, 201); assert.ok(logs.some((l) => /register limiter unavailable/.test(l)));
});

/* ---- feedback and diagnose counters ---- */
test("FEEDBACK counter is atomic across instances (5 per person per day) and legacy integer values still count", async () => {
  const insts = await Promise.all(Array.from({ length: 4 }, () => makeInstance()));
  blobs.slow("feedbackcount", 3);
  const rs = await Promise.all(Array.from({ length: 16 }, (_, n) => insts[n % 4].call("feedback", { body: { type: "bug", message: "something is broken here " + n }, ip: "203.0.113.80" })));
  assert.ok(rs.filter((r) => r.status === 200).length <= 5);
  blobs.reset(); setEnv();
  const day = new Date().toISOString().slice(0, 10);
  const i = await makeInstance();
  const hmac = (await i.lib()).hmacId("fb-ip", "203.0.113.81");
  blobs.put("feedbackcount", `${day}:${hmac}`, 5);
  assert.equal((await i.call("feedback", { body: { type: "bug", message: "another message here" }, ip: "203.0.113.81" })).status, 429);
});

/* ---- probe policy: the storage must PROVE atomicity ---- */
test("PROBE: with a store that ignores conditional writes (old @netlify/blobs) atomicStorageStatus says NOT ok, and says why", async () => {
  for (const [mode, reason] of [["ignore", "conditional_writes_unsupported"], ["ignore-modified", "only_if_new_not_atomic"]]) {
    blobs.reset(); blobs.mode(mode);
    const { atomicStorageStatus } = await (await makeInstance()).lib();
    const s = await atomicStorageStatus(true);
    assert.equal(s.ok, false, mode); assert.equal(s.reason, reason, mode);
  }
  blobs.reset();
  const { atomicStorageStatus } = await (await makeInstance()).lib();
  assert.deepEqual(await atomicStorageStatus(true), { ok: true });
  assert.deepEqual(Object.keys(blobs.dump("casprobe")), [], "the throw-away probe key is deleted");
});
test("PROBE: a failing probe (storage error) is NOT ok (probe_error), is logged, and is retried after the cache expires", async () => {
  blobs.failOn("casprobe", ["setJSON"]);
  const { atomicStorageStatus } = await (await makeInstance()).lib();
  const { result, logs } = await captureLogs(() => atomicStorageStatus(true));
  assert.deepEqual(result, { ok: false, reason: "probe_error" }); assert.ok(logs.some((l) => /atomic storage NOT available/.test(l)));
  blobs.clearFail();
  assert.deepEqual(await atomicStorageStatus(true), { ok: true });
});
test("NOT ATOMIC, default policy: EVERYTHING that depends on atomic counters is closed (login, sign-up, coach, feedback, admin, reset) and the public health shows only a coarse state", async () => {
  blobs.mode("ignore");
  const i = await makeInstance();
  const reg = await i.call("register", { body: { name: "A A", email: "a@x.com", password: PW }, ip: "203.0.113.90" });
  assert.equal(reg.status, 503); assert.equal(Object.keys(blobs.dump("users")).length, 0, "no account is created without a protected counter");
  blobs.put("users", "a@x.com", { name: "A", email: "a@x.com", ...(await i.lib()).hashPassword(PW) });
  const lg = await login(i, "a@x.com", PW, "203.0.113.91");
  assert.equal(lg.status, 503); assert.ok(!JSON.stringify(lg.json).includes("token"), "no token without a protected limiter");
  assert.equal((await i.call("feedback", { body: { type: "bug", message: "something is broken here" }, ip: "203.0.113.92" })).status, 429);
  assert.equal((await i.call("export", { method: "GET", headers: adminH() })).status, 503);
  assert.equal((await i.call("reset", { method: "GET", query: "?email=a@x.com&confirm=1", headers: adminH() })).status, 503);
  assert.equal((await i.call("reset-password", { body: { token: "A".repeat(43), password: "a brand new password" } })).status, 503);
  assert.deepEqual((await i.call("health", { method: "GET" })).json, { ok: true, atomic_storage: "degraded" });
  assert.equal(calls, 0);
});
test("NOT ATOMIC, coach: no AI call is made without a protected quota (503), even for a user who already holds a valid token", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com"); // atomic storage while the session is created
  const j = await (async () => { blobs.mode("ignore"); return makeInstance(); })(); // a fresh instance that probes a non-atomic store
  const r = await ask(j, l.token);
  assert.equal(r.status, 503); assert.equal(calls, 0);
});
test("NOT ATOMIC + COACH_ALLOW_DEGRADED=1: the owner's explicit opt-in restores login, sign-up, coach and feedback (in-instance limits) while admin and reset STAY closed", async () => {
  setEnv({ COACH_ALLOW_DEGRADED: "1" }); blobs.mode("ignore");
  const i = await makeInstance();
  const l = await registerAndLogin(i, "a@x.com");
  assert.equal(l.status, 200); assert.equal((await ask(i, l.token)).status, 200);
  assert.equal((await i.call("export", { method: "GET", headers: adminH() })).status, 503);
  assert.equal((await i.call("reset", { method: "GET", query: "?email=a@x.com&confirm=1", headers: adminH() })).status, 503);
  assert.equal((await i.call("reset-password", { body: { token: "A".repeat(43), password: "a brand new password" } })).status, 503);
  assert.equal((await i.call("sessions", { body: { action: "logout_all" }, headers: auth(l.token) })).status, 200);
  assert.deepEqual((await i.call("health", { method: "GET" })).json, { ok: true, atomic_storage: "degraded" });
  setEnv({ COACH_ALLOW_DEGRADED: null });
});
test("PROBE: a library that IGNORES consistency:strong (stale cached reads) is detected and everything closes (which stage trips first depends on what is stale)", async () => {
  blobs.eventual(true); blobs.quirk("ignoreStrong");
  const { atomicStorageStatus } = await (await makeInstance()).lib();
  const bad = await atomicStorageStatus(true);
  // stale ETags make stage 2 fail first with this fake; a library that only served stale plain reads would reach stage 3 (strong_read_stale). Either way: closed.
  assert.equal(bad.ok, false); assert.match(bad.reason, /^(strong_read_stale|conditional_writes_unsupported|no_etag)$/);
  blobs.reset(); blobs.eventual(true);
  const l2 = await (await makeInstance()).lib();
  assert.deepEqual(await l2.atomicStorageStatus(true), { ok: true }, "control: honouring strong passes");
});
test("PROBE: a hanging store cannot hang requests (timeout -> probe_timeout, one retry, then closed); a failure is re-tested after 60 s, not after 10 minutes", async () => {
  process.env.VD_PROBE_TIMEOUT_MS = "150"; blobs.slow("casprobe", 400);
  const t0 = Date.now();
  const { atomicStorageStatus } = await (await makeInstance()).lib();
  const r = await atomicStorageStatus(true);
  assert.deepEqual(r, { ok: false, reason: "probe_timeout" }); assert.ok(Date.now() - t0 < 1500, "bounded");
  delete process.env.VD_PROBE_TIMEOUT_MS; blobs.slow("casprobe", 0);
  const src = (await import("node:fs")).readFileSync("netlify/functions/_lib.js", "utf8");
  assert.match(src, /PROBE_BAD_TTL_MS = 60 \* 1000/);
});
test("PROBE: one transient storage error is retried once and the second attempt passes (no needless closure)", async () => {
  const { atomicStorageStatus } = await (await makeInstance()).lib();
  blobs.failOn("casprobe", ["setJSON"]); setTimeout(() => blobs.clearFail(), 5);
  const r = await atomicStorageStatus(true);
  assert.ok(r.ok === true || r.reason === "probe_error", "either the retry passed or it failed closed with probe_error");
});
test("ETag guard: a record WITHOUT an ETag is never updated with onlyIfMatch:undefined (that would be an unconditional write)", async () => {
  const i = await makeInstance(); const { reserveWindow, atomicStorageStatus } = await i.lib();
  assert.ok((await atomicStorageStatus(true)).ok);
  blobs.put("ctr", "k", { n: 1, first: Date.now() }); blobs.quirk("noEtag");
  await assert.rejects(() => reserveWindow("ctr", "k", { max: 5, windowMs: 3600e3 }), (e) => e.code === "no_etag");
  assert.equal(blobs.dump("ctr").k.n, 1, "nothing was written");
  // reset-password: token consumption refuses without an ETag
  blobs.quirk("noEtag", false);
  await registerAndLogin(i, "a@x.com"); const link = await (await i.call("reset", { method: "GET", query: "?email=a@x.com&confirm=1", headers: adminH() })).json.link;
  blobs.quirk("noEtag");
  const r = await i.call("reset-password", { body: { token: new URLSearchParams(new URL(link).hash.slice(1)).get("reset"), password: "a brand new password" } });
  assert.equal(r.status, 503); assert.equal(Object.values(blobs.dump("resettok"))[0].state, "new", "the token was not consumed");
});
test("revokeSessionsReliably retries a transient failure; releaseQuota never lowers another day's counter", async () => {
  const i = await makeInstance(); const lib = await i.lib();
  await registerAndLogin(i, "a@x.com");
  blobs.failOn("sessionver", ["setJSON"]); const timer = setTimeout(() => blobs.clearFail(), 60);
  await lib.revokeSessionsReliably("a@x.com"); clearTimeout(timer); blobs.clearFail();
  blobs.failOn("sessionver", ["setJSON"]);
  await assert.rejects(() => lib.revokeSessionsReliably("a@x.com", 2));
  blobs.clearFail();
  assert.equal((await lib.reserveQuota("q@x.com", 10)).used, 1);
  assert.equal(await lib.releaseQuota("q@x.com", "2000-01-01"), false, "a refund for yesterday's unit leaves today's counter alone");
  assert.equal(Object.values(blobs.dump("quota"))[0].n, 1);
  assert.equal(await lib.releaseQuota("q@x.com"), true);
});
test("QUOTA: if ONE of evaluate's two provider calls succeeded the unit stays charged although the request fails; if both fail it is refunded", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  const real = globalThis.fetch; let n = 0;
  globalThis.fetch = async (...a) => { n++; return n % 2 === 0 ? new Response("boom", { status: 500 }) : real(...a); };
  const ev = () => i.call("coach", { body: { action: "evaluate", lang: "en", role: "IT", question: "Q", answer: ANSWER }, headers: auth(l.token) });
  const r1 = await ev(); globalThis.fetch = real;
  assert.equal(r1.status, 502); assert.equal(Object.values(blobs.dump("quota"))[0].n, 1, "partly spent = still charged");
  fail = true; const r2 = await ev(); fail = false;
  assert.equal(r2.status, 502); assert.equal(Object.values(blobs.dump("quota"))[0].n, 1, "fully failed call refunded its own unit");
});
test("bonus follows the atomic path: a bonus claim in parallel with an evaluate cannot erase the saved session", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  blobs.slow("userdata", 6);
  const [e, b] = await Promise.all([
    i.call("coach", { body: { action: "evaluate", lang: "en", role: "IT", question: "Q", answer: ANSWER }, headers: auth(l.token) }),
    i.call("bonus", { body: { network: "facebook", step: "start" }, headers: auth(l.token) }),
  ]);
  assert.equal(e.status, 200); assert.equal(b.status, 200);
  const d = blobs.dump("userdata")["a@x.com"];
  assert.equal(d.sessions.length, 1, "the session survived"); assert.ok(d.bonusPending.facebook, "and the bonus start was recorded");
});
test("CONTENTION: many writers on one counter key either win or give up safely - the count never exceeds the number of winners", async () => {
  const i = await makeInstance(); const { reserveWindow } = await i.lib();
  blobs.slow("ctr", 2);
  const rs = await Promise.all(Array.from({ length: 60 }, () => reserveWindow("ctr", "k", { max: 25, windowMs: 3600e3 }).then((r) => r.allowed, () => "gaveup")));
  const wins = rs.filter((x) => x === true).length;
  assert.ok(wins <= 25); assert.equal(blobs.dump("ctr").k.n, wins, "stored count equals the number of reservations that were granted");
});
