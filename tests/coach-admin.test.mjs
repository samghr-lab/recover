/* P0: owner (ADMIN_KEY) access. Fake Blobs, no network. See tests/helpers/coach-harness.mjs for what this does and does not prove. */
import test, { beforeEach } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { makeInstance, setEnv, blobs, captureLogs, adminH, ADMIN_KEY, auth, registerAndLogin } from "./helpers/coach-harness.mjs";

globalThis.fetch = async () => new Response(JSON.stringify({ candidates: [] }), { status: 200 }); // health probes
beforeEach(() => { blobs.reset(); setEnv(); });

const ENDPOINTS = [
  ["export", { method: "GET" }],
  ["reset", { method: "GET", query: "?email=a@x.com" }],
  ["feedback", { method: "GET" }],
];

test("adminKeyProblem: only 32+ random bytes as hex (64+) or base64url (43+) pass", async () => {
  const { adminKeyProblem: p } = await (await makeInstance()).lib();
  assert.equal(p(crypto.randomBytes(32).toString("hex")), null);
  assert.equal(p(crypto.randomBytes(32).toString("base64url")), null);
  assert.equal(p(crypto.randomBytes(48).toString("base64url")), null);
  assert.equal(p(undefined), "missing"); assert.equal(p(""), "missing");
  assert.equal(p("secret123"), "too_short");
  assert.equal(p(crypto.randomBytes(16).toString("hex")), "too_short");   // 32 hex chars = only 16 bytes
  assert.equal(p(crypto.randomBytes(31).toString("base64url")), "too_short"); // 42 chars = 31 bytes
  assert.equal(p("a".repeat(64)), "low_variety");
  assert.equal(p("ab".repeat(40)), "low_variety");
  assert.equal(p(crypto.randomBytes(40).toString("base64") + "+/="), "bad_format");
  assert.equal(p("not a key ".repeat(8)), "bad_format");
});

for (const [name, opts] of ENDPOINTS) {
  test(`${name}: the x-admin-key header works`, async () => {
    const i = await makeInstance();
    const r = await i.call(name, { ...opts, headers: adminH() });
    assert.ok([200].includes(r.status), name + " -> " + r.status + " " + r.text);
  });
  test(`${name}: ?key= in the URL is rejected (400) even when it is the correct key, and nothing is evaluated`, async () => {
    const i = await makeInstance();
    const q = (opts.query ? opts.query + "&" : "?") + "key=" + encodeURIComponent(ADMIN_KEY);
    const r = await i.call(name, { ...opts, query: q });
    assert.equal(r.status, 400);
    const r2 = await i.call(name, { ...opts, query: q, headers: adminH() }); // header AND url: still refused
    assert.equal(r2.status, 400);
    assert.ok(!r.text.includes(ADMIN_KEY));
    assert.equal(blobs.names().includes("adminfails"), false, "a URL key does not even touch the limiter");
  });
  test(`${name}: no key -> 401, wrong key -> 401`, async () => {
    const i = await makeInstance();
    assert.equal((await i.call(name, opts)).status, 401);
    assert.equal((await i.call(name, { ...opts, headers: adminH("x".repeat(43)) })).status, 401);
  });
  test(`${name}: a weak or missing server key closes the endpoint (503) and the reason is only in the log`, async () => {
    for (const weak of [null, "", "admin123", "a".repeat(64), crypto.randomBytes(16).toString("hex")]) {
      setEnv({ ADMIN_KEY: weak });
      const i = await makeInstance();
      const { result: r, logs } = await captureLogs(() => i.call(name, { ...opts, headers: adminH(weak || "anything-at-all") }));
      assert.equal(r.status, 503, String(weak));
      assert.ok(!/too_short|missing|low_variety|ADMIN_KEY/.test(r.text), "the caller learns nothing about why");
      assert.ok(logs.some((l) => /ADMIN_KEY is/.test(l)), "owner can see the reason in the log");
      if (weak && weak.length > 8) assert.ok(!logs.join("\n").includes(weak), "the weak key itself is never logged");
    }
  });
}

test("health: without the header it returns {ok:true} and nothing else", async () => {
  const i = await makeInstance();
  const r = await i.call("health", { method: "GET" });
  assert.equal(r.status, 200); assert.deepEqual(r.json, { ok: true, atomic_storage: "ok" }, "only a coarse state, never a reason or a version");
  assert.equal(blobs.names().includes("adminfails"), false);
});
test("health: with a wrong header -> 401; with the right header -> details", async () => {
  const i = await makeInstance();
  assert.equal((await i.call("health", { method: "GET", headers: adminH("y".repeat(43)) })).status, 401);
  const r = await i.call("health", { method: "GET", headers: adminH() });
  assert.equal(r.status, 200); assert.ok("configured_model" in r.json);
  assert.ok(!r.text.includes(process.env.AUTH_SECRET) && !r.text.includes(process.env.GEMINI_API_KEY_1));
});
test("health: ?key= is rejected even without the header", async () => {
  const i = await makeInstance();
  const r = await i.call("health", { method: "GET", query: "?key=" + ADMIN_KEY, headers: adminH() });
  assert.equal(r.status, 400);
});

test("rate limit: after 5 wrong attempts from one IP the 6th is 429 even with the CORRECT key; other IPs are unaffected", async () => {
  const i = await makeInstance();
  for (let n = 0; n < 5; n++) assert.equal((await i.call("export", { method: "GET", headers: adminH("z".repeat(43)), ip: "203.0.113.5" })).status, 401);
  assert.equal((await i.call("export", { method: "GET", headers: adminH(), ip: "203.0.113.5" })).status, 429, "locked, correct key not evaluated");
  assert.equal((await i.call("export", { method: "GET", headers: adminH(), ip: "203.0.113.6" })).status, 200);
});
test("rate limit: a correct key gives its attempt back (the owner cannot lock themselves out by using it)", async () => {
  const i = await makeInstance();
  for (let n = 0; n < 20; n++) assert.equal((await i.call("export", { method: "GET", headers: adminH(), ip: "203.0.113.5" })).status, 200);
});
test("rate limit: global cap of 30 failed attempts per hour across IPs, then even the right key is refused", async () => {
  const i = await makeInstance();
  for (let n = 0; n < 30; n++) assert.equal((await i.call("export", { method: "GET", headers: adminH("q".repeat(43)), ip: "10.1." + (n >> 2) + "." + (n % 4) })).status, 401, "attempt " + n);
  const r = await i.call("export", { method: "GET", headers: adminH(), ip: "10.9.9.9" });
  assert.equal(r.status, 429);
});
test("fail closed: if the attempt counter cannot be written the key is never evaluated (503, not access)", async () => {
  const i = await makeInstance();
  blobs.failOn("adminfails", ["setJSON"]);
  const { result: r, logs } = await captureLogs(() => i.call("export", { method: "GET", headers: adminH() }));
  assert.equal(r.status, 503);
  blobs.clearFail(); blobs.failOn("adminfails", ["get"]);
  assert.equal((await i.call("export", { method: "GET", headers: adminH() })).status, 503);
  assert.ok(!logs.join("\n").includes("SITE-SECRET-123"), "storage error text (siteID) is redacted in the log");
});
test("the limiter never stores the raw IP; keys are keyed hashes", async () => {
  const i = await makeInstance();
  await i.call("export", { method: "GET", headers: adminH("w".repeat(43)), ip: "203.0.113.77" });
  const all = blobs.all();
  assert.ok(!all.includes("203.0.113.77")); assert.ok(!all.includes(ADMIN_KEY));
  assert.ok(Object.keys(blobs.dump("adminfails")).some((k) => /^ip:[0-9a-f]{32}$/.test(k)));
});
test("responses and logs never contain the admin key or the secrets", async () => {
  const i = await makeInstance();
  const { result, logs } = await captureLogs(async () => {
    const out = [];
    for (const [name, opts] of ENDPOINTS) { out.push(await i.call(name, { ...opts, headers: adminH("v".repeat(43)) })); out.push(await i.call(name, { ...opts, headers: adminH() })); }
    return out;
  });
  for (const r of result) for (const s of [ADMIN_KEY, process.env.AUTH_SECRET, process.env.GEMINI_API_KEY_1]) assert.ok(!r.text.includes(s));
  for (const s of [ADMIN_KEY, process.env.AUTH_SECRET, process.env.GEMINI_API_KEY_1]) assert.ok(!logs.join("\n").includes(s));
});
test("reset: returns JSON with a one-time link; the link only works with the right account state", async () => {
  const i = await makeInstance();
  await registerAndLogin(i, "a@x.com");
  const r = await i.call("reset", { method: "GET", query: "?email=a@x.com&confirm=1", headers: adminH() });
  assert.equal(r.status, 200); assert.match(r.json.link, /\/coach\/#reset=/);
  const token = new URLSearchParams(new URL(r.json.link).hash.slice(1)).get("reset");
  const ok = await i.call("reset-password", { body: { token, password: "a brand new password" } });
  assert.equal(ok.status, 200);
  assert.equal((await i.call("reset-password", { body: { token, password: "another new password" } })).status, 400, "the link works once");
});

/* ---- concurrency ---- */
test("CONCURRENCY (one instance): 20 simultaneous wrong attempts -> exactly 5 evaluated (401), the other 15 get 429", async () => {
  const i = await makeInstance();
  blobs.slow("adminfails", 5); // widen the race window
  const rs = await Promise.all(Array.from({ length: 20 }, () => i.call("export", { method: "GET", headers: adminH("c".repeat(43)), ip: "203.0.113.50" })));
  const c = (s) => rs.filter((r) => r.status === s).length;
  assert.equal(c(401), 5); assert.equal(c(429), 15);
});
test("CONCURRENCY (separate instances): 6 instances, 6 simultaneous wrong attempts from one IP -> exactly 5 evaluated, never more (atomic counter)", async () => {
  const insts = await Promise.all(Array.from({ length: 6 }, () => makeInstance()));
  blobs.slow("adminfails", 10);
  const rs = await Promise.all(insts.map((i) => i.call("export", { method: "GET", headers: adminH("c".repeat(43)), ip: "203.0.113.51" })));
  assert.equal(rs.filter((r) => r.status === 401).length, 5, "exactly the per-IP limit is evaluated");
  assert.equal(rs.filter((r) => r.status === 429).length, 1);
  assert.equal(blobs.dump("adminfails")["ip:" + Object.keys(blobs.dump("adminfails")).find((k) => k.startsWith("ip:")).slice(3)].n, 5);
});
test("FAIL CLOSED: when storage is not verified atomic (old @netlify/blobs ignores conditions) the owner endpoints answer 503 and the key is never compared", async () => {
  for (const mode of ["ignore", "ignore-modified"]) {
    blobs.reset(); setEnv(); blobs.mode(mode);
    const i = await makeInstance();
    const r = await i.call("export", { method: "GET", headers: adminH(), ip: "203.0.113.60" });
    assert.equal(r.status, 503, mode); assert.match(r.json.error, /unavailable/i);
    assert.equal((await i.call("health", { method: "GET", headers: adminH() })).status, 503, mode + " health");
  }
});
test("FAIL CLOSED: a storage error or total contention on the admin counter also answers 503 (correct key included)", async () => {
  const i = await makeInstance();
  blobs.failOn("adminfails", ["get", "setJSON"]);
  assert.equal((await i.call("export", { method: "GET", headers: adminH(), ip: "203.0.113.61" })).status, 503);
  blobs.clearFail();
  assert.equal((await i.call("export", { method: "GET", headers: adminH(), ip: "203.0.113.61" })).status, 200, "recovers when storage recovers");
});
