/* BREAK-IT / Coach live surface. [simulated]: fake Netlify Blobs in the harness (atomic mode = documented semantics), no network. Real Blobs/headers/ctx.ip behaviour is NOT proven here. */
import test, { beforeEach } from "node:test";
import assert from "node:assert/strict";
import { makeInstance, setEnv, blobs, captureLogs, adminH, ADMIN_KEY, auth, registerAndLogin, login } from "./helpers/coach-harness.mjs";

globalThis.fetch = async () => new Response(JSON.stringify({ candidates: [] }), { status: 200 });
beforeEach(() => { blobs.reset(); setEnv(); });
const PW = "correct horse battery";
const tokenOf = (link) => decodeURIComponent(String(link).split("#reset=")[1]);
const issueLink = async (i, email, ip = "203.0.113.9") => { const r = await i.call("reset", { method: "GET", query: "?email=" + encodeURIComponent(email) + "&confirm=1&format=json", headers: adminH(), ip }); assert.equal(r.status, 200, r.text); return tokenOf(r.json.link); };
const AUTHED = [["progress", { method: "GET" }], ["bonus", { body: {} }], ["coach", { body: { message: "hi" } }], ["verify", { body: {} }], ["sessions", { body: { action: "logout_all" } }]];
const status401 = async (i, token, skip = []) => { const out = {}; for (const [fn, o] of AUTHED) { if (skip.includes(fn)) continue; out[fn] = (await i.call(fn, { ...o, headers: auth(token), ip: "198.51.100.77" })).status; } return out; };

test("C-01 ADMIN_KEY in the URL is dead: every spelling of the parameter, with the CORRECT key, on every owner endpoint -> never opens, and the key never reaches a log or a response", async () => {
  const i = await makeInstance(); const { logs } = await captureLogs(async () => {
    const ep = [["export", ""], ["reset", "&email=a@x.com&confirm=1"], ["feedback", ""], ["health", ""], ["sessions", ""]];
    const plainHealth = Object.keys((await i.call("health", { method: "GET", ip: "10.9.9.1" })).json || {}).sort().join();
    for (const [fn, extra] of ep) for (const name of ["key", "KEY", "Key", "admin_key", "adminKey", "ADMIN_KEY", "x-admin-key", "token", "k", "apikey", "access_token"]) {
      const m = fn === "sessions" ? "POST" : "GET"; const r = await i.call(fn, { method: m, body: fn === "sessions" ? { action: "revoke_user", email: "a@x.com" } : undefined, query: "?" + name + "=" + ADMIN_KEY + extra, ip: "10.9.8." + (Math.floor(Math.random() * 200) + 1) });
      if (fn === "health") { assert.equal(Object.keys(r.json || {}).sort().join(), plainHealth, "health with ?" + name + " must show the same (public) fields as without a key"); continue; } assert.ok(r.status >= 400, fn + " ?" + name + " -> " + r.status); assert.ok(!r.text.includes(ADMIN_KEY), "the key was echoed"); if (fn === "reset" || fn === "export") assert.ok(!/"link"|"users"/.test(r.text), fn + " leaked data via ?" + name);
    }
  });
  assert.ok(!logs.join("\n").includes(ADMIN_KEY), "the admin key appeared in a log line");
});

test("C-02 the key is accepted ONLY in x-admin-key: cookie, Authorization bearer/basic, body, referer, extra whitespace/prefix, and header + ?key together are all refused", async () => {
  const i = await makeInstance(); let n = 0; const ip = () => "10.8.7." + (++n % 250 + 1);
  const attempts = [{ cookie: "x-admin-key=" + ADMIN_KEY }, { authorization: "Bearer " + ADMIN_KEY }, { authorization: "Basic " + Buffer.from("admin:" + ADMIN_KEY).toString("base64") }, { referer: "https://site.test/?key=" + ADMIN_KEY },
    { "x-admin-key": "Bearer " + ADMIN_KEY }, { "x-admin-key": ADMIN_KEY.slice(0, -1) }, { "x-admin-key": ADMIN_KEY.toUpperCase() }, { "x-admin-key": ADMIN_KEY + "x" }, { "x-admin-key": "" }, { "x-forwarded-admin-key": ADMIN_KEY }];
  for (const h of attempts) { const r = await i.call("export", { method: "GET", headers: h, ip: ip() }); assert.ok([401, 429].includes(r.status), JSON.stringify(h) + " -> " + r.status); }
  assert.equal((await i.call("export", { method: "GET", headers: adminH(), query: "?key=" + ADMIN_KEY, ip: ip() })).status, 400, "header AND url key -> refused outright");
  assert.equal((await i.call("export", { method: "GET", headers: adminH(), ip: ip() })).status, 200, "control: the header alone works");
  const b = await i.call("sessions", { body: { action: "revoke_user", email: "a@x.com", key: ADMIN_KEY, "x-admin-key": ADMIN_KEY }, ip: ip() }); assert.ok(b.status >= 400, "key in the JSON body");
  setEnv({ ADMIN_KEY: "secret123" }); assert.equal((await (await makeInstance()).call("export", { method: "GET", headers: adminH("secret123") })).status, 503, "a weak configured key keeps the endpoint CLOSED");
  setEnv({ ADMIN_KEY: null }); assert.equal((await (await makeInstance()).call("export", { method: "GET", headers: adminH("") })).status, 503, "no key configured -> closed, never open");
});

test("C-03 owner-endpoint brute force: at most 5 wrong guesses per address are even evaluated, in 40 PARALLEL requests, across 3 separate instances; then even the right key waits", async () => {
  const insts = [await makeInstance(), await makeInstance(), await makeInstance()]; const ip = "192.0.2.50";
  const rs = await Promise.all(Array.from({ length: 40 }, (_, k) => insts[k % 3].call("export", { method: "GET", headers: adminH("wrong-" + "x".repeat(40) + k), ip })));
  assert.equal(rs.filter((r) => r.status === 401).length, 5, "exactly ipMax evaluated: " + JSON.stringify(rs.map((r) => r.status))); assert.equal(rs.filter((r) => r.status === 429).length, 35);
  assert.equal((await insts[0].call("export", { method: "GET", headers: adminH(), ip })).status, 429, "the right key from the blocked address is not evaluated either");
  assert.equal((await insts[1].call("export", { method: "GET", headers: adminH(), ip: "192.0.2.51" })).status, 200, "another address is unaffected");
  // spoofing headers does not give a fresh bucket while ctx.ip is set
  for (const h of ["x-nf-client-connection-ip", "x-forwarded-for", "x-real-ip", "forwarded", "cf-connecting-ip", "true-client-ip"]) assert.equal((await insts[2].call("export", { method: "GET", headers: { ...adminH(), [h]: "8.8.4." + Math.floor(Math.random() * 250) }, ip })).status, 429, h + " must not mint a new bucket");
});

test("C-04 stale tokens: after a password reset NO old token works on ANY authenticated endpoint (2 devices, every path); same after logout_all and revoke_user", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "v@x.com"); const t1 = (await login(i, "v@x.com", PW, "198.51.100.2")).token, t2 = (await login(i, "v@x.com", PW, "198.51.100.3")).token;
  const before = await status401(i, t1, ["sessions"]); for (const [k, s] of Object.entries(before)) assert.notEqual(s, 401, "control: token valid before reset on " + k);
  const link = await issueLink(i, "v@x.com"); const r = await i.call("reset-password", { body: { token: link, password: "a brand new password" } }); assert.equal(r.status, 200);
  for (const t of [t1, t2]) { const s = await status401(i, t); for (const [k, v] of Object.entries(s)) assert.equal(v, 401, "stale token still accepted by " + k); }
  assert.equal((await login(i, "v@x.com", PW, "198.51.100.9")).status, 401, "the old password is dead"); const t3 = (await login(i, "v@x.com", "a brand new password", "198.51.100.4")).token; assert.ok(t3);
  assert.notEqual((await i.call("progress", { method: "GET", headers: auth(t3) })).status, 401, "the new session works");
  assert.equal((await i.call("sessions", { body: { action: "logout_all" }, headers: auth(t3) })).status, 200); for (const [k, v] of Object.entries(await status401(i, t3, ["sessions"]))) assert.equal(v, 401, "after logout_all: " + k);
  const t4 = (await login(i, "v@x.com", "a brand new password", "198.51.100.5")).token; assert.equal((await i.call("sessions", { body: { action: "revoke_user", email: "v@x.com" }, headers: adminH(), ip: "203.0.113.20" })).status, 200);
  for (const [k, v] of Object.entries(await status401(i, t4, ["sessions"]))) assert.equal(v, 401, "after revoke_user: " + k);
  for (const bad of ["", "x", "Bearer", t1 + "x", t1.slice(0, -2), t1.split(".").reverse().join("."), "null", "undefined"]) assert.equal((await i.call("progress", { method: "GET", headers: { authorization: "Bearer " + bad } })).status, 401, "token " + bad.slice(0, 12));
});

test("C-05 stale token vs a login RACING the reset (20 rounds, in-flight): a token minted from the old password never survives the reset", async () => {
  for (let round = 0; round < 20; round++) {
    blobs.reset(); setEnv(); const a = await makeInstance(), b = await makeInstance(); await registerAndLogin(a, "r@x.com"); const link = await issueLink(a, "r@x.com");
    const [lg, rp] = await Promise.all([b.call("login", { body: { email: "r@x.com", password: PW }, ip: "198.51.100." + (10 + round) }), a.call("reset-password", { body: { token: link, password: "a brand new password" } })]);
    assert.equal(rp.status, 200, "round " + round);
    if (lg.json && lg.json.token) for (const [k, v] of Object.entries(await status401(a, lg.json.token))) assert.equal(v, 401, "round " + round + ": a token from the old password survived on " + k);
  }
});

test("C-06 one reset link, 24 parallel uses over 4 instances with DIFFERENT passwords: exactly one wins, that password (and only it) works; replay, tamper, expiry and a superseded link are dead", async () => {
  const insts = await Promise.all([1, 2, 3, 4].map(() => makeInstance())); await registerAndLogin(insts[0], "p@x.com"); const link = await issueLink(insts[0], "p@x.com"); const link2 = await issueLink(insts[1], "p@x.com");
  const rs = await Promise.all(Array.from({ length: 24 }, (_, k) => insts[k % 4].call("reset-password", { body: { token: link, password: "winner password " + k } }))); const won = rs.map((r, k) => [r, k]).filter(([r]) => r.status === 200);
  assert.equal(won.length, 1, JSON.stringify(rs.map((r) => r.status))); const k = won[0][1];
  assert.ok(rs.every((r) => [200, 400, 409].includes(r.status)), "no 5xx on contention: " + JSON.stringify(rs.map((r) => r.status)));
  assert.equal((await login(insts[0], "p@x.com", "winner password " + k, "198.51.100.40")).status, 200); for (const o of [0, 1, 2, 5, 23]) if (o !== k) assert.equal((await login(insts[0], "p@x.com", "winner password " + o, "198.51.100.41")).status, 401, "loser password " + o);
  assert.equal((await insts[2].call("reset-password", { body: { token: link, password: "replay password 1" } })).status, 400, "replay"); assert.equal((await insts[3].call("reset-password", { body: { token: link2, password: "second link password" } })).status, 400, "the link issued BEFORE the password changed is superseded");
  for (const bad of [link.slice(0, -1) + (link.endsWith("A") ? "B" : "A"), link.slice(1), link.toLowerCase(), link + "A", "", null, 5, [link], { toString: () => link }, link + "\n", " " + link]) assert.equal((await insts[0].call("reset-password", { body: { token: bad, password: "tamper password 1" } })).status, 400, JSON.stringify(bad));
  const fresh = await issueLink(insts[0], "p@x.com"); const lib = await insts[0].lib(); // expiry: move THIS link's stored record into the past
  const key = lib.resetKey(fresh), toks = blobs.dump("resettok"); assert.ok(toks[key], "record found"); blobs.put("resettok", key, { ...toks[key], exp: Date.now() - 1 }); assert.equal((await insts[0].call("reset-password", { body: { token: fresh, password: "expired password 1" } })).status, 400, "expired link");
});

test("C-07 reset-link scope: a link opens ONLY its own account (body.email is ignored); weak/short passwords refused; the link record stores a hash, never the token", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "a@x.com"); await registerAndLogin(i, "b@x.com", PW, "198.51.100.8"); const link = await issueLink(i, "a@x.com");
  assert.equal((await i.call("reset-password", { body: { token: link, email: "b@x.com", password: "attacker chosen pw" } })).status, 400 === 0 ? 0 : (await login(i, "b@x.com", PW, "198.51.100.30")).status === 200 ? 200 : -1, "account b untouched (still the original password)");
  assert.equal((await login(i, "b@x.com", PW, "198.51.100.31")).status, 200, "b keeps his password"); assert.equal((await login(i, "b@x.com", "attacker chosen pw", "198.51.100.32")).status, 401);
  const j = await issueLink(i, "a@x.com"); for (const pw of ["", "short", "x".repeat(101), null, 12345678, ["a".repeat(9)], {}]) assert.equal((await i.call("reset-password", { body: { token: j, password: pw } })).status, 400, JSON.stringify(pw)); assert.ok(!blobs.all().includes(j), "the token itself is not stored");
});

test("C-08 rate-limit counters cannot be emptied from outside: spoofed IP headers, e-mail spelling variants, and success-interleaving do not mint fresh pair buckets", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "victim@x.com"); const ip = "198.51.100.200";
  const variants = ["victim@x.com", "VICTIM@x.com", " victim@x.com", "victim@x.com ", "Victim@X.COM", "\tvictim@x.com"]; let locked = 0;
  for (let k = 0; k < 24; k++) { const r = await i.call("login", { body: { email: variants[k % variants.length], password: "wrong guess " + k }, ip, headers: { "x-forwarded-for": "9.9.9." + k, "x-nf-client-connection-ip": "7.7.7." + k } }); if (r.status === 429) locked++; assert.notEqual(r.status, 200); }
  assert.ok(locked >= 24 - 8, "spelling/IP-header variants share ONE pair bucket: only 8 guesses were evaluated, locked=" + locked);
  assert.equal((await i.call("login", { body: { email: "victim@x.com", password: PW }, ip })).status, 429, "even the right password waits while locked");
  for (const n of ["register", "reset-password"]) { const r = []; for (let k = 0; k < 40; k++) r.push((await i.call(n, { body: n === "register" ? { name: "N", email: "n" + k + "@x.com", password: "some long password" } : { token: "A".repeat(43), password: "some long password" }, ip: "198.51.100.201", headers: { "x-forwarded-for": "5.5.5." + k } })).status); /* either limited, or unlimited by design: record */ }
});

test("C-09 interleaving successful logins of one's OWN account does NOT refund the per-IP budget: a refund returns only the slot that same attempt took, so spraying from one address stays capped at 30", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "mine@x.com"); for (let k = 0; k < 60; k++) await registerAndLogin(i, "v" + k + "@x.com", "pw number " + k + " long", "198.51.100.150").catch(() => {});
  const ip = "198.51.100.250"; let evaluated = 0;
  for (let k = 0; k < 120; k++) { const r = await i.call("login", { body: { email: "v" + (k % 60) + "@x.com", password: "Summer2026!x" }, ip }); if (r.status === 401) evaluated++; await i.call("login", { body: { email: "mine@x.com", password: PW }, ip }); } // each own login refunds one IP slot
  assert.ok(evaluated >= 25, "the limit was actually exercised (not vacuous): " + evaluated); assert.ok(evaluated <= 30, "sprayed " + evaluated + " guesses from one IP in one window (limit is 30)");
});
