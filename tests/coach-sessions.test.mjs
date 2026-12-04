/* P0: Coach sessions (token v2 + per-user session version in its own store). Fake Blobs, no network. */
import test, { beforeEach } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { makeInstance, setEnv, blobs, adminH, auth, registerAndLogin, login, AUTH_SECRET, SESSION_SECRET, RESET_SECRET, ADMIN_KEY } from "./helpers/coach-harness.mjs";

globalThis.fetch = async () => new Response("{}", { status: 200 });
beforeEach(() => { blobs.reset(); setEnv(); });
const PW = "correct horse battery";
const decode = (t) => JSON.parse(Buffer.from(t.split(".")[0], "base64url").toString());
const signWith = (secret, payload) => { // a hand-made token signed with the given secret
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return p + "." + crypto.createHmac("sha256", secret).update(p).digest("base64url");
};
const signLegacy = (payload) => signWith(SESSION_SECRET, payload); // right key, hand-made payload (tests the payload rules)
const status = async (i, token) => (await i.call("progress", { method: "GET", headers: auth(token) })).status;
const ok = async (i, token) => (await i.call("progress", { method: "GET", headers: auth(token) })).status === 200;

test("a token in the OLD format (no v:2) is refused: deploying ends every old session, accounts untouched", async () => {
  const i = await makeInstance();
  await registerAndLogin(i, "a@x.com");
  const legacy = signLegacy({ email: "a@x.com", exp: Date.now() + 3600e3 });
  assert.equal((await i.call("progress", { method: "GET", headers: auth(legacy) })).status, 401);
  const legacy2 = signLegacy({ email: "a@x.com", exp: Date.now() + 3600e3, v: 1 });
  assert.equal((await i.call("progress", { method: "GET", headers: auth(legacy2) })).status, 401);
  assert.ok(blobs.dump("users")["a@x.com"], "the account is still there");
});
test("a v:2 token needs a valid signature, a session version and an exp", async () => {
  const i = await makeInstance();
  const l = await registerAndLogin(i, "a@x.com");
  assert.ok(await ok(i, l.token));
  const tampered = l.token.split(".")[0] + "." + "A".repeat(43);
  assert.equal((await i.call("progress", { method: "GET", headers: auth(tampered) })).status, 401);
  assert.equal(await status(i, signLegacy({ v: 2, email: "a@x.com", exp: Date.now() + 3600e3 })), 401, "no sv");
  assert.equal(await status(i, signLegacy({ v: 2, email: "a@x.com", sv: "0", exp: Date.now() - 1000 })), 401, "expired");
});
test("new tokens are v:2 and last 7 days; a token claiming a longer life is refused", async () => {
  const i = await makeInstance();
  const l = await registerAndLogin(i, "a@x.com");
  const p = decode(l.token);
  assert.equal(p.v, 2); assert.equal(typeof p.sv, "string");
  const days = (p.exp - Date.now()) / 86400e3;
  assert.ok(days > 6.99 && days <= 7.001, "days=" + days);
  const longLived = signLegacy({ v: 2, email: "a@x.com", sv: p.sv, exp: Date.now() + 30 * 86400e3 });
  assert.equal(await status(i, longLived), 401, "signed with the right key but too long: refused");
});
test("PASSWORD CHANGE: no previously issued session stays valid (several logins), and the new login works", async () => {
  const i = await makeInstance();
  await registerAndLogin(i, "a@x.com");
  const olds = [];
  for (let n = 0; n < 4; n++) olds.push((await login(i, "a@x.com", PW, "198.51.100." + (n + 10))).token);
  for (const t of olds) assert.ok(await ok(i, t));
  const link = (await i.call("reset", { method: "GET", query: "?email=a@x.com&confirm=1", headers: adminH() })).json.link;
  const rt = new URLSearchParams(new URL(link).hash.slice(1)).get("reset");
  assert.equal((await i.call("reset-password", { body: { token: rt, password: "a brand new password" } })).status, 200);
  for (const t of olds) {
    assert.equal(await ok(i, t), false, "old session must be dead");
    for (const ep of ["bonus", "coach"]) assert.equal((await i.call(ep, { body: { action: "x" }, headers: auth(t) })).status, 401, ep);
  }
  await i.call("feedback", { body: { type: "idea", message: "hello there" }, headers: auth(olds[0]) });
  assert.equal((await i.call("feedback", { method: "GET", headers: adminH() })).json.items.at(-1).user, null, "an old session is not attached to feedback");
  assert.equal((await login(i, "a@x.com", PW)).status, 401, "old password no longer works");
  const fresh = await login(i, "a@x.com", "a brand new password");
  assert.equal(fresh.status, 200); assert.ok(await ok(i, fresh.token));
});
test("a revoked token is not treated as the user in feedback (no name/email attached)", async () => {
  const i = await makeInstance();
  const l = await registerAndLogin(i, "a@x.com");
  await i.call("sessions", { body: { action: "logout_all" }, headers: auth(l.token) });
  assert.equal((await i.call("feedback", { body: { type: "idea", message: "hello there" }, headers: auth(l.token) })).status, 201);
  const items = (await i.call("feedback", { method: "GET", headers: adminH() })).json.items;
  assert.equal(items.at(-1).user, null);
});
test("if revoking fails, the password is NOT changed (revoke happens first)", async () => {
  const i = await makeInstance();
  await registerAndLogin(i, "a@x.com");
  const before = JSON.stringify(blobs.dump("users")["a@x.com"]);
  const rt = new URLSearchParams(new URL((await i.call("reset", { method: "GET", query: "?email=a@x.com&confirm=1", headers: adminH() })).json.link).hash.slice(1)).get("reset");
  blobs.failOn("sessionver", ["setJSON"]);
  const r = await i.call("reset-password", { body: { token: rt, password: "a brand new password" } });
  assert.equal(r.status, 500); assert.match(r.json.error, /ref/);
  blobs.clearFail();
  assert.equal(JSON.stringify(blobs.dump("users")["a@x.com"]), before, "user record unchanged");
  assert.equal((await login(i, "a@x.com", PW)).status, 200, "old password still works");
});
test("revocation changes ONLY the sessionver store: users and userdata are byte-identical", async () => {
  const i = await makeInstance();
  const l = await registerAndLogin(i, "a@x.com");
  blobs.put("userdata", "a@x.com", { sessions: [{ ts: "2026-01-01" }], usage: { date: "d", count: 2 }, bonus: { facebook: true }, bonusPending: {} });
  const users = JSON.stringify(blobs.dump("users")), data = JSON.stringify(blobs.dump("userdata"));
  blobs.log.length = 0;
  assert.equal((await i.call("sessions", { body: { action: "logout_all" }, headers: auth(l.token) })).status, 200);
  assert.equal(JSON.stringify(blobs.dump("users")), users); assert.equal(JSON.stringify(blobs.dump("userdata")), data);
  const writes = blobs.log.filter((e) => e[0] === "setJSON" || e[0] === "delete");
  assert.ok(writes.length >= 1 && writes.every((e) => e[1] === "sessionver"), "only sessionver is written: " + JSON.stringify(writes.map((w) => w[1])));
  assert.ok(!Object.keys(blobs.dump("sessionver")).some((k) => k.includes("a@x.com")), "the e-mail is not a key there");
});
test("logout_all ends ALL of the caller's sessions (every device) and the user can log in again", async () => {
  const i = await makeInstance();
  const a1 = await registerAndLogin(i, "a@x.com");
  const a2 = await login(i, "a@x.com", PW, "198.51.100.2");
  assert.ok(await ok(i, a1.token) && await ok(i, a2.token));
  assert.equal((await i.call("sessions", { body: { action: "logout_all" }, headers: auth(a1.token) })).status, 200);
  assert.equal(await ok(i, a1.token), false); assert.equal(await ok(i, a2.token), false);
  assert.ok(await ok(i, (await login(i, "a@x.com")).token));
});
test("logout_all is SELF-ONLY: naming another e-mail (or any extra field) is rejected and B's session survives", async () => {
  const i = await makeInstance();
  const a = await registerAndLogin(i, "a@x.com"); const b = await registerAndLogin(i, "b@x.com");
  for (const extra of [{ email: "b@x.com" }, { user: "b@x.com" }, { email: "a@x.com" }, { anything: 1 }]) {
    const r = await i.call("sessions", { body: { action: "logout_all", ...extra }, headers: auth(a.token) });
    assert.equal(r.status, 400, JSON.stringify(extra));
  }
  assert.ok(await ok(i, a.token), "nothing was revoked by the rejected calls");
  assert.ok(await ok(i, b.token));
  await i.call("sessions", { body: { action: "logout_all" }, headers: auth(a.token) });
  assert.ok(await ok(i, b.token), "B untouched when A logs out everywhere");
  assert.equal((await i.call("sessions", { body: { action: "logout_all" } })).status, 401, "no token");
  assert.equal((await i.call("sessions", { body: { action: "logout_all" }, headers: auth("junk") })).status, 401);
});
test("revoke_user needs the admin gate: a user token, no header, a wrong key, a URL key and a weak server key all fail", async () => {
  const i = await makeInstance();
  const a = await registerAndLogin(i, "a@x.com"); const b = await registerAndLogin(i, "b@x.com");
  const body = { action: "revoke_user", email: "b@x.com" };
  assert.equal((await i.call("sessions", { body, headers: auth(a.token) })).status, 401, "a normal user cannot revoke");
  assert.equal((await i.call("sessions", { body, headers: { ...auth(a.token), ...adminH("n".repeat(43)) } })).status, 401);
  assert.equal((await i.call("sessions", { body })).status, 401);
  assert.equal((await i.call("sessions", { body, query: "?key=" + ADMIN_KEY })).status, 400);
  setEnv({ ADMIN_KEY: "short" });
  assert.equal((await i.call("sessions", { body, headers: adminH("short") })).status, 503);
  assert.ok(await ok(i, b.token), "B was never revoked by any of those");
});
test("revoke_user with the owner key ends that user's sessions only; unknown e-mail -> 404; account intact", async () => {
  const i = await makeInstance();
  const a = await registerAndLogin(i, "a@x.com"); const b = await registerAndLogin(i, "b@x.com");
  const usersBefore = JSON.stringify(blobs.dump("users"));
  const r = await i.call("sessions", { body: { action: "revoke_user", email: " B@X.com " }, headers: adminH() });
  assert.equal(r.status, 200);
  assert.equal(await ok(i, b.token), false); assert.ok(await ok(i, a.token));
  assert.equal(JSON.stringify(blobs.dump("users")), usersBefore);
  assert.equal((await i.call("sessions", { body: { action: "revoke_user", email: "nobody@x.com" }, headers: adminH() })).status, 404);
  assert.equal((await i.call("sessions", { body: { action: "revoke_user" }, headers: adminH() })).status, 400);
  assert.ok((await login(i, "b@x.com")).token, "b can log in again");
});
test("sessions: method, body and action validation", async () => {
  const i = await makeInstance();
  assert.equal((await i.call("sessions", { method: "GET" })).status, 405);
  assert.equal((await i.call("sessions", { body: "not json" })).status, 400);
  assert.equal((await i.call("sessions", { body: "[1]" })).status, 400);
  assert.equal((await i.call("sessions", { body: { action: "nope" } })).status, 400);
});
test("a password-reset token is not a login token, and a login token is not a reset token", async () => {
  const i = await makeInstance();
  const l = await registerAndLogin(i, "a@x.com");
  const rt = new URLSearchParams(new URL((await i.call("reset", { method: "GET", query: "?email=a@x.com&confirm=1", headers: adminH() })).json.link).hash.slice(1)).get("reset");
  assert.equal((await i.call("progress", { method: "GET", headers: auth(rt) })).status, 401);
  assert.equal((await i.call("reset-password", { body: { token: l.token, password: "a brand new password" } })).status, 400);
});
test("F4: a user without a session-version record gets a random 32-hex one on the first successful login (never \"0\"), and unknown e-mails never get a record", async () => {
  const i = await makeInstance();
  blobs.put("users", "a@x.com", { name: "A", email: "a@x.com", ...(await i.lib()).hashPassword(PW) });
  assert.equal(Object.keys(blobs.dump("sessionver")).length, 0);
  assert.equal((await login(i, "nobody@x.com", PW, "10.0.0.5")).status, 401);
  assert.equal((await login(i, "a@x.com", "wrong wrong wrong", "10.0.0.5")).status, 401);
  assert.equal(Object.keys(blobs.dump("sessionver")).length, 0, "failed logins create no record");
  const l1 = await login(i, "a@x.com"); const sv1 = decode(l1.token).sv;
  assert.match(sv1, /^[0-9a-f]{32}$/); assert.equal(Object.keys(blobs.dump("sessionver")).length, 1);
  assert.ok(await ok(i, l1.token));
  assert.equal(decode((await login(i, "a@x.com")).token).sv, sv1, "a second login reuses the stored version (sessions on other devices stay valid)");
  await i.call("sessions", { body: { action: "revoke_user", email: "a@x.com" }, headers: adminH() });
  const t2 = decode((await login(i, "a@x.com")).token).sv;
  assert.match(t2, /^[0-9a-f]{32}$/); assert.notEqual(t2, sv1);
});
test("F4: a LOST session-version record cannot revive revoked sessions: every old token is dead, a new login starts a fresh version", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  assert.ok(await ok(i, l.token));
  const k = Object.keys(blobs.dump("sessionver"))[0];
  const revoked = l.token;
  await i.call("sessions", { body: { action: "logout_all" }, headers: auth(l.token) });
  assert.equal(await status(i, revoked), 401);
  globalThis.__VD_BLOBS.stores.get("sessionver").delete(k); // the record is lost (deleted, restored from an old backup, ...)
  assert.equal(await status(i, revoked), 401, "no record = no valid session (before F4 this was sv \"0\" and could revive old tokens)");
  const l2 = await login(i, "a@x.com"); assert.equal(l2.status, 200);
  assert.ok(await ok(i, l2.token)); assert.equal(await status(i, revoked), 401, "the revoked token stays dead after the record is re-created");
});
test("F4: a token carrying the old default version \"0\" is refused even when it is correctly signed", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "a@x.com");
  assert.equal(await status(i, signLegacy({ v: 2, email: "a@x.com", sv: "0", exp: Date.now() + 3600e3 })), 401);
  assert.equal(await status(i, signLegacy({ v: 2, email: "a@x.com", sv: "G".repeat(32), exp: Date.now() + 3600e3 })), 401);
});
test("F1: a revocation is visible to the very next check on ANOTHER instance even when non-strong reads are stale (eventual consistency)", async () => {
  const a = await makeInstance(), b = await makeInstance();
  const l = await registerAndLogin(a, "a@x.com");
  assert.ok(await ok(b, l.token));
  blobs.eventual(true);
  await a.call("sessions", { body: { action: "logout_all" }, headers: auth(l.token) });
  assert.equal(await status(b, l.token), 401, "strong reads see the revoke immediately");
  // control: the same lookup through a NON-strong store handle is stale in this fake, so the test would fail if the code used one
  const { getStore } = await import(new URL("file://" + b.dir + "/node_modules/@netlify/blobs/i.js").href);
  const key = Object.keys(blobs.dump("sessionver"))[0];
  assert.equal((await getStore("sessionver").get(key, { type: "json" })).sv, decode(l.token).sv, "stale read still shows the OLD version");
  assert.notEqual((await getStore({ name: "sessionver", consistency: "strong" }).get(key, { type: "json" })).sv, decode(l.token).sv);
  blobs.propagate();
});
test("F1: login, session check and password reset use strong stores (static)", async () => {
  const fs = await import("node:fs");
  const lib = fs.readFileSync("netlify/functions/_lib.js", "utf8");
  assert.match(lib, /getStore\(\{ name, consistency: "strong" \}\)/);
  assert.match(lib, /const sessionStore = \(\) => store\("sessionver"\)/);
  assert.match(lib, /usersStore = \(\) => store\("users"\)/);
  for (const f of ["login", "reset-password", "reset", "register", "coach", "sessions"]) assert.ok(!/getStore\("(users|sessionver)"\)/.test(fs.readFileSync(`netlify/functions/${f}.js`, "utf8")), f);
});

/* ---- races ---- */
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const resetTokenFor = async (i, email) => new URLSearchParams(new URL((await i.call("reset", { method: "GET", query: `?email=${email}&confirm=1`, headers: adminH() })).json.link).hash.slice(1)).get("reset");

test("RACE (one instance): a login that overlaps a password reset never ends up with a session that survives the reset", async () => {
  let stale = 0, runs = 0;
  for (const d of [0, 1, 2, 5]) for (const off of [0, 1, 3, 8, 15, 30, 60, 90]) {
    blobs.reset(); setEnv();
    const i = await makeInstance(); await registerAndLogin(i, "a@x.com");
    const rt = await resetTokenFor(i, "a@x.com");
    blobs.slow("sessionver", d); blobs.slow("users", d);
    const resetP = i.call("reset-password", { body: { token: rt, password: "a brand new password" } });
    await sleep(off);
    const loginP = i.call("login", { body: { email: "a@x.com", password: PW }, ip: "10.0.0.9" });
    const [, l] = await Promise.all([resetP, loginP]);
    blobs.clearFail(); blobs.slow("sessionver", 0); blobs.slow("users", 0);
    runs++;
    if (l.status === 200 && await ok(i, l.json.token)) stale++;
  }
  assert.equal(stale, 0, `${stale} of ${runs} overlapping logins kept a valid session after the reset`);
});
test("RACE (one instance): two resets with the same link cannot both succeed", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "a@x.com");
  const rt = await resetTokenFor(i, "a@x.com");
  blobs.slow("users", 5);
  const rs = await Promise.all([i.call("reset-password", { body: { token: rt, password: "first new password" } }), i.call("reset-password", { body: { token: rt, password: "second new password" } })]);
  blobs.slow("users", 0);
  assert.deepEqual(rs.map((r) => r.status).sort(), [200, 400]);
});
test("F2: the link carries ONLY 256 random bits; the server stores only SHA-256(token) with user binding, expiry and state; the token itself is never stored", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "a@x.com");
  const r = await i.call("reset", { method: "GET", query: "?email=a@x.com&confirm=1", headers: adminH() });
  const token = new URLSearchParams(new URL(r.json.link).hash.slice(1)).get("reset");
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);
  assert.ok(!r.json.link.includes("a@x.com") && !r.json.link.includes("%40") && !r.json.link.includes(encodeURIComponent("a@x.com")));
  const hash = blobs.dump("users")["a@x.com"].hash;
  assert.ok(!r.json.link.includes(hash.slice(0, 16)), "no password-hash fragment");
  const rec = blobs.dump("resettok");
  assert.deepEqual(Object.keys(rec), [crypto.createHash("sha256").update(token).digest("hex")]);
  assert.ok(!blobs.all().includes(token), "the raw token is stored nowhere");
  const v = Object.values(rec)[0];
  assert.equal(v.email, "a@x.com"); assert.equal(v.state, "new"); assert.ok(v.exp > Date.now() + 47 * 3600e3 && v.exp < Date.now() + 49 * 3600e3);
  assert.ok(!JSON.stringify(v).includes(hash), "the password hash itself is not copied (only its SHA-256 binding)");
  assert.notEqual(newTokenEntropy(token), 0);
  const tokens = new Set(); for (let k = 0; k < 20; k++) tokens.add(await resetTokenFor(i, "a@x.com")); assert.equal(tokens.size, 20);
});
const newTokenEntropy = (t) => Buffer.from(t, "base64url").length * 8;
test("F2: a link works exactly once, expires after 48 h, dies when the password changed meanwhile, and a second link supersedes nothing silently", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "a@x.com");
  const t1 = await resetTokenFor(i, "a@x.com");
  assert.equal((await i.call("reset-password", { body: { token: t1, password: "a brand new password" } })).status, 200);
  assert.equal(Object.values(blobs.dump("resettok"))[0].state, "used");
  assert.equal((await i.call("reset-password", { body: { token: t1, password: "yet another password" } })).status, 400, "single use");
  assert.equal((await login(i, "a@x.com", "a brand new password")).status, 200);
  // expiry
  const t2 = await resetTokenFor(i, "a@x.com");
  const k2 = crypto.createHash("sha256").update(t2).digest("hex");
  blobs.put("resettok", k2, { ...blobs.dump("resettok")[k2], exp: Date.now() - 1000 });
  assert.equal((await i.call("reset-password", { body: { token: t2, password: "expired expired 1" } })).status, 400);
  // password changed after the link was made (e.g. a newer link was used first)
  const t3 = await resetTokenFor(i, "a@x.com"), t4 = await resetTokenFor(i, "a@x.com");
  assert.equal((await i.call("reset-password", { body: { token: t3, password: "third password here" } })).status, 200);
  assert.equal((await i.call("reset-password", { body: { token: t4, password: "fourth password here" } })).status, 400, "bound to the old password: dead after the password changed");
  assert.equal((await login(i, "a@x.com", "third password here")).status, 200);
});
test("F2 RACE (separate instances): 8 instances use the SAME link at the same moment -> exactly one 200, the password is the winner's, and sessions end", async () => {
  const insts = await Promise.all(Array.from({ length: 8 }, () => makeInstance()));
  const l = await registerAndLogin(insts[0], "a@x.com");
  const rt = await resetTokenFor(insts[0], "a@x.com");
  blobs.slow("resettok", 8); blobs.slow("users", 8);
  const pws = insts.map((_, n) => "password number " + n);
  const rs = await Promise.all(insts.map((ins, n) => ins.call("reset-password", { body: { token: rt, password: pws[n] } })));
  blobs.slow("resettok", 0); blobs.slow("users", 0);
  const wins = rs.map((r, n) => [r.status, n]).filter(([s]) => s === 200);
  assert.equal(wins.length, 1, "exactly one reset wins: " + rs.map((r) => r.status));
  assert.equal(rs.filter((r) => r.status === 400).length, 7);
  const winner = wins[0][1];
  assert.equal((await login(insts[0], "a@x.com", pws[winner], "10.1.1.1")).status, 200);
  for (let n = 0; n < pws.length; n++) if (n !== winner) assert.equal((await login(insts[0], "a@x.com", pws[n], "10.1.1." + (n + 2))).status, 401, "loser password " + n);
  assert.equal(await status(insts[0], l.token), 401);
});
test("F2 stale write: the account record changed between the check and the password write -> token consumed, password NOT written, 409 with recovery, no half state", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "a@x.com");
  const rt = await resetTokenFor(i, "a@x.com");
  const before = blobs.dump("users")["a@x.com"];
  blobs.slowOps("sessionver", { setJSON: 80 }); // the first revoke takes 80 ms; meanwhile another writer touches the user record
  const p = i.call("reset-password", { body: { token: rt, password: "a brand new password" } });
  await sleep(30);
  blobs.put("users", "a@x.com", { ...before, name: "Changed Meanwhile" });
  const r = await p; blobs.slow("sessionver", 0);
  assert.equal(r.status, 409); assert.match(r.json.error, /new link/i); assert.match(r.json.ref, /^[0-9a-f]{8}$/);
  const after = blobs.dump("users")["a@x.com"];
  assert.equal(after.hash, before.hash, "password unchanged"); assert.equal(after.name, "Changed Meanwhile", "the concurrent change was NOT overwritten");
  assert.equal(Object.values(blobs.dump("resettok"))[0].state, "used", "token consumed on purpose");
  assert.equal((await i.call("reset-password", { body: { token: rt, password: "retry retry retry" } })).status, 400, "cannot be retried");
  const fresh = await resetTokenFor(i, "a@x.com");
  assert.equal((await i.call("reset-password", { body: { token: fresh, password: "recovery password 1" } })).status, 200, "recovery: the owner issues a new link");
});
test("F2: if the storage cannot prove atomic conditional writes, creating and using links is refused with 503 and a ref (never done non-atomically)", async () => {
  for (const mode of ["ignore", "ignore-modified"]) {
    blobs.reset(); setEnv({ COACH_ALLOW_DEGRADED: "1" }); blobs.mode(mode); // opt-in only so the account can be created for this test
    const i = await makeInstance();
    assert.equal((await i.call("register", { body: { name: "A A", email: "a@x.com", password: PW } })).status, 201, "sign-up keeps working (legacy path)");
    const made = await i.call("reset", { method: "GET", query: "?email=a@x.com&confirm=1", headers: adminH() });
    assert.equal(made.status, 503, mode); // the admin gate itself is closed in this mode
    const used = await i.call("reset-password", { body: { token: "A".repeat(43), password: "a brand new password" } });
    assert.equal(used.status, 503, mode); assert.match(used.json.ref, /^[0-9a-f]{8}$/);
    assert.equal(Object.keys(blobs.dump("resettok")).length, 0);
  }
  setEnv({ COACH_ALLOW_DEGRADED: null });
});

test("RACE (deterministic timing): login reads the post-revoke version but the OLD password record, then the reset writes the new password -> that session must still die (needs the second revoke)", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "a@x.com");
  const rt = await resetTokenFor(i, "a@x.com");
  // reset: users.get 0 ms, revoke#1 lands at 20 ms, password write lands at ~80 ms, revoke#2 at ~100 ms. login starts at 30 ms: sv read 0 ms, user read 20 ms (still the old record).
  blobs.slowOps("sessionver", { setJSON: 20 }); blobs.slowOps("users", { setJSON: 60 });
  const resetP = i.call("reset-password", { body: { token: rt, password: "a brand new password" } });
  await sleep(30);
  blobs.slowOps("users", { get: 20, setJSON: 60 });
  const l = await i.call("login", { body: { email: "a@x.com", password: PW }, ip: "10.0.0.9" });
  await resetP;
  blobs.slow("sessionver", 0); blobs.slow("users", 0);
  assert.equal(l.status, 200, "precondition: the overlapping login passed with the old password (this is the race being tested)");
  assert.equal(await ok(i, l.json.token), false, "that session must not survive the password change");
});
test("RACE (deterministic timing): a login that validated the old password but reads its session version very late must not get a valid session (needs: version read BEFORE the user record)", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "a@x.com");
  const rt = await resetTokenFor(i, "a@x.com");
  blobs.slowOps("sessionver", { get: 150 });
  const loginP = i.call("login", { body: { email: "a@x.com", password: PW }, ip: "10.0.0.9" });
  const resetP = i.call("reset-password", { body: { token: rt, password: "a brand new password" } });
  const [l, r] = await Promise.all([loginP, resetP]);
  blobs.slow("sessionver", 0);
  assert.equal(r.status, 200);
  assert.ok(l.status !== 200 || (await ok(i, l.json.token)) === false, "login status " + l.status + ": a token issued for the old password must be dead");
});
