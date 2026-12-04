/* Closure round: F-01 (admin audit trail + per-capability keys), F-03 (reset token in the URL fragment), F-04 (cross-site guard), F-05/F-07 (public rate limits),
   F-06 (uniform sign-up answer), old-token check on /verify, CSP header + inline-style cleanup (static), COACH_RESET_SECRET no longer read anywhere.
   Fake Blobs, no network: proves the code's rules, not Netlify's behaviour. */
import test, { beforeEach } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import { makeInstance, setEnv, blobs, captureLogs, adminH, auth, registerAndLogin, login, SESSION_SECRET, AUTH_SECRET, ADMIN_KEY } from "./helpers/coach-harness.mjs";

globalThis.fetch = async () => new Response("{}", { status: 200 });
beforeEach(() => { blobs.reset(); setEnv({ ADMIN_KEY_RESET: null, ADMIN_KEY_EXPORT: null }); });
const PW = "correct horse battery";
const rnd = () => crypto.randomBytes(32).toString("base64url");
const signWith = (secret, o) => { const p = Buffer.from(JSON.stringify(o)).toString("base64url"); return p + "." + crypto.createHmac("sha256", secret).update(p).digest("base64url"); };

/* ---- F-01 ---- */
test("F-01 audit trail: every admin success and rejection is logged with route, scope and a short keyed address hash - never the key, the e-mail or the link", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "victim@x.com");
  const { logs } = await captureLogs(async () => {
    await i.call("reset", { method: "GET", query: "?email=victim@x.com&confirm=1", headers: adminH(), ip: "203.0.113.5" });
    await i.call("export", { method: "GET", headers: adminH(), ip: "203.0.113.5" });
    await i.call("export", { method: "GET", headers: adminH("z".repeat(43)), ip: "203.0.113.6" });
  });
  const ok = logs.filter((l) => /admin AUDIT ok/.test(l)), bad = logs.filter((l) => /admin AUDIT rejected/.test(l));
  assert.equal(ok.length, 2); assert.equal(bad.length, 1);
  assert.match(ok[0], /route=\/api\/reset scope=reset method=GET ip#[0-9a-f]{8}/); assert.match(ok[1], /route=\/api\/export scope=export/);
  const all = logs.join("\n");
  for (const secret of [ADMIN_KEY, "z".repeat(43), "victim@x.com", "203.0.113.5", "#reset=", "reset="]) assert.ok(!all.includes(secret), "log leaks: " + secret);
});
test("F-01 per-capability keys: when ADMIN_KEY_RESET / ADMIN_KEY_EXPORT are set ONLY they open reset / export; the general key keeps the other endpoints", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "v@x.com");
  const kr = rnd(), ke = rnd(); setEnv({ ADMIN_KEY_RESET: kr, ADMIN_KEY_EXPORT: ke });
  const rq = (h, ip) => i.call("reset", { method: "GET", query: "?email=v@x.com&confirm=1", headers: h, ip });
  assert.equal((await rq(adminH(), "203.0.113.10")).status, 401, "the general key no longer creates takeover links");
  assert.equal((await rq(adminH(kr), "203.0.113.11")).status, 200);
  assert.equal((await i.call("export", { method: "GET", headers: adminH(), ip: "203.0.113.12" })).status, 401, "nor dumps all data");
  assert.equal((await i.call("export", { method: "GET", headers: adminH(ke), ip: "203.0.113.13" })).status, 200);
  assert.equal((await i.call("export", { method: "GET", headers: adminH(kr), ip: "203.0.113.14" })).status, 401, "keys are not interchangeable");
  assert.equal((await i.call("health", { method: "GET", headers: adminH(), ip: "203.0.113.15" })).status, 200, "other endpoints still use the general key");
  assert.equal((await i.call("sessions", { body: { action: "revoke_user", email: "v@x.com" }, headers: adminH(), ip: "203.0.113.16" })).status, 200);
});
test("F-01 a scoped key that is weak or equal to ADMIN_KEY closes that endpoint (503) instead of silently falling back", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "v@x.com");
  for (const v of ["weak", ADMIN_KEY]) {
    setEnv({ ADMIN_KEY_RESET: v });
    assert.equal((await i.call("reset", { method: "GET", query: "?email=v@x.com&confirm=1", headers: adminH(), ip: "203.0.113.20" })).status, 503, String(v));
  }
});

/* ---- F-03 ---- */
test("F-03 the reset link keeps the token in the URL FRAGMENT (never sent to the server or in Referer) and the page clears it at once", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "a@x.com");
  const r = await i.call("reset", { method: "GET", query: "?email=a@x.com&confirm=1", headers: adminH() });
  const u = new URL(r.json.link);
  assert.equal(u.search, ""); assert.match(u.hash, /^#reset=[A-Za-z0-9_-]{43}$/); assert.equal(u.pathname, "/coach/");
  const app = fs.readFileSync("public/coach/app.js", "utf8");
  assert.match(app, /location\.hash/); assert.match(app, /if \(resetToken\) history\.replaceState\(null, "", location\.pathname\)/);
  const tok = u.hash.slice(7);
  assert.equal((await i.call("reset-password", { body: { token: tok, password: "a brand new password" } })).status, 200);
});

/* ---- F-04 ---- */
test("F-04 cross-site guard: foreign Origin -> 403, Sec-Fetch-Site cross-site -> 403, non-JSON content type -> 415 on every public/user POST; same-origin and header-less JSON still work", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  const calls = [["login", { email: "a@x.com", password: PW }], ["register", { name: "Bb Bb", email: "b@x.com", password: PW }], ["reset-password", { token: "A".repeat(43), password: "a brand new password" }],
    ["feedback", { type: "bug", message: "something is broken here" }], ["sessions", { action: "logout_all" }], ["bonus", { network: "facebook", step: "start" }],
    ["coach", { action: "question" }], ["verify", {}]];
  for (const [name, body] of calls) {
    const h = (extra) => ({ ...auth(l.token), ...extra });
    assert.equal((await i.call(name, { body, headers: h({ origin: "https://evil.example" }), ip: "203.0.113.31" })).status, 403, name + " foreign origin");
    assert.equal((await i.call(name, { body, headers: h({ "sec-fetch-site": "cross-site" }), ip: "203.0.113.31" })).status, 403, name + " cross-site");
    assert.equal((await i.call(name, { body, headers: h({ "sec-fetch-site": "same-site" }), ip: "203.0.113.31" })).status, 403, name + " same-site (another subdomain)");
    assert.equal((await i.call(name, { body, headers: h({ "content-type": "text/plain" }), ip: "203.0.113.31" })).status, 415, name + " text/plain");
    assert.equal((await i.call(name, { body, headers: h({ origin: "https://site.test", "sec-fetch-site": "same-origin" }), ip: "203.0.113.32" })).status !== 403, true, name + " own origin passes the guard");
  }
  assert.equal((await login(i, "a@x.com", PW, "203.0.113.33")).status, 200, "curl-style JSON without Origin works");
  assert.equal(blobs.dump("loginfails") && Object.keys(blobs.dump("loginfails")).length >= 0, true);
});
test("F-04 a refused cross-site request does not touch any counter or record", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "a@x.com");
  const before = JSON.stringify([blobs.dump("loginfails"), blobs.dump("regfails"), blobs.dump("users")]);
  for (let n = 0; n < 40; n++) await i.call("login", { body: { email: "a@x.com", password: "wrong wrong wrong" }, headers: { origin: "https://evil.example" }, ip: "203.0.113.40" });
  assert.equal(JSON.stringify([blobs.dump("loginfails"), blobs.dump("regfails"), blobs.dump("users")]), before, "a hostile page cannot burn a visitor's login limit");
  assert.equal((await login(i, "a@x.com", PW, "203.0.113.40")).status, 200);
});

/* ---- F-05 / F-07 ---- */
test("F-05 public verify lookup is rate limited per address (60/hour) and a valid lookup still works", async () => {
  const i = await makeInstance();
  for (let n = 0; n < 60; n++) assert.equal((await i.call("verify", { method: "GET", query: "?id=VD-2026-AAAAAA", ip: "203.0.113.50" })).status, 404);
  assert.equal((await i.call("verify", { method: "GET", query: "?id=VD-2026-AAAAAA", ip: "203.0.113.50" })).status, 429);
  assert.equal((await i.call("verify", { method: "GET", query: "?id=VD-2026-AAAAAA", ip: "203.0.113.51" })).status, 404, "other addresses unaffected");
  assert.equal((await i.call("verify", { method: "GET", query: "?id=bad", ip: "203.0.113.52" })).status, 400);
});
test("F-07 diagnose has a SITE-WIDE hourly ceiling on top of the per-address limit (static + counter behaviour)", async () => {
  const src = fs.readFileSync("netlify/functions/diagnose.js", "utf8");
  assert.match(src, /DIAGNOSE_SITE_PER_HOUR = 600/); assert.match(src, /overLimit\("diagnose-all", "site", DIAGNOSE_SITE_PER_HOUR\)/);
  const { overLimit } = await (await makeInstance()).lib();
  let over = 0; for (let n = 0; n < 605; n++) if (await overLimit("diagnose-all", "site", 600)) over++;
  assert.equal(over, 5);
});

/* ---- F-06 ---- */
test("F-06 sign-up answers the SAME (201 {ok:true}) whether or not the e-mail exists, and never changes an existing account", async () => {
  const i = await makeInstance(); await registerAndLogin(i, "taken@x.com");
  const before = JSON.stringify(blobs.dump("users")["taken@x.com"]);
  const fresh = await i.call("register", { body: { name: "New One", email: "new@x.com", password: PW }, ip: "203.0.113.60" });
  const dup = await i.call("register", { body: { name: "Squatter", email: "taken@x.com", password: "another password 1" }, ip: "203.0.113.61" });
  assert.equal(fresh.status, 201); assert.equal(dup.status, 201); assert.equal(fresh.text, dup.text); assert.deepEqual(dup.json, { ok: true });
  assert.equal(JSON.stringify(blobs.dump("users")["taken@x.com"]), before, "the existing account is untouched (name, hash, salt)");
  assert.equal((await login(i, "taken@x.com", PW, "203.0.113.62")).status, 200); assert.equal((await login(i, "taken@x.com", "another password 1", "203.0.113.63")).status, 401);
  assert.equal((await login(i, "new@x.com", PW, "203.0.113.64")).status, 200);
});
test("F-06 UI adapted: the sign-up message no longer claims a new account was created, and the public report says the name is not verified", async () => {
  const app = fs.readFileSync("public/coach/app.js", "utf8");
  assert.ok(!/Account created!/.test(app)); assert.match(app, /If this email already had an account/); assert.match(app, /not verified/);
});

/* ---- /verify with old tokens ---- */
test("/verify (POST) refuses pre-v2 tokens, the old sv \"0\", a foreign-key signature and a missing sv record; the public GET stays open", async () => {
  const i = await makeInstance(); const l = await registerAndLogin(i, "a@x.com");
  const st = async (t) => (await i.call("verify", { body: {}, headers: auth(t) })).status;
  assert.equal(await st(signWith(SESSION_SECRET, { email: "a@x.com", exp: Date.now() + 3600e3 })), 401, "no v:2");
  assert.equal(await st(signWith(SESSION_SECRET, { v: 2, email: "a@x.com", sv: "0", exp: Date.now() + 3600e3 })), 401, "old default version");
  assert.equal(await st(signWith(AUTH_SECRET, { v: 2, email: "a@x.com", sv: "a".repeat(32), exp: Date.now() + 3600e3 })), 401, "signed with the old key");
  assert.equal(await st(l.token), 400, "a valid token passes authentication (400 = not enough answers yet)");
  globalThis.__VD_BLOBS.stores.get("sessionver").clear();
  assert.equal(await st(l.token), 401, "a lost session-version record ends the session");
  assert.equal((await i.call("verify", { method: "GET", query: "?id=VD-2026-AAAAAA" })).status, 404);
});

/* ---- CSP header + inline-style cleanup + obsolete variable (static) ---- */
test("CSP: /coach/* carries the agreed policy as REPORT-ONLY (enforcement is a separate, deliberate step), frame protection, and a merged Permissions-Policy", () => {
  const toml = fs.readFileSync("netlify.toml", "utf8");
  const blk = toml.split("[[headers]]").find((b) => /for = "\/coach\/\*"/.test(b) && /Content-Security-Policy/.test(b));
  assert.ok(blk, "a /coach/* block with CSP exists");
  assert.match(blk, /Content-Security-Policy-Report-Only = "default-src 'none'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; object-src 'none'; form-action 'self'; frame-ancestors 'none'"/);
  assert.ok(!/unsafe-eval/.test(blk) && !/script-src[^;]*unsafe-inline/.test(blk));
  assert.match(blk, /X-Frame-Options = "DENY"/);
  assert.match(toml, /for = "\/coach\/\*"[\s\S]*?Permissions-Policy = "camera=\(\), geolocation=\(\), microphone=\(self\)"/);
  assert.equal((toml.match(/Content-Security-Policy-Report-Only/g) || []).length, 1);
});
test("CSP cleanup: no inline <script>/<style>, no style attribute and no on* handler in /coach pages, and app.js builds none (dynamic widths go through CSSOM)", () => {
  for (const f of ["index.html", "privacy.html"]) {
    const h = fs.readFileSync("public/coach/" + f, "utf8");
    assert.ok(!/<style[\s>]/i.test(h), f + " <style>"); assert.ok(!/\sstyle\s*=/i.test(h), f + " style="); assert.ok(!/\son[a-z]+\s*=/i.test(h), f + " on*=");
    assert.ok(!/<script(?![^>]*\ssrc=)[^>]*>/i.test(h), f + " inline script");
  }
  const app = fs.readFileSync("public/coach/app.js", "utf8");
  assert.ok(!/style\s*=\s*["'`\\]/.test(app.replace(/\.style\./g, "")), "no style attribute in generated markup");
  assert.ok(!/setAttribute\(\s*["']style|cssText|eval\(|new Function/.test(app));
  assert.match(app, /el\.style\.width/);
});
test("COACH_RESET_SECRET is read nowhere in the functions (obsolete; delete it in Netlify)", () => {
  for (const f of fs.readdirSync("netlify/functions")) {
    const src = fs.readFileSync("netlify/functions/" + f, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
    assert.ok(!/COACH_RESET_SECRET/.test(src), f);
  }
});
