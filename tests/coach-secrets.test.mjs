/* P0: no secrets in responses or logs, but useful diagnostics kept. Fake Blobs / fake AI provider, no network. */
import test, { beforeEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { makeInstance, setEnv, blobs, captureLogs, auth, registerAndLogin, adminH, ADMIN_KEY, AUTH_SECRET, GEMINI_SECRET, FN_DIR } from "./helpers/coach-harness.mjs";

let upstream = () => new Response("{}", { status: 200 });
globalThis.fetch = async (u, o) => upstream(String(u), o);
beforeEach(() => { blobs.reset(); setEnv(); upstream = () => new Response("{}", { status: 200 }); });

const SECRETS = () => [GEMINI_SECRET, AUTH_SECRET, ADMIN_KEY];

test("redact: removes the VALUES of secret env vars but keeps the variable NAME", async () => {
  setEnv({ GROQ_API_KEY: "gsk_" + "a1B2c3D4e5F6g7H8i9J0k1L2", SOME_PASSWORD: "hunter2hunter2" });
  const { redact } = await (await makeInstance()).lib();
  const out = redact(`failed with ${GEMINI_SECRET} and ${AUTH_SECRET} and gsk_a1B2c3D4e5F6g7H8i9J0k1L2 and hunter2hunter2`);
  assert.ok(out.includes("[redacted:GEMINI_API_KEY_1]")); assert.ok(out.includes("[redacted:AUTH_SECRET]"));
  assert.ok(out.includes("[redacted:GROQ_API_KEY]")); assert.ok(out.includes("[redacted:SOME_PASSWORD]"));
  for (const s of [GEMINI_SECRET, AUTH_SECRET, "hunter2hunter2", "a1B2c3D4e5F6g7H8"]) assert.ok(!out.includes(s));
  setEnv({ GROQ_API_KEY: null, SOME_PASSWORD: null });
});
test("redact: well-known secret SHAPES are removed even when they are not in the environment", async () => {
  const { redact } = await (await makeInstance()).lib();
  const cases = [
    "key AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q",
    "Authorization: Bearer abcDEF123456.ghiJKL7890-xyz",
    "x-goog-api-key: SuperSecretValue123",
    "password=hunter2hunter2&x=1",
    '{"token":"abcd1234efgh5678"}',
    "sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAA",
    "tok eyJhbGciOiJIUzI1NiIsInR5cCI.eyJzdWIiOiIxMjM0NTY3ODkwIn0abc",
    "siteID=abc-123-def and more",
  ];
  for (const c of cases) { const o = redact(c); assert.ok(/redacted/.test(o), c + " -> " + o); assert.ok(!/AIzaSyA1b2|abcDEF123456|SuperSecretValue|hunter2hunter2|abcd1234efgh|AAAAAAAAAAAA|eyJhbGci|abc-123-def/.test(o), c + " -> " + o); }
});
test("redact: personal data is masked (e-mail, IPv4, Windows user name)", async () => {
  const { redact } = await (await makeInstance()).lib();
  const o = redact("user samer@example.com from 203.0.113.9 at C:\\Users\\Samer\\AppData\\x");
  assert.ok(!/samer@example|203\.0\.113\.9|Samer\\AppData/.test(o)); assert.ok(o.includes("[email]") && o.includes("[ip]"));
});
test("redact keeps the diagnostic information: HTTP status, model and provider names, variable names, error type", async () => {
  const { redact, logSafe } = await (await makeInstance()).lib();
  const o = redact("Gemini HTTP 429 model gemini-3.5-flash-lite provider groq RESOURCE_EXHAUSTED GEMINI_API_KEY is missing");
  for (const keep of ["HTTP 429", "gemini-3.5-flash-lite", "groq", "RESOURCE_EXHAUSTED", "GEMINI_API_KEY"]) assert.ok(o.includes(keep), keep + " lost: " + o);
  const e = new TypeError("fetch failed"); e.status = 503;
  const { logs } = await captureLogs(async () => logSafe("provider call", e));
  assert.ok(/TypeError: fetch failed/.test(logs[0]) && /status=503/.test(logs[0]) && /\bat\b/.test(logs[0]), "type, message, status and a stack frame kept: " + logs[0]);
  assert.ok(redact("x".repeat(5000)).length < 700, "long text is cut");
});
test("safe(): an unexpected error gives a generic message + ref; storage error text (siteID, token) reaches neither the caller nor the log", async () => {
  const i = await makeInstance();
  await registerAndLogin(i, "a@x.com");
  blobs.failOn("users", ["get"]);
  const { result: r, logs } = await captureLogs(() => i.call("login", { body: { email: "a@x.com", password: "correct horse battery" } }));
  assert.equal(r.status, 500);
  assert.match(r.json.error, /^Something went wrong on our side \(ref [0-9a-f]{8}\)/);
  assert.match(r.json.ref, /^[0-9a-f]{8}$/);
  assert.ok(!/SITE-SECRET|fake blobs|siteID|users/.test(r.text), "nothing about storage reaches the user: " + r.text);
  assert.ok(logs.some((l) => l.includes(r.json.ref)), "the same ref is in the log");
  assert.ok(logs.some((l) => /fake blobs failure/.test(l)), "the cause is still diagnosable in the log");
  assert.ok(!logs.join("\n").includes("SITE-SECRET-123"));
});
test("coach: an upstream error that echoes the API key gives the user NO key and NO upstream text; the log keeps status and model but not the key", async () => {
  upstream = () => new Response(JSON.stringify({ error: { message: `API key not valid. Please pass a valid API key. (${GEMINI_SECRET}) from 203.0.113.5`, status: "INVALID_ARGUMENT" } }), { status: 400 });
  const i = await makeInstance();
  const l = await registerAndLogin(i, "a@x.com");
  const { result: r, logs } = await captureLogs(() => i.call("coach", { body: { action: "question", lang: "en", role: "IT Support" }, headers: auth(l.token) }));
  assert.equal(r.status, 502);
  assert.ok(!r.text.includes(GEMINI_SECRET), "no key in the response");
  assert.ok(!/API key not valid|INVALID_ARGUMENT|GEMINI_API_KEY|Check GEMINI|203\.0\.113/.test(r.text), "no provider text or env var name in the response: " + r.text);
  assert.match(r.json.error, /ref [0-9a-f]{8}/);
  const all = logs.join("\n");
  assert.ok(!all.includes(GEMINI_SECRET), "no key in the log");
  assert.ok(/400/.test(all), "HTTP status is kept in the log"); assert.ok(/gemini/i.test(all), "provider/model is kept");
  assert.ok(all.includes(r.json.ref), "ref links the response to the log line");
});
test("coach: timeout and rate-limit answers keep their useful user-facing messages", async () => {
  const i = await makeInstance();
  const l = await registerAndLogin(i, "a@x.com");
  upstream = () => new Response("quota", { status: 429 });
  const r = await captureLogs(() => i.call("coach", { body: { action: "question", lang: "en", role: "IT" }, headers: auth(l.token) }));
  assert.equal(r.result.status, 429); assert.match(r.result.json.error, /quota is busy/);
});
test("diagnose: a Gemini failure echoing the key is never returned and is redacted in the log (status kept)", async () => {
  upstream = () => new Response(`bad key ${GEMINI_SECRET} for user x@y.com`, { status: 403 });
  const i = await makeInstance();
  const { result: r, logs } = await captureLogs(() => i.call("diagnose", { body: { history: [{ role: "user", text: "no internet" }] }, headers: { origin: "https://site.test" } }));
  assert.equal(r.status, 502); assert.deepEqual(r.json, { error: "AI unavailable" });
  const all = logs.join("\n");
  assert.ok(!all.includes(GEMINI_SECRET) && !all.includes("x@y.com"), all);
  assert.ok(/HTTP 403/.test(all), "status kept: " + all);
});
test("a probe error in /api/health (admin only) is also redacted", async () => {
  upstream = () => new Response(`denied ${GEMINI_SECRET}`, { status: 403 });
  const i = await makeInstance();
  const r = await i.call("health", { method: "GET", headers: adminH() });
  assert.equal(r.status, 200); assert.ok(!r.text.includes(GEMINI_SECRET)); assert.ok(r.text.includes("403"));
});
test("no secret value appears in ANY response or log across a full user flow", async () => {
  const i = await makeInstance();
  const { result, logs } = await captureLogs(async () => {
    const out = [];
    const l = await registerAndLogin(i, "a@x.com");
    out.push(await i.call("login", { body: { email: "a@x.com", password: "bad password" } }));
    for (const ep of ["progress"]) out.push(await i.call(ep, { method: "GET", headers: auth(l.token) }));
    out.push(await i.call("coach", { body: { action: "question" }, headers: auth(l.token) }));
    out.push(await i.call("export", { method: "GET", headers: adminH() }));
    out.push(await i.call("export", { method: "GET", query: "?key=" + ADMIN_KEY }));
    return out;
  });
  for (const r of result) for (const s of SECRETS()) assert.ok(!r.text.includes(s));
  for (const s of SECRETS()) assert.ok(!logs.join("\n").includes(s));
});
test("STATIC: no function except _lib.js calls console.* directly (everything goes through logSafe)", () => {
  for (const f of fs.readdirSync(FN_DIR).filter((x) => x.endsWith(".js") && x !== "_lib.js")) {
    const src = fs.readFileSync(FN_DIR + "/" + f, "utf8").replace(/\/\/.*$/gm, "");
    assert.ok(!/\bconsole\s*\.\s*(log|error|warn|info|debug)\b/.test(src), f + " uses console directly");
  }
  const lib = fs.readFileSync(FN_DIR + "/_lib.js", "utf8");
  const uses = lib.split("\n").filter((l) => /console\./.test(l) && !l.trim().startsWith("//"));
  assert.equal(uses.length, 1, "exactly one console call in _lib.js (inside logSafe): " + uses.join(" // "));
});
test("STATIC: adminOk and x-forwarded-for are gone; no ?key= handling is left", () => {
  for (const f of fs.readdirSync(FN_DIR).filter((x) => x.endsWith(".js"))) {
    const src = fs.readFileSync(FN_DIR + "/" + f, "utf8");
    assert.ok(!/adminOk/.test(src), f + " still references adminOk");
    assert.ok(!/x-forwarded-for/i.test(src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "")), f + " reads x-forwarded-for");
    if (f !== "_lib.js") assert.ok(!/searchParams\.get\(["']key["']\)/.test(src), f);
  }
});
