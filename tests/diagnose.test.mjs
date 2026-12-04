/* Permanent tests for netlify/functions/diagnose.js. Gemini and Netlify Blobs are replaced by fakes in a temp copy
   (no network, no installs). They prove the function's own rules, NOT that real Gemini/Netlify behave the same way. */
import test from "node:test";import assert from "node:assert/strict";
import fs from "node:fs";import os from "node:os";import path from "node:path";import { pathToFileURL } from "node:url";
import { IDS } from "../lib/fix/catalog.mjs";
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vd-diag-"));
for (const f of ["diagnose.js", "_lib.js", "_catalog.js"]) fs.copyFileSync("netlify/functions/" + f, path.join(dir, f));
fs.writeFileSync(path.join(dir, "package.json"), '{"type":"module"}');
fs.mkdirSync(path.join(dir, "node_modules/@netlify/blobs"), { recursive: true });
fs.writeFileSync(path.join(dir, "node_modules/@netlify/blobs/package.json"), '{"name":"@netlify/blobs","type":"module","main":"i.js"}');
fs.writeFileSync(path.join(dir, "node_modules/@netlify/blobs/i.js"), `const m=new Map(),E=new Map();let t=0;export const LOG=[];
export const getStore=a=>{const n=typeof a==="string"?a:a.name;const K=k=>n+"|"+k;const cp=v=>JSON.parse(JSON.stringify(v));return{
get:async k=>{LOG.push(["get",n,k]);return m.has(K(k))?cp(m.get(K(k))):null},
getWithMetadata:async k=>{LOG.push(["get",n,k]);return m.has(K(k))?{data:cp(m.get(K(k))),etag:E.get(K(k))}:null},
setJSON:async(k,v,o)=>{LOG.push(["setJSON",n,k,JSON.stringify(v)]);await 0;if(o&&o.onlyIfNew&&m.has(K(k)))return{modified:false};if(o&&o.onlyIfMatch!==undefined&&E.get(K(k))!==o.onlyIfMatch)return{modified:false};m.set(K(k),cp(v));E.set(K(k),"e"+(++t));return{modified:true,etag:E.get(K(k))}},
delete:async k=>{LOG.push(["delete",n,k]);m.delete(K(k));E.delete(K(k))}}};`);
process.env.GEMINI_API_KEY_1 = "test-key";
let reply = null; const calls = [];
globalThis.fetch = async (u, o) => { calls.push({ url: String(u), body: JSON.parse(o.body) }); return reply ? new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: JSON.stringify(reply) }] } }] }), { status: 200 }) : new Response("quota", { status: 429 }); };
const handler = (await import(pathToFileURL(path.join(dir, "diagnose.js")).href)).default;
const { LOG: RAW } = await import(pathToFileURL(path.join(dir, "node_modules/@netlify/blobs/i.js")).href);
// The atomic-storage self-test writes to a throw-away "casprobe" store; it is not user data, so the evidence below looks at everything else.
const LOG = new Proxy(RAW, { get: (t, p) => (p === "filter" ? (f) => t.filter((l) => l[1] !== "casprobe").filter(f) : p === "some" ? (f) => t.filter((l) => l[1] !== "casprobe").some(f) : p === "map" ? (f) => t.filter((l) => l[1] !== "casprobe").map(f) : Reflect.get(t, p)) });
let n = 0;
const call = async (body, { headers = {}, method = "POST", ip } = {}) => {
  const r = await handler(new Request("https://site.test/api/diagnose", { method, headers: { host: "site.test", "content-type": "application/json", ...headers }, body: method === "POST" ? JSON.stringify(body) : undefined }), { ip: ip || "10.0." + Math.floor(++n / 250) + "." + (n % 250) });
  return { status: r.status, json: await r.json().catch(() => ({})) };
};
const msg = { history: [{ role: "user", text: "no internet" }] };
test("only POST is accepted", async () => assert.equal((await call(null, { method: "GET" })).status, 405));
test("a foreign Origin is refused", async () => assert.equal((await call(msg, { headers: { origin: "https://evil.test" } })).status, 403));
test("the site's own Origin is accepted", async () => { reply = { status: "diagnosis", fixId: "dns" }; assert.equal((await call(msg, { headers: { origin: "https://site.test" } })).status, 200); });
test("a fixId outside the reviewed list is forced to 'none'", async () => {
  for (const bad of ["rm -rf /", "format", "DNS", "dns; calc", "", null, 5, ["dns"]]) { reply = { status: "diagnosis", fixId: bad }; assert.equal((await call(msg)).json.fixId, "none", JSON.stringify(bad)); }
});
test("every reviewed fixId passes through unchanged", async () => { for (const id of IDS) { reply = { status: "diagnosis", fixId: id }; assert.equal((await call(msg)).json.fixId, id); } });
test("invalid confidence becomes 'low'", async () => { reply = { status: "diagnosis", fixId: "dns", confidence: "certain" }; assert.equal((await call(msg)).json.confidence, "low"); });
test("with a scan report the answer is always a diagnosis, never a question", async () => { reply = { status: "question", question: "q?", options: ["a"], fixId: "dns" }; assert.equal((await call({ report: "OS: Windows 11\nDisk C: free pct: 3" })).json.status, "diagnosis"); });
test("a question is allowed without a report and options are capped at 4", async () => { reply = { status: "question", question: "Wi-Fi or cable?", options: ["a", "b", "c", "d", "e", "f"] }; const j = (await call(msg)).json; assert.equal(j.status, "question"); assert.ok(j.options.length <= 4); });
test("prompt: user text is marked untrusted, and the closed fix list comes from the catalog", async () => {
  reply = { status: "diagnosis", fixId: "dns" }; calls.length = 0; await call(msg);
  const p = calls.at(-1).body.contents[0].parts[0].text;
  assert.ok(/untrusted data/i.test(p)); assert.ok(p.includes(IDS.join(", ")));
  for (const id of IDS) assert.ok(p.includes(id + "="), "hint for " + id);
});
test("Gemini failure gives 502; missing key gives 503", async () => {
  reply = null; assert.equal((await call(msg)).status, 502);
  const k = process.env.GEMINI_API_KEY_1; delete process.env.GEMINI_API_KEY_1; assert.equal((await call(msg)).status, 503); process.env.GEMINI_API_KEY_1 = k;
});
test("rate limit: 40 requests per IP per hour, the 41st gets 429, other IPs are unaffected", async () => {
  reply = { status: "diagnosis", fixId: "dns" }; const ip = "203.0.113.7";
  for (let i = 0; i < 40; i++) assert.equal((await call(msg, { ip })).status, 200, "request " + (i + 1));
  assert.equal((await call(msg, { ip })).status, 429);
  assert.equal((await call(msg, { ip: "203.0.113.8" })).status, 200);
});
test("EVIDENCE for the privacy text: what is written to Netlify Blobs", async () => {
  LOG.length = 0; reply = { status: "diagnosis", fixId: "dns" };
  await call({ history: [{ role: "user", text: "my name is Samer and my PC is slow" }], report: "OS: Windows 11" }, { ip: "198.51.100.9" });
  const allWrites = LOG.filter((l) => l[0] === "setJSON");
  assert.equal(allWrites.length, 2, "one per-IP counter and one site-wide counter");
  const siteW = allWrites.find((l) => l[2].startsWith("diagnose-all:")); const sv = JSON.parse(siteW[3]); assert.deepEqual(Object.keys(sv), ["n"]); assert.ok(Number.isInteger(sv.n) && sv.n >= 1, "site-wide counter is only a counter (it accumulates over earlier tests of this file)");
  assert.ok(!siteW.join("|").includes("198.51.100.9"), "no address in the site-wide counter");
  const writes = allWrites.filter((l) => l[2].startsWith("diagnose:"));
  assert.equal(writes.length, 1); assert.equal(writes[0][1], "ratelimit");
  assert.match(writes[0][2], /^diagnose:[0-9a-f]{32}:\d{4}-\d{2}-\d{2}T\d{2}$/, "key = diagnose:<keyed hash of the ip>:<hour>");
  assert.ok(!LOG.some((l) => l.join("|").includes("198.51.100.9")), "the raw IP appears in no blob operation");
  assert.deepEqual(JSON.parse(writes[0][3]), { n: 1 }, "value is only a counter");
  assert.ok(!LOG.some((l) => /Samer|slow|Windows/.test(l.join("|"))), "no user text or report in any blob operation");
  // The only delete is the previous hour's key of the same hash (done on the first request of a new hour); entries of IPs that never return stay.
  const dels = LOG.filter((l) => l[0] === "delete" && l[2].startsWith("diagnose:"));
  assert.equal(dels.length, 1);
  const [name, hash, hr] = [writes[0][2].split(":")[0], writes[0][2].split(":")[1], writes[0][2].split(":").slice(2).join(":")];
  assert.notEqual(dels[0][2], writes[0][2], "never deletes the current hour's key");
  assert.match(dels[0][2], new RegExp("^" + name + ":" + hash + ":\\d{4}-\\d{2}-\\d{2}T\\d{2}$"));
  assert.ok(dels[0][2] < writes[0][2] && hr.length === 13, "it is an earlier hour");
  assert.deepEqual([...new Set(LOG.map((l) => l[1]))], ["ratelimit"]);
});
