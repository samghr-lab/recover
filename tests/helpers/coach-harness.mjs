/* Test harness for the Coach / admin functions. Netlify Blobs and the AI providers are replaced by fakes in temp copies of
   netlify/functions (no network, no installs). It proves the code's own rules; it does NOT prove real Netlify Blobs, real headers or real
   ctx.ip behave the same way. Each makeInstance() is a SEPARATE module graph, i.e. a separate "function instance" (own in-process state),
   all sharing ONE fake Blobs state, like several Netlify instances sharing the same store. */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { pathToFileURL } from "node:url";

export const FN_DIR = path.resolve("netlify/functions");
export const ADMIN_KEY = crypto.randomBytes(32).toString("base64url"); // 43 chars, strong
export const AUTH_SECRET = crypto.randomBytes(32).toString("hex");
export const SESSION_SECRET = crypto.randomBytes(32).toString("base64url"); // COACH_SESSION_SECRET
export const RESET_SECRET = crypto.randomBytes(32).toString("base64url");   // COACH_RESET_SECRET
export const GEMINI_SECRET = "AIzaSy" + crypto.randomBytes(24).toString("base64url").replace(/[-_]/g, "x").slice(0, 33);

const S = (globalThis.__VD_BLOBS ||= { stores: new Map(), etags: new Map(), hist: new Map(), log: [], delay: {}, fail: {}, mode: "atomic", eventual: false });
export const blobs = {
  reset() { S.stores.clear(); S.etags.clear(); S.hist.clear(); S.log.length = 0; S.delay = {}; S.fail = {}; S.mode = "atomic"; S.eventual = false; S.ignoreStrong = false; S.noEtag = false; },
  /** library quirks: ignoreStrong (consistency:"strong" silently ignored), noEtag (getWithMetadata returns no etag) */
  quirk(name, on = true) { S[name] = on; },
  /** conditional-write behaviour: "atomic" (default, real semantics), "ignore" (onlyIf* silently ignored, setJSON returns undefined: old @netlify/blobs),
      "ignore-modified" (onlyIf* ignored but {modified:true} returned: worst case) */
  mode(m) { S.mode = m; },
  /** eventual consistency: reads that are not strong return the value from BEFORE the latest write, until propagate() */
  eventual(on = true) { S.eventual = on; },
  propagate() { S.hist.clear(); },
  log: S.log,
  /** make an operation on a store fail: failOn("adminfails", ["get","setJSON"]) */
  failOn(store, ops = ["get", "setJSON", "delete", "list"]) { S.fail[store] = new Set(ops); },
  clearFail() { S.fail = {}; },
  /** wait this long inside every operation of a store (widens race windows) */
  slow(store, ms) { S.delay[store] = ms; },
  /** per-operation delay: slowOps("users", { get: 20, setJSON: 60 }) (0 or missing = no delay) */
  slowOps(store, map) { S.delay[store] = map; },
  dump(store) { return Object.fromEntries([...(S.stores.get(store) || new Map())].map(([k, v]) => [k, JSON.parse(JSON.stringify(v))])); },
  put(store, key, val) { if (!S.stores.has(store)) S.stores.set(store, new Map()); S.stores.get(store).set(key, JSON.parse(JSON.stringify(val))); S.etags.set(store + "\u0000" + key, "e" + Math.random().toString(36).slice(2)); },
  names() { return [...S.stores.keys()]; },
  all() { return JSON.stringify([...S.stores].map(([n, m]) => [n, [...m]])); },
};

const STUB = `
const S = globalThis.__VD_BLOBS;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const cp = (v) => JSON.parse(JSON.stringify(v));
let tick = 0;
export const getStore = (arg) => {
  const n = typeof arg === "string" ? arg : arg.name;
  const storeStrong0 = typeof arg === "object" && arg.consistency === "strong";
  const m = () => { if (!S.stores.has(n)) S.stores.set(n, new Map()); return S.stores.get(n); };
  const ek = (k) => n + "\\u0000" + k;
  const pre = async (op, k, v) => {
    S.log.push([op, n, k, v === undefined ? undefined : JSON.stringify(v)]);
    const dl = typeof S.delay[n] === "object" ? (S.delay[n][op] || 0) : (S.delay[n] || 0);
    if (dl) await wait(dl);
    if (S.fail[n] && S.fail[n].has(op)) throw new Error("fake blobs failure " + op + " on " + n + " (siteID=SITE-SECRET-123)");
  };
  const read = (k, strong0) => {
    const strong = strong0 && !S.ignoreStrong, storeStrong = storeStrong0 && !S.ignoreStrong;
    if (S.eventual && !strong && !storeStrong && S.hist.has(ek(k))) { const h = S.hist.get(ek(k)); return h.old === undefined ? undefined : h.old; }
    return m().get(k);
  };
  const etagOf = (k, strong0) => { if (S.noEtag) return undefined; const strong = strong0 && !S.ignoreStrong, storeStrong = storeStrong0 && !S.ignoreStrong; return S.eventual && !strong && !storeStrong && S.hist.has(ek(k)) ? S.hist.get(ek(k)).oldEtag : S.etags.get(ek(k)); };
  const write = (k, v) => {
    if (S.eventual) S.hist.set(ek(k), { old: m().get(k), oldEtag: S.etags.get(ek(k)) });
    m().set(k, cp(v)); const e = "e" + (++tick) + "-" + Math.random().toString(36).slice(2, 8); S.etags.set(ek(k), e); return e;
  };
  return {
    get: async (k, o) => { await pre("get", k); const v = read(k, o && o.consistency === "strong"); return v === undefined ? null : cp(v); },
    getWithMetadata: async (k, o) => {
      await pre("get", k);
      const strong = !!(o && o.consistency === "strong");
      const v = read(k, strong);
      return v === undefined ? null : { data: cp(v), etag: etagOf(k, strong), metadata: {} };
    },
    setJSON: async (k, v, o) => {
      await pre("setJSON", k, v);
      const cond = o && (o.onlyIfMatch !== undefined || o.onlyIfNew);
      if (cond && S.mode !== "atomic") {
        write(k, v);
        return S.mode === "ignore-modified" ? { modified: true, etag: S.etags.get(ek(k)) } : undefined;
      }
      if (cond) { // check-and-set happens HERE, after the delay, in one synchronous step: this is what makes it atomic
        const have = m().has(k);
        if (o.onlyIfNew && have) return { modified: false };
        if (o.onlyIfMatch !== undefined && (!have || S.etags.get(ek(k)) !== o.onlyIfMatch)) return { modified: false };
        return { modified: true, etag: write(k, v) };
      }
      return { modified: true, etag: write(k, v) };
    },
    delete: async (k) => { await pre("delete", k); m().delete(k); S.etags.delete(ek(k)); },
    list: async () => { await pre("list", ""); return { blobs: [...m().keys()].map((key) => ({ key })), cursor: undefined }; },
  };
};`;

let counter = 0;
export function setEnv(extra = {}) {
  process.env.AUTH_SECRET = AUTH_SECRET;
  process.env.ADMIN_KEY = ADMIN_KEY;
  process.env.COACH_SESSION_SECRET = SESSION_SECRET;
  process.env.GEMINI_API_KEY_1 = GEMINI_SECRET;
  for (const [k, v] of Object.entries(extra)) { if (v === null) delete process.env[k]; else process.env[k] = v; }
}

/** A fresh copy of the functions with its own module state. Returns { fn(name)->handler, call(name, req-ish) }. */
export async function makeInstance() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "vd-coach-" + ++counter + "-"));
  for (const f of fs.readdirSync(FN_DIR)) if (f.endsWith(".js")) fs.copyFileSync(path.join(FN_DIR, f), path.join(dir, f));
  fs.writeFileSync(path.join(dir, "package.json"), '{"type":"module"}');
  fs.mkdirSync(path.join(dir, "node_modules/@netlify/blobs"), { recursive: true });
  fs.writeFileSync(path.join(dir, "node_modules/@netlify/blobs/package.json"), '{"name":"@netlify/blobs","type":"module","main":"i.js"}');
  fs.writeFileSync(path.join(dir, "node_modules/@netlify/blobs/i.js"), STUB);
  const cache = {};
  const mod = async (name) => (cache[name] ||= await import(pathToFileURL(path.join(dir, name + ".js")).href));
  return {
    dir,
    mod,
    lib: () => mod("_lib"),
    /** call a function: call("login", {method, body, headers, ip, query}) -> {status, json, text, headers} */
    async call(name, { method = "POST", body, headers = {}, ip = "198.51.100.1", query = "" } = {}) {
      const m = await mod(name);
      const req = new Request(`https://site.test/api/${name}${query}`, {
        method,
        headers: { host: "site.test", ...(body !== undefined ? { "content-type": "application/json" } : {}), ...headers },
        body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
      });
      const res = await m.default(req, { ip });
      const text = await res.text();
      let j = null; try { j = JSON.parse(text); } catch {}
      return { status: res.status, json: j, text, headers: res.headers };
    },
  };
}

/** Console capture: everything the functions print during fn(). */
export async function captureLogs(fn) {
  const out = [];
  const saved = {};
  for (const k of ["log", "error", "warn", "info", "debug"]) { saved[k] = console[k]; console[k] = (...a) => out.push(a.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" ")); }
  try { return { result: await fn(), logs: out }; } finally { for (const k of Object.keys(saved)) console[k] = saved[k]; }
}

export const auth = (token) => ({ authorization: "Bearer " + token });
export const adminH = (k = ADMIN_KEY) => ({ "x-admin-key": k });

export async function registerAndLogin(inst, email, password = "correct horse battery", ip = "198.51.100.1") {
  const r = await inst.call("register", { body: { name: "Test " + email.split("@")[0], email, password }, ip });
  if (r.status !== 201) throw new Error("register failed " + r.status + " " + r.text);
  return login(inst, email, password, ip);
}
export async function login(inst, email, password = "correct horse battery", ip = "198.51.100.1") {
  const r = await inst.call("login", { body: { email, password }, ip });
  return { status: r.status, token: r.json && r.json.token, json: r.json };
}
