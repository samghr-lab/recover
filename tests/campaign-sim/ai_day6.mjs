// D-06 D6.8 (محاكاة تنفيذ): 30 employees ask the coach in the same minute after the internet returns. Real coach.js, fake Blobs, fake provider that only counts. The provider's real rate limit is UNKNOWN (no data in the card).
import { makeInstance, setEnv, blobs, auth, registerAndLogin, GEMINI_SECRET } from "../helpers/coach-harness.mjs";
const KEY2 = "AIzaSy" + "k2".repeat(16) + "ZZZ"; const calls = [];
globalThis.fetch = async (u, init) => { calls.push({ t: Date.now(), key: init.headers["x-goog-api-key"] === GEMINI_SECRET ? "key1" : "key2" }); return new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: JSON.stringify({ question: "Q?", tip: "t" }) }] } }] }), { status: 200 }); };
console.log(JSON.stringify({ id: "H0", observed: { fakeProvider: "counts calls only", providerLimitKnown: false } }));
blobs.reset(); setEnv({ DAILY_LIMIT: "5", FOLLOW_BONUS: null, GEMINI_API_KEY_2: KEY2 });
const insts = await Promise.all([0, 1, 2].map(() => makeInstance())); const toks = [];
for (let n = 0; n < 30; n++) toks.push((await registerAndLogin(insts[0], `emp${n}@medina-logistics.tn`, "correct horse battery", "198.51.100." + (n + 1))).token);
const ask = (i, t) => i.call("coach", { body: { action: "question", lang: "en", role: "IT" }, headers: auth(t) });
const wave1 = await Promise.all(toks.map((t, n) => ask(insts[n % 3], t)));          // everyone presses at once
const wave2 = await Promise.all(toks.flatMap((t, n) => [ask(insts[(n + 1) % 3], t), ask(insts[(n + 2) % 3], t)])); // impatient second and third press
const perUser = Object.values(blobs.dump("quota")).map((q) => q.n); const perKey = { key1: calls.filter((c) => c.key === "key1").length, key2: calls.filter((c) => c.key === "key2").length };
const reqs = wave1.length + wave2.length, ok = [...wave1, ...wave2].filter((r) => r.status === 200).length;
console.log(JSON.stringify({ id: "D6.8", clock: "2026-12-07 11:00", observed: { requests: reqs, served: ok, providerCalls: calls.length, perKey, maxQuotaRecordN: Math.max(...perUser), everyUserWithinQuota: Math.max(...perUser) <= 5,
  providerCallsWithinOneBurst: calls.length, globalProviderThrottleExists: calls.length < ok, note: "no global limiter between users: provider load = sum of served requests" } }));
