#!/usr/bin/env node
/* Real-storage measurements for the Coach (R1 staleness, R6 contention, R9 atomic consumption). Runs against a DEPLOYED site over HTTP.
   It creates ONE throw-away account (bench-<random>@bench.invalid) - there is no delete endpoint, so remove it afterwards (RUNBOOK-AR.txt, section "delete a user").

   Usage:   BENCH_ADMIN_KEY=<key that opens /api/reset>  node tools/storage-bench.mjs --base https://YOUR-SITE --i-know-this-is-production
   Options: --parallel N   parallel requests per burst (default 12)      --rounds N   reset-race rounds (default 3)
            --stale N      logout-then-read iterations (default 15)      --with-ai --limit N   also burst the AI quota (costs provider calls; N = DAILY limit, default 10)
   Order matters: the login-limit burst runs LAST because it uses up this machine's login allowance (15 minutes).
   Exit code 0 = every check passed, 1 = at least one FAIL, 2 = could not run. Output: a JSON report on stdout (progress on stderr).
   What a PASS means: only that THIS run, from THIS machine, saw no violation. It is evidence, not a proof. */
import crypto from "node:crypto";

export async function runBench({ base, adminKey, parallel = 12, rounds = 3, stale = 15, withAi = false, limit = 10, fetchImpl = fetch, log = (m) => process.stderr.write(m + "\n") }) {
  const rep = { base, startedAt: new Date().toISOString(), checks: [], metrics: {} };
  const add = (name, pass, detail) => { rep.checks.push({ name, pass, detail }); log(`${pass ? "PASS" : "FAIL"}  ${name}  ${JSON.stringify(detail)}`); };
  const call = async (path, { method = "GET", body, headers = {} } = {}) => {
    const t0 = Date.now();
    try {
      const r = await fetchImpl(base + path, { method, headers: { ...(body !== undefined ? { "content-type": "application/json" } : {}), ...headers }, body: body !== undefined ? JSON.stringify(body) : undefined });
      let j = null; try { j = await r.json(); } catch { /* not json */ }
      return { status: r.status, json: j, ms: Date.now() - t0 };
    } catch (e) { return { status: 0, json: null, ms: Date.now() - t0, error: String(e.message || e) }; }
  };
  const tally = (rs) => rs.reduce((m, r) => ((m[r.status] = (m[r.status] || 0) + 1), m), {});
  const pct = (a, p) => { const s = [...a].sort((x, y) => x - y); return s.length ? s[Math.min(s.length - 1, Math.floor(p * s.length))] : 0; };

  // 0. storage state (public, coarse)
  const h = await call("/api/health");
  add("health: atomic_storage is ok", h.status === 200 && h.json && h.json.atomic_storage === "ok", { status: h.status, atomic_storage: h.json && h.json.atomic_storage });
  if (!(h.status === 200 && h.json && h.json.atomic_storage === "ok")) { rep.aborted = "storage is not verified atomic; measurements would be meaningless"; return finish(rep); }

  // 1. throw-away account
  const email = `bench-${crypto.randomBytes(5).toString("hex")}@bench.invalid`, pw = "bench-" + crypto.randomBytes(9).toString("base64url");
  rep.account = email;
  const reg = await call("/api/register", { method: "POST", body: { name: "Bench Test", email, password: pw } });
  add("register (uniform 201)", reg.status === 201, { status: reg.status });
  const lg = async (password = pw) => call("/api/login", { method: "POST", body: { email, password } });
  let t = await lg();
  add("login of the throw-away account", t.status === 200 && !!(t.json && t.json.token), { status: t.status });
  if (!(t.json && t.json.token)) { rep.aborted = "cannot log in"; return finish(rep); }
  let pw2 = pw;
  const A = (tok) => ({ authorization: `Bearer ${tok}` });

  // 2. R1: a completed revocation must be visible to the NEXT read (strong consistency) - repeated, with parallel readers (spread over instances)
  let violations = 0, reads = 0; const lat = [];
  for (let k = 0; k < stale; k++) {
    const login = await lg(); const tok = login.json && login.json.token;
    if (!tok) { violations++; continue; }
    const lo = await call("/api/sessions", { method: "POST", body: { action: "logout_all" }, headers: A(tok) });
    if (lo.status !== 200) { violations++; continue; }
    const rs = await Promise.all(Array.from({ length: 6 }, () => call("/api/progress", { headers: A(tok) })));
    rs.forEach((r) => { reads++; lat.push(r.ms); if (r.status !== 401) violations++; });
  }
  rep.metrics.staleness = { iterations: stale, readsAfterRevoke: reads, violations, readMsP50: pct(lat, 0.5), readMsP95: pct(lat, 0.95) };
  add("R1 revoked sessions are rejected by every read right after logout_all", violations === 0, rep.metrics.staleness);

  // 3. R9: reset token consumed exactly once under a parallel race (needs the admin key for /api/reset)
  if (!adminKey) add("R9 reset race", false, { skipped: "BENCH_ADMIN_KEY not set" });
  else {
    let bad = 0; const per = [];
    for (let r = 0; r < rounds; r++) {
      const mk = await call(`/api/reset?email=${encodeURIComponent(email)}&confirm=1`, { headers: { "x-admin-key": adminKey } });
      const link = mk.json && mk.json.link; const tok = link ? new URLSearchParams(new URL(link).hash.slice(1)).get("reset") : null;
      if (!tok) { bad++; per.push({ round: r, error: "no link", status: mk.status }); continue; }
      const pws = Array.from({ length: parallel }, (_, n) => `race-${r}-${n}-` + crypto.randomBytes(6).toString("hex"));
      const rs = await Promise.all(pws.map((p) => call("/api/reset-password", { method: "POST", body: { token: tok, password: p } })));
      const wins = rs.map((x, n) => [x.status, n]).filter(([s]) => s === 200);
      const tl = tally(rs); per.push({ round: r, statuses: tl });
      if (wins.length !== 1) bad++;
      else { pw2 = pws[wins[0][1]]; /* winner's password */ const ok = await lg(pw2); if (ok.status !== 200) bad++; }
    }
    rep.metrics.resetRace = { rounds, parallel, perRound: per };
    add("R9 exactly one of N simultaneous uses of one reset link succeeds, and the winner's password works", bad === 0, { badRounds: bad, perRound: per });
  }

  // 4. optional: AI quota under parallel load
  if (withAi) {
    t = await lg(pw2); const tok = t.json && t.json.token;
    const rs = await Promise.all(Array.from({ length: Math.max(parallel, limit + 6) }, () => call("/api/coach", { method: "POST", body: { action: "question", lang: "en", role: "IT support" }, headers: A(tok) })));
    const ok = rs.filter((r) => r.status === 200).length, tl = tally(rs);
    rep.metrics.quota = { sent: rs.length, statuses: tl, successes: ok, expectedLimit: limit };
    add("R6 quota: at most the daily limit of parallel AI requests succeed", ok <= limit, rep.metrics.quota);
  }

  // 5. R6: login limiter under a parallel burst (LAST: it locks this machine's login for 15 minutes)
  const burst = await Promise.all(Array.from({ length: Math.max(parallel, 20) }, () => lg("definitely-wrong-" + crypto.randomBytes(4).toString("hex"))));
  const tl = tally(burst), evaluated = tl[401] || 0, refused = tl[429] || 0, errors = burst.filter((r) => r.status === 0 || r.status >= 500).length;
  rep.metrics.loginBurst = { sent: burst.length, statuses: tl, evaluated, refused, errors, msP50: pct(burst.map((r) => r.ms), 0.5), msP95: pct(burst.map((r) => r.ms), 0.95), contentionSuspected: evaluated < 8 && refused > 0 };
  add("R6 login limiter: never more than 8 wrong guesses evaluated for one email+address, and no 5xx", evaluated <= 8 && errors === 0, rep.metrics.loginBurst);
  return finish(rep);
}
function finish(rep) { rep.finishedAt = new Date().toISOString(); rep.ok = !rep.aborted && rep.checks.every((c) => c.pass); return rep; }

const isMain = process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href;
if (isMain) {
  const a = process.argv.slice(2), opt = (n, d) => { const i = a.indexOf("--" + n); return i >= 0 ? a[i + 1] : d; };
  const base = (opt("base", "") || "").replace(/\/+$/, "");
  if (!/^https:\/\//.test(base) || !a.includes("--i-know-this-is-production")) { console.error("usage: BENCH_ADMIN_KEY=... node tools/storage-bench.mjs --base https://SITE --i-know-this-is-production [--parallel N --rounds N --stale N --with-ai --limit N]"); process.exit(2); }
  const rep = await runBench({ base, adminKey: process.env.BENCH_ADMIN_KEY || "", parallel: +opt("parallel", 12), rounds: +opt("rounds", 3), stale: +opt("stale", 15), withAi: a.includes("--with-ai"), limit: +opt("limit", 10) });
  console.log(JSON.stringify(rep, null, 2));
  process.exit(rep.ok ? 0 : (rep.aborted ? 2 : 1));
}
