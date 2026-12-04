#!/usr/bin/env node
// Campaign runner (محاكاة تنفيذ). Verifies the seals, runs one day against the real backend + simulated environment,
// compares each observation with the PRE-WRITTEN expectations, writes ONE unified JSONL log + a readable report.
// Usage: node campaign/run.mjs D-01
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const day = process.argv[2] || "D-01";
const sha = (f) => createHash("sha256").update(readFileSync(join(root, f))).digest("hex");
const sealed = (f) => readFileSync(join(root, f), "utf8").trim().split(/\s+/)[0];

// 1) seals: refuse to run if the card, the plan or the expectations changed after sealing
const DAYS = {
  "D-01": { card: "campaign/env-card.v3.json", cardSeal: "campaign/PLAN3.card.sha256", driver: ["python3", "campaign/sim/sd_day.py"] },
  "D-03": { card: "campaign/env-card.v4.json", cardSeal: "campaign/PLAN4.card.sha256", drivers: [["python3", "campaign/sim/sd_day3.py"], ["node", "tests/campaign-sim/oidc_d37.mjs"]] },
  "D-04": { card: "campaign/env-card.v4.json", cardSeal: "campaign/PLAN4.card.sha256", driver: ["node", "tests/campaign-sim/ai_day.mjs"] },
  "D-05": { card: "campaign/env-card.v4.json", cardSeal: "campaign/PLAN4.card.sha256", driver: ["node", "tests/campaign-sim/audit_day.mjs"] },
  "D-06": { card: "campaign/env-card.v4.json", cardSeal: "campaign/PLAN4.card.sha256", drivers: [["python3", "campaign/sim/sd_day6.py"], ["node", "tests/campaign-sim/agent_day6.mjs"], ["node", "tests/campaign-sim/ai_day6.mjs"]] },
  "D-02": { card: "campaign/env-card.v4.json", cardSeal: "campaign/PLAN4.card.sha256", driver: ["node", "campaign/sim/agent_day.mjs"] },
};
const cfg = DAYS[day]; if (!cfg) { console.error("unknown day " + day); process.exit(2); }
const seals = [
  [cfg.card, cfg.cardSeal],
  ["docs/campaign-sim-plan-2026-11-23.md", "campaign/PLAN.sha256"],
  [`campaign/expect/${day}.expect.json`, `campaign/EXPECT-${day}.sha256`],
];
for (const [f, s] of seals) {
  if (sha(f) !== sealed(s)) { console.error(`SEAL MISMATCH: ${f} changed after sealing -> new version + changelog line required. Not running.`); process.exit(2); }
}

// 2) run the day (Python driver: real SD services + real ad_account.ps1 under pwsh + simulated ActiveDirectory module)
const events = [];
for (const d of cfg.drivers || [cfg.driver]) {
  const r = spawnSync(d[0], [d[1], cfg.card], { cwd: root, encoding: "utf8", timeout: 600000 });
  if (r.status !== 0) { console.error("driver failed", d, r.status, r.stderr.slice(-2000)); process.exit(3); }
  events.push(...r.stdout.split("\n").filter((l) => l.startsWith('{"id"')).map((l) => JSON.parse(l)));
}
// events the expectations list but no driver produced are reported NOT_RUN (never silently skipped)
const expIds = Object.keys(JSON.parse(readFileSync(join(root, `campaign/expect/${day}.expect.json`), "utf8")).events);
for (const id of expIds) if (!events.some((e) => e.id === id)) events.push({ id, notRun: true, observed: {} });

// 3) judge against the sealed expectations
const get = (o, path) => path.split(".").reduce((a, k) => (a == null ? undefined : k === "length" ? a.length : a[k]), o);
function check(obs, c) {
  const v = get(obs, c.path);
  if ("eq" in c) return { ok: JSON.stringify(v) === JSON.stringify(c.eq), got: v, want: c.eq };
  if ("in" in c) return { ok: c.in.includes(v), got: v, want: c.in };
  if ("lte" in c) return { ok: typeof v === "number" && v <= c.lte, got: v, want: `<= ${c.lte}` };
  if ("gte" in c) return { ok: typeof v === "number" && v >= c.gte, got: v, want: `>= ${c.gte}` };
  if ("truthy" in c) return { ok: !!v === c.truthy, got: v, want: c.truthy };
  if ("contains" in c) return { ok: Array.isArray(v) && v.includes(c.contains), got: v, want: `contains ${c.contains}` };
  if ("notContainsAny" in c) return { ok: Array.isArray(v) && !v.some((x) => c.notContainsAny.includes(x)), got: v, want: `none of ${c.notContainsAny}` };
  return { ok: false, got: v, want: "unknown operator" };
}
const exp = JSON.parse(readFileSync(join(root, `campaign/expect/${day}.expect.json`), "utf8"));
const h0 = { observed: events.filter((e) => e.id === "H0").map((e) => e.observed) };
const results = [];
for (const e of events.filter((x) => x.id !== "H0")) {
  const x = exp.events[e.id];
  if (e.notRun) { results.push({ id: e.id, conf: x.conf, claim: x.claim, verdict: "NOT_RUN", checks: [], observed: {}, why: x.notRunReason || "no driver" }); continue; }
  const checks = x.checks.map((c) => ({ ...c, ...check(e.observed, c) }));
  results.push({ id: e.id, conf: x.conf, claim: x.claim, verdict: x.observeOnly ? "OBSERVED" : checks.every((c) => c.ok) ? "MATCH" : "DEVIATION", checks, observed: e.observed, clockUTC: e.clock });
}
mkdirSync(join(root, "campaign/logs"), { recursive: true });
const stamp = day === "D-01" || day === "D-02" ? "2026-11-24" : "2026-11-25";
const jsonl = [{ id: "H0", mode: "محاكاة تنفيذ", harness: h0.observed, seals: Object.fromEntries(seals.map(([f]) => [f, sha(f)])) }, ...results.map((r) => ({ mode: "محاكاة تنفيذ", ...r }))];
writeFileSync(join(root, `campaign/logs/${day}-${stamp}.jsonl`), jsonl.map((o) => JSON.stringify(o)).join("\n") + "\n");
const m = results.filter((r) => r.verdict === "MATCH").length;
const cnt = (v) => results.filter((r) => r.verdict === v).length;
console.log(`[محاكاة تنفيذ] ${day}: ${m}/${results.length} MATCH, ${cnt("DEVIATION")} DEVIATION, ${cnt("NOT_RUN")} NOT_RUN, ${cnt("OBSERVED")} OBSERVED. harness self-test: ${JSON.stringify(h0.observed)}`);
for (const r of results) {
  console.log(`${r.id} [${r.conf}] ${r.verdict}`);
  for (const c of r.checks.filter((c) => !c.ok)) console.log(`    - ${c.path}: got ${JSON.stringify(c.got)} want ${JSON.stringify(c.want)}`);
}
