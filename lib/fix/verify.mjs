/* Post-repair verification SPECIFICATIONS. Nothing here runs anything on a PC: it describes which lines of a
   scan report (before / after) prove a fix worked, and evaluates two pasted reports.
   strength: "objective"  = the checks directly measure the symptom
             "partial"    = necessary but not sufficient (we cannot prove the user's problem is gone)
             "unavailable"= the current scan cannot measure it; needs a new agent check (Phase 1, needs Windows) */
import { IDS } from "./catalog.mjs";
export const VERIFY_STATUSES = ["verified", "not_verified", "partial", "no_change_needed", "state_ok_no_baseline", "cannot_verify"];
export const SPECS = {
  dns: { strength: "objective", checks: [{ key: "DNS resolve ok", test: "true", label: "A DNS lookup works" }] },
  network: { strength: "objective", checks: [
    { key: "Gateway present", test: "true", label: "A default gateway exists" },
    { key: "Ping gateway ok", test: "true", label: "The gateway answers", absentIf: { key: "Gateway present", value: "false" } },
    { key: "Ping 8.8.8.8 ok", test: "true", label: "The internet answers a ping" },
    { key: "DNS resolve ok", test: "true", label: "A DNS lookup works" },
    { key: "HTTPS test status", test: "http200", label: "A secure web request succeeds" }] },
  slow: { strength: "partial", note: "Temp files were cleared; the scan cannot measure whether the PC feels faster.",
    checks: [{ key: /^Disk .*: free pct$/, test: "notWorse", label: "Free disk space did not shrink", needsBefore: true }] },
  audio: { strength: "objective", checks: [
    { key: "Service Audiosrv", test: "running", label: "The Windows audio service runs" },
    { key: "Sound devices", test: "gte1", label: "At least one sound device is present" }] },
  /* The checks below READ lines the Agent must write after the fix (station 4). Until the Agent writes them they come back "cannot_verify" ("not in the after-report"), never as a pass. */
  explorer: { strength: "partial", note: "The desktop process runs again; this does not prove the taskbar responds.",
    checks: [{ key: "Process explorer", test: "running", label: "The Windows desktop process (explorer) is running" }] },
  sfc: { strength: "partial", note: "The scan finished with a success exit code; this does not prove every damaged file was repaired.",
    checks: [{ key: "Exit class sfc", test: "okClass", label: "sfc finished with a successful exit code" }] },
  printer: { strength: "objective", checks: [
    { key: "Service Spooler", test: "running", label: "The print service runs" },
    { key: "Stuck print files", test: "zero", label: "No stuck print files remain" }] },
  update: { strength: "partial", note: "The update services run again; this does not prove updates will install.",
    checks: [{ key: "Service wuauserv", test: "running", label: "Windows Update service runs" }, { key: "Service bits", test: "running", label: "Background transfer service runs" }] },
};
/* Parse "Key: value" lines (split on the LAST colon, like the agent writes them). */
export function parseReport(input) {
  const lines = Array.isArray(input) ? input : String(input == null ? "" : input).split(/\r?\n/);
  const map = new Map();
  for (const l of lines) { const m = /^(.*):\s*([^:]*)$/.exec(String(l).trim()); if (m) map.set(m[1].trim(), m[2].trim()); }
  return map;
}
const T = {
  true: (v) => /^true$/i.test(v), running: (v) => /^running$/i.test(v), http200: (v) => v === "200",
  okClass: (v) => v === "ok", gte1: (v) => Number(v) >= 1, zero: (v) => v !== "" && Number(v) === 0,
};
const NUMERIC = new Set(["zero", "gte1", "notWorse"]);
/* A numeric check needs a real number. The agent writes "unreadable" when it could not read the value; a blank or any
   other non-number is treated the same way. It is NEVER read as zero / healthy. */
/* an exit class of needs_reboot is neither a pass nor a failure: the result cannot be judged until after the restart */
const unreadable = (c, v) => (c.test === "okClass" && v === "needs_reboot") || NUMERIC.has(c.test) && !(v !== "" && Number.isFinite(Number(v)));
function resolve(map, key) { // exact key, or every key matching a regex
  if (key instanceof RegExp) return [...map.entries()].filter(([k]) => key.test(k));
  return map.has(key) ? [[key, map.get(key)]] : [];
}
/* Like resolve(), plus: a line the agent only writes when something exists (the gateway ping) counts as a definite FAILURE
   when the same report says that thing does not exist. Absent for any other reason stays "missing". */
function resolveCheck(map, c) {
  const r = resolve(map, c.key);
  if (r.length || !c.absentIf) return r;
  const g = map.get(c.absentIf.key);
  return g != null && String(g).toLowerCase() === c.absentIf.value ? [[c.key, "n/a (no default gateway)"]] : [];
}
export function evaluate(fixId, before, after) {
  const spec = SPECS[fixId];
  if (!spec) return { status: "cannot_verify", strength: "unavailable", results: [], note: "unknown fix" };
  if (spec.strength === "unavailable") return { status: "cannot_verify", strength: "unavailable", results: [], note: "Needs: " + spec.requires };
  const A = parseReport(after), B = before == null ? null : parseReport(before);
  const results = []; let missing = false;
  for (const c of spec.checks) {
    const aa = resolveCheck(A, c);
    if (!aa.length) { missing = true; results.push({ label: c.label, after: null, pass: null, reason: "not in the after-report" }); continue; }
    for (const [k, av] of aa) {
      if (unreadable(c, av)) { missing = true; results.push({ label: c.label, after: av, pass: null, reason: "the scan could not read this value (" + (av === "" ? "blank" : av) + ")" }); continue; }
      if (c.test === "notWorse") {
        const bv = B && B.get(k);
        if (bv == null || unreadable(c, bv)) { missing = true; results.push({ label: c.label + " (" + k + ")", after: av, pass: null, reason: "no before-report value" }); continue; }
        results.push({ label: c.label + " (" + k + ")", before: bv, after: av, pass: Number(av) >= Number(bv) });
      } else results.push({ label: c.label, before: B ? B.get(k) ?? null : null, after: av, pass: T[c.test](av) });
    }
  }
  // A proven failure outranks missing evidence: "still broken" is a real answer even if other lines are absent.
  if (results.some((r) => r.pass === false)) return { status: "not_verified", strength: spec.strength, results, note: spec.note || "" };
  if (missing) return { status: "cannot_verify", strength: spec.strength, results, note: "Some required lines are missing or could not be read in the report(s)." };
  if (spec.strength === "partial") return { status: "partial", strength: "partial", results, note: spec.note || "" };
  if (!B) return { status: "state_ok_no_baseline", strength: "objective", results, note: "Everything checks out now, but there is no before-report to show the fix caused it." };
  const bUsable = (c) => resolveCheck(B, c).filter(([, v]) => !unreadable(c, v));
  if (!spec.checks.every((c) => bUsable(c).length)) return { status: "state_ok_no_baseline", strength: "objective", results, note: "Everything checks out now, but the before-report lacks the lines needed to show the fix caused it." };
  const wasFailing = spec.checks.some((c) => bUsable(c).some(([, bv]) => c.test !== "notWorse" && !T[c.test](bv)));
  return wasFailing ? { status: "verified", strength: "objective", results, note: "" }
    : { status: "no_change_needed", strength: "objective", results, note: "The before-report already looked healthy: the fix may not have been needed." };
}
export const specsCoverCatalog = () => IDS.every((id) => SPECS[id]);
