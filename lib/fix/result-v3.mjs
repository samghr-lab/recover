/* Agent result contract v3 (Phase 3, station 3). PURE shape + consistency checks; the SIGNATURE is verified elsewhere (lib/integrity/signed-result.mjs accepts v2 and v3 alike).
   New over v2 (Round B inputs #4 #5 #6 and the carried "interrupted" item):
     steps[]        every command step with its tool and raw exit code; the CLASS is recomputed here from lib/fix/exit-codes.mjs (a claimed class is ignored/refused)
     restorePoint   { status, at?, override? }   evidence that a restore point was created, failed, was throttled by the system, or was not needed
     services[]     { name, originalState, finalState, restartAttempted }  stop->change->restart guard evidence; a service that did not return to its original state is an explicit failure
     changesApplied did the Agent change anything at all (false when blocked before the first change)
     outcome        completed | needs_reboot | blocked_restore_point | interrupted | cancelled | needs_admin | error
   `assessResult` decides the SERVER-SIDE status from the evidence; the claimed outcome may be equal or MORE pessimistic, never rosier (an overstated outcome is a problem, and the status the platform uses is the derived one).
   `interrupted` here is only a value the device can REPORT; the action-lifecycle STATE for it is built with the executor (station 4). Evidence level: [simulated] -- the Agent that would produce this does not exist yet. */
import { IDS, byId } from "./catalog.mjs";
import { classifyExit, TOOLS, CLASSES } from "./exit-codes.mjs";
import { requiresRestorePoint, restoreDecision, RESTORE_STATUSES } from "./restore-policy.mjs";
export const SCHEMA_V3 = "velodesk-agent-result/3";
export const OUTCOMES_V3 = Object.freeze(["completed", "needs_reboot", "blocked_restore_point", "interrupted", "cancelled", "needs_admin", "error"]);
export const SERVICE_STATES = Object.freeze(["running", "stopped"]);
const KEYS = ["schema", "mode", "outcome", "adminRun", "command", "startedAt", "finishedAt", "steps", "restorePoint", "services", "changesApplied", "before", "after", "runId", "nonce", "deviceId", "issuedAt", "sig"];
const SEVERITY = { completed: 0, needs_reboot: 1, cancelled: 2, needs_admin: 2, blocked_restore_point: 3, interrupted: 3, error: 4 }; // higher = worse
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const NAME_RE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;

/* Shape only. Returns [] when fine. */
export function shapeProblems(r) {
  const p = [];
  if (!isObj(r)) return ["not_an_object"];
  for (const k of Object.keys(r)) if (!KEYS.includes(k)) p.push("unknown_key:" + String(k).slice(0, 40));
  if (r.schema !== SCHEMA_V3) p.push("bad_schema");
  if (!IDS.includes(r.mode)) p.push("bad_mode");
  if (!OUTCOMES_V3.includes(r.outcome)) p.push("bad_outcome");
  if (typeof r.changesApplied !== "boolean") p.push("bad_changesApplied");
  if (!Array.isArray(r.steps) || r.steps.length > 20) p.push("bad_steps");
  else r.steps.forEach((s, i) => { if (!isObj(s) || Object.keys(s).some((k) => k !== "tool" && k !== "exitCode") || !TOOLS.includes(s.tool) || !Number.isInteger(s.exitCode)) p.push("bad_step:" + i); });
  const rp = r.restorePoint;
  if (!isObj(rp) || Object.keys(rp).some((k) => !["status", "at", "override"].includes(k)) || !RESTORE_STATUSES.includes(rp.status)) p.push("bad_restorePoint");
  else { if (rp.status === "created" && !(Number.isSafeInteger(rp.at) && rp.at > 0)) p.push("restorePoint_created_untimed"); if (rp.override !== undefined && typeof rp.override !== "boolean") p.push("bad_restorePoint_override"); }
  if (!Array.isArray(r.services) || r.services.length > 10) p.push("bad_services");
  else r.services.forEach((s, i) => { if (!isObj(s) || Object.keys(s).some((k) => !["name", "originalState", "finalState", "restartAttempted"].includes(k)) || !NAME_RE.test(s.name || "") || !SERVICE_STATES.includes(s.originalState) || !SERVICE_STATES.includes(s.finalState) || typeof s.restartAttempted !== "boolean") p.push("bad_service:" + i); });
  return p;
}

/* Consistency + derived status. `rule` = the signed matrix rule for this fix ("block" by default). Never throws. */
export function assessResult(r, { rule = "block" } = {}) {
  const problems = shapeProblems(r);
  if (problems.length) return { ok: false, status: "invalid", problems, derived: null, steps: [], restoreVia: null };
  const out = []; // problems found by consistency
  const steps = r.steps.map((s) => ({ ...s, ...classifyExit(s.tool, s.exitCode) }));
  /* 1. restore point */
  const dec = restoreDecision(r.mode, r.restorePoint.status, rule);
  let derived = "completed";
  const worse = (o) => { if (SEVERITY[o] > SEVERITY[derived]) derived = o; };
  const neverStarted = !r.changesApplied && steps.length === 0 && (r.outcome === "cancelled" || r.outcome === "needs_admin"); // the run stopped before the restore-point step (the person said no / no admin rights): nothing to judge
  if (neverStarted) { if (r.restorePoint.status !== "not_attempted") out.push("restore_point_before_stop"); derived = r.outcome; }
  else if (!dec.proceed) {
    if (r.changesApplied || steps.length) out.push("changes_without_restore_point"); // the Agent changed things although the policy said stop
    worse("blocked_restore_point");
  } else {
    if (dec.via === "override_logged" && r.restorePoint.override !== true) out.push("override_not_logged"); // an override must be visible in the evidence
    if (requiresRestorePoint(r.mode) && !r.changesApplied && !steps.length && r.outcome === "completed") out.push("completed_without_any_step");
  }
  if (r.restorePoint.override === true && dec.via !== "override_logged") out.push("override_not_authorised"); // the matrix did not grant it (checked on every path, including a blocked one)
  /* 2. exit codes */
  if (steps.some((s) => s.class === "failed")) worse("error"); else if (steps.some((s) => s.class === "needs_reboot")) worse("needs_reboot");
  if (dec.proceed && steps.length === 0 && r.changesApplied) out.push("changes_without_steps");
  /* 3. service guard: every service must be back in its original state; a failed restart is an explicit failure */
  /* F1: stopped -> running is legitimate ONLY when this fix's own command starts or restarts that service AND the Agent says it attempted it; anything else that differs is still an error */
  const startedByFix = (s) => s.originalState === "stopped" && s.finalState === "running" && s.restartAttempted === true && new RegExp("(?:Start|Restart)-Service\\s+" + s.name.replace(/[^A-Za-z0-9_.-]/g, "") + "\\b", "i").test(String(r.command));
  const bad = r.services.filter((s) => s.finalState !== s.originalState && !startedByFix(s));
  const startFailed = (s) => s.originalState === "stopped" && s.finalState === "stopped" && s.restartAttempted === true && new RegExp("(?:Start|Restart)-Service\\s+" + s.name.replace(/[^A-Za-z0-9_.-]/g, "") + "\\b", "i").test(String(r.command));
  if (bad.length || r.services.some(startFailed)) worse("error"); // F1: an attempted start that left the service stopped is a failure even when no step recorded one
  if (r.services.some((s) => s.originalState === "running" && s.finalState === "stopped" && s.restartAttempted !== true)) out.push("service_not_restarted");
  /* 4. the claimed outcome may be equal or worse, never rosier */
  if (SEVERITY[r.outcome] < SEVERITY[derived]) out.push("outcome_overstated");
  let status = SEVERITY[r.outcome] > SEVERITY[derived] ? r.outcome : derived; // a claim worse than the evidence is kept (never "improved")
  if (out.length && SEVERITY[status] < SEVERITY.blocked_restore_point) status = "error"; // an inconsistent result never counts as a success
  return { ok: out.length === 0, status, problems: out, derived, steps, restoreVia: dec.via };
}
export const V3_CLASSES = CLASSES;
