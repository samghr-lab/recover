/* Restore-point policy (Phase 3, station 3; Round B gap #4; owner direction 2026-11-22: a failed restore point BLOCKS by default; the signed matrix may choose a LOGGED override per fix).
   PURE. Which fixes need a restore point is a PROPOSAL (owner to confirm): the ones that change system or network configuration or system files.
   A Windows restore point can be refused by the system's own frequency limit; that is "skipped_throttled" and counts as NOT created. The Agent never edits that limit and the contract has no field to say it did (Tron does; we do not bypass silently).
   An override is only ever granted by a rule in the matrix signed by a lead, never by the executor; it never applies to a fix whose catalog risk is "high". */
import { byId, IDS } from "./catalog.mjs";
export const RESTORE_REQUIRED = Object.freeze({ dns: false, network: true, slow: true, audio: false, explorer: false, sfc: true, printer: true, update: true });
export const RESTORE_STATUSES = Object.freeze(["created", "failed", "skipped_throttled", "not_attempted", "not_required"]);
export const RESTORE_RULES = Object.freeze(["block", "log_override"]);
export const requiresRestorePoint = (fixId) => Object.prototype.hasOwnProperty.call(RESTORE_REQUIRED, fixId) && RESTORE_REQUIRED[fixId] === true;
/* may the matrix carry this rule for this fix? (used by the matrix validator) */
export function ruleAllowed(fixId, rule) {
  if (!IDS.includes(fixId) || !RESTORE_RULES.includes(rule)) return false;
  if (rule === "block") return true;
  return requiresRestorePoint(fixId) && byId[fixId].risk !== "high";
}
/* The decision for ONE run. `rule` = the matrix rule for this fix ("block" when absent). Returns { proceed, via, reason }.
   proceed=true,via:"restore_point"  -> created; proceed=true,via:"not_required"; proceed=true,via:"override_logged" (must be logged by the caller); proceed=false -> the Agent must make NO change. */
export function restoreDecision(fixId, status, rule = "block") {
  if (!IDS.includes(fixId)) return { proceed: false, via: null, reason: "unknown_fix" };
  if (!RESTORE_STATUSES.includes(status)) return { proceed: false, via: null, reason: "bad_restore_status" };
  if (!requiresRestorePoint(fixId)) return { proceed: true, via: "not_required", reason: null };
  if (status === "created") return { proceed: true, via: "restore_point", reason: null };
  if (rule === "log_override" && ruleAllowed(fixId, rule)) return { proceed: true, via: "override_logged", reason: "restore_point_" + status };
  return { proceed: false, via: null, reason: "restore_point_" + status };
}
