/* Logical fix registry: ONE owner per fixId, and the owner decides how it runs. This file holds identity, ownership, sensitivity and the
   owner's review status ONLY. It never repeats a command or a step: Agent commands stay in lib/fix/catalog.mjs, Service Desk steps stay in the
   Service Desk's missions.py. No fix is ever moved between engines automatically, and nothing falls back from one engine to another.
   Decisions applied (owner, Phase A):
     - high sensitivity = missions 1, 3, 4, 6, 8, 12, 13, 19: only a `lead` may approve (the Service Desk does NOT enforce this yet);
     - other tier-3 missions: another technician (never the requester) or a lead;
     - automatic (tier 1): ONLY mission 18 for now; 15 after a security/execution/verification review; 9, 10, 16, 17 never automatically;
     - anything unknown, unclassified or unreviewed is refused (fail closed);
     - a Service Desk approval is never permission for a LOCAL Agent repair: local-agent fixes have no approval path in Business yet. */
import { IDS } from "../fix/catalog.mjs";
import { isObj } from "../fix/util.mjs";

export const ENGINES = Object.freeze(["local-agent", "servicedesk-server", "future-graph", "future-agent"]);
/* B4: ONLY the two structural attestations. The Service Desk backend itself now refuses every other value (incl. the old "Confirmed by the user's manager") and requires the value to equal the attestation recorded for the ticket. The two values equal WIRE in attestation.mjs (a test keeps them in step). */
export const VERIFIED_BY = Object.freeze(["verified_in_person", "verified_by_phone"]);
const S = (missionId, tier, sensitivity, extra) => Object.freeze({ engine: "servicedesk-server", missionId, tier, sensitivity, review: "none", automatic: false, available: false, params: {}, ...extra });
const F = (missionId, tier, sensitivity, engine, extra) => Object.freeze({ engine, missionId, tier, sensitivity, review: "none", automatic: false, available: false, params: {}, ...extra });
/* Local Agent fixes (the employee's own PC). An assistant's code review of each fix's command and risk (lib/fix/catalog.mjs) is recorded ONLY as a
   `recommendation`: a proposal for the owner, never an authorisation. The authoritative fields (sensitivity, review, ownerConfirmed) stay null / "pending" / false
   until the OWNER confirms; agentApprovalFor refuses every Agent fix whose ownerConfirmed is not exactly true, whatever its classification says. NOTHING is automatic. */
const A = (agentMode, recommended, note) => Object.freeze({ engine: "local-agent", agentMode, tier: null, sensitivity: null, review: "pending", ownerConfirmed: false, automatic: false, available: false, params: {},
  recommendation: Object.freeze({ sensitivity: recommended, source: "assistant_catalog_review", status: recommended === null ? "needs_owner_review" : "proposed", note }) });

/* Dependency direction: this module is a LEAF (it imports only the Agent catalog and util). servicedesk-model.mjs imports it, never the reverse;
   the Service Desk input patterns and parameter validation therefore live in servicedesk-model.mjs. */
export const REGISTRY = Object.freeze({
  /* ---- local Agent (employee's own PC; commands live in lib/fix/catalog.mjs). In Business: guidance only until its own security model is approved. ---- */
  /* recommended "normal": low risk, reversible, narrow command (per catalog.mjs). A proposal, not a permission. */
  dns: A("dns", "normal", "ipconfig /flushdns: low risk, reversible"),
  audio: A("audio", "normal", "restarts the audio service only: low risk, reversible"),
  explorer: A("explorer", "normal", "restarts the shell; files untouched: low risk, reversible"),
  update: A("update", "normal", "restarts the Windows Update and BITS services: low risk, reversible"),
  /* no recommendation: the owner must review these first */
  sfc: A("sfc", null, "10-20 minute system repair: needs a timeout, progress and verification review"),
  slow: A("slow", null, "irreversible recursive delete with a wildcard in the user's TEMP: needs a path-safety review"),
  printer: A("printer", null, "stops the spooler and deletes every queued print job (all users): irreversible"),
  network: A("network", null, "high risk and irreversible: drops the connection and resets winsock, may cut the support session; needs a restart policy"),
  /* ---- Service Desk server executors that exist today (production) ---- */
  "sd.password_reset": S(1, 3, "high", { available: true, review: "n/a", params: { email: "email", verified: "verified" } }),
  "sd.account_unlock": S(2, 1, "normal", { available: true, review: "none", params: { email: "email" } }),            // real executor, NOT reviewed for automatic runs -> refused
  "sd.m365_endpoint_ping": S(18, 1, "normal", { available: true, review: "reviewed", automatic: true, params: {} }), // the only automatic mission for now
  /* ---- Service Desk missions without a real executor (the Service Desk answers 501 in production) ---- */
  "sd.mfa_reset": F(3, 3, "high", "future-graph"), "sd.session_invalidation": F(4, 3, "high", "future-graph"), "sd.user_onboarding": F(5, 3, "normal", "future-graph"),
  "sd.user_offboarding": F(6, 3, "high", "future-graph"), "sd.group_access": F(7, 3, "normal", "future-graph"), "sd.mailbox_delegation": F(8, 3, "high", "future-graph"),
  "sd.out_of_office": F(20, 3, "normal", "future-graph"),
  "sd.disk_clean": F(9, 1, "normal", "future-agent", { overlaps: "slow", review: "none" }),
  "sd.print_spooler": F(10, 1, "normal", "future-agent", { overlaps: "printer", review: "none" }),
  "sd.service_restart": F(11, 1, "normal", "future-agent", { overlaps: "update", review: "none" }),
  "sd.bitlocker_key": F(12, 3, "high", "future-agent"), "sd.software_push": F(13, 3, "high", "future-agent"), "sd.remote_reboot": F(14, 3, "normal", "future-agent"),
  "sd.dns_flush": F(15, 1, "normal", "future-agent", { overlaps: "dns", review: "pending" }), // automatic only AFTER the owner's review of security, execution and verification
  "sd.dhcp_renew": F(16, 1, "normal", "future-agent", { overlaps: "network", review: "none" }),
  "sd.adapter_reset": F(17, 1, "normal", "future-agent", { overlaps: "network", review: "none" }),
  "sd.domain_trust": F(19, 3, "high", "future-agent"),
});
export const HIGH_SENSITIVITY_MISSIONS = Object.freeze([1, 3, 4, 6, 8, 12, 13, 19]);
export const AUTOMATIC_MISSIONS_NOW = Object.freeze([18]);
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
export const ownerOf = (fixId) => (typeof fixId === "string" && own(REGISTRY, fixId) ? REGISTRY[fixId].engine : null);
export const fixIdForMission = (n) => Object.keys(REGISTRY).find((k) => REGISTRY[k].missionId === n) || null;

/* May this fix be routed to ITS OWN engine, and how? Never throws. Unknown / unclassified / unreviewed => not allowed. */
export function decideRoute(fixId) {
  const deny = (reason, e) => ({ allowed: false, reason, engine: e ? e.engine : null, fixId: typeof fixId === "string" ? fixId : null });
  if (typeof fixId !== "string" || !own(REGISTRY, fixId)) return deny("unknown_fix", null);
  const e = REGISTRY[fixId];
  if (e.engine === "local-agent") return { ...deny("local_agent_approval_model_not_designed", e), mode: "guidance_only" };
  if (e.engine !== "servicedesk-server") return deny("engine_not_available", e);
  if (!e.available) return deny("no_real_executor", e);
  if (e.sensitivity !== "high" && e.sensitivity !== "normal") return deny("unclassified", e);
  if (e.tier === 1) {
    if (!(e.automatic === true && e.review === "reviewed")) return deny("not_reviewed_for_automatic_execution", e);
    return { allowed: true, mode: "automatic", engine: e.engine, fixId, missionId: e.missionId, tier: 1, sensitivity: e.sensitivity, approverRole: null };
  }
  if (e.tier === 3) return { allowed: true, mode: "needs_approval", engine: e.engine, fixId, missionId: e.missionId, tier: 3, sensitivity: e.sensitivity, approverRole: e.sensitivity === "high" ? "lead" : "technician_or_lead", approverRoleEnforcedByServiceDesk: false };
  return deny("unclassified", e);
}
/* ---------- Agent approval requirement (the deferred Agent permit track; a Service Desk approval is NEVER an input here) ----------
   Roles (owner decision): a high-sensitivity repair may be approved by a `lead` only; a normal one by another `technician` or a `lead`. An employee never approves.
   Self-approval is checked separately (policy.mjs). Unknown, non-Agent, unclassified and unreviewed fixes are refused. */
export const ROLES = Object.freeze(["employee", "technician", "lead"]);
const AGENT_ROLES = Object.freeze({ high: Object.freeze(["lead"]), normal: Object.freeze(["technician", "lead"]) });
/* who may approve a repair of this sensitivity (owner decision); anything else => nobody */
export const requiredRolesFor = (sensitivity) => (sensitivity === "high" || sensitivity === "normal" ? AGENT_ROLES[sensitivity] : Object.freeze([]));
/* the classification rule itself, on ONE entry (exported so it can be tested on entries that do not exist in the registry yet) */
export function agentApprovalFor(e, fixId) {
  const deny = (reason) => ({ allowed: false, reason, fixId: typeof fixId === "string" ? fixId : null });
  if (e === null || typeof e !== "object") return deny("unknown_fix");
  if (e.engine !== "local-agent") return deny("not_an_agent_fix");
  if (e.ownerConfirmed !== true) return deny("not_owner_confirmed"); // the owner's confirmation is the gate: false (or anything but true) => refused, whatever the classification says
  if (e.sensitivity !== "high" && e.sensitivity !== "normal") return deny("unclassified");
  if (e.review !== "reviewed") return deny("not_reviewed");
  if (e.automatic === true) return deny("automatic_not_allowed_for_agent");
  return { allowed: true, fixId, sensitivity: e.sensitivity, requiredRoles: requiredRolesFor(e.sensitivity), automatic: false };
}
export function agentApproval(fixId) {
  if (typeof fixId !== "string" || !own(REGISTRY, fixId)) return { allowed: false, reason: "unknown_fix", fixId: typeof fixId === "string" ? fixId : null };
  return agentApprovalFor(REGISTRY[fixId], fixId);
}
/* may someone acting in `role` approve a repair that needs `requiredRoles`? Unknown role or empty requirement => no. */
export const roleSatisfies = (requiredRoles, role) => Array.isArray(requiredRoles) && requiredRoles.length > 0 && typeof role === "string" && ROLES.includes(role) && role !== "employee" && requiredRoles.includes(role);
export function registryProblems() {
  const p = [];
  const modes = Object.values(REGISTRY).filter((e) => e.engine === "local-agent").map((e) => e.agentMode).sort();
  if (JSON.stringify(modes) !== JSON.stringify([...IDS].sort())) p.push("local-agent entries must be exactly the Agent catalog ids");
  const m = Object.values(REGISTRY).map((e) => e.missionId).filter((x) => x != null);
  if (new Set(m).size !== m.length) p.push("a Service Desk mission has two owners");
  for (const [id, e] of Object.entries(REGISTRY)) if (e.engine === "local-agent") {
    if (e.automatic !== false) p.push("local-agent entry " + id + " is automatic");
    if (typeof e.ownerConfirmed !== "boolean") p.push("local-agent entry " + id + " has no ownerConfirmed flag");
    if (!["pending", "reviewed"].includes(e.review) || !["normal", "high", null].includes(e.sensitivity)) p.push("local-agent entry " + id + " has a malformed classification");
    if (e.ownerConfirmed === true && (e.review !== "reviewed" || e.sensitivity === null)) p.push("local-agent entry " + id + " is confirmed but not classified and reviewed");
    if (e.ownerConfirmed === false && (e.review !== "pending" || e.sensitivity !== null)) p.push("local-agent entry " + id + " carries a classification without the owner's confirmation");
    if (!e.recommendation || e.recommendation.source !== "assistant_catalog_review" || !["normal", "high", null].includes(e.recommendation.sensitivity)) p.push("local-agent entry " + id + " has no valid recommendation record");
  }
  for (let n = 1; n <= 20; n++) if (!m.includes(n)) p.push("mission " + n + " is not classified");
  return p;
}
