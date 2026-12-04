/* Business approval policy for LOCAL AGENT repairs (pure code). Decides whether a repair may run on an employee's PC, and enforces it at run time.
   Read-only scans need no approval. EVERY repair that changes the PC needs an approval: a company can no longer pre-approve one (a policy that tries is
   INVALID and fails closed to the default). No Agent repair is automatic. Unknown, unclassified or unreviewed fixes are refused (fix-registry.agentApproval).
   Fail closed: an invalid policy, a wrong/expired/used approval, a missing approver or role, or ANY doubt means "not allowed".

   SCOPE: this is the Agent permit track. The real Service Desk has no such approval (its approval and execution are ONE action inside the Service Desk),
   so a Service Desk approval or run NEVER becomes an approval or permit here, and nothing in this file imports a Service Desk module.

   APPROVAL MODEL
   - An approval is bound to exactly: company + ticket (the Service Desk's integer id) + DEVICE + fix + the reviewed catalog command
     (+ who asked, who decided and in which role, and an explicit expiry no longer than 24 h).
   - Roles: a high-sensitivity repair needs a `lead`; a normal one a `technician` or a `lead`; never the requester, never an employee.
   - It is single-use: running consumes it (durably at the approval authority, via agent-permit-contract; in this process via markSpent).
   - PROVENANCE: only objects made by issueApproval / issuePermit are accepted, and those are only made by agent-permit-contract.mjs after it validated the
     authority's answer. A plain object, a JSON copy or a look-alike is NOT in the registry and is refused.
     (This defends against forged DATA; code running inside this process could still import these functions. Not a sandbox.) */
import { IDS, byId } from "../fix/catalog.mjs";
import { isObj } from "../fix/util.mjs";
import { isValidCompanyId } from "./ticket.mjs";
import { agentApproval, roleSatisfies, ROLES } from "./fix-registry.mjs";
import { DEFAULT_WINDOWS, HARD_CEILING_MS, approvalWindowMs } from "../limits/approval-window.mjs";
export const SCAN = "scan"; // read-only; the only action that never needs approval
export const MODES = ["not_required", "require_it_approval", "blocked"]; // "preapproved" no longer exists for Agent repairs
export const DEFAULT_POLICY = Object.freeze({ version: 1, fixes: {} }); // every repair: require_it_approval
/* Absolute cap (the B3 ceiling, never a parameter). The window that applies to a given approval is smaller or equal and depends on its sensitivity: limits/approval-window.mjs. */
export const MAX_APPROVAL_TTL_MS = HARD_CEILING_MS;
export const APPROVAL_STATES = ["pending", "approved", "denied"];
export const isTicketId = (x) => Number.isInteger(x) && x >= 1; // the Service Desk's own ticket id
export const DEVICE_RE = /^[A-Za-z0-9][A-Za-z0-9._#-]{0,62}$/; // same shape as the Service Desk's device pattern (checked by tests)
export const isDeviceRef = (x) => typeof x === "string" && DEVICE_RE.test(x);
export function validatePolicy(p) {
  const e = [];
  if (!isObj(p)) return ["not an object"];
  if (p.version !== 1) e.push("version");
  if (!isObj(p.fixes)) return e.concat("fixes");
  for (const [id, m] of Object.entries(p.fixes)) {
    if (!IDS.includes(id)) e.push("unknown fix: " + id);
    else if (m === "preapproved") e.push("fixes." + id + ": pre-approval is not allowed for local Agent repairs");
    else if (m !== "require_it_approval") e.push("fixes." + id + " must be require_it_approval"); // a repair can never be "not_required"
  }
  return e;
}
const usable = (p) => (validatePolicy(p).length ? DEFAULT_POLICY : p);
/* `classify` is the ONLY thing that says whether an Agent fix is cleared (fix-registry.agentApproval: needs ownerConfirmed === true). The default exports below are bound to the
   real registry; the *For variants exist so tests can model "the owner confirmed this fix" without touching the registry, and the separation tests forbid production code
   from passing anything but the registry's own classifier. */
export function requirementFor(classify, fixId, policy) {
  if (fixId === SCAN) return { mode: "not_required", reason: "read-only scan" };
  if (typeof fixId !== "string" || !IDS.includes(fixId)) return { mode: "blocked", code: "unknown_fix", reason: "unknown fix" };
  const a = classify(fixId);
  if (!isObj(a) || a.allowed !== true) { const why = isObj(a) ? a.reason : "unknown"; return { mode: "blocked", code: why, reason: "this repair is not cleared for Agent approval: " + why }; }
  return { mode: "require_it_approval", reason: "IT approval required", requiredRoles: a.requiredRoles, sensitivity: a.sensitivity, policyValid: validatePolicy(policy).length === 0 };
}
export const requirement = (fixId, policy) => requirementFor(agentApproval, fixId, policy);

/* ---------- provenance registries (module-private: nothing outside this file can add to them except through issue*) ---------- */
const ISSUED_APPROVALS = new WeakSet(), ISSUED_PERMITS = new WeakSet(), SPENT_APPROVALS = new Set();
const str = (x, n = 200) => typeof x === "string" && x.trim() !== "" && x.length <= n;
const isoMs = (x) => (typeof x === "string" && /^\d{4}-\d{2}-\d{2}T/.test(x) ? Date.parse(x) : NaN);
const nowMs = (now) => (now === undefined ? Date.now() : typeof now === "number" ? now : isoMs(now));
const deny = (reason) => ({ allowed: false, reason });

/* Called ONLY by agent-permit-contract.mjs after validating the authority's answer (the separation tests enforce that).
   f = { approvalId, companyId, ticketId, deviceRef, fixId, command, state, requesterRef, approverRef?, approverRole?, decidedAt?, expiresAt? }.  Frozen object or null. */
export function issueApproval(f) {
  if (!isObj(f) || !str(f.approvalId) || !isValidCompanyId(f.companyId) || !isTicketId(f.ticketId) || !isDeviceRef(f.deviceRef) || !IDS.includes(f.fixId)) return null;
  if (f.command !== byId[f.fixId].cmd || !APPROVAL_STATES.includes(f.state) || !str(f.requesterRef, 80)) return null;
  if (f.approverRole !== undefined && f.approverRole !== null && !ROLES.includes(f.approverRole)) return null;
  const a = Object.freeze({
    approvalId: f.approvalId, companyId: f.companyId, ticketId: f.ticketId, deviceRef: f.deviceRef, fixId: f.fixId, command: f.command, state: f.state,
    requesterRef: f.requesterRef, approverRef: str(f.approverRef, 80) ? f.approverRef : null, approverRole: typeof f.approverRole === "string" ? f.approverRole : null,
    decidedAt: typeof f.decidedAt === "string" ? f.decidedAt : null, expiresAt: typeof f.expiresAt === "string" ? f.expiresAt : null,
  });
  ISSUED_APPROVALS.add(a); return a;
}
export const isIssuedApproval = (x) => isObj(x) && ISSUED_APPROVALS.has(x);
/* The role / classification rules shared by approvals and permits. `classify` is injectable ONLY so the tests can exercise a high-sensitivity fix (none of the
   current Agent fixes is high); the exported approvalCheck / permitCheck always use the real registry, and the separation tests forbid using the *For variants elsewhere. */
function rolesOk(classify, fixId, role) {
  const a = classify(fixId);
  if (!isObj(a) || a.allowed !== true) return deny("this repair is not cleared for Agent approval: " + (isObj(a) ? a.reason : "unknown"));
  if (role === null || role === undefined) return deny("the approver's role is unknown");
  if (!roleSatisfies(a.requiredRoles, role)) return deny("an approver with role '" + role + "' may not approve this repair (needs " + a.requiredRoles.join(" or ") + ")");
  return null;
}
/* Does this (issued) approval authorise this fix on this ticket and device for this company, right now?  ctx = { fixId, companyId, ticketId, deviceRef, requesterRef?, now? } */
export function approvalCheckFor(classify, { approval, fixId, companyId, ticketId, deviceRef, requesterRef, now, windows = DEFAULT_WINDOWS } = {}) {
  if (!isIssuedApproval(approval)) return deny("the approval was not issued by the Agent permit contract (forged or unverified)");
  if (!isValidCompanyId(companyId) || approval.companyId !== companyId) return deny("the approval belongs to another company");
  if (!isTicketId(ticketId) || approval.ticketId !== ticketId) return deny("the approval belongs to another ticket");
  if (!isDeviceRef(deviceRef) || approval.deviceRef !== deviceRef) return deny("the approval belongs to another device");
  if (!IDS.includes(fixId) || approval.fixId !== fixId) return deny("the approval is for a different fix");
  if (approval.command !== byId[fixId].cmd) return deny("the approved command is not the reviewed command");
  if (approval.state === "denied") return deny("denied");
  if (approval.state !== "approved") return deny("approval is " + approval.state);
  if (!str(approval.approverRef, 80)) return deny("approved without an approver");
  const r = rolesOk(classify, fixId, approval.approverRole); if (r) return r;
  if (approval.approverRef === approval.requesterRef || (typeof requesterRef === "string" && requesterRef && approval.approverRef === requesterRef)) return deny("the requester cannot approve their own repair");
  const dec = isoMs(approval.decidedAt), exp = isoMs(approval.expiresAt), t = nowMs(now);
  if (Number.isNaN(dec) || Number.isNaN(exp)) return deny("the approval has no valid decision time and expiry");
  { const sens = classify(approval.fixId)?.sensitivity, win = approvalWindowMs(sens, windows); if (win === null || exp <= dec || exp - dec > Math.min(win, MAX_APPROVAL_TTL_MS)) return deny("the approval expiry is not within the allowed window"); }
  if (Number.isNaN(t)) return deny("the current time is unknown");
  if (t >= exp) return deny("the approval has expired");
  if (SPENT_APPROVALS.has(approval.approvalId + "|" + approval.companyId)) return deny("the approval was already used");
  return { allowed: true, reason: "approved by " + approval.approverRef + " (" + approval.approverRole + ")" };
}
export const approvalCheck = (args) => approvalCheckFor(agentApproval, args);
/* A run permit = an approval that was SPENT (single-use) by one specific run. Made only by agent-permit-contract after the authority confirmed the spend. */
export function issuePermit({ approval, runId, now, windows } = {}, classify = agentApproval) {
  if (!isIssuedApproval(approval) || !str(runId, 80)) return null;
  const c = approvalCheckFor(classify, { approval, fixId: approval.fixId, companyId: approval.companyId, ticketId: approval.ticketId, deviceRef: approval.deviceRef, now, windows });
  if (!c.allowed) return null;
  const p = Object.freeze({ approvalId: approval.approvalId, companyId: approval.companyId, ticketId: approval.ticketId, deviceRef: approval.deviceRef, fixId: approval.fixId, command: approval.command,
    runId, requesterRef: approval.requesterRef, approverRef: approval.approverRef, approverRole: approval.approverRole, expiresAt: approval.expiresAt });
  ISSUED_PERMITS.add(p); return p;
}
export const isIssuedPermit = (x) => isObj(x) && ISSUED_PERMITS.has(x);
export function permitCheckFor(classify, { permit, fixId, companyId, ticketId, deviceRef, requesterRef, now } = {}) {
  if (!isIssuedPermit(permit)) return deny("no valid run permit (forged, copied or missing): the approval must be spent through the Agent permit contract");
  if (!isValidCompanyId(companyId) || permit.companyId !== companyId) return deny("the approval belongs to another company");
  if (!isTicketId(ticketId) || permit.ticketId !== ticketId) return deny("the approval belongs to another ticket");
  if (!isDeviceRef(deviceRef) || permit.deviceRef !== deviceRef) return deny("the approval belongs to another device");
  if (!IDS.includes(fixId) || permit.fixId !== fixId) return deny("the approval is for a different fix");
  if (permit.command !== byId[fixId].cmd) return deny("the approved command is not the reviewed command");
  const r = rolesOk(classify, fixId, permit.approverRole); if (r) return r;
  if (permit.approverRef === permit.requesterRef || (typeof requesterRef === "string" && requesterRef && permit.approverRef === requesterRef)) return deny("the requester cannot approve their own repair");
  const exp = isoMs(permit.expiresAt), t = nowMs(now);
  if (Number.isNaN(exp) || Number.isNaN(t)) return deny("expiry or current time unknown");
  if (t >= exp) return deny("the approval has expired");
  if (SPENT_APPROVALS.has(permit.approvalId + "|" + permit.companyId)) return deny("the approval was already used");
  return { allowed: true, reason: "approved by " + permit.approverRef + " (" + permit.approverRole + ")" };
}
export const permitCheck = (args) => permitCheckFor(agentApproval, args);
/* Called by lifecycle.actionStep exactly when a run is accepted: from then on the approval can never authorise another run in this process. */
export function markSpent(permit) { if (isIssuedPermit(permit)) SPENT_APPROVALS.add(permit.approvalId + "|" + permit.companyId); }

/* May this repair run now?  ctx = { fixId, policy, permit?, companyId, ticketId, deviceRef, requesterRef?, now? }. There is NO automatic or pre-approved path for a repair. */
export function canRunFor(classify, { fixId, policy, permit, companyId, ticketId, deviceRef, requesterRef, now } = {}) {
  const r = requirementFor(classify, fixId, policy);
  if (r.mode === "blocked") return deny(r.reason);
  if (r.mode === "not_required") return { allowed: true, reason: r.reason };
  return permitCheckFor(classify, { permit, fixId, companyId, ticketId, deviceRef, requesterRef, now });
}
export const canRun = (args) => canRunFor(agentApproval, args);
