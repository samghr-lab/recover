/* Business lifecycle (pure code). Two small state machines that VeloDesk owns:
     FIRST LINE  : what happens before a ticket exists (AI tries first, the employee confirms, or it escalates)
     ACTION      : one proposed repair: proposed -> (approval) -> ready/approved -> run reported -> closed
   Once a ticket exists, its status, assignee, SLA and the authoritative audit trail belong to the SERVICE DESK. This module never
   models them; it only produces local events (the Service Desk has no endpoint to receive them; it audits its own actions) and is NOT an audit store.
   This machine is the LOCAL AGENT repair lifecycle only: a Service Desk run is never fed into it (see tests/agent-separation.test.mjs).
   Every step returns { ok, state, event } or { ok:false, error } and never throws. */
import { VERIFY_STATUSES } from "../fix/verify.mjs";
import { requirementFor, canRunFor, approvalCheckFor, markSpent } from "./policy.mjs";
import { agentApproval } from "./fix-registry.mjs";
export const FIRST_LINE = Object.freeze({
  draft: ["ai_proposed", "escalated"],
  ai_proposed: ["awaiting_confirmation", "ai_proposed", "escalated"],
  awaiting_confirmation: ["resolved_by_ai", "ai_proposed", "escalated"],
  resolved_by_ai: [], escalated: [],
});
export const ACTION = Object.freeze({
  proposed: ["pending_approval", "ready", "cancelled"],
  pending_approval: ["approved", "denied", "cancelled"],
  approved: ["run_reported", "cancelled"], ready: ["run_reported", "cancelled"],
  run_reported: ["closed"], denied: [], closed: [], cancelled: [],
});
const ACTORS = ["employee", "ai", "system", "it_approver"];
const iso = (at) => new Date(at || Date.now()).toISOString();
const fail = (error, detail) => ({ ok: false, error, detail: detail || null });
const event = (kind, from, to, ctx, extra) => ({ schema: "velodesk-lifecycle-event/1", kind, from, to, actor: ctx.actor, at: iso(ctx.at), ...(extra || {}) });
/* ctx: { actor, at?, confirmedByEmployee? } */
export function firstLineStep(from, to, ctx) {
  ctx = ctx !== null && typeof ctx === "object" ? ctx : {}; // null / non-object context must not throw
  if (!Object.prototype.hasOwnProperty.call(FIRST_LINE, from) || !Object.prototype.hasOwnProperty.call(FIRST_LINE, to)) return fail("unknown_state");
  if (!ACTORS.includes(ctx.actor)) return fail("unknown_actor");
  if (!FIRST_LINE[from].includes(to)) return fail("invalid_transition", from + " -> " + to);
  // The AI can never mark its own work as solved: only the employee, and only by confirming.
  if (to === "resolved_by_ai" && !(ctx.actor === "employee" && ctx.confirmedByEmployee === true)) return fail("employee_confirmation_required");
  return { ok: true, state: to, event: event("first_line", from, to, ctx) };
}
/* ctx: { actor, fixId, policy, companyId, ticketId (the Service Desk's integer id), deviceRef, requesterRef, approval?, permit?, verification?, at?, now? }
   approval = a record issued by agent-permit-contract.readApproval (decision step); permit = issued by agent-permit-contract.issueRunPermit (run step).
   Neither can come from a Service Desk approval or run.
   Hand-made objects are refused: only registered (issued) objects count. Enforcement happens HERE, again, at the moment of running, and an
   accepted run SPENDS the approval, so the same approval cannot authorise a second run. */
/* `classify` says which Agent fixes are cleared; actionStep (the export every caller uses) is bound to the real registry, where a fix runs only if the OWNER confirmed it.
   actionStepFor exists so tests can model a confirmed fix; production code must not use it (tests/agent-separation.test.mjs). */
export function actionStepFor(classify, from, to, ctx) {
  ctx = ctx !== null && typeof ctx === "object" ? ctx : {};
  if (!Object.prototype.hasOwnProperty.call(ACTION, from) || !Object.prototype.hasOwnProperty.call(ACTION, to)) return fail("unknown_state");
  if (!ACTORS.includes(ctx.actor)) return fail("unknown_actor");
  if (!ACTION[from].includes(to)) return fail("invalid_transition", from + " -> " + to);
  const req = requirementFor(classify, ctx.fixId, ctx.policy);
  if (req.mode === "blocked") return fail(req.code === "unknown_fix" ? "unknown_fix" : "fix_not_cleared", req.reason); // unknown, unclassified or unreviewed: refused
  const bind = { fixId: ctx.fixId, companyId: ctx.companyId, ticketId: ctx.ticketId, deviceRef: ctx.deviceRef, requesterRef: ctx.requesterRef, now: ctx.now };
  if (to === "ready" && req.mode === "require_it_approval") return fail("approval_required", "this repair needs IT approval");
  if (to === "pending_approval" && req.mode !== "require_it_approval") return fail("approval_not_applicable", req.mode);
  if ((to === "approved" || to === "denied") && ctx.actor !== "it_approver") return fail("only_it_can_decide");
  if (to === "approved") { const c = approvalCheckFor(classify, { approval: ctx.approval, windows: ctx.windows, ...bind }); if (!c.allowed) return fail("approval_invalid", c.reason); }
  let permit = null;
  if (to === "run_reported") { const c = canRunFor(classify, { policy: ctx.policy, permit: ctx.permit, ...bind }); if (!c.allowed) return fail("not_allowed_to_run", c.reason); if (req.mode === "require_it_approval") permit = ctx.permit; } // approval is re-checked when the run is reported
  if (to === "closed" && !VERIFY_STATUSES.includes(ctx.verification)) return fail("verification_status_required");
  if (permit) markSpent(permit); // the run is accepted: this approval is now used up
  return { ok: true, state: to, event: event("action", from, to, ctx, { fixId: ctx.fixId, ...(to === "closed" ? { verification: ctx.verification } : {}) }) };
}
export const actionStep = (from, to, ctx) => actionStepFor(agentApproval, from, to, ctx);
