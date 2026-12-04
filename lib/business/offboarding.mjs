/* Offboarding as a standard Service-Desk process (Phase 2, station 3). PURE code: no network, no storage, no clock of its own.
   It does NOT disable anything. It decides whether a request may start, whether each step may be recorded, and when the process may be called complete.
   Every fact about the outside world (is the account really disabled?) arrives as EVIDENCE read back from the source; a claim made by the executor is never enough.
   Today the Service Desk has NO real executor for mission 6 (it answers 501), so this module is the process contract the executor must meet, not a running feature.

   Order (owner brief): verify the request and its owner's authority -> disable the account AT THE SOURCE -> revoke sessions and tokens -> handle access and permissions -> verify and document.
   Grounding (Microsoft Learn "Revoke user access in Microsoft Entra ID", read 2026-11-22): for a synced account the account is disabled in on-premises AD (and the password reset twice);
   for a cloud-only account it is disabled in Entra; Revoke-MgUserSignInSession stops NEW tokens; an access token already issued stays valid until it expires (default 1 hour), so
   "no active sessions" can never be claimed instantly: the run always carries that residual. Whether a given app honours CAE is NOT known here (undocumented for our tenants -> unconfirmed). */
import { REGISTRY } from "./fix-registry.mjs";

export const OFFBOARDING_STEPS = Object.freeze(["verify_request", "disable_account", "revoke_sessions", "handle_access", "verify_document"]);
export const ACCESS_TOKEN_RESIDUAL_MS = 60 * 60 * 1000; // documented default lifetime of an Entra access token; a RESIDUAL to report, never a guarantee
const TENANT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$/;
const EMAIL_RE = /^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}$/;
const isStr = (v) => typeof v === "string" && v.length > 0;
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const no = (reason, extra) => ({ ok: false, reason, ...extra });

/* ---------- 1. may the request start? ----------
   input: { tenantId, requester:{personId,tenantId,role,active}, approver:{personId,tenantId,role,active},
            subject:{email,tenantId,personId,role,active,synced}, activeLeadCount } -- all supplied by the caller from the identity registry (never from the request body). */
export function verifyRequest(input) {
  if (!isObj(input)) return no("bad_request");
  const { tenantId, requester: rq, approver: ap, subject: sb, activeLeadCount } = input;
  if (!(typeof tenantId === "string" && TENANT_RE.test(tenantId))) return no("bad_tenant");
  for (const [who, p] of [["requester", rq], ["approver", ap], ["subject", sb]]) {
    if (!isObj(p) || !isStr(p.personId)) return no(who + "_unknown");
    if (p.tenantId !== tenantId) return no(who + "_other_tenant");
    if (p.active !== true) return no(who + "_not_active");
  }
  if (!isStr(sb.email) || !EMAIL_RE.test(sb.email)) return no("subject_email_invalid");
  if (rq.role !== "technician" && rq.role !== "lead") return no("requester_role_insufficient");
  if (ap.role !== "lead") return no("approver_must_be_lead"); // mission 6 is high sensitivity: a lead only (registry)
  if (rq.personId === ap.personId) return no("self_approval"); // four-eyes
  if (sb.personId === ap.personId || sb.personId === rq.personId) return no("subject_is_participant"); // nobody offboards themselves or approves their own removal
  if (sb.role === "lead" && !(Number.isInteger(activeLeadCount) && activeLeadCount >= 2)) return no("last_lead_escalate"); // would leave the tenant without a lead
  return { ok: true, run: Object.freeze({ tenantId, subjectEmail: sb.email, subjectPersonId: sb.personId, synced: sb.synced === true, requesterPersonId: rq.personId, approverPersonId: ap.personId, done: Object.freeze(["verify_request"]), evidence: Object.freeze({}), status: "in_progress" }) };
}

/* ---------- 2. may this step be recorded? ----------
   evidence.source must be "readback" (observed at the identity source after the action), never "executor_claim". */
const need = (run, step) => OFFBOARDING_STEPS.slice(0, OFFBOARDING_STEPS.indexOf(step)).every((s) => run.done.includes(s));
export function recordStep(run, step, evidence) {
  if (!isObj(run) || !Array.isArray(run.done) || run.status !== "in_progress") return no("run_not_open");
  if (!OFFBOARDING_STEPS.includes(step) || step === "verify_request") return no("unknown_step");
  if (run.done.includes(step)) return no("step_already_done");
  if (!need(run, step)) return no("out_of_order");
  if (!isObj(evidence) || evidence.source !== "readback") return no("evidence_not_from_source");
  if (!Number.isFinite(evidence.at) || evidence.at <= 0) return no("evidence_untimed");
  let kept;
  if (step === "disable_account") {
    if (evidence.accountEnabled !== false) return no("account_still_enabled");
    const where = run.synced ? "on_prem_ad" : "entra"; // documented source of truth for the account state
    if (evidence.where !== where) return no("wrong_source", { expected: where });
    kept = { accountEnabled: false, where, at: evidence.at };
  } else if (step === "revoke_sessions") {
    const d = run.evidence.disable_account;
    if (!(evidence.refreshTokensRevoked === true)) return no("tokens_not_revoked");
    if (!(evidence.at >= d.at)) return no("revoked_before_disabled"); // revoking first lets the user mint fresh tokens
    kept = { refreshTokensRevoked: true, at: evidence.at, residualAccessUntil: evidence.at + ACCESS_TOKEN_RESIDUAL_MS };
  } else if (step === "handle_access") {
    if (!(Number.isInteger(evidence.remainingGroups) && evidence.remainingGroups >= 0 && Number.isInteger(evidence.remainingRoles) && evidence.remainingRoles >= 0 && Number.isInteger(evidence.ownedItemsUnassigned) && evidence.ownedItemsUnassigned >= 0)) return no("access_counts_invalid");
    kept = { remainingGroups: evidence.remainingGroups, remainingRoles: evidence.remainingRoles, ownedItemsUnassigned: evidence.ownedItemsUnassigned, at: evidence.at };
  } else { // verify_document: a final read-back of the account state, taken AFTER the other steps
    if (evidence.accountEnabled !== false) return no("account_enabled_at_final_check");
    if (!(evidence.at >= run.evidence.handle_access.at)) return no("final_check_not_after_steps");
    kept = { accountEnabled: false, at: evidence.at };
  }
  const done = [...run.done, step];
  const evd = { ...run.evidence, [step]: Object.freeze(kept) };
  let status = "in_progress", residual = null;
  if (step === "verify_document") {
    const a = evd.handle_access;
    const open = a.remainingGroups + a.remainingRoles + a.ownedItemsUnassigned;
    status = open === 0 ? "complete" : "incomplete_handover"; // leftover access or unassigned owned items is never "complete"
    residual = { accessTokensValidUntil: evd.revoke_sessions.residualAccessUntil, openAccessItems: open };
  }
  return { ok: true, run: Object.freeze({ ...run, done: Object.freeze(done), evidence: Object.freeze(evd), status, residual }) };
}

/* ---------- 3. the judgment table for the five cases ----------
   Verdicts (defined once, here):
     executes  - the platform may run it, but only with an approval + a single-use permit (and an attestation where marked); never automatic.
     routes    - the platform opens/tracks the request but a named human does the action; the platform does not run it.
     escalates - stop: it goes to the owner with evidence; the platform neither runs nor routes it.
   `executorToday` is what exists NOW: every "servicedesk-server" mission except 1, 2 and 18 answers 501. A verdict is a policy; it is not a claim that the executor exists. */
const row = (o) => Object.freeze({ ...o, evidence: Object.freeze(o.evidence) });
export const JUDGMENT = Object.freeze({
  disable_account: row({ verdict: "executes", fixId: "sd.user_offboarding", approverRole: "lead", attestation: true, executorToday: "501_not_implemented",
    why: "Reversible at source, scoped to one account, covered by mission 6 (high). Safe to run only after request verification and with a read-back of the account state.",
    evidence: ["fix-registry: sd.user_offboarding high / future-graph", "Microsoft Learn: users-revoke-access (disable at AD for synced, at Entra for cloud-only)"] }),
  revoke_sessions: row({ verdict: "executes", fixId: "sd.session_invalidation", approverRole: "lead", attestation: true, executorToday: "501_not_implemented",
    why: "One user, refresh tokens only; side effect is a forced re-sign-in. Order matters: after the disable, never before. Residual access up to the access-token lifetime must be reported.",
    evidence: ["fix-registry: sd.session_invalidation high / future-graph", "Microsoft Learn: access tokens last 1 hour by default; CAE support is per-app (unconfirmed for our tenants)"] }),
  mfa_reset: row({ verdict: "routes", fixId: "sd.mfa_reset", approverRole: "lead", attestation: true, executorToday: "501_not_implemented",
    why: "Clearing methods lets whoever passes the identity check take over the account: the weakest link is the human proof. The platform tracks the request, the attestation and the approver; a person performs the change.",
    evidence: ["fix-registry: sd.mfa_reset high / future-graph", "brief: attestation (in person / by phone, with the phone warning) is mandatory for sensitive actions"] }),
  role_management: row({ verdict: "escalates", fixId: null, approverRole: "lead", attestation: false, executorToday: "no_mission",
    why: "Changing directory or admin roles is a privilege change over the whole tenant. No mission covers it (sd.group_access is group membership only) and a mistake is not scoped to one user.",
    evidence: ["fix-registry: no role-assignment entry; sd.group_access is normal / future-graph and covers groups only"] }),
  sync_repair: row({ verdict: "escalates", fixId: null, approverRole: "lead", attestation: false, executorToday: "no_mission",
    why: "Directory sync touches every synced object at once and has no per-user scope or rollback in our catalog. It goes to the owner with the evidence.",
    evidence: ["fix-registry: no sync entry", "round-b gap map: not in the 20 Service Desk missions"] }),
});
export const JUDGMENT_CASES = Object.freeze(Object.keys(JUDGMENT));

/* Consistency of the table with the registry: executes/routes rows must point at a REAL registry entry that is high-sensitivity, never automatic and not claimed available. */
export function judgmentProblems(table = JUDGMENT, registry = REGISTRY) {
  const out = [];
  for (const [k, r] of Object.entries(table)) {
    if (!["executes", "routes", "escalates"].includes(r.verdict)) out.push(k + ": bad verdict");
    if (r.verdict === "escalates") { if (r.fixId !== null) out.push(k + ": escalates must have no fixId"); continue; }
    const e = Object.prototype.hasOwnProperty.call(registry, r.fixId) ? registry[r.fixId] : null;
    if (!e) { out.push(k + ": fixId not in registry"); continue; }
    if (e.sensitivity !== "high") out.push(k + ": not high sensitivity");
    if (e.automatic === true) out.push(k + ": automatic");
    if (r.approverRole !== "lead") out.push(k + ": approver must be lead");
    if (r.attestation !== true) out.push(k + ": sensitive action without attestation");
    if (e.available === true && r.executorToday !== "available") out.push(k + ": executorToday out of date");
    if (e.available !== true && r.executorToday === "available") out.push(k + ": claims an executor the registry denies");
  }
  return out;
}
