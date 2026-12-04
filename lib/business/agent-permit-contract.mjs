/* Issuer of approvals and run permits for LOCAL AGENT repairs, on top of an abstract AgentPermitAuthority. This is the Agent permit track: it has NOTHING to do
   with the Service Desk client (servicedesk-adapter.mjs). A Service Desk approval is a human acting inside the Service Desk, and approving and executing are
   ONE action there; it can never produce an approval or a permit here, and nothing in this file imports a Service Desk module.

   AgentPermitAuthority is an ABSTRACT contract (a port). Nothing implements it in production: there is no storage, no network and no approval UI in this
   repository, and building a real authority (with its own identity and durable single-use storage) is Phase B work. The only implementation is the in-memory
   test double in tests/helpers/agent-permit-fake.mjs. Nothing here is production-ready.
     authority.requestAgentApproval(companyId, { ticketId, fixId, command, deviceRef, requesterRef, requiredApproverRoles, idempotencyKey }) -> { approvalId }
     authority.readAgentApproval(companyId, approvalId) -> { approvalId, companyId, ticketId, deviceRef, fixId, command, state, requesterRef, approverRef?, approverRole?, decidedAt?, expiresAt? } | { error: "not_found" }
     authority.spendAgentApproval(companyId, { approvalId, ticketId, deviceRef, runId, requesterRef, idempotencyKey }) -> { spent: true } | { spent: false, reason }
   The authority is UNTRUSTED input: every answer is validated and re-checked here (company, ticket, device, fix, reviewed command, state, role, expiry, self-approval).
   Spending must be atomic at the authority: only it can remember a spend after a restart. This issuer cannot make that durable by itself. */
import crypto from "node:crypto";
import { isObj } from "../fix/util.mjs";
import { IDS, byId } from "../fix/catalog.mjs";
import { isValidCompanyId } from "./ticket.mjs";
import { isRequestId, isRunId } from "./ids.mjs";
import { agentApproval, ROLES } from "./fix-registry.mjs";
import { issueApproval, issuePermit, approvalCheckFor, isTicketId, isDeviceRef, APPROVAL_STATES, MAX_APPROVAL_TTL_MS } from "./policy.mjs";
import { DEFAULT_WINDOWS, approvalWindowMs } from "../limits/approval-window.mjs";

export const AUTHORITY_METHODS = Object.freeze(["requestAgentApproval", "readAgentApproval", "spendAgentApproval"]);
export function assertAuthority(a) {
  if (!isObj(a)) throw new Error("an AgentPermitAuthority is required");
  for (const m of AUTHORITY_METHODS) if (typeof a[m] !== "function") throw new Error("the authority is missing " + m);
}
const sha = (x) => crypto.createHash("sha256").update(JSON.stringify(x)).digest("hex");
const str = (x, n = 200) => typeof x === "string" && x.trim() !== "" && x.length <= n;
const iso = (x) => (typeof x === "string" && /^\d{4}-\d{2}-\d{2}T/.test(x) ? Date.parse(x) : NaN);
const SPEND_REASONS = ["already_used", "expired", "not_approved", "not_found", "ticket_mismatch", "device_mismatch"];

/* The issuer clears an Agent fix ONLY through `classify` (the registry's agentApproval: the OWNER must have confirmed it). createAgentPermitIssuer is bound to the real registry;
   createAgentPermitIssuerFor exists so tests can model a confirmed fix, and production code must not use it (tests/agent-separation.test.mjs). */
export function createAgentPermitIssuerFor(classify, authority, { companyId, windows = DEFAULT_WINDOWS } = {}) {
  assertAuthority(authority);
  if (!isValidCompanyId(companyId)) throw new Error("a valid companyId is required");
  const inflight = new Map(), done = new Map(); // in-process only
  const once = async (key, fn) => {
    if (done.has(key)) return { ...done.get(key), duplicate: true };
    if (inflight.has(key)) return { ...(await inflight.get(key)), duplicate: true };
    const p = (async () => { try { const r = await fn(); if (r.ok) done.set(key, r); return r; } finally { inflight.delete(key); } })();
    inflight.set(key, p); return p;
  };
  const unavailable = () => ({ ok: false, error: "authority_unavailable", retryable: true });
  const bad = (field) => ({ ok: false, error: "bad_authority_response", field });

  /* Reads and VALIDATES an approval; returns an issued (frozen, registered) approval. Does not decide whether it may run. */
  async function readApproval(approvalId, { ticketId, deviceRef } = {}) {
    if (!str(approvalId)) return { ok: false, error: "invalid_approval_id" };
    if (!isTicketId(ticketId)) return { ok: false, error: "invalid_ticket_id" };
    if (!isDeviceRef(deviceRef)) return { ok: false, error: "device_required" };
    let r; try { r = await authority.readAgentApproval(companyId, approvalId); } catch { return unavailable(); }
    if (!isObj(r)) return bad("response");
    if (r.error === "not_found") return { ok: false, error: "not_found" };
    if (r.error !== undefined) return bad("error");
    if (r.approvalId !== approvalId) return bad("approvalId");
    if (r.companyId !== companyId) return { ok: false, error: "approval_for_other_company" };
    if (r.ticketId !== ticketId) return { ok: false, error: "approval_for_other_ticket" };
    if (r.deviceRef !== deviceRef) return { ok: false, error: "approval_for_other_device" };
    if (!IDS.includes(r.fixId)) return bad("fixId");
    { const cl = classify(r.fixId); if (!cl || cl.allowed !== true) return { ok: false, error: "fix_not_cleared", reason: cl ? cl.reason : "unknown" }; }
    if (r.command !== byId[r.fixId].cmd) return bad("command");
    if (!APPROVAL_STATES.includes(r.state)) return bad("state");
    if (!str(r.requesterRef, 80)) return bad("requesterRef");
    if (r.approverRole !== undefined && r.approverRole !== null && !ROLES.includes(r.approverRole)) return bad("approverRole");
    if (r.state === "approved") {
      if (!str(r.approverRef, 80)) return bad("approverRef");
      const dec = iso(r.decidedAt), exp = iso(r.expiresAt);
      const win = approvalWindowMs(classify(r.fixId)?.sensitivity, windows);
      if (Number.isNaN(dec) || Number.isNaN(exp) || win === null || exp <= dec || exp - dec > Math.min(win, MAX_APPROVAL_TTL_MS)) return { ok: false, error: "approval_without_valid_expiry" };
    }
    const approval = issueApproval({ ...r, companyId });
    return approval ? { ok: true, approval } : bad("approval");
  }

  return {
    readApproval,
    /* Asks the authority for an approval of ONE repair on ONE device for ONE ticket. Refused here (no call) for unknown, non-Agent, unclassified or unreviewed fixes. */
    async requestFixApproval({ ticketId, fixId, deviceRef, requesterRef, requestId } = {}) {
      if (!isTicketId(ticketId)) return { ok: false, error: "invalid_ticket_id" };
      if (!isDeviceRef(deviceRef)) return { ok: false, error: "device_required" };
      if (!str(requesterRef, 80)) return { ok: false, error: "requester_required" };
      if (!isRequestId(requestId)) return { ok: false, error: "invalid_request_id" };
      const a = classify(fixId); if (!a || a.allowed !== true) return { ok: false, error: "fix_not_allowed", reason: a ? a.reason : "unknown" };
      const key = "ap_" + sha({ companyId, ticketId, deviceRef, fixId, requesterRef, requestId });
      return once(key, async () => {
        let r; try { r = await authority.requestAgentApproval(companyId, { ticketId, fixId, command: byId[fixId].cmd, deviceRef, requesterRef, requiredApproverRoles: [...a.requiredRoles], idempotencyKey: key }); } catch { return unavailable(); }
        if (!isObj(r) || !str(r.approvalId)) return bad("approvalId");
        return { ok: true, approvalId: r.approvalId, idempotencyKey: key, duplicate: false };
      });
    },
    /* Turns an approval into ONE run permit: re-checks everything (role, self-approval, expiry, device...), then has the authority spend it atomically. */
    async issueRunPermit({ approvalId, ticketId, deviceRef, runId, requesterRef, now } = {}) {
      if (!isRunId(runId)) return { ok: false, error: "invalid_run_id" };
      const got = await readApproval(approvalId, { ticketId, deviceRef }); if (!got.ok) return got;
      const c = approvalCheckFor(classify, { approval: got.approval, fixId: got.approval.fixId, companyId, ticketId, deviceRef, requesterRef, now, windows });
      if (!c.allowed) return { ok: false, error: "approval_not_valid", reason: c.reason };
      let s; try { s = await authority.spendAgentApproval(companyId, { approvalId, ticketId, deviceRef, runId, requesterRef: got.approval.requesterRef, idempotencyKey: "sp_" + sha({ companyId, approvalId, runId }) }); } catch { return unavailable(); }
      if (!isObj(s) || typeof s.spent !== "boolean") return bad("spent");
      if (s.spent !== true) return { ok: false, error: "approval_not_spendable", reason: SPEND_REASONS.includes(s.reason) ? s.reason : "unknown" };
      const permit = issuePermit({ approval: got.approval, runId, now, windows }, classify);
      return permit ? { ok: true, permit, runId } : { ok: false, error: "approval_not_valid", reason: "the permit could not be issued" };
    },
  };
}
export const createAgentPermitIssuer = (authority, opts) => createAgentPermitIssuerFor(agentApproval, authority, opts);
