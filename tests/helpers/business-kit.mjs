/* Test-only builder: a company, a ticket id (an integer, as the Service Desk issues) and a device, with shortcuts to ask for, decide, read and spend Agent
   approvals THE LEGITIMATE WAY (through the permit issuer), so tests can tell real approvals/permits from forged ones. It has no Service Desk client in it. Not production code. */
import { createFakeAgentPermitAuthority } from "./agent-permit-fake.mjs";
import { createAgentPermitIssuerFor } from "../../lib/business/agent-permit-contract.mjs";
import { REGISTRY, agentApproval, agentApprovalFor } from "../../lib/business/fix-registry.mjs";
import { requirementFor, canRunFor, approvalCheckFor, permitCheckFor, issuePermit as issuePermitReal } from "../../lib/business/policy.mjs";
import { actionStepFor } from "../../lib/business/lifecycle.mjs";
import { buildTicket } from "../../lib/business/ticket.mjs";
import { newReportId, newRequestId, newRunId } from "../../lib/business/ids.mjs";
export const COMPANY = "acme-corp";
export const DEVICE = "DESKTOP-AB123";
export const mkTicket = (over = {}) => buildTicket({ reportId: newReportId(), workspace: { companyId: COMPANY }, description: "My PC has no internet since this morning",
  conversation: [{ role: "user", text: "Wi-Fi. I cannot work at all." }], scanLines: ["OS: Windows 11", "Ping gateway ok: False"], reporterRef: "emp-17", ...over },
async () => ({ category: "Network / Internet", impact: { blocksWork: { value: "all", quote: "I cannot work at all" } }, evidence: [] }));
/* THE TEST MODEL OF "THE OWNER CONFIRMED THIS FIX". The real registry has ownerConfirmed:false everywhere, so with the real registry NO Agent fix can get an approval or run
   (tests/agent-owner-gate.test.mjs proves that). To still test the permit MECHANICS (bindings, roles, replay, expiry...) the tests run them through this classifier, which
   confirms exactly the fixes the assistant RECOMMENDED (dns, audio, explorer, update) and nothing else. It lives in tests/ only; it changes no registry data. */
export const confirmedEntry = (id) => { const e = REGISTRY[id]; return e.engine === "local-agent" && e.recommendation.sensitivity !== null ? { ...e, ownerConfirmed: true, sensitivity: e.recommendation.sensitivity, review: "reviewed" } : e; };
export const MODEL_CONFIRMED = (id) => (typeof id === "string" && Object.prototype.hasOwnProperty.call(REGISTRY, id) ? agentApprovalFor(confirmedEntry(id), id) : agentApproval(id));
export const model = {
  classify: MODEL_CONFIRMED,
  requirement: (f, p) => requirementFor(MODEL_CONFIRMED, f, p), canRun: (a) => canRunFor(MODEL_CONFIRMED, a), actionStep: (from, to, ctx) => actionStepFor(MODEL_CONFIRMED, from, to, ctx),
  approvalCheck: (a) => approvalCheckFor(MODEL_CONFIRMED, a), permitCheck: (a) => permitCheckFor(MODEL_CONFIRMED, a), issuePermit: (a) => issuePermitReal(a, MODEL_CONFIRMED),
  createIssuer: (auth, opts) => createAgentPermitIssuerFor(MODEL_CONFIRMED, auth, opts),
};
let nextTicket = 100;
export async function world({ companyId = COMPANY, auth = createFakeAgentPermitAuthority(), deviceRef = DEVICE } = {}) {
  const s = model.createIssuer(auth, { companyId });
  const ticket = await mkTicket({ workspace: { companyId } });
  const w = { auth, s, companyId, ticket, ticketId: ++nextTicket, deviceRef, requester: "emp-17" };
  w.otherTicket = () => ++nextTicket;
  w.ask = (fixId = "dns", { requesterRef = w.requester, requestId = newRequestId(), ticketId = w.ticketId, device = w.deviceRef } = {}) => s.requestFixApproval({ ticketId, fixId, deviceRef: device, requesterRef, requestId });
  w.decide = (approvalId, state = "approved", approver = "it-lead-1", opts) => auth._decide(companyId, approvalId, state, approver, opts);
  w.read = async (approvalId, { ticketId = w.ticketId, device = w.deviceRef } = {}) => (await s.readApproval(approvalId, { ticketId, deviceRef: device })).approval;
  w.approved = async (fixId = "dns", { approver = "it-lead-1", decide, ...ask } = {}) => { const a = await w.ask(fixId, ask); w.decide(a.approvalId, "approved", approver, decide); return { approvalId: a.approvalId, approval: await w.read(a.approvalId, { ticketId: ask.ticketId, device: ask.device }) }; };
  w.permit = async (approvalId, { runId = newRunId(), ticketId = w.ticketId, device = w.deviceRef, requesterRef = w.requester, now } = {}) => s.issueRunPermit({ approvalId, ticketId, deviceRef: device, runId, requesterRef, now });
  w.ctx = (over = {}) => ({ actor: "employee", fixId: "dns", companyId, ticketId: w.ticketId, deviceRef: w.deviceRef, requesterRef: w.requester, ...over });
  return w;
}
