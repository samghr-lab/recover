/* TEST-ONLY in-memory AgentPermitAuthority. It is NOT a real authority and has no storage, network or UI: it exists so the issuer's checks can be tested.
   It is deliberately NOT smart: it does not enforce roles or self-approval (the issuer must), but it does spend atomically and per company, as a real one must.
   It has NO connection to the Service Desk fake (separate files, separate state) on purpose. */
let GLOBAL_N = 0; // approval ids are unique across authorities, as a real authority's are (policy.mjs remembers spent approvals per process by id)
export function createFakeAgentPermitAuthority() {
  const approvals = new Map(), byKey = new Map(); let clock = null, failNext = 0;
  const calls = { requestAgentApproval: 0, readAgentApproval: 0, spendAgentApproval: 0 };
  const now = () => (clock === null ? Date.now() : clock);
  const hit = () => { if (failNext > 0) { failNext--; throw new Error("authority down"); } };
  return {
    calls,
    async requestAgentApproval(companyId, r) {
      calls.requestAgentApproval++; hit();
      const k = companyId + "|" + r.idempotencyKey; if (byKey.has(k)) return { approvalId: byKey.get(k) };
      const id = "AP-" + ++GLOBAL_N; approvals.set(companyId + "|" + id, { approvalId: id, companyId, ticketId: r.ticketId, deviceRef: r.deviceRef, fixId: r.fixId, command: r.command, state: "pending", requesterRef: r.requesterRef, approverRef: null, approverRole: null, decidedAt: null, expiresAt: null, usedBy: null, requiredApproverRoles: r.requiredApproverRoles });
      byKey.set(k, id); return { approvalId: id };
    },
    async readAgentApproval(companyId, approvalId) {
      calls.readAgentApproval++; hit();
      const a = approvals.get(companyId + "|" + approvalId); if (!a) return { error: "not_found" };
      const { usedBy, requiredApproverRoles, ...pub } = a; return { ...pub };
    },
    async spendAgentApproval(companyId, r) {
      calls.spendAgentApproval++; hit();
      const a = approvals.get(companyId + "|" + r.approvalId); if (!a) return { spent: false, reason: "not_found" };
      if (a.ticketId !== r.ticketId) return { spent: false, reason: "ticket_mismatch" };
      if (a.deviceRef !== r.deviceRef) return { spent: false, reason: "device_mismatch" };
      if (a.state !== "approved") return { spent: false, reason: "not_approved" };
      if (a.usedBy !== null) return { spent: false, reason: "already_used" };
      if (now() >= Date.parse(a.expiresAt)) return { spent: false, reason: "expired" };
      a.usedBy = r.runId; return { spent: true }; // atomic: single-threaded check-and-set
    },
    /* test controls (what a human approver would do elsewhere) */
    _decide(companyId, approvalId, state, approverRef = "it-1", { role = "technician", at, ttlMs = 3600000, omitExpiry = false } = {}) {
      const a = approvals.get(companyId + "|" + approvalId); const t = at === undefined ? now() : Date.parse(at);
      a.state = state; a.approverRef = approverRef; a.approverRole = role; a.decidedAt = new Date(t).toISOString(); a.expiresAt = omitExpiry || ttlMs === null ? null : new Date(t + ttlMs).toISOString();
    },
    _approval: (companyId, id) => approvals.get(companyId + "|" + id),
    _setNow: (ms) => { clock = ms; }, _failNext: (k = 1) => { failNext = k; },
    _all: () => [...approvals.values()].map((a) => ({ ...a })),
  };
}
