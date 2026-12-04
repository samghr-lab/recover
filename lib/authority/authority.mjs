/* B3: the production-shaped AgentPermitAuthority (the port in lib/business/agent-permit-contract.mjs), on a durable CAS store.
   It is UNTRUSTED by the issuer, which re-checks everything; this side enforces the same rules independently (defence in depth):
     - requester / approver are canonical personIds (active, same tenant); the requester is bound by the caller's authenticated session, never by a request field the client chose;
     - four-eyes: approverPersonId !== requesterPersonId, checked at decision AND at spend;
     - ONE approver is enough (no dual approval); a sensitive (high) fix needs an approver who is NAMED in the signed matrix and has the required role;
     - approvals expire (<= 24h, server clock); a permit is spent exactly once by an atomic approved -> spent transition; the same runId retried gets the same answer (lost-response safe), another runId gets already_used;
     - standing authorization (signed matrix) produces a normal, single-use approval for ordinary fixes: the matrix signer is the approver of record (and so cannot use his own standing approval: four-eyes).
   Evidence level: [simulated] on the in-memory store. Real storage atomicity (C1-C3) is a precondition for any production use. */
import crypto from "node:crypto";
import { isPersonId, samePerson } from "./persons.mjs";
import { IDS, byId } from "../fix/catalog.mjs";
import { DEFAULT_WINDOWS, HARD_CEILING_MS, MIN_WINDOW_MS, createApprovalWindows, approvalWindowMs } from "../limits/approval-window.mjs";

export const MAX_APPROVAL_TTL_MS = HARD_CEILING_MS; /* the B3 cap; the per-sensitivity window (limits/approval-window.mjs) is always <= this */
const TENANT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$/, DEVICE_RE = /^[A-Za-z0-9][A-Za-z0-9._#-]{0,62}$/;

export function createPermitAuthority({ store, persons, matrices, devices, classify, windows = DEFAULT_WINDOWS, now = () => Date.now(), audit = () => {} } = {}) {
  windows = createApprovalWindows(windows); /* throws on a malformed window: the authority never starts with a bad one */
  if (!store || !persons || !matrices || !devices || typeof classify !== "function") throw new Error("store, persons, matrices, devices and classify are required");
  const ak = (t, id) => "apv/" + t + "/" + id, ik = (t, k) => "apvidx/" + t + "/" + k;
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* ignore */ } };
  async function update(key, fn) {
    for (let i = 0; i < 25; i++) {
      const e = await store.get(key); if (!e) return { ok: false, reason: "not_found" };
      const nv = fn(e.value); if (nv && nv.__refuse) return { ok: false, reason: nv.__refuse, value: e.value };
      if (await store.putIfMatch(key, nv, e.etag)) return { ok: true, value: nv, before: e.value };
    }
    return { ok: false, reason: "contention" };
  }
  const pub = (a) => ({ approvalId: a.approvalId, companyId: a.tenantId, ticketId: a.ticketId, deviceRef: a.deviceRef, fixId: a.fixId, command: a.command, state: a.state === "spent" || a.state === "revoked" ? (a.state === "spent" ? "approved" : "denied") : a.state, requesterRef: a.requesterPersonId, ...(a.approverPersonId ? { approverRef: a.approverPersonId, approverRole: a.approverRole, decidedAt: new Date(a.decidedAt).toISOString(), expiresAt: new Date(a.expiresAt).toISOString() } : {}) });

  return {
    /* ---- port: request ---- */
    async requestAgentApproval(companyId, r) {
      if (!(typeof companyId === "string" && TENANT_RE.test(companyId)) || !r || typeof r !== "object") return { error: "bad_request" };
      const { ticketId, fixId, command, deviceRef, requesterRef, idempotencyKey } = r;
      if (!Number.isInteger(ticketId) || ticketId < 1 || !IDS.includes(fixId) || command !== byId[fixId].cmd || !DEVICE_RE.test(deviceRef || "") || typeof idempotencyKey !== "string" || !idempotencyKey) return { error: "bad_request" };
      const requester = await persons.getActive(requesterRef, companyId); if (!requester) return { error: "requester_not_active_person" };
      const cl = classify(fixId); if (!cl || cl.allowed !== true) return { error: "fix_not_cleared" };
      const dv = await devices.getActive(deviceRef); if (!dv.ok || dv.device.tenantId !== companyId) return { error: "device_not_active" };
      const dup = await store.get(ik(companyId, idempotencyKey)); if (dup) return { approvalId: dup.value.approvalId };
      const approvalId = "AP-" + crypto.randomBytes(16).toString("hex");
      const rec = { approvalId, tenantId: companyId, ticketId, deviceRef, fixId, command, state: "pending", requesterPersonId: requester.personId, sensitivity: cl.sensitivity, requiredRoles: [...cl.requiredRoles], deviceClass: dv.device.class, createdAt: now() };
      const st = await matrices.standing(companyId, fixId, dv.device.class);
      if (st.blocked) return { error: "blocked_by_matrix" };
      if (st.standing) {
        const signer = await persons.getActive(st.signedBy, companyId); // approver of record = the named signer (their standing authorization), role as registered
        if (signer && !samePerson(signer.personId, requester.personId) && cl.requiredRoles.includes(signer.role)) {
          Object.assign(rec, { state: "approved", approverPersonId: signer.personId, approverRole: signer.role, decidedAt: now(), expiresAt: now() + approvalWindowMs(cl.sensitivity, windows), via: "standing", matrixVersion: st.version });
        }
      }
      if (!(await store.putIfNew(ik(companyId, idempotencyKey), { approvalId }))) { const d2 = await store.get(ik(companyId, idempotencyKey)); return { approvalId: d2.value.approvalId }; }
      await store.putIfNew(ak(companyId, approvalId), rec);
      ev("approval_requested", { tenantId: companyId, approvalId, fixId, ticketId, deviceRef, requesterPersonId: requester.personId, deviceClass: dv.device.class });
      if (rec.via === "standing") ev("standing_authorized", { tenantId: companyId, approvalId, fixId, matrixVersion: rec.matrixVersion, approverPersonId: rec.approverPersonId, requesterPersonId: rec.requesterPersonId, expiresAt: rec.expiresAt });
      return { approvalId };
    },

    /* ---- a human decision (one approver is enough) ---- */
    async decide(companyId, approvalId, { approverPersonId, decision, ttlMs }) {
      const no = (reason) => ({ ok: false, reason });
      if (decision !== "approve" && decision !== "deny") return no("bad_decision");
      const approver = await persons.getActive(approverPersonId, companyId); if (!approver) return no("approver_not_active_person");
      const cur = await store.get(ak(companyId, approvalId)); if (!cur) return no("not_found");
      const a = cur.value;
      if (a.state !== "pending") return no("not_pending");
      if (!(await persons.getActive(a.requesterPersonId, companyId))) return no("requester_not_active_person"); /* sequence-test finding: a decision could be recorded for a requester disabled after asking */                                    // a second decision (dual approval) is impossible
      if (samePerson(approver.personId, a.requesterPersonId)) { ev("approval_refused", { tenantId: companyId, approvalId, reason: "self_approval", approverPersonId: approver.personId, requesterPersonId: a.requesterPersonId }); return no("self_approval"); }
      if (decision === "deny" && approver.role !== "technician" && approver.role !== "lead") return no("role_not_sufficient"); /* sequence-test finding: any active employee could deny (grief/DoS) anyone's pending request */
      const win = approvalWindowMs(a.sensitivity, windows); if (decision === "approve" && win === null) return no("sensitivity_unknown");
      if (decision === "approve") {
        if (!a.requiredRoles.includes(approver.role) || approver.role === "employee") return no("role_not_sufficient");
        if (a.sensitivity === "high") { const named = await matrices.namedApprovers(companyId, a.fixId); if (!named || !named.includes(approver.personId)) return no("not_a_named_approver"); }
        const st = await matrices.standing(companyId, a.fixId, a.deviceClass); if (st.blocked) return no("blocked_by_matrix");
      }
      const r = await update(ak(companyId, approvalId), (x) => x.state !== "pending" ? { __refuse: "not_pending" } : decision === "deny"
        ? { ...x, state: "denied", approverPersonId: approver.personId, approverRole: approver.role, decidedAt: now(), expiresAt: now() }
        : { ...x, state: "approved", approverPersonId: approver.personId, approverRole: approver.role, decidedAt: now(), expiresAt: now() + (Number.isFinite(ttlMs) ? Math.min(Math.max(ttlMs, MIN_WINDOW_MS), win) : win), via /* a NaN/non-numeric ttl must never yield expiresAt = NaN (a permit that never expires): break-it finding */: "person" });
      if (!r.ok) return no(r.reason);
      ev("approval_decided", { tenantId: companyId, approvalId, decision, approverPersonId: approver.personId, requesterPersonId: a.requesterPersonId, fixId: a.fixId, expiresAt: r.value.expiresAt });
      return { ok: true, state: r.value.state };
    },
    async revoke(companyId, approvalId, { actorPersonId }) {
      const p = await persons.getActive(actorPersonId, companyId); if (!p || !p.capabilities.includes("revoke_approval")) return { ok: false, reason: "not_authorised" };
      const r = await update(ak(companyId, approvalId), (x) => (x.state === "approved" ? { ...x, state: "revoked", revokedBy: p.personId, revokedAt: now() } : { __refuse: "not_revocable" }));
      if (r.ok) ev("approval_revoked", { tenantId: companyId, approvalId, actorPersonId: p.personId }); return r.ok ? { ok: true } : { ok: false, reason: r.reason };
    },

    /* ---- port: read / spend ---- */
    async readAgentApproval(companyId, approvalId) {
      if (!(typeof companyId === "string" && TENANT_RE.test(companyId)) || typeof approvalId !== "string") return { error: "not_found" };
      const e = await store.get(ak(companyId, approvalId)); return e ? pub(e.value) : { error: "not_found" };
    },
    async spendAgentApproval(companyId, { approvalId, ticketId, deviceRef, runId, requesterRef }) {
      const e = await store.get(ak(companyId, approvalId)); if (!e) return { spent: false, reason: "not_found" };
      const a = e.value;
      if (a.ticketId !== ticketId) return { spent: false, reason: "ticket_mismatch" };
      if (a.deviceRef !== deviceRef) return { spent: false, reason: "device_mismatch" };
      if (a.state === "spent") { if (a.runId === runId) return { spent: true, replay: true }; return { spent: false, reason: "already_used" }; } // lost-response retry gets the same answer
      if (a.state !== "approved") return { spent: false, reason: "not_approved" };
      { const win = approvalWindowMs(a.sensitivity, windows); if (win === null || now() >= Math.min(a.expiresAt, (Number.isFinite(a.decidedAt) ? a.decidedAt : -Infinity) + win)) return { spent: false, reason: "expired" }; } /* the CURRENT window also bounds an approval issued earlier: shortening it takes effect at once */
      if (requesterRef !== a.requesterPersonId || samePerson(a.approverPersonId, a.requesterPersonId)) return { spent: false, reason: "not_approved" }; // four-eyes again at spend
      const requester = await persons.getActive(a.requesterPersonId, companyId), approver = await persons.getActive(a.approverPersonId, companyId);
      if (!requester || !approver) return { spent: false, reason: "not_approved" };           // a disabled person's unspent approvals stop working at once
      /* The authority that justified the approval is re-checked AT SPEND (break-it finding): a downgraded approver, a lead removed from the signed matrix's named approvers, a fix the matrix has blocked since, or a standing grant the matrix no longer gives -> the unspent permit is dead. */
      if (!a.requiredRoles.includes(approver.role) || approver.role === "employee") return { spent: false, reason: "not_approved" };
      if (a.sensitivity === "high") { const named = await matrices.namedApprovers(companyId, a.fixId); if (!named || !named.includes(approver.personId)) return { spent: false, reason: "not_approved" }; }
      const stNow = await matrices.standing(companyId, a.fixId, a.deviceClass); if (stNow.blocked) return { spent: false, reason: "not_approved" };
      if (a.via === "standing" && !stNow.standing) return { spent: false, reason: "not_approved" };
      const dv = await devices.getActive(a.deviceRef); if (!dv.ok) return { spent: false, reason: "not_approved" };   // so does a revoked device
      const r = await update(ak(companyId, approvalId), (x) => (x.state === "approved" ? { ...x, state: "spent", runId, spentAt: now() } : { __refuse: x.state === "spent" ? "already_used" : "not_approved" }));
      if (!r.ok) { const again = await store.get(ak(companyId, approvalId)); if (again && again.value.state === "spent" && again.value.runId === runId) return { spent: true, replay: true }; return { spent: false, reason: r.reason === "already_used" ? "already_used" : "not_approved" }; }
      ev("permit_spent", { tenantId: companyId, approvalId, runId, fixId: a.fixId, ticketId, deviceRef, requesterPersonId: a.requesterPersonId, approverPersonId: a.approverPersonId, expiresAt: a.expiresAt });
      return { spent: true };
    },
  };
}
