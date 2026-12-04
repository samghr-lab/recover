/* Client for the REAL Service Desk's operations (the attached project). It is built from what that project actually does, not from an invented
   interface, and it is verified against recorded behaviour (tests/fixtures/sd-golden.json). It has NO network code of its own: it talks through an
   injected `transport`, which is the only thing that will ever know how to reach and authenticate to the Service Desk.
     transport = { tenantSlug: string, request(method, path, body?) -> Promise<{ status, body }> }
   The transport is bound to ONE Service Desk tenant (the Service Desk takes the tenant from the session, never from the request). The machine identity
   (a scoped API token bound to a tenant) is designed for phase B and NOT built: until it exists this client must not be given a production transport.
   Operations used: POST /api/tickets, GET /api/tickets, POST /api/runs, GET /api/runs/{id}. It never calls approve, reject, priority, status, audit or
   reports: approving a run is a human action inside the Service Desk, and for the Service Desk approving AND executing are one action.
   What the Service Desk does not provide (see SD_CAPABILITIES) is NOT simulated here: there is no durable duplicate protection, no ticket-by-id,
   no approval entity or expiry, no approver identity, no assignment and no SLA. The in-process duplicate protection below only covers one process. */
import crypto from "node:crypto";
import { isObj, clip } from "../fix/util.mjs";
import { validateTicket, ticketVersion, isValidCompanyId } from "./ticket.mjs";
import { isReportId, isRequestId } from "./ids.mjs";
import { isAllowedCall, toCreatePayload, parseTicket, parseTicketList, parseRun, parseDetail, expectedRun, checkRun, validateParams, SD_IDENTITY_MODES, SD_CAPABILITIES } from "./servicedesk-model.mjs";
import { decideRoute, REGISTRY } from "./fix-registry.mjs";
export { SD_CAPABILITIES };

const sha = (x) => crypto.createHash("sha256").update(typeof x === "string" ? x : JSON.stringify(x)).digest("hex");
/* Process-local correlation key: company + stable report id only (never time, wording, reporter or the AI). It is NOT sent to the Service Desk,
   which has nowhere to store it, so it cannot prevent a duplicate after a restart or a lost response. Null when either id is missing/malformed. */
export function ticketIdempotencyKey(t) {
  const companyId = t && t.workspace && t.workspace.companyId;
  if (!isValidCompanyId(companyId) || !isReportId(t && t.reportId)) return null;
  return "tk_" + sha({ c: companyId, r: t.reportId });
}
export const contentFingerprint = (t) => sha({ d: t && t.reportedByEmployee ? t.reportedByEmployee.description : null });
export const TENANT_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,39}$/;
const STATUS_ERRORS = { 401: "not_authenticated", 403: "forbidden", 404: "not_found", 409: "conflict", 422: "rejected_by_service_desk", 429: "rate_limited", 501: "not_implemented" };

export function createServiceDeskClient(transport, { companyId, tenantSlug, identity, attestations } = {}) {
  if (!isObj(transport) || typeof transport.request !== "function") throw new Error("a transport with request() is required");
  if (!isValidCompanyId(companyId)) throw new Error("a valid companyId is required");
  if (typeof tenantSlug !== "string" || !TENANT_SLUG_RE.test(tenantSlug)) throw new Error("a valid tenantSlug is required");
  if (transport.tenantSlug !== tenantSlug) throw new Error("the transport is not bound to this tenant");
  if (!SD_IDENTITY_MODES.includes(identity)) throw new Error("identity must be one of: " + SD_IDENTITY_MODES.join(", "));
  const inflight = new Map(), done = new Map(), prints = new Map(); // in-process only
  const once = async (key, fn) => {
    if (done.has(key)) return { ...done.get(key), duplicate: true };
    if (inflight.has(key)) return { ...(await inflight.get(key)), duplicate: true };
    const p = (async () => { try { const r = await fn(); if (r.ok) done.set(key, r); return r; } finally { inflight.delete(key); } })();
    inflight.set(key, p); return p;
  };
  /* The only door to the Service Desk. Refuses any call that is not on the allow-list, and never throws. */
  const call = async (method, path, body, { mayCreate = false } = {}) => {
    if (!isAllowedCall(method, path)) return { ok: false, error: "call_not_allowed" };
    let r;
    try { r = await transport.request(method, path, body); } catch { return { ok: false, error: "transport_error", retryable: true, ...(mayCreate ? { retryMayDuplicate: true } : {}) }; }
    if (!isObj(r) || !Number.isInteger(r.status)) return { ok: false, error: "bad_service_desk_response", field: "status" };
    return { ok: true, status: r.status, body: r.body };
  };
  const failure = (r, mayCreate) => {
    if (!r.ok) return r;
    const e = STATUS_ERRORS[r.status] || (r.status >= 500 ? "service_desk_error" : "unexpected_status");
    return { ok: false, error: e, status: r.status, detail: parseDetail(r.body), retryable: r.status === 429 || r.status >= 500, ...(mayCreate && r.status >= 500 ? { retryMayDuplicate: true } : {}) };
  };
  return {
    /* Creates ONE ticket in the Service Desk. A second call for the same report in this process returns the first result (duplicate:true). After a restart,
       or when a response is lost, nothing can stop a second ticket: the result says so (durableDedupe:false, retryMayDuplicate on transport errors). */
    async submitTicket(ticket, { asset, requester, channel, categoryMap } = {}) {
      if (ticketVersion(ticket) === 1) return { ok: false, error: "legacy_ticket_not_submittable" };
      const errs = validateTicket(ticket); if (errs.length) return { ok: false, error: "invalid_ticket", detail: errs };
      if (ticket.workspace.companyId !== companyId) return { ok: false, error: "company_mismatch" };
      if (ticket.externalRef !== null) return { ok: false, error: "already_submitted" };
      const key = ticketIdempotencyKey(ticket); if (!key) return { ok: false, error: "invalid_ticket", detail: ["reportId"] };
      const fp = contentFingerprint(ticket);
      if (prints.has(key) && prints.get(key) !== fp) return { ok: false, error: "report_id_conflict", idempotencyKey: key };
      const p = toCreatePayload(ticket, { mode: identity, asset, requester, channel, categoryMap }); if (!p.ok) return { ok: false, error: p.error };
      prints.set(key, fp);
      return once(key, async () => {
        const r = await call("POST", "/api/tickets", p.payload, { mayCreate: true });
        if (!r.ok || r.status !== 201) return { ...failure(r, true), idempotencyKey: key };
        const t = isObj(r.body) ? parseTicket(r.body.ticket) : parseTicket(null);
        if (!t.ok) return { ...t, idempotencyKey: key, retryMayDuplicate: true };
        return { ok: true, ticketId: t.ticket.id, serviceDesk: { status: t.ticket.status, priority: t.ticket.priority, category: t.ticket.category }, idempotencyKey: key, durableDedupe: false, truncated: p.truncated, duplicate: false };
      });
    },
    /* The Service Desk has no ticket-by-id: this reads the listing (the Service Desk caps it at 500 for staff / 200 for employees). Status, priority and
       category are the Service Desk's own values; there is no assignee and no SLA to read. */
    async getTicketStatus(ticketId) {
      if (!Number.isInteger(ticketId) || ticketId < 1) return { ok: false, error: "invalid_ticket_id" };
      const r = await call("GET", "/api/tickets"); if (!r.ok || r.status !== 200) return failure(r, false);
      const l = parseTicketList(r.body); if (!l.ok) return l;
      const t = l.tickets.find((x) => x.id === ticketId);
      return t ? { ok: true, ticketId, status: t.status, priority: t.priority, category: t.category } : { ok: false, error: "not_found", windowLimited: true };
    },
    /* Asks the Service Desk to start the mission that OWNS this fix. Only fixes whose owner is the Service Desk's own server executor are routed here;
       local-agent, future and unreviewed fixes are refused (never rerouted to another engine). A tier-3 run then WAITS inside the Service Desk for a human
       approval there; VeloDesk cannot approve it and holds no permit for it. requestId makes a double click in this process one run. */
    async requestServerRun({ ticketId, fixId, params, requestId } = {}) {
      if (!Number.isInteger(ticketId) || ticketId < 1) return { ok: false, error: "invalid_ticket_id" };
      if (!isRequestId(requestId)) return { ok: false, error: "invalid_request_id" };
      const route = decideRoute(fixId); if (!route.allowed) return { ok: false, error: "route_denied", reason: route.reason, engine: route.engine };
      const v = validateParams(fixId, params); if (!v.ok) return { ok: false, error: v.error, field: v.field };
      /* B4: a run whose params carry an identity attestation (`verified`) is submitted ONLY when the attestation gate approves it for this ticket. No gate configured = refused (fail closed). */
      if (Object.prototype.hasOwnProperty.call(REGISTRY[fixId].params, "verified")) {
        if (typeof attestations !== "function") return { ok: false, error: "attestation_required", reason: "no_gate_configured" };
        let g; try { g = await attestations({ ticketId, fixId, params: v.params }); } catch { return { ok: false, error: "attestation_required", reason: "gate_unavailable" }; }
        if (!g || g.ok !== true) return { ok: false, error: "attestation_required", reason: g && typeof g.reason === "string" ? g.reason : "refused" };
      }
      const expected = expectedRun({ fixId, ticketId, params: v.params });
      return once("rn_" + sha({ companyId, tenantSlug, ticketId, fixId, requestId, p: expected.paramsKey }), async () => {
        const r = await call("POST", "/api/runs", { mission_id: route.missionId, params: v.params, ticket_id: ticketId }, { mayCreate: true });
        if (!r.ok || r.status !== 201) return failure(r, true);
        const run = parseRun(r.body); if (!run.ok) return { ...run, retryMayDuplicate: true };
        const c = checkRun(run.run, expected); if (!c.ok) return { ...c, retryMayDuplicate: true };
        return { ok: true, runId: run.run.id, route: { mode: route.mode, approverRole: route.approverRole, approverRoleEnforcedByServiceDesk: route.approverRoleEnforcedByServiceDesk === true }, check: c, durableDedupe: false, duplicate: false };
      });
    },
    async getServerRun({ runId, ticketId, fixId, params } = {}) {
      if (!Number.isInteger(runId) || runId < 1) return { ok: false, error: "invalid_run_id" };
      if (!Number.isInteger(ticketId) || ticketId < 1) return { ok: false, error: "invalid_ticket_id" };
      const route = decideRoute(fixId); if (!route.allowed) return { ok: false, error: "route_denied", reason: route.reason };
      const v = validateParams(fixId, params); if (!v.ok) return { ok: false, error: v.error, field: v.field };
      const r = await call("GET", "/api/runs/" + runId); if (!r.ok || r.status !== 200) return failure(r, false);
      const run = parseRun(r.body); if (!run.ok) return run;
      if (run.run.id !== runId) return { ok: false, error: "bad_service_desk_response", field: "id" };
      return checkRun(run.run, expectedRun({ fixId, ticketId, params: v.params }));
    },
  };
}
