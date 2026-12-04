/* VeloDesk's model of the REAL Service Desk (the attached project: Starlette + SQLite). Pure code, no network, no storage.
   Everything here comes from reading its source (schemas.py, missions.py, services.py, main.py) and is checked against recorded behaviour in
   tests/fixtures/sd-golden.json (tests/sd-golden.test.mjs). Nothing is assumed about parts that were not recorded: where the real Service Desk
   has no feature (assignment, SLA, approval expiry, idempotency, ticket-by-id, who approved) this module does not pretend it has.
   The Service Desk's answers are UNTRUSTED input: every parser rebuilds a fresh object from the fields it knows, rejects anything off-spec
   and never passes unknown fields through. */
import { isObj, clip } from "../fix/util.mjs";
import { CATEGORIES, validateTicket, ticketVersion } from "./ticket.mjs";
import { VERIFY_STATUSES } from "../fix/verify.mjs";
import { DEFAULT_WINDOWS, approvalWindowMs } from "../limits/approval-window.mjs";
import { REGISTRY, VERIFIED_BY, decideRoute } from "./fix-registry.mjs"; // one direction only: the registry is a leaf and never imports this module

export const SD_PRIORITIES = Object.freeze(["P1", "P2", "P3", "P4"]);
export const SD_CATEGORIES = Object.freeze(["Identity/Password", "Software/M365", "Hardware/Endpoint", "Network/Connectivity", "Security", "General", "Other"]);
export const SD_TICKET_STATUSES = Object.freeze(["Open", "Resolved"]);
export const SD_RUN_STATUSES = Object.freeze(["running", "awaiting_approval", "completed", "failed", "rejected"]);
export const SD_STEP_STATUSES = Object.freeze(["pending", "running", "pass", "fail", "skipped"]);
export const SD_STAFF_CHANNELS = Object.freeze(["Phone", "Walk-up", "Monitoring alert", "Internal escalation"]);
export const SD_IDENTITY_MODES = Object.freeze(["employee", "staff"]);
export const SD_LIMITS = Object.freeze({ description: 2000, asset: 64, requesterName: 100, email: 254 });
/* mirrored from missions.py (_EMAIL_RE / DEVICE_RE); checked by the golden validation cases */
export const SD_EMAIL_RE = /^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}$/;
export const SD_DEVICE_RE = /^[A-Za-z0-9][A-Za-z0-9._#-]{0,62}$/;
/* Which Service Desk operations VeloDesk may call. Anything else (approve, reject, priority, status, audit, roi) is not in this list. */
export const ALLOWED_CALLS = Object.freeze([["POST", /^\/api\/tickets$/], ["GET", /^\/api\/tickets$/], ["POST", /^\/api\/runs$/], ["GET", /^\/api\/runs\/[1-9][0-9]{0,15}$/]]);
export const isAllowedCall = (method, path) => ALLOWED_CALLS.some(([m, re]) => m === method && typeof path === "string" && re.test(path));

/* What the Service Desk itself does NOT provide today. Stated here so callers and tests never over-claim. */
export const SD_CAPABILITIES = Object.freeze({
  durableIdempotency: false, ticketById: false, approvalEntity: false, approvalExpiry: false, approverIdentityReported: false,
  approverRoleEnforcement: false, assignment: false, sla: false, externalAuditAppend: false, machineIdentity: false, priorityNeedsTriage: false,
});

/* ---------- category mapping (configurable, kept out of the core ticket schema) ---------- */
export const DEFAULT_CATEGORY_MAP = Object.freeze({
  "Network / Internet": "Network/Connectivity", "Performance": "Hardware/Endpoint", "Audio": "Hardware/Endpoint", "Printing": "Hardware/Endpoint",
  "Windows startup / crashes": "Hardware/Endpoint", "Windows Update": "Hardware/Endpoint", "Software / Apps": "Software/M365", "Hardware": "Hardware/Endpoint",
  "Account / Access": "Identity/Password", "Other": "Other",
});
export function validateCategoryMap(m) {
  if (!isObj(m)) return ["not an object"];
  const e = [];
  for (const [k, v] of Object.entries(m)) { if (!CATEGORIES.includes(k)) e.push("unknown VeloDesk category: " + k); if (v !== null && !SD_CATEGORIES.includes(v)) e.push(k + " -> not a Service Desk category"); }
  return e;
}

/* ---------- ticket -> Service Desk create payload ---------- */
const clean = (s) => String(s == null ? "" : s).replace(/[\u0000-\u0008\u000B-\u001F\u007F]/g, " ");
/* The Service Desk takes ONE free-text description (<= 2000). The employee's own words always come first and are never cut by the summary;
   lower-priority sections are dropped whole, never half-written, and `truncated` says so. The structured ticket stays VeloDesk's record. */
export function describeTicket(ticket) {
  const emp = clean(ticket.reportedByEmployee.description).trim();
  const footer = "VeloDesk report " + ticket.reportId;
  const sections = [];
  const imp = ticket.impact || {};
  const impact = [];
  if (imp.blocksWork) impact.push("work blocked: " + imp.blocksWork.value + ' ("' + clean(imp.blocksWork.quote) + '")');
  if (imp.usersAffected) impact.push("people affected: " + imp.usersAffected.value + ' ("' + clean(imp.usersAffected.quote) + '")');
  if (imp.security) impact.push('security concern ("' + clean(imp.security.quote) + '")');
  if (impact.length) sections.push("Impact (employee's words): " + impact.join("; "));
  const ev = (ticket.evidence || []).filter((x) => x.kind === "confirmed" || x.kind === "probable").slice(0, 8);
  if (ev.length) sections.push("Evidence:\n" + ev.map((x) => "- [" + x.kind + "] " + clean(x.text)).join("\n"));
  if ((ticket.notChecked || []).length) sections.push("Not checked: " + ticket.notChecked.slice(0, 8).map(clean).join("; "));
  let text = emp, truncated = false;
  const max = SD_LIMITS.description;
  if (text.length + footer.length + 2 > max) { text = text.slice(0, max - footer.length - 2); truncated = true; }
  for (const sec of sections) { if ((text + "\n\n" + sec + "\n\n" + footer).length <= max) text += "\n\n" + sec; else truncated = true; }
  return { description: text + "\n\n" + footer, truncated };
}
/* opts: { mode: "employee"|"staff", categoryMap?, asset?, requester?: {name,email}, channel? }.
   mode is REQUIRED: which Service Desk identity VeloDesk will use is an open owner decision (machine identity is deferred to phase B).
   The payload has exactly the fields schemas.TicketIn accepts (it forbids extras). */
export function toCreatePayload(ticket, opts = {}) {
  const o = isObj(opts) ? opts : {};
  if (ticketVersion(ticket) !== 2 || validateTicket(ticket).length) return { ok: false, error: "invalid_ticket" };
  if (!SD_IDENTITY_MODES.includes(o.mode)) return { ok: false, error: "identity_mode_required" };
  const map = o.categoryMap === undefined ? DEFAULT_CATEGORY_MAP : o.categoryMap;
  if (validateCategoryMap(map).length) return { ok: false, error: "invalid_category_map" };
  const { description, truncated } = describeTicket(ticket);
  if (description.length < (o.mode === "staff" ? 5 : 10)) return { ok: false, error: "description_too_short" };
  const payload = { description };
  if (o.asset !== undefined && o.asset !== "") { if (typeof o.asset !== "string" || !SD_DEVICE_RE.test(o.asset)) return { ok: false, error: "invalid_asset" }; payload.asset = o.asset; }
  const cat = map[ticket.category];
  if (SD_CATEGORIES.includes(cat)) payload.category = cat; // otherwise the Service Desk auto-detects
  if (o.mode === "staff") {
    const r = o.requester;
    if (!isObj(r) || typeof r.name !== "string" || !r.name.trim() || r.name.length > SD_LIMITS.requesterName || typeof r.email !== "string" || r.email.length > SD_LIMITS.email || !SD_EMAIL_RE.test(r.email.trim().toLowerCase())) return { ok: false, error: "requester_required" };
    if (!SD_STAFF_CHANNELS.includes(o.channel)) return { ok: false, error: "invalid_channel" };
    payload.requester_name = r.name.trim(); payload.requester_email = r.email.trim().toLowerCase(); payload.channel = o.channel;
  }
  return { ok: true, payload, truncated };
}

/* ---------- parsers for the Service Desk's answers ---------- */
const bad = (field) => ({ ok: false, error: "bad_service_desk_response", field });
const posInt = (x) => Number.isInteger(x) && x >= 1 && x <= Number.MAX_SAFE_INTEGER;
const str = (x, n = 5000) => typeof x === "string" && x.length <= n;
export function parseTicket(x) {
  if (!isObj(x)) return bad("ticket");
  if (!posInt(x.id)) return bad("id");
  if (!SD_PRIORITIES.includes(x.priority)) return bad("priority");
  if (!SD_TICKET_STATUSES.includes(x.status)) return bad("status");
  if (!SD_CATEGORIES.includes(x.category)) return bad("category");
  for (const k of ["name", "email", "asset", "description", "channel", "created_at"]) if (!str(x[k])) return bad(k);
  const t = { id: x.id, priority: x.priority, status: x.status, category: x.category, channel: clip(x.channel, 30), createdAt: clip(x.created_at, 30), description: clip(x.description, 2000), asset: clip(x.asset, 64) };
  if ("ai_priority" in x) { if (!SD_PRIORITIES.includes(x.ai_priority)) return bad("ai_priority"); t.aiPriority = x.ai_priority; }
  return { ok: true, ticket: t };
}
export function parseTicketList(body) {
  if (!isObj(body) || !Array.isArray(body.tickets) || body.tickets.length > 1000) return bad("tickets");
  const out = [];
  for (const raw of body.tickets) { const p = parseTicket(raw); if (!p.ok) return p; out.push(p.ticket); }
  return { ok: true, tickets: out };
}
/* A run snapshot. The Service Desk NEVER returns who requested or approved it, nor an expiry: this parser does not invent them.
   A `secret` (the one-time temporary password returned only by the approve call) is never accepted: a response carrying one is refused whole. */
export function parseRun(body) {
  const x = isObj(body) && isObj(body.run) ? body.run : body;
  if (!isObj(x)) return bad("run");
  if ("secret" in x) return { ok: false, error: "unexpected_secret" };
  if (!posInt(x.id)) return bad("id");
  if (!posInt(x.mission_id)) return bad("mission_id");
  if (x.tier !== 1 && x.tier !== 3) return bad("tier");
  if (!SD_RUN_STATUSES.includes(x.status)) return bad("status");
  if (!(x.ticket_id === null || posInt(x.ticket_id))) return bad("ticket_id");
  if (typeof x.dry_run !== "boolean") return bad("dry_run");
  if (!str(x.mission_name, 200) || !str(x.plan) || !str(x.created_at, 30) || !(x.finished_at === null || str(x.finished_at, 30))) return bad("text");
  if (!Number.isInteger(x.minutes_saved) || x.minutes_saved < 0) return bad("minutes_saved");
  if (!isObj(x.params) || !Object.values(x.params).every((v) => typeof v === "string" && v.length <= 300)) return bad("params");
  if (!Array.isArray(x.steps) || x.steps.length !== 4) return bad("steps");
  const steps = [];
  for (let i = 0; i < 4; i++) { const s = x.steps[i]; if (!isObj(s) || s.n !== i + 1 || !str(s.name, 100) || !SD_STEP_STATUSES.includes(s.status) || !str(s.detail, 1000)) return bad("steps[" + i + "]"); steps.push({ n: s.n, name: s.name, status: s.status, detail: clip(s.detail, 300) }); }
  return { ok: true, run: { id: x.id, missionId: x.mission_id, missionName: clip(x.mission_name, 200), tier: x.tier, status: x.status, ticketId: x.ticket_id, dryRun: x.dry_run, params: { ...x.params }, steps, createdAt: x.created_at, finishedAt: x.finished_at } };
}
export function parseDetail(body) { return isObj(body) && typeof body.detail === "string" ? clip(body.detail, 200) : null; }

/* ---------- does a run snapshot match what VeloDesk asked for? ----------
   Pure code. It issues NO permit and has nothing to do with Agent permits: at the Service Desk, approving a run and executing it are ONE action performed
   inside the Service Desk by a human there. What VeloDesk CAN check: same mission, ticket and parameters as requested, the tier did not change, and what
   state the run is in. What it CANNOT check today (the Service Desk does not report it): who requested and who approved, their roles, and any expiry.
   Those are returned as "unverifiable" / "not_enforced", enforcedBy "service_desk", never as "ok". */
export const APPROVAL_WINDOW_MS = DEFAULT_WINDOWS.normal; // kept for compatibility (normal class). Owner decision 2026-11-21: sensitive 2 h / normal 24 h (limits/approval-window.mjs). NOT enforced by the Service Desk today: advisory only.
const stable = (o) => JSON.stringify(Object.keys(o).sort().map((k) => [k, o[k]]));
export const expectedRun = ({ fixId, ticketId, params }) => { const d = decideRoute(fixId); return d.allowed ? { fixId, missionId: d.missionId, tier: d.tier, ticketId, paramsKey: stable(isObj(params) ? params : {}) } : null; };
const sdTime = (s) => Date.parse(String(s).replace(" ", "T") + "Z"); // the Service Desk stores UTC "YYYY-MM-DD HH:MM:SS"
const STATE = { awaiting_approval: "pending_approval", rejected: "denied", running: "in_progress", completed: "run_reported", failed: "run_reported" };
/* snapshot = parseRun(...).run, expected = expectedRun(...) */
export function checkRun(snapshot, expected, { now, windows = DEFAULT_WINDOWS } = {}) {
  const fail = (error, detail) => ({ ok: false, error, detail: detail || null });
  if (!isObj(snapshot) || !isObj(expected)) return fail("invalid_input");
  const d = decideRoute(expected.fixId);
  if (!d.allowed) return fail("route_denied", d.reason);
  if (snapshot.missionId !== expected.missionId) return fail("mission_changed");
  if (snapshot.ticketId !== expected.ticketId) return fail("ticket_changed");
  if (snapshot.tier !== expected.tier || snapshot.tier !== REGISTRY[expected.fixId].tier) return fail("tier_changed");
  if (stable(snapshot.params) !== expected.paramsKey) return fail("params_changed");
  const issues = [];
  const out = { ok: true, fixId: expected.fixId, runId: snapshot.id, sdStatus: snapshot.status, action: STATE[snapshot.status], verification: null, ran: false, issues,
    approval: { enforcedBy: "service_desk", requesterIsNotApprover: "unverifiable", approverRole: "unverifiable", expiry: "not_enforced", requiredRole: d.approverRole } };
  if (snapshot.status === "completed") { out.ran = true; out.verification = snapshot.steps[3].status === "pass" ? "verified" : "cannot_verify"; }
  if (snapshot.status === "failed") {
    const at = snapshot.steps.findIndex((s) => s.status === "fail");
    if (at < 0) return fail("failed_without_failed_step");
    out.ran = at >= 2; out.verification = at >= 2 ? "not_verified" : null;
  }
  if (out.verification !== null && !VERIFY_STATUSES.includes(out.verification)) return fail("bad_verification");
  if (d.mode === "needs_approval") {
    if (snapshot.status !== "awaiting_approval" && snapshot.status !== "rejected") issues.push("approver_identity_not_reported_by_service_desk");
    if (d.sensitivity === "high" && snapshot.status !== "awaiting_approval" && snapshot.status !== "rejected") issues.push("sensitive_run_approver_role_unverifiable");
    if (snapshot.status === "awaiting_approval") {
      const t = now === undefined ? Date.now() : typeof now === "number" ? now : Date.parse(now), c = sdTime(snapshot.createdAt);
      if (Number.isNaN(t) || Number.isNaN(c)) return fail("time_unknown");
      if (t - c > (approvalWindowMs(d.sensitivity, windows) ?? 0)) { out.stale = true; issues.push("approval_window_exceeded_not_enforced_by_service_desk"); }
    }
  } else if (snapshot.status === "awaiting_approval") return fail("automatic_run_waiting_for_approval");
  out.compliance = d.mode === "needs_approval" && !["awaiting_approval", "rejected"].includes(snapshot.status) ? "unverifiable" : "n/a";
  return out;
}

/* Parameters of a Service Desk mission exactly as the Service Desk validates them (missions.validate_params): same key set, trimmed, non-empty, same patterns. */
export function validateParams(fixId, raw) {
  const d = decideRoute(fixId);
  if (!d.allowed) return { ok: false, error: "route_denied" };
  const spec = REGISTRY[fixId].params;
  if (!isObj(raw)) return { ok: false, error: "invalid_params" };
  const want = Object.keys(spec).sort(), got = Object.keys(raw).sort();
  if (want.length !== got.length || want.some((k, i) => k !== got[i])) return { ok: false, error: "invalid_params" };
  const out = {};
  for (const k of want) {
    const v = typeof raw[k] === "string" ? raw[k].trim() : null;
    if (!v) return { ok: false, error: "invalid_params", field: k };
    const t = spec[k];
    const good = t === "email" ? v.length <= 254 && SD_EMAIL_RE.test(v) : t === "device" ? SD_DEVICE_RE.test(v) : t === "verified" ? VERIFIED_BY.includes(raw[k]) : false; /* exact: no trimming for the identity attestation */
    if (!good) return { ok: false, error: "invalid_params", field: k };
    out[k] = v;
  }
  return { ok: true, params: out };
}
