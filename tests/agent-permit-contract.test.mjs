/* Agent permit track (approvals and run permits for LOCAL Agent repairs): R2 hardening, device binding and approver roles.
   The authority here is the in-memory TEST DOUBLE (tests/helpers/agent-permit-fake.mjs). Nothing here talks to a Service Desk, a database or Windows,
   and passing these tests does not make the track production-ready: no real authority exists yet. */
import test from "node:test"; import assert from "node:assert/strict";
import { world, COMPANY, DEVICE, model, MODEL_CONFIRMED } from "./helpers/business-kit.mjs";
import { createFakeAgentPermitAuthority } from "./helpers/agent-permit-fake.mjs";
import { AUTHORITY_METHODS } from "../lib/business/agent-permit-contract.mjs";
import { newRequestId, newRunId, isRunId } from "../lib/business/ids.mjs";
import { approvalCheckFor, permitCheckFor, issueApproval, DEFAULT_POLICY, MAX_APPROVAL_TTL_MS } from "../lib/business/policy.mjs";
const { approvalCheck, permitCheck, issuePermit, canRun, actionStep } = model, createAgentPermitIssuer = model.createIssuer, agentApproval = MODEL_CONFIRMED; // the CONFIRMED model, see business-kit.mjs
import { byId } from "../lib/fix/catalog.mjs";
const J = (x) => JSON.parse(JSON.stringify(x));
const iso = (ms) => new Date(ms).toISOString();
const HOUR = 3600000;
const rogue = (w, over) => createAgentPermitIssuer({ ...w.auth, ...over }, { companyId: w.companyId });
const chk = (w, a, over = {}) => approvalCheck({ approval: a, fixId: "dns", companyId: w.companyId, ticketId: w.ticketId, deviceRef: w.deviceRef, requesterRef: w.requester, ...over });

test("the port is exactly three new-named methods, and an authority missing one is refused at construction", () => {
  assert.deepEqual([...AUTHORITY_METHODS], ["requestAgentApproval", "readAgentApproval", "spendAgentApproval"]);
  for (const m of AUTHORITY_METHODS) { const a = { ...createFakeAgentPermitAuthority() }; delete a[m]; assert.throws(() => createAgentPermitIssuer(a, { companyId: COMPANY }), new RegExp(m)); }
  assert.throws(() => createAgentPermitIssuer(null, { companyId: COMPANY })); assert.throws(() => createAgentPermitIssuer(createFakeAgentPermitAuthority(), { companyId: "" }));
});

test("R2 happy path: bound approval -> spent once -> permit -> run accepted -> approval spent", async () => {
  const w = await world(), { approvalId, approval } = await w.approved("dns");
  assert.deepEqual([approval.companyId, approval.ticketId, approval.deviceRef, approval.fixId, approval.command, approval.state, approval.approverRole], [COMPANY, w.ticketId, DEVICE, "dns", byId.dns.cmd, "approved", "technician"]);
  assert.ok(Date.parse(approval.expiresAt) > Date.parse(approval.decidedAt)); assert.ok(Object.isFrozen(approval));
  const p = await w.permit(approvalId); assert.equal(p.ok, true); assert.ok(isRunId(p.runId)); assert.equal(p.permit.deviceRef, DEVICE);
  assert.equal(actionStep("approved", "run_reported", w.ctx({ policy: DEFAULT_POLICY, permit: p.permit })).ok, true);
});

test("R2 REPLAY: an approval authorises exactly one run (another run id, the same run id, a restart, a concurrent race, the permit itself)", async () => {
  const w = await world(), { approvalId } = await w.approved("dns"), runId = newRunId();
  const first = await w.permit(approvalId, { runId }); assert.equal(first.ok, true);
  const other = await w.permit(approvalId); assert.deepEqual([other.ok, other.error, other.reason], [false, "approval_not_spendable", "already_used"]);
  const fresh = createAgentPermitIssuer(w.auth, { companyId: COMPANY }), restarted = await fresh.issueRunPermit({ approvalId, ticketId: w.ticketId, deviceRef: DEVICE, runId: newRunId(), requesterRef: w.requester });
  assert.deepEqual([restarted.ok, restarted.error, restarted.reason], [false, "approval_not_spendable", "already_used"], "after a restart only the authority remembers: spending is durable THERE");
  assert.equal((await fresh.issueRunPermit({ approvalId, ticketId: w.ticketId, deviceRef: DEVICE, runId, requesterRef: w.requester })).ok, false);
  assert.equal(actionStep("approved", "run_reported", w.ctx({ policy: DEFAULT_POLICY, permit: first.permit })).ok, true);
  assert.equal(actionStep("approved", "run_reported", w.ctx({ policy: DEFAULT_POLICY, permit: first.permit })).error, "not_allowed_to_run", "the same permit twice");
  const race = await world(), r = await race.approved("dns");
  const results = await Promise.all(Array.from({ length: 8 }, () => race.permit(r.approvalId))); assert.equal(results.filter((x) => x.ok).length, 1, "exactly one concurrent run is authorised");
});

test("R2 EXPIRED approvals are refused (before spending), and an approval without a valid explicit expiry never becomes usable", async () => {
  const w = await world(), now = Date.now();
  const old = await w.ask("dns"); w.decide(old.approvalId, "approved", "it-lead-1", { at: iso(now - 2 * HOUR), ttlMs: HOUR });
  const r = await w.permit(old.approvalId); assert.deepEqual([r.ok, r.error], [false, "approval_not_valid"]); assert.match(r.reason, /expired/); assert.equal(w.auth.calls.spendAgentApproval, 0, "nothing was spent");
  const exp = await w.approved("dns"); assert.equal(chk(w, exp.approval, { now: Date.parse(exp.approval.expiresAt) }).allowed, false, "the expiry instant itself is expired");
  assert.equal(chk(w, exp.approval, { now: Date.parse(exp.approval.expiresAt) - 1 }).allowed, true);
  for (const [name, o] of [["no expiry", { omitExpiry: true }], ["too long", { ttlMs: MAX_APPROVAL_TTL_MS + 1000 }], ["expires before it was decided", { ttlMs: -1000 }], ["zero length", { ttlMs: 0 }]]) {
    const a = await w.ask("dns"); w.decide(a.approvalId, "approved", "it-lead-1", o);
    assert.equal((await w.s.readApproval(a.approvalId, { ticketId: w.ticketId, deviceRef: DEVICE })).error, "approval_without_valid_expiry", name); assert.equal((await w.permit(a.approvalId)).ok, false, name);
  }
  const late = await world(), l = await late.ask("dns"); late.decide(l.approvalId, "approved", "it-lead-1", { ttlMs: 60000 });
  late.auth._setNow(Date.now() + 2 * HOUR); // expires after VeloDesk checked but before the authority spent it
  const lr = await late.permit(l.approvalId, { now: Date.now() }); assert.deepEqual([lr.ok, lr.error, lr.reason], [false, "approval_not_spendable", "expired"]);
});

test("R2 CROSS-COMPANY: another company cannot read, spend or use an approval, and an issued approval is refused for another company", async () => {
  const A = await world(), B = await world({ companyId: "other-co", auth: A.auth }), { approvalId, approval } = await A.approved("dns");
  assert.equal((await B.permit(approvalId, { ticketId: A.ticketId })).error, "not_found");
  assert.equal(A.auth._approval(COMPANY, approvalId).usedBy, null);
  assert.equal(chk(A, approval, { companyId: "other-co" }).allowed, false);
  assert.equal(actionStep("pending_approval", "approved", { actor: "it_approver", fixId: "dns", policy: DEFAULT_POLICY, approval, companyId: "other-co", ticketId: A.ticketId, deviceRef: DEVICE }).error, "approval_invalid");
  const p = (await A.permit(approvalId)).permit;
  assert.equal(canRun({ fixId: "dns", policy: DEFAULT_POLICY, permit: p, companyId: "other-co", ticketId: A.ticketId, deviceRef: DEVICE }).allowed, false);
  const lying = rogue(A, { readAgentApproval: async (c, id) => ({ ...(await A.auth.readAgentApproval(COMPANY, id)), companyId: "other-co" }) });
  assert.equal((await lying.readApproval(approvalId, { ticketId: A.ticketId, deviceRef: DEVICE })).error, "approval_for_other_company");
});

test("R2 CROSS-TICKET: an approval for ticket 1 cannot be read as, spent for, or used on ticket 2 (and stays usable for ticket 1)", async () => {
  const w = await world(), t2 = w.otherTicket(), { approvalId, approval } = await w.approved("dns");
  assert.equal((await w.s.readApproval(approvalId, { ticketId: t2, deviceRef: DEVICE })).error, "approval_for_other_ticket");
  assert.equal((await w.permit(approvalId, { ticketId: t2 })).error, "approval_for_other_ticket"); assert.equal(w.auth.calls.spendAgentApproval, 0);
  const lying = rogue(w, { readAgentApproval: async (c, id) => ({ ...(await w.auth.readAgentApproval(c, id)), ticketId: t2 }) });
  assert.equal((await lying.readApproval(approvalId, { ticketId: w.ticketId, deviceRef: DEVICE })).error, "approval_for_other_ticket", "an answer about another ticket is rejected");
  assert.equal(chk(w, approval, { ticketId: t2 }).allowed, false);
  for (const bad of ["101", "SD-5", 0, -1, 1.5, null, undefined]) assert.equal(chk(w, approval, { ticketId: bad }).allowed, false, String(bad) + " (a ticket id is the Service Desk's integer)");
  assert.equal((await w.permit(approvalId)).ok, true);
});

test("R2 CROSS-DEVICE: an approval is bound to ONE device and a missing or malformed deviceRef is refused everywhere", async () => {
  const w = await world(), { approvalId, approval } = await w.approved("dns");
  assert.equal((await w.s.readApproval(approvalId, { ticketId: w.ticketId, deviceRef: "OTHER-PC" })).error, "approval_for_other_device");
  const r = await w.permit(approvalId, { device: "OTHER-PC" }); assert.equal(r.error, "approval_for_other_device"); assert.equal(w.auth.calls.spendAgentApproval, 0);
  assert.equal(chk(w, approval, { deviceRef: "OTHER-PC" }).allowed, false);
  for (const bad of [undefined, null, "", " ", "../x", "a b", "x".repeat(64), 5]) { assert.equal(chk(w, approval, { deviceRef: bad }).allowed, false, String(bad)); assert.equal((await w.s.requestFixApproval({ ticketId: w.ticketId, fixId: "dns", deviceRef: bad, requesterRef: w.requester, requestId: newRequestId() })).error, "device_required"); }
  const p = (await w.permit(approvalId)).permit;
  assert.equal(permitCheck({ permit: p, fixId: "dns", companyId: COMPANY, ticketId: w.ticketId, deviceRef: "OTHER-PC" }).allowed, false, "the permit is bound to the device too");
  assert.equal(actionStep("approved", "run_reported", w.ctx({ policy: DEFAULT_POLICY, permit: p, deviceRef: "OTHER-PC" })).error, "not_allowed_to_run");
  assert.equal(actionStep("approved", "run_reported", w.ctx({ policy: DEFAULT_POLICY, permit: p, deviceRef: undefined })).error, "not_allowed_to_run");
  const lying = rogue(w, { readAgentApproval: async (c, id) => ({ ...(await w.auth.readAgentApproval(c, id)), deviceRef: "OTHER-PC" }) });
  assert.equal((await lying.readApproval(approvalId, { ticketId: w.ticketId, deviceRef: DEVICE })).error, "approval_for_other_device");
  const w2 = await world(), b = await w2.approved("dns", { device: "LAPTOP-9" }); assert.equal(b.approval.deviceRef, "LAPTOP-9"); assert.equal((await w2.permit(b.approvalId)).error, "approval_for_other_device", "asked for LAPTOP-9, used on DESKTOP-AB123");
});

test("R2 ALTERED COMMANDS: only the reviewed catalog command is ever requested, approved or run", async () => {
  const w = await world(), { approvalId } = await w.approved("dns");
  for (const cmd of [byId.dns.cmd + "; calc", "ipconfig /flushdns && del *", "", null, byId.audio.cmd]) {
    const lying = rogue(w, { readAgentApproval: async (c, id) => ({ ...(await w.auth.readAgentApproval(c, id)), command: cmd }) });
    assert.equal((await lying.readApproval(approvalId, { ticketId: w.ticketId, deviceRef: DEVICE })).ok, false, String(cmd));
    assert.equal((await lying.issueRunPermit({ approvalId, ticketId: w.ticketId, deviceRef: DEVICE, runId: newRunId(), requesterRef: w.requester })).ok, false, String(cmd));
  }
  assert.equal(w.auth.calls.spendAgentApproval, 0);
  let asked; const spy = rogue(w, { requestAgentApproval: async (c, r) => { asked = r; return w.auth.requestAgentApproval(c, r); } }); await spy.requestFixApproval({ ticketId: w.ticketId, fixId: "dns", deviceRef: DEVICE, requesterRef: w.requester, requestId: newRequestId() });
  assert.equal(asked.command, byId.dns.cmd, "the issuer, not the caller, chooses the command");
  const a = (await w.permit(approvalId)).permit; assert.equal(a.command, byId.dns.cmd); assert.ok(Object.isFrozen(a)); assert.throws(() => { "use strict"; a.command = "format c:"; }, TypeError);
  assert.equal(actionStep("approved", "run_reported", w.ctx({ policy: DEFAULT_POLICY, permit: { ...a, command: "format c:" } })).error, "not_allowed_to_run");
  assert.equal(actionStep("approved", "run_reported", w.ctx({ policy: DEFAULT_POLICY, fixId: "audio", permit: a })).error, "not_allowed_to_run", "a dns permit cannot run audio");
});

test("R2 DENIED then a NEW request: a denial never blocks asking again, the old denial stays denied, and the same request is still idempotent", async () => {
  const w = await world(), requestId = newRequestId();
  const first = await w.ask("dns", { requestId }); w.decide(first.approvalId, "denied", "it-lead-1");
  assert.equal((await w.ask("dns", { requestId })).approvalId, first.approvalId, "same intent => same approval (a double click is not a new request)");
  const second = await w.ask("dns"); assert.notEqual(second.approvalId, first.approvalId);
  assert.equal((await w.read(first.approvalId)).state, "denied"); assert.equal((await w.permit(first.approvalId)).ok, false);
  w.decide(second.approvalId, "approved", "it-lead-1");
  assert.equal((await w.permit(first.approvalId)).ok, false, "the old denied approval still cannot run"); assert.equal((await w.permit(second.approvalId)).ok, true);
  assert.equal(w.auth._approval(COMPANY, first.approvalId).usedBy, null);
});

test("R2 FORGED approval and permit objects are refused everywhere (plain, copied, JSON, prototype-linked, proxied, spread, partially real)", async () => {
  const w = await world(), { approvalId, approval } = await w.approved("dns"), real = (await w.permit(approvalId)).permit;
  const forgeries = { plain: { ...approval }, json: J(approval), proto: Object.create(approval), proxy: new Proxy(approval, {}), assign: Object.assign({}, approval, { state: "approved" }), frozenCopy: Object.freeze({ ...approval }),
    handMade: { approvalId: "AP-1", companyId: COMPANY, ticketId: w.ticketId, deviceRef: DEVICE, fixId: "dns", command: byId.dns.cmd, state: "approved", requesterRef: "emp-17", approverRef: "it-1", approverRole: "lead", decidedAt: iso(Date.now()), expiresAt: iso(Date.now() + HOUR) } };
  for (const [name, f] of Object.entries(forgeries)) {
    assert.equal(chk(w, f).allowed, false, "approvalCheck " + name);
    assert.equal(actionStep("pending_approval", "approved", w.ctx({ actor: "it_approver", policy: DEFAULT_POLICY, approval: f })).error, "approval_invalid", "lifecycle " + name);
    assert.equal(issuePermit({ approval: f, runId: newRunId() }), null, "issuePermit " + name);
  }
  const permitForgeries = { plain: { ...real }, json: J(real), proto: Object.create(real), proxy: new Proxy(real, {}), approvalAsPermit: approval, handMade: { ...forgeries.handMade, runId: newRunId() } };
  for (const [name, f] of Object.entries(permitForgeries)) assert.equal(actionStep("approved", "run_reported", w.ctx({ policy: DEFAULT_POLICY, permit: f })).error, "not_allowed_to_run", "permit " + name);
  assert.equal(actionStep("approved", "run_reported", w.ctx({ policy: DEFAULT_POLICY, permit: real })).ok, true, "none of the forgeries spent the genuine one");
  assert.equal(issueApproval({ approvalId: "x", companyId: COMPANY, ticketId: "5", deviceRef: DEVICE, fixId: "dns", command: byId.dns.cmd, state: "approved", requesterRef: "a" }), null, "a string ticket id cannot even be issued");
  assert.equal(issueApproval({ approvalId: "x", companyId: COMPANY, ticketId: 5, deviceRef: undefined, fixId: "dns", command: byId.dns.cmd, state: "approved", requesterRef: "a" }), null, "no device, no approval");
});

test("R2 SELF-APPROVAL is refused at every layer (record, request, caller claim) and spends nothing", async () => {
  const w = await world(), mine = await w.approved("dns", { approver: w.requester });
  const r = await w.permit(mine.approvalId); assert.deepEqual([r.ok, r.error], [false, "approval_not_valid"]); assert.match(r.reason, /own repair/); assert.equal(w.auth.calls.spendAgentApproval, 0);
  assert.equal(actionStep("pending_approval", "approved", w.ctx({ actor: "it_approver", policy: DEFAULT_POLICY, approval: mine.approval })).error, "approval_invalid");
  const lead = await w.approved("dns", { approver: "it-lead-1", decide: { role: "lead" } }); // recorded requester is emp-17; the caller claims to be the approver
  assert.equal((await w.permit(lead.approvalId, { requesterRef: "it-lead-1" })).ok, false);
  const bad = rogue(w, { readAgentApproval: async (c, id) => ({ ...(await w.auth.readAgentApproval(c, id)), requesterRef: undefined }) });
  assert.equal((await bad.readApproval(lead.approvalId, { ticketId: w.ticketId, deviceRef: DEVICE })).error, "bad_authority_response", "an approval that does not say who asked cannot be checked, so it is refused");
  assert.equal((await w.ask("dns", { requesterRef: "" })).error, "requester_required");
  const tech = await w.approved("dns", { approver: "tech-7", decide: { role: "technician" } }); assert.equal((await w.permit(tech.approvalId, { requesterRef: "tech-7" })).ok, false, "a technician requesting and approving the same repair is refused");
  assert.equal((await w.permit(tech.approvalId)).ok, true, "a DIFFERENT technician approving is fine");
});

test("R2 FAIL CLOSED: outages, garbage answers, unknown clock and doubts never produce a permit", async () => {
  const w = await world(), { approvalId } = await w.approved("dns");
  w.auth._failNext(1); const out = await w.permit(approvalId); assert.deepEqual([out.ok, out.retryable], [false, true]); assert.equal(w.auth._approval(COMPANY, approvalId).usedBy, null);
  for (const [name, resp] of Object.entries({ undefined: undefined, null: null, string: "yes", empty: {}, notBool: { spent: "yes" }, one: { spent: 1 } })) {
    const r = await rogue(w, { spendAgentApproval: async () => resp }).issueRunPermit({ approvalId, ticketId: w.ticketId, deviceRef: DEVICE, runId: newRunId(), requesterRef: w.requester });
    assert.equal(r.ok, false, name); assert.ok(!r.permit, name);
  }
  const no = await rogue(w, { spendAgentApproval: async () => ({ spent: false, reason: "who knows" }) }).issueRunPermit({ approvalId, ticketId: w.ticketId, deviceRef: DEVICE, runId: newRunId(), requesterRef: w.requester }); assert.deepEqual([no.ok, no.reason], [false, "unknown"]);
  assert.equal((await w.permit(approvalId, { now: "garbage" })).ok, false, "unknown clock"); assert.equal((await w.permit(approvalId, { now: NaN })).ok, false);
  for (const o of [{ approvalId: "" }, { approvalId: 5 }, { runId: "rn_x" }, { runId: undefined }, { ticketId: "" }, { deviceRef: "" }]) assert.equal((await w.s.issueRunPermit({ approvalId, ticketId: w.ticketId, deviceRef: DEVICE, runId: newRunId(), requesterRef: w.requester, ...o })).ok, false, JSON.stringify(o));
  assert.equal((await w.s.issueRunPermit()).ok, false);
  assert.equal((await w.permit(approvalId)).ok, true, "after all those refusals the one genuine, unused approval still works");
});

/* ---------------- approver roles (owner decision) ---------------- */
test("ROLES: a normal repair is approved by another technician or a lead; an employee, a missing or an unknown role is refused", async () => {
  const w = await world();
  for (const role of ["technician", "lead"]) { const a = await w.approved("dns", { decide: { role } }); assert.equal((await w.permit(a.approvalId)).ok, true, role); }
  for (const [name, role] of [["employee", "employee"], ["missing", null]]) {
    const a = await w.approved("dns", { decide: { role } }), r = await w.permit(a.approvalId); assert.equal(r.ok, false, name); assert.equal(r.error, "approval_not_valid", name); assert.equal(w.auth._approval(COMPANY, a.approvalId).usedBy, null, "nothing spent for " + name);
    assert.equal(chk(w, a.approval).allowed, false, name);
  }
  const g = await w.ask("dns"); w.decide(g.approvalId, "approved", "it-1", { role: "admin" }); assert.equal((await w.s.readApproval(g.approvalId, { ticketId: w.ticketId, deviceRef: DEVICE })).error, "bad_authority_response", "an unknown role string is not trusted");
  const noRole = rogue(w, { readAgentApproval: async (c, id) => { const { approverRole, ...rest } = await w.auth.readAgentApproval(c, id); return rest; } });
  const ok = await w.approved("dns"); assert.equal((await noRole.issueRunPermit({ approvalId: ok.approvalId, ticketId: w.ticketId, deviceRef: DEVICE, runId: newRunId(), requesterRef: w.requester })).ok, false, "a record with no role at all");
});
test("ROLES: a HIGH-sensitivity repair needs a lead (exercised through the classifier hook, because no current Agent fix is high); the real checks use the real registry", async () => {
  const w = await world(), { approval } = await w.approved("dns", { decide: { role: "technician" } }), leadA = (await w.approved("dns", { decide: { role: "lead" } })).approval;
  const high = (id) => (id === "dns" ? { allowed: true, fixId: "dns", sensitivity: "high", requiredRoles: ["lead"] } : agentApproval(id));
  const args = (a) => ({ approval: a, fixId: "dns", companyId: COMPANY, ticketId: w.ticketId, deviceRef: DEVICE, requesterRef: w.requester });
  const t = approvalCheckFor(high, args(approval)); assert.equal(t.allowed, false); assert.match(t.reason, /technician.*may not approve.*lead/);
  assert.equal(approvalCheckFor(high, args(leadA)).allowed, true);
  assert.equal(approvalCheckFor(() => ({ allowed: false, reason: "unclassified" }), args(leadA)).allowed, false, "an unclassified fix is refused even with a lead");
  assert.equal(approvalCheckFor(() => null, args(leadA)).allowed, false); assert.equal(approvalCheckFor(() => ({ allowed: true, requiredRoles: [] }), args(leadA)).allowed, false, "an empty requirement is not 'anyone'");
  assert.equal(approvalCheck(args(approval)).allowed, true, "the REAL registry says dns is normal");
});
test("ROLES: the role is checked again on the permit at run time", async () => {
  const w = await world(), a = await w.approved("dns", { decide: { role: "lead" } }), p = (await w.permit(a.approvalId)).permit;
  assert.equal(p.approverRole, "lead"); assert.equal(permitCheck({ permit: p, fixId: "dns", companyId: COMPANY, ticketId: w.ticketId, deviceRef: DEVICE, requesterRef: w.requester }).allowed, true);
});

/* ---------------- classification: unknown / unclassified / unreviewed fail closed ---------------- */
test("CLASSIFICATION: unclassified, unreviewed, unknown and Service Desk fixes are refused BEFORE any call to the authority", async () => {
  const w = await world();
  for (const [fixId, reason] of [["sfc", "not_owner_confirmed"], ["slow", "not_owner_confirmed"], ["printer", "not_owner_confirmed"], ["network", "not_owner_confirmed"], ["nope", "unknown_fix"], ["sd.password_reset", "not_an_agent_fix"], ["sd.m365_endpoint_ping", "not_an_agent_fix"], [undefined, "unknown_fix"], ["__proto__", "unknown_fix"]]) {
    const r = await w.s.requestFixApproval({ ticketId: w.ticketId, fixId, deviceRef: DEVICE, requesterRef: w.requester, requestId: newRequestId() }); assert.deepEqual([r.ok, r.error, r.reason], [false, "fix_not_allowed", reason], String(fixId));
  }
  assert.equal(w.auth.calls.requestAgentApproval, 0);
  const a = await w.approved("dns"); const liar = rogue(w, { readAgentApproval: async (c, id) => ({ ...(await w.auth.readAgentApproval(c, id)), fixId: "network", command: byId.network.cmd }) });
  assert.equal((await liar.readApproval(a.approvalId, { ticketId: w.ticketId, deviceRef: DEVICE })).error, "fix_not_cleared", "an authority approving a not-cleared fix is not believed");
  for (const id of ["sfc", "slow", "printer", "network"]) assert.equal(actionStep("proposed", "pending_approval", w.ctx({ fixId: id, policy: DEFAULT_POLICY })).error, "fix_not_cleared", id);
  assert.equal(actionStep("proposed", "pending_approval", w.ctx({ fixId: "bogus" })).error, "unknown_fix");
});
test("PRE-APPROVAL cannot bypass an Agent approval: a policy that tries is invalid and falls back to the default; nothing is automatic", async () => {
  const w = await world(), pre = { version: 1, fixes: { dns: "preapproved" } };
  assert.equal(actionStep("proposed", "ready", w.ctx({ policy: pre })).error, "approval_required");
  assert.equal(canRun({ fixId: "dns", policy: pre, companyId: COMPANY, ticketId: w.ticketId, deviceRef: DEVICE }).allowed, false);
  assert.equal(actionStep("proposed", "pending_approval", w.ctx({ policy: pre })).ok, true, "it still goes through approval");
  for (const id of ["dns", "audio", "explorer", "update", "sfc", "slow", "printer", "network"]) assert.equal(canRun({ fixId: id, policy: pre, companyId: COMPANY, ticketId: w.ticketId, deviceRef: DEVICE }).allowed, false, id);
  assert.equal(canRun({ fixId: "scan" }).allowed, true, "the read-only scan is the only thing that needs no approval");
});

test("ROLES at run time: a permit made for a repair that later needs a lead is refused for a technician's permit (permit re-check, exercised with the classifier hook)", async () => {
  const w = await world(), t = (await w.permit((await w.approved("dns", { decide: { role: "technician" } })).approvalId)).permit, l = (await w.permit((await w.approved("dns", { decide: { role: "lead" } })).approvalId)).permit;
  const high = (id) => (id === "dns" ? { allowed: true, fixId: "dns", sensitivity: "high", requiredRoles: ["lead"] } : agentApproval(id));
  const a = (permit) => ({ permit, fixId: "dns", companyId: COMPANY, ticketId: w.ticketId, deviceRef: DEVICE, requesterRef: w.requester });
  assert.equal(permitCheckFor(high, a(t)).allowed, false); assert.match(permitCheckFor(high, a(t)).reason, /may not approve/); assert.equal(permitCheckFor(high, a(l)).allowed, true);
});
test("approvalCheck re-validates what the constructor accepted: a missing approver, a missing role, an over-long window are each refused with their own reason", () => {
  const base = { approvalId: "AP-x1", companyId: COMPANY, ticketId: 7, deviceRef: DEVICE, fixId: "dns", command: byId.dns.cmd, state: "approved", requesterRef: "emp-17", approverRef: "tech-2", approverRole: "technician", decidedAt: iso(Date.now()), expiresAt: iso(Date.now() + HOUR) };
  const c = (o) => approvalCheck({ approval: issueApproval({ ...base, ...o }), fixId: "dns", companyId: COMPANY, ticketId: 7, deviceRef: DEVICE, requesterRef: "emp-17" });
  assert.equal(c({}).allowed, true);
  assert.match(c({ approverRef: null }).reason, /without an approver/); assert.match(c({ approverRole: null }).reason, /role is unknown/); assert.match(c({ approverRole: "employee" }).reason, /may not approve/);
  assert.match(c({ expiresAt: iso(Date.now() + MAX_APPROVAL_TTL_MS + 60000) }).reason, /allowed window/); assert.match(c({ expiresAt: null }).reason, /valid decision time and expiry/);
  assert.equal(issueApproval({ ...base, command: "format c:" }), null, "the constructor itself refuses a command that is not the reviewed one");
  assert.equal(issueApproval({ ...base, approverRole: "admin" }), null, "and an unknown role");
});
test("the authority is told which roles may approve (informational; VeloDesk enforces them itself)", async () => {
  const w = await world(); let asked; const spy = rogue(w, { requestAgentApproval: async (c, r) => { asked = r; return w.auth.requestAgentApproval(c, r); } });
  await spy.requestFixApproval({ ticketId: w.ticketId, fixId: "dns", deviceRef: DEVICE, requesterRef: w.requester, requestId: newRequestId() });
  assert.deepEqual(asked.requiredApproverRoles, ["technician", "lead"]); assert.deepEqual(Object.keys(asked).sort(), ["command", "deviceRef", "fixId", "idempotencyKey", "requesterRef", "requiredApproverRoles", "ticketId"]);
});
