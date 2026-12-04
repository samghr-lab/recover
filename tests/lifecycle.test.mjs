import test from "node:test"; import assert from "node:assert/strict";
import { FIRST_LINE, ACTION, firstLineStep } from "../lib/business/lifecycle.mjs";
import { DEFAULT_POLICY, validatePolicy, SCAN } from "../lib/business/policy.mjs";
import { world, model } from "./helpers/business-kit.mjs";
/* These tests run the action lifecycle through the CONFIRMED model (business-kit.mjs): the real registry has ownerConfirmed:false everywhere, so with it NOTHING would run.
   tests/agent-owner-gate.test.mjs proves the real behaviour. */
const { actionStep, requirement, canRun } = model;
import { IDS, byId } from "../lib/fix/catalog.mjs";
import { VERIFY_STATUSES } from "../lib/fix/verify.mjs";

const PRE = (...ids) => ({ version: 1, fixes: Object.fromEntries(ids.map((i) => [i, "preapproved"])) }); // pre-approval no longer exists for Agent repairs: such a policy is INVALID
const REQ = (...ids) => ({ version: 1, fixes: Object.fromEntries(ids.map((i) => [i, "require_it_approval"])) });

/* ---------- policy ---------- */
test("policy: default = every CLEARED repair needs IT approval; uncleared ones are blocked; only the read-only scan needs none", () => {
  assert.deepEqual(validatePolicy(DEFAULT_POLICY), []);
  for (const id of ["dns", "audio", "explorer", "update"]) assert.equal(requirement(id, DEFAULT_POLICY).mode, "require_it_approval", id);
  for (const id of ["sfc", "slow", "printer", "network"]) { const r = requirement(id, DEFAULT_POLICY); assert.equal(r.mode, "blocked", id); assert.equal(r.code, "not_owner_confirmed", id); }
  assert.deepEqual(IDS.length, 8);
  assert.equal(requirement(SCAN, DEFAULT_POLICY).mode, "not_required");
  assert.equal(requirement("rm-rf", DEFAULT_POLICY).mode, "blocked");
  assert.equal(requirement("dns", undefined).mode, "require_it_approval");
});
test("policy: validation is strict (a repair can never be 'not_required'; unknown fixes and versions are rejected)", () => {
  assert.deepEqual(validatePolicy(REQ("dns", "audio")), []);
  assert.match(validatePolicy(PRE("dns"))[0], /pre-approval is not allowed/);
  for (const bad of [PRE("dns"), PRE("dns", "audio"), null, [], "x", {}, { version: 2, fixes: {} }, { version: 1 }, { version: 1, fixes: { dns: "not_required" } }, { version: 1, fixes: { nope: "preapproved" } }, { version: 1, fixes: { dns: true } }])
    assert.notDeepEqual(validatePolicy(bad), [], JSON.stringify(bad));
});
test("policy: an INVALID policy fails closed (acts like the default, never like 'allow')", () => {
  for (const bad of [{ version: 1, fixes: { dns: "not_required" } }, { version: 9, fixes: { dns: "preapproved" } }, "preapproved", { fixes: { dns: "preapproved" } }]) {
    assert.equal(requirement("dns", bad).mode, "require_it_approval");
    assert.equal(canRun({ fixId: "dns", policy: bad }).allowed, false);
  }
});
test("policy: canRun needs a genuine permit (issued by the permit contract after the authority spent the approval) bound to company, ticket, DEVICE, fix and the reviewed command", async () => {
  const w = await world(), { approvalId } = await w.approved("dns"), p = (await w.permit(approvalId)).permit;
  const run = (over = {}) => canRun({ fixId: "dns", policy: DEFAULT_POLICY, permit: p, companyId: w.companyId, ticketId: w.ticketId, deviceRef: w.deviceRef, requesterRef: w.requester, ...over });
  assert.equal(run().allowed, true);
  const bads = {
    "no permit": { permit: undefined }, "plain copy": { permit: { ...p } }, "json copy": { permit: JSON.parse(JSON.stringify(p)) }, "string": { permit: "approved" },
    "other ticket": { ticketId: 999999 }, "string ticket": { ticketId: String(w.ticketId) }, "other device": { deviceRef: "OTHER-PC" }, "no device": { deviceRef: undefined }, "other company": { companyId: "other-co" }, "no company": { companyId: undefined }, "no ticket": { ticketId: undefined },
    "other fix": { fixId: "audio" }, "unknown fix": { fixId: "bogus" }, "requester is the approver": { requesterRef: p.approverRef },
    "expired": { now: Date.parse(p.expiresAt) + 1 }, "bad clock": { now: "not a time" },
  };
  for (const [name, o] of Object.entries(bads)) assert.equal(run(o).allowed, false, name);
  assert.equal(canRun({ fixId: "dns", policy: PRE("dns"), companyId: w.companyId, ticketId: w.ticketId, deviceRef: w.deviceRef }).allowed, false, "a pre-approval policy never lets a repair run without a permit");
  assert.equal(canRun({ fixId: "network", policy: DEFAULT_POLICY, permit: p, companyId: w.companyId, ticketId: w.ticketId, deviceRef: w.deviceRef }).allowed, false, "an uncleared fix is blocked even with a permit in hand");
  assert.equal(canRun({ fixId: SCAN }).allowed, true);
});

/* ---------- first line ---------- */
test("first line: the allowed path, and the AI can never mark its own work as solved", () => {
  let s = "draft";
  for (const [to, ctx] of [["ai_proposed", { actor: "ai" }], ["awaiting_confirmation", { actor: "ai" }], ["resolved_by_ai", { actor: "employee", confirmedByEmployee: true }]]) {
    const r = firstLineStep(s, to, ctx); assert.equal(r.ok, true, s + "->" + to); s = r.state;
    assert.equal(r.event.schema, "velodesk-lifecycle-event/1"); assert.equal(r.event.from !== undefined && r.event.to, to); assert.match(r.event.at, /^\d{4}-\d{2}-\d{2}T/);
  }
  for (const ctx of [{ actor: "ai", confirmedByEmployee: true }, { actor: "system", confirmedByEmployee: true }, { actor: "employee" }, { actor: "employee", confirmedByEmployee: "yes" }, { actor: "it_approver", confirmedByEmployee: true }])
    assert.equal(firstLineStep("awaiting_confirmation", "resolved_by_ai", ctx).error, "employee_confirmation_required", JSON.stringify(ctx));
});
test("first line: every pair outside the table is rejected; escalated and resolved are terminal", () => {
  const states = Object.keys(FIRST_LINE);
  for (const from of states) for (const to of states) {
    if (FIRST_LINE[from].includes(to)) continue;
    const r = firstLineStep(from, to, { actor: "employee", confirmedByEmployee: true }); assert.equal(r.ok, false, from + "->" + to); assert.equal(r.error, "invalid_transition");
  }
  assert.deepEqual(FIRST_LINE.resolved_by_ai, []); assert.deepEqual(FIRST_LINE.escalated, []);
  assert.equal(firstLineStep("draft", "escalated", { actor: "system" }).ok, true);
  assert.equal(firstLineStep("nope", "draft", { actor: "ai" }).error, "unknown_state"); assert.equal(firstLineStep("draft", "ai_proposed", { actor: "robot" }).error, "unknown_actor");
  assert.equal(firstLineStep("draft", "ai_proposed").error, "unknown_actor");
});

/* ---------- action lifecycle + approval enforcement ---------- */
const base = (w, over) => w.ctx({ policy: DEFAULT_POLICY, ...over });
test("action: a repair needing approval cannot become ready, and cannot skip the approval step", async () => {
  const w = await world(), { approval } = await w.approved("dns"), c = (o) => base(w, o);
  assert.equal(actionStep("proposed", "ready", c()).error, "approval_required");
  assert.equal(actionStep("proposed", "approved", c({ actor: "it_approver", approval })).error, "invalid_transition");
  assert.equal(actionStep("proposed", "run_reported", c()).error, "invalid_transition");
  assert.equal(actionStep("pending_approval", "run_reported", c()).error, "invalid_transition");
  assert.equal(actionStep("proposed", "pending_approval", c()).ok, true);
});
test("action: only IT can decide; the decision needs a GENUINE approval for this company, ticket, fix and command; self-approval is refused", async () => {
  const w = await world(), t2 = await w.otherTicket(), { approval, approvalId } = await w.approved("dns"), c = (o) => base(w, o);
  for (const actor of ["employee", "ai", "system"]) assert.equal(actionStep("pending_approval", "approved", c({ actor, approval })).error, "only_it_can_decide", actor);
  for (const actor of ["employee", "ai", "system"]) assert.equal(actionStep("pending_approval", "denied", c({ actor })).error, "only_it_can_decide", actor);
  const it = (approvalArg, over) => actionStep("pending_approval", "approved", c({ actor: "it_approver", approval: approvalArg, ...over }));
  assert.equal(it(approval).ok, true);
  const pending = await w.read((await w.ask("dns")).approvalId), denied = await (async () => { const a = await w.ask("dns"); w.decide(a.approvalId, "denied"); return w.read(a.approvalId); })();
  const employeeApproved = await w.approved("dns", { approver: "emp-9", decide: { role: "employee" } }), noRoleApproved = await w.approved("dns", { approver: "emp-8", decide: { role: null } });
  const mine = await w.approved("dns", { approver: "emp-17" }), noExpiry = await (async () => { const a = await w.ask("dns"); w.decide(a.approvalId, "approved", "it-1", { omitExpiry: true }); return w.s.readApproval(a.approvalId, { ticketId: w.ticketId, deviceRef: w.deviceRef }); })();
  assert.equal(noExpiry.error, "approval_without_valid_expiry", "an approval without an expiry never even becomes usable");
  for (const [name, a, over] of [["none", undefined], ["forged copy", { ...approval }], ["json copy", JSON.parse(JSON.stringify(approval))], ["pending", pending], ["denied", denied], ["self-approved", mine.approval],
    ["other ticket", approval, { ticketId: t2 }], ["other device", approval, { deviceRef: "OTHER-PC" }], ["no device", approval, { deviceRef: undefined }], ["employee approver", employeeApproved.approval], ["no role", noRoleApproved.approval], ["other company", approval, { companyId: "other-co" }], ["other fix", approval, { fixId: "audio" }], ["requester is approver", approval, { requesterRef: approval.approverRef }],
    ["expired", approval, { now: Date.parse(approval.expiresAt) + 1 }]])
    assert.equal(it(a, over).error, "approval_invalid", name);
  assert.equal(actionStep("pending_approval", "denied", c({ actor: "it_approver" })).ok, true);
  assert.ok(approvalId);
});
test("action: the run needs a permit, it is checked AGAIN when the run is reported, and an accepted run SPENDS the approval (no replay)", async () => {
  const w = await world(), { approvalId } = await w.approved("dns"), p = (await w.permit(approvalId)).permit, c = (o) => base(w, { permit: p, ...o });
  assert.equal(actionStep("approved", "run_reported", c()).ok, true);
  assert.equal(actionStep("approved", "run_reported", c()).error, "not_allowed_to_run", "the same approval cannot authorise a second run");
  assert.equal(actionStep("ready", "run_reported", c()).error, "not_allowed_to_run");
  const w2 = await world(), q = await w2.approved("dns"), p2 = (await w2.permit(q.approvalId)).permit, c2 = (o) => base(w2, { permit: p2, ...o });
  for (const [name, o] of Object.entries({ none: { permit: undefined }, forged: { permit: { ...p2 } }, "approval used as permit": { permit: q.approval }, "other ticket": { ticketId: 999999 }, "other device": { deviceRef: "OTHER-PC" }, "other company": { companyId: "other-co" },
    "other fix": { fixId: "audio" }, "requester is approver": { requesterRef: p2.approverRef }, expired: { now: Date.parse(p2.expiresAt) + 1 } }))
    assert.equal(actionStep("approved", "run_reported", c2(o)).error, "not_allowed_to_run", name);
  assert.equal(actionStep("approved", "run_reported", c2()).ok, true, "none of the refusals above spent the approval");
  // there is no "ready" path for a repair, and a pre-approval policy cannot create one
  assert.equal(actionStep("ready", "run_reported", base(w2, { policy: PRE("dns"), permit: undefined })).error, "not_allowed_to_run");
  assert.equal(actionStep("ready", "run_reported", base(w2, { policy: DEFAULT_POLICY, permit: undefined })).error, "not_allowed_to_run");
});
test("action: NO repair skips the approval step (pre-approval is gone); only the read-only scan never needs one; unknown and uncleared fixes are blocked", async () => {
  const w = await world(), c = (o) => base(w, o);
  for (const policy of [PRE("dns"), DEFAULT_POLICY, undefined]) { assert.equal(actionStep("proposed", "ready", c({ policy })).error, "approval_required"); assert.equal(actionStep("proposed", "pending_approval", c({ policy })).ok, true); }
  assert.equal(actionStep("proposed", "ready", c({ fixId: SCAN })).ok, true);
  assert.equal(actionStep("proposed", "pending_approval", c({ fixId: SCAN })).error, "approval_not_applicable");
  for (const id of ["sfc", "slow", "printer", "network"]) assert.equal(actionStep("proposed", "pending_approval", c({ fixId: id })).error, "fix_not_cleared", id);
  assert.equal(actionStep("proposed", "ready", c({ fixId: "format-c" })).error, "unknown_fix");
  assert.equal(actionStep("proposed", "ready", c({ fixId: undefined })).error, "unknown_fix");
});
test("action: closing needs a real verification status (a run is never closed as 'fixed' without one)", async () => {
  const w = await world(), c = (o) => base(w, o);
  for (const v of [undefined, null, "", "fixed", "success", "VERIFIED", 1]) assert.equal(actionStep("run_reported", "closed", c({ verification: v })).error, "verification_status_required", String(v));
  for (const v of VERIFY_STATUSES) { const r = actionStep("run_reported", "closed", c({ verification: v })); assert.equal(r.ok, true, v); assert.equal(r.event.verification, v); }
});
test("action: every pair outside the table is rejected and terminal states stay terminal", async () => {
  const w = await world(), { approval, approvalId } = await w.approved("dns"), permit = (await w.permit(approvalId)).permit, states = Object.keys(ACTION);
  for (const from of states) for (const to of states) {
    if (ACTION[from].includes(to)) continue;
    assert.equal(actionStep(from, to, base(w, { actor: "it_approver", approval, permit, verification: "verified", policy: DEFAULT_POLICY })).error, "invalid_transition", from + "->" + to);
  }
  for (const s of ["denied", "closed", "cancelled"]) assert.deepEqual(ACTION[s], []);
  assert.equal(actionStep("denied", "approved", base(w, { actor: "it_approver", approval })).ok, false, "a denied repair cannot be approved later");
  assert.equal(actionStep("denied", "run_reported", base(w, { permit })).ok, false);
});
test("lifecycle: garbage input never throws and never succeeds; events carry no Service Desk-owned fields", async () => {
  const w = await world();
  const junk = [undefined, null, 0, "", [], {}, { actor: {} }, { actor: "employee", fixId: {} }, { actor: "employee", fixId: "dns", policy: 5 }];
  for (const c of junk) for (const f of [firstLineStep, actionStep]) for (const [a, b] of [["draft", "escalated"], ["proposed", "ready"], [null, null], [{}, []], ["__proto__", "constructor"]]) {
    let r; assert.doesNotThrow(() => { r = f(a, b, c); }); assert.equal(typeof r.ok, "boolean");
    if (a === "__proto__" || a === null) assert.equal(r.ok, false);
  }
  const ev = actionStep("proposed", "pending_approval", base(w)).event;
  for (const k of ["status", "assignee", "sla", "audit", "priority"]) assert.ok(!(k in ev), k);
});
