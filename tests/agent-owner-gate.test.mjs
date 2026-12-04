/* THE OWNER GATE. With the registry exactly as shipped (ownerConfirmed:false on every Agent fix) NO Agent fix can get an approval, a permit, or run.
   Everything in this file uses the REAL exports (createAgentPermitIssuer, actionStep, canRun, approvalCheck...), not the confirmed model of business-kit.mjs,
   except where it deliberately contrasts the two ("blocked before the owner confirms, allowed after, in the model"). */
import test from "node:test"; import assert from "node:assert/strict"; import { readFileSync, readdirSync } from "node:fs";
import { world, COMPANY, DEVICE, model } from "./helpers/business-kit.mjs";
import { createFakeAgentPermitAuthority } from "./helpers/agent-permit-fake.mjs";
import { createAgentPermitIssuer } from "../lib/business/agent-permit-contract.mjs";
import { REGISTRY, agentApproval, agentApprovalFor } from "../lib/business/fix-registry.mjs";
import { actionStep } from "../lib/business/lifecycle.mjs";
import { canRun, approvalCheck, permitCheck, issueApproval, issuePermit, requirement, DEFAULT_POLICY } from "../lib/business/policy.mjs";
import { newRequestId, newRunId } from "../lib/business/ids.mjs";
import { IDS, byId } from "../lib/fix/catalog.mjs";
const HOUR = 3600000, iso = (ms) => new Date(ms).toISOString();

test("the real registry as shipped: all 8 Agent fixes are unconfirmed and refused", () => {
  for (const id of IDS) { assert.equal(REGISTRY[id].ownerConfirmed, false, id); assert.deepEqual([agentApproval(id).allowed, agentApproval(id).reason], [false, "not_owner_confirmed"], id); }
});

test("THE PROBE THAT FOUND THE HOLE, as a test: dns with ownerConfirmed:false can no longer get an approval, a permit or a run (it stops at the first step, before any authority call)", async () => {
  assert.equal(REGISTRY.dns.ownerConfirmed, false);
  const auth = createFakeAgentPermitAuthority(), issuer = createAgentPermitIssuer(auth, { companyId: COMPANY });
  const ask = await issuer.requestFixApproval({ ticketId: 7, fixId: "dns", deviceRef: DEVICE, requesterRef: "emp-17", requestId: newRequestId() });
  assert.deepEqual([ask.ok, ask.error, ask.reason], [false, "fix_not_allowed", "not_owner_confirmed"]);
  assert.deepEqual(auth.calls, { requestAgentApproval: 0, readAgentApproval: 0, spendAgentApproval: 0 }, "the authority was never even asked");
  assert.equal(actionStep("proposed", "pending_approval", { actor: "employee", fixId: "dns", policy: DEFAULT_POLICY, companyId: COMPANY, ticketId: 7, deviceRef: DEVICE, requesterRef: "emp-17" }).error, "fix_not_cleared");
});

test("a LYING or pre-seeded authority does not help: an approved dns approval that already exists is refused on read, on spend and on run", async () => {
  const w = await world(), { approvalId } = await w.approved("dns"); // created through the CONFIRMED model, i.e. it exists at the authority
  const real = createAgentPermitIssuer(w.auth, { companyId: COMPANY });
  const read = await real.readApproval(approvalId, { ticketId: w.ticketId, deviceRef: DEVICE }); assert.deepEqual([read.ok, read.error, read.reason], [false, "fix_not_cleared", "not_owner_confirmed"]);
  const permit = await real.issueRunPermit({ approvalId, ticketId: w.ticketId, deviceRef: DEVICE, runId: newRunId(), requesterRef: w.requester }); assert.equal(permit.ok, false); assert.ok(!permit.permit);
  assert.equal(w.auth.calls.spendAgentApproval, 0); assert.equal(w.auth._approval(COMPANY, approvalId).usedBy, null, "nothing was spent");
});

test("hand-built objects cannot slip past either: an approval issued by the constructor for dns is refused by the real checks, and no permit can be made from it", () => {
  const a = issueApproval({ approvalId: "AP-gate-1", companyId: COMPANY, ticketId: 7, deviceRef: DEVICE, fixId: "dns", command: byId.dns.cmd, state: "approved", requesterRef: "emp-17", approverRef: "tech-2", approverRole: "technician", decidedAt: iso(Date.now()), expiresAt: iso(Date.now() + HOUR) });
  assert.ok(a, "the constructor itself does not decide clearance");
  const c = approvalCheck({ approval: a, fixId: "dns", companyId: COMPANY, ticketId: 7, deviceRef: DEVICE, requesterRef: "emp-17" }); assert.equal(c.allowed, false); assert.match(c.reason, /not cleared for Agent approval: not_owner_confirmed/);
  assert.equal(issuePermit({ approval: a, runId: newRunId() }), null, "no permit");
  assert.equal(actionStep("pending_approval", "approved", { actor: "it_approver", fixId: "dns", policy: DEFAULT_POLICY, approval: a, companyId: COMPANY, ticketId: 7, deviceRef: DEVICE }).error, "fix_not_cleared");
  const p = model.issuePermit({ approval: a, runId: newRunId() }); assert.ok(p, "in the confirmed MODEL the same approval does produce a permit");
  assert.equal(permitCheck({ permit: p, fixId: "dns", companyId: COMPANY, ticketId: 7, deviceRef: DEVICE }).allowed, false, "but the REAL permit check refuses that permit");
  assert.equal(canRun({ fixId: "dns", policy: DEFAULT_POLICY, permit: p, companyId: COMPANY, ticketId: 7, deviceRef: DEVICE }).allowed, false);
  assert.equal(actionStep("approved", "run_reported", { actor: "system", fixId: "dns", policy: DEFAULT_POLICY, permit: p, companyId: COMPANY, ticketId: 7, deviceRef: DEVICE }).error, "fix_not_cleared");
});

test("all 8 Agent fixes, through every real entry point: refused (the read-only scan is the only thing that still runs without approval)", async () => {
  for (const id of IDS) {
    assert.equal(requirement(id, DEFAULT_POLICY).mode, "blocked", id); assert.equal(requirement(id, DEFAULT_POLICY).code, "not_owner_confirmed", id);
    assert.equal(canRun({ fixId: id, policy: DEFAULT_POLICY, companyId: COMPANY, ticketId: 7, deviceRef: DEVICE }).allowed, false, id);
    for (const to of ["pending_approval", "ready"]) assert.equal(actionStep("proposed", to, { actor: "employee", fixId: id, policy: DEFAULT_POLICY, companyId: COMPANY, ticketId: 7, deviceRef: DEVICE }).error, "fix_not_cleared", id + " -> " + to);
  }
  assert.equal(canRun({ fixId: "scan" }).allowed, true);
});

test("BEFORE and AFTER the owner's confirmation, in the model: blocked on the shipped registry, allowed once the entry is confirmed and classified; the SAME flow, nothing else differs", async () => {
  const e = REGISTRY.dns, confirmed = { ...e, ownerConfirmed: true, sensitivity: e.recommendation.sensitivity, review: "reviewed" };
  const diff = Object.keys(confirmed).filter((k) => JSON.stringify(confirmed[k]) !== JSON.stringify(e[k])).sort(); assert.deepEqual(diff, ["ownerConfirmed", "review", "sensitivity"], "confirming changes exactly these three fields");
  assert.equal(agentApprovalFor(e, "dns").allowed, false); assert.equal(agentApprovalFor(confirmed, "dns").allowed, true);
  assert.equal(agentApprovalFor({ ...confirmed, ownerConfirmed: false }, "dns").allowed, false, "classified and reviewed but unconfirmed: still refused");
  assert.equal(agentApprovalFor({ ...e, ownerConfirmed: true }, "dns").reason, "unclassified", "confirmed but never classified: refused too");
  // end to end: before (real) blocked ...
  const w = await world(), before = await createAgentPermitIssuer(w.auth, { companyId: COMPANY }).requestFixApproval({ ticketId: w.ticketId, fixId: "dns", deviceRef: DEVICE, requesterRef: w.requester, requestId: newRequestId() });
  assert.deepEqual([before.ok, before.reason], [false, "not_owner_confirmed"]);
  // ... after (model: the owner confirmed it): approval -> permit -> run accepted -> spent
  const a = await w.approved("dns"), p = await w.permit(a.approvalId); assert.equal(p.ok, true);
  assert.equal(model.actionStep("approved", "run_reported", w.ctx({ policy: DEFAULT_POLICY, permit: p.permit })).ok, true);
  assert.equal(model.actionStep("approved", "run_reported", w.ctx({ policy: DEFAULT_POLICY, permit: p.permit })).error, "not_allowed_to_run", "and single-use still holds");
});

test("the model confirms ONLY what was recommended: sfc, slow, printer and network stay refused even in the model", async () => {
  const w = await world();
  for (const id of ["sfc", "slow", "printer", "network"]) { assert.equal(model.classify(id).allowed, false, id); assert.equal((await w.ask(id)).error, "fix_not_allowed", id); }
  for (const id of ["dns", "audio", "explorer", "update"]) assert.equal(model.classify(id).allowed, true, id);
});

test("STATIC: production code READS ownerConfirmed as a gate and nowhere WRITES true; nothing in lib/ sets it", () => {
  const lib = new URL("../lib/", import.meta.url), walk = (d) => readdirSync(d, { withFileTypes: true }).flatMap((x) => (x.isDirectory() ? walk(new URL(x.name + "/", d)) : [new URL(x.name, d)]));
  const strip = (s) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
  const hits = walk(lib).filter((u) => u.pathname.endsWith(".mjs")).flatMap((u) => [...strip(readFileSync(u, "utf8")).matchAll(/ownerConfirmed[^\n]*/g)].map((m) => u.pathname.split("/lib/")[1] + ": " + m[0].trim()));
  const reads = hits.filter((h) => /ownerConfirmed\s*!==\s*true/.test(h)); assert.equal(reads.length, 1, hits.join("\n")); assert.match(reads[0], /^business\/fix-registry\.mjs/);
  assert.ok(!hits.some((h) => /ownerConfirmed\s*[:=]\s*true/.test(h)), "no production code sets ownerConfirmed to true:\n" + hits.join("\n"));
  assert.equal(hits.filter((h) => /ownerConfirmed\s*:\s*false/.test(h)).length, 1, "the one place that defaults it to false");
});
