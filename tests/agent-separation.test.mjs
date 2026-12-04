/* Strict separation: Service Desk approvals (a human approves AND executes inside the Service Desk) versus Agent run permits (policy.mjs + agent-permit-contract.mjs).
   Structural scans of the source plus behavioural checks. fix-registry.mjs is the one shared LEAF (data + classification only; it imports nothing local). */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { createFakeServiceDesk } from "./helpers/servicedesk-fake.mjs";
import { createServiceDeskClient } from "../lib/business/servicedesk-adapter.mjs";
import { world, mkTicket, COMPANY, DEVICE, model } from "./helpers/business-kit.mjs";
import { newRequestId, newRunId } from "../lib/business/ids.mjs";
import { DEVICE_RE, DEFAULT_POLICY } from "../lib/business/policy.mjs";
import { SD_DEVICE_RE } from "../lib/business/servicedesk-model.mjs";
/* B4: these tests are about routing/approval, not identity attestation (tests/b4-attestation.test.mjs covers the gate): they pass an explicit always-ok gate, because the client now refuses attestation-bearing runs without one. */
const ALLOW_ALL_FOR_TESTS = async () => ({ ok: true });

const dir = new URL("../lib/business/", import.meta.url), src = (f) => readFileSync(new URL(f, dir), "utf8");
const strip = (s) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
const imports = (f) => [...strip(src(f)).matchAll(/(?:from|import)\s*\(?\s*["']([^"']+)["']/g)].map((m) => m[1]);
const SD = ["servicedesk-adapter.mjs", "servicedesk-model.mjs", "attestation.mjs", "offboarding.mjs"], AGENT = ["policy.mjs", "agent-permit-contract.mjs", "lifecycle.mjs"], SHARED = ["fix-registry.mjs", "ids.mjs", "ticket.mjs", "priority-map.mjs"];

test("every business module is classified into exactly one track (a new module must be classified here on purpose)", () => {
  assert.deepEqual(readdirSync(dir).filter((f) => f.endsWith(".mjs") && ![...SD, ...AGENT, ...SHARED].includes(f)), []);
});
test("Service Desk modules never import the Agent track", () => { for (const f of SD) for (const i of imports(f)) assert.ok(!/policy|lifecycle|agent-permit/.test(i), f + " imports " + i); });
test("the Agent track never imports a Service Desk module", () => { for (const f of AGENT) for (const i of imports(f)) assert.ok(!/servicedesk/.test(i), f + " imports " + i); });
test("the shared registry is a leaf: it imports neither track", () => assert.deepEqual(imports("fix-registry.mjs").filter((i) => i.startsWith("./")), []));
test("the Service Desk track never mentions Agent permits or authority methods, and the Agent track never mentions Service Desk runs or missions", () => {
  for (const f of SD) assert.ok(!/markSpent|issuePermit|issueApproval|issueRunPermit|requestFixApproval|AgentPermit|spendAgentApproval|readAgentApproval|requestAgentApproval|approvalCheck|permitCheck|agentApproval/.test(strip(src(f))), f);
  for (const f of AGENT) assert.ok(!/missionId|mission_id|\/api\/runs|\/api\/tickets|requestServerRun|getServerRun|parseRun|checkRun|expectedRun|submitTicket/.test(strip(src(f))), f);
});
test("no old interface came back: the removed names appear in no executable code anywhere in lib/business", () => {
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".mjs"))) assert.ok(!/authorizeRun|consumeApproval|appendAudit|createSubmitter|REQUIRED_METHODS|server-run-policy/.test(strip(src(f))), f);
});
test("provenance: only agent-permit-contract.mjs calls issueApproval / issuePermit / the authority; only lifecycle calls markSpent; the *For variants are used nowhere else", () => {
  const files = readdirSync(dir).filter((f) => f.endsWith(".mjs")), users = (re) => files.filter((f) => re.test(strip(src(f)).replace(/export (?:async )?function \w+/g, ""))).sort();
  assert.deepEqual(users(/\bissueApproval\(|\bissuePermit\(/), ["agent-permit-contract.mjs"], "policy.mjs defines them; only the contract calls them");
  assert.deepEqual(users(/\.(?:spendAgentApproval|readAgentApproval|requestAgentApproval)\(/), ["agent-permit-contract.mjs"]);
  assert.deepEqual(users(/\bmarkSpent\(/), ["lifecycle.mjs"], "policy.mjs defines it; only the lifecycle calls it, when a run is accepted");
  assert.deepEqual(users(/\b(?!agentApprovalFor|requiredRolesFor)\w+For\(/), ["agent-permit-contract.mjs", "lifecycle.mjs", "policy.mjs"], "the injectable-classifier variants exist only in the three Agent-track modules");
  // every use inside lib/ passes the registry's own classifier (or forwards its `classify` parameter): production code can never confirm a fix by itself
  for (const f of files) for (const m of strip(src(f)).matchAll(/\b(?!agentApprovalFor|requiredRolesFor)(\w+For)\(\s*(\w+)/g)) assert.ok(["agentApproval", "classify"].includes(m[2]), f + ": " + m[1] + "(" + m[2] + ", ...)");
  for (const f of files) for (const m of strip(src(f)).matchAll(/\bissuePermit\(\{[^}]*\},\s*(\w+)/g)) assert.ok(["agentApproval", "classify"].includes(m[1]), f);
  for (const [f, name] of [["policy.mjs", "requirement"], ["policy.mjs", "canRun"], ["lifecycle.mjs", "actionStep"], ["agent-permit-contract.mjs", "createAgentPermitIssuer"]]) assert.match(strip(src(f)), new RegExp("export const " + name + " = [^\\n]*For\\(agentApproval"), name + " is bound to the real registry");
  assert.match(strip(src("policy.mjs")), /export const approvalCheck = \(args\) => approvalCheckFor\(agentApproval/); assert.match(strip(src("policy.mjs")), /export const permitCheck = \(args\) => permitCheckFor\(agentApproval/);
});
test("no network, process or storage code in either track", () => {
  for (const f of [...SD, ...AGENT, ...SHARED]) assert.ok(!/\bfetch\s*\(|node:https?|node:net|node:dgram|XMLHttpRequest|WebSocket|child_process|node:fs|localStorage|indexedDB|supabase/i.test(strip(src(f))), f);
});
test("the Service Desk client's allow-list cannot reach approve, reject, audit or reports, and nothing in it can produce a permit", () => {
  const s = strip(src("servicedesk-adapter.mjs")) + strip(src("servicedesk-model.mjs")).replace(/ALLOWED_CALLS[\s\S]*?\]\s*;/, "");
  assert.ok(!/\/approve|\/reject|\/api\/audit|\/api\/reports|\/priority|\/status/.test(s));
  for (const f of SD) for (const m of strip(src(f)).matchAll(/export\s+(?:async\s+)?(?:function|const)\s+(\w+)/g)) assert.ok(!/permit|spend|consume|authorize/i.test(m[1]), f + " exports " + m[1]);
});
test("the two device patterns agree (the Agent track copies the Service Desk's shape instead of importing it)", () => {
  assert.equal(DEVICE_RE.source, SD_DEVICE_RE.source);
  for (const v of ["DESKTOP-AB123", "PRN-402", "a", "a.b_c#d-e", "", " ", "-x", "../x", "a b", "x".repeat(64), "x".repeat(63)]) assert.equal(DEVICE_RE.test(v), SD_DEVICE_RE.test(v), JSON.stringify(v));
});

test("behaviour: an approved and executed Service Desk run yields NO approval or permit for the Agent, and its numbers cannot be used as one", async () => {
  const fake = createFakeServiceDesk({ production: true }), c = createServiceDeskClient(fake.transport("technician"), { companyId: COMPANY, tenantSlug: "default", identity: "staff", attestations: ALLOW_ALL_FOR_TESTS });
  const t = await c.submitTicket(await mkTicket(), { requester: { name: "A B", email: "a@b.co" }, channel: "Phone" });
  const P = { email: "j@corp.local", verified: "verified_in_person" }, r = await c.requestServerRun({ ticketId: t.ticketId, fixId: "sd.password_reset", params: P, requestId: newRequestId() });
  assert.equal(fake._approveAs("technician2", r.runId).status, 200);
  const got = await c.getServerRun({ runId: r.runId, ticketId: t.ticketId, fixId: "sd.password_reset", params: P });
  assert.equal(got.ok, true); assert.ok(!JSON.stringify(got).match(/permit|approvalId|expiresAt|spent/i));
  const w = await world();
  for (const id of [String(r.runId), "AP-" + r.runId, "run-" + r.runId]) assert.equal((await w.permit(id, { ticketId: t.ticketId })).ok, false, id);
  assert.equal(w.auth.calls.spendAgentApproval, 0, "an id from the Service Desk never reached the Agent authority as a spendable approval");
  for (const k of ["authorizeRun", "consumeApproval", "issueRunPermit", "requestFixApproval"]) assert.equal(typeof c[k], "undefined", k);
  const { canRun, actionStep } = model; // the CONFIRMED model: these assertions are about PROVENANCE (a Service Desk object is not a permit), not about the owner gate
  assert.equal(canRun({ fixId: "dns", policy: DEFAULT_POLICY, permit: got, companyId: COMPANY, ticketId: t.ticketId, deviceRef: DEVICE }).allowed, false, "a Service Desk run result is not a permit");
  assert.equal(actionStep("approved", "run_reported", { actor: "system", fixId: "dns", policy: DEFAULT_POLICY, companyId: COMPANY, ticketId: t.ticketId, deviceRef: DEVICE, permit: got.run || got }).error, "not_allowed_to_run");
  assert.equal(actionStep("pending_approval", "approved", { actor: "it_approver", fixId: "dns", policy: DEFAULT_POLICY, companyId: COMPANY, ticketId: t.ticketId, deviceRef: DEVICE, approval: got }).error, "approval_invalid");
});
test("behaviour: an Agent approval grants nothing at the Service Desk; Agent fixes cannot be routed there and Service Desk fixes cannot be approved here", async () => {
  const fake = createFakeServiceDesk({ production: true }), c = createServiceDeskClient(fake.transport("technician"), { companyId: COMPANY, tenantSlug: "default", identity: "staff", attestations: ALLOW_ALL_FOR_TESTS });
  const w = await world(), a = await w.approved("dns"); assert.ok(a.approvalId);
  for (const id of ["dns", "audio", "explorer", "update", "sfc", "slow", "printer", "network", "sd.dns_flush", "sd.print_spooler"]) assert.equal((await c.requestServerRun({ ticketId: w.ticketId, fixId: id, params: {}, requestId: newRequestId() })).ok, false, id);
  assert.equal(fake.calls.length, 0, "nothing reached the Service Desk");
  for (const id of ["sd.password_reset", "sd.m365_endpoint_ping", "sd.account_unlock"]) assert.equal((await w.ask(id)).error, "fix_not_allowed", id);
  assert.equal(w.auth.calls.requestAgentApproval, 1, "only the genuine Agent request reached the authority");
});
