/* Registry classification: one owner per fix, the owner decisions (sensitive set, automatic set, roles) and fail-closed behaviour. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { REGISTRY, decideRoute, ownerOf, fixIdForMission, registryProblems, agentApproval, agentApprovalFor, requiredRolesFor, roleSatisfies, ROLES, HIGH_SENSITIVITY_MISSIONS, AUTOMATIC_MISSIONS_NOW } from "../lib/business/fix-registry.mjs";
import { IDS, byId } from "../lib/fix/catalog.mjs";

const golden = JSON.parse(readFileSync(new URL("./fixtures/sd-golden.json", import.meta.url), "utf8"));
const sd = Object.entries(REGISTRY).filter(([, e]) => e.missionId != null), agent = Object.entries(REGISTRY).filter(([, e]) => e.engine === "local-agent");

test("registry is consistent: one owner per fix, all 20 missions classified, local ids equal the Agent catalog", () => { assert.deepEqual(registryProblems(), []); assert.deepEqual(agent.map(([, e]) => e.agentMode).sort(), [...IDS].sort()); });
test("the registry is frozen", () => { assert.throws(() => { "use strict"; REGISTRY.dns = {}; }); assert.throws(() => { "use strict"; REGISTRY["sd.password_reset"].tier = 1; }); assert.throws(() => { "use strict"; REGISTRY.dns.automatic = true; }); });
test("owner decision: high sensitivity is exactly missions 1,3,4,6,8,12,13,19", () => {
  assert.deepEqual([...HIGH_SENSITIVITY_MISSIONS], [1, 3, 4, 6, 8, 12, 13, 19]);
  assert.deepEqual(sd.filter(([, e]) => e.sensitivity === "high").map(([, e]) => e.missionId).sort((a, b) => a - b), [1, 3, 4, 6, 8, 12, 13, 19]);
});
test("owner decision: only mission 18 is automatic; 15 is pending review; 9,10,16,17 are not automatic; NO Agent fix is automatic", () => {
  assert.deepEqual([...AUTOMATIC_MISSIONS_NOW], [18]); assert.deepEqual(sd.filter(([, e]) => e.automatic).map(([, e]) => e.missionId), [18]);
  assert.equal(REGISTRY["sd.dns_flush"].review, "pending"); for (const n of [9, 10, 16, 17]) assert.equal(REGISTRY[fixIdForMission(n)].automatic, false);
  for (const [id, e] of agent) { assert.equal(e.automatic, false, id); assert.equal(agentApproval(id).automatic !== true, true, id); }
});
test("tiers equal what the real Service Desk reported (the recording covers ONLY missions 1,3,4,10,15; the rest come from reading missions.py)", () => {
  const seen = {}; for (const c of golden.cases) { const r = c.response.body && c.response.body.run; if (r) seen[r.mission_id] = r.tier; }
  assert.deepEqual(Object.keys(seen).sort(), ["1", "10", "15", "3", "4"]); for (const [n, t] of Object.entries(seen)) assert.equal(REGISTRY[fixIdForMission(Number(n))].tier, t, "mission " + n);
});
test("only missions 1, 2 and 18 are available (the Service Desk has real executors for exactly those)", () => assert.deepEqual(sd.filter(([, e]) => e.available).map(([, e]) => e.missionId).sort((a, b) => a - b), [1, 2, 18]));

test("Service Desk routing is fail-closed for anything unknown or odd", () => { for (const x of [undefined, null, 5, {}, [], "", "__proto__", "constructor", "toString", "SD.PASSWORD_RESET", "sd.nope"]) assert.equal(decideRoute(x).allowed, false, String(x)); });
test("Agent fixes are never routable to the Service Desk, and Service Desk fixes are never Agent-approvable", () => {
  for (const id of IDS) { assert.equal(decideRoute(id).allowed, false, id); assert.equal(ownerOf(id), "local-agent"); }
  for (const [id] of sd) { assert.equal(agentApproval(id).allowed, false, id); assert.equal(agentApproval(id).reason, "not_an_agent_fix", id); }
});
test("tier 1 is allowed only when automatic AND reviewed: 18 yes, 2 (unlock) no; tier 3 password reset needs a lead (not enforced by the Service Desk)", () => {
  assert.equal(decideRoute("sd.m365_endpoint_ping").mode, "automatic"); assert.equal(decideRoute("sd.account_unlock").reason, "not_reviewed_for_automatic_execution");
  const d = decideRoute("sd.password_reset"); assert.deepEqual([d.mode, d.approverRole, d.approverRoleEnforcedByServiceDesk], ["needs_approval", "lead", false]);
});

/* ---------- the assistant's review of the 8 Agent fixes is a RECOMMENDATION; only the owner's confirmation clears a fix ---------- */
test("NO Agent fix is cleared in the real registry: ownerConfirmed is false everywhere, so every one is refused as not_owner_confirmed", () => {
  for (const [id, e] of agent) { assert.equal(e.ownerConfirmed, false, id); assert.deepEqual([agentApproval(id).allowed, agentApproval(id).reason], [false, "not_owner_confirmed"], id); }
});
test("the authoritative classification stays EMPTY until the owner confirms (sensitivity null, review pending); the assistant's proposal lives in `recommendation` only", () => {
  for (const [id, e] of agent) { assert.equal(e.sensitivity, null, id); assert.equal(e.review, "pending", id); assert.equal(e.recommendation.source, "assistant_catalog_review", id); assert.ok(Object.isFrozen(e.recommendation), id); assert.ok(e.recommendation.note.length > 10, id); }
});
test("recommendation content: four are proposed as normal (low risk, reversible in the catalog); four have no recommendation because the owner must review them first", () => {
  const proposed = agent.filter(([, e]) => e.recommendation.sensitivity === "normal").map(([, e]) => e.agentMode).sort(), none = agent.filter(([, e]) => e.recommendation.sensitivity === null).map(([, e]) => e.agentMode).sort();
  assert.deepEqual(proposed, ["audio", "dns", "explorer", "update"]); assert.deepEqual(none, ["network", "printer", "sfc", "slow"]);
  for (const id of proposed) { assert.equal(byId[id].risk, "low", id); assert.equal(byId[id].reversible, true, id); assert.equal(REGISTRY[id].recommendation.status, "proposed"); }
  for (const id of none) { assert.equal(REGISTRY[id].recommendation.status, "needs_owner_review", id); assert.ok(byId[id].risk !== "low" || byId[id].reversible === true, id); }
  for (const id of ["slow", "printer", "network"]) assert.equal(byId[id].reversible, false, id);
});
test("Agent approval requirement: unknown, non-Agent, unconfirmed => refused; the required roles of a cleared fix cannot be widened", () => {
  for (const x of [undefined, null, 5, {}, "", "__proto__", "nope", "sd.mfa_reset", "dns", "sfc"]) assert.equal(agentApproval(x).allowed, false, String(x));
  const ok = agentApprovalFor({ ...REGISTRY.dns, ownerConfirmed: true, sensitivity: "normal", review: "reviewed" }, "dns"); assert.deepEqual([...ok.requiredRoles], ["technician", "lead"]); assert.ok(Object.isFrozen(ok.requiredRoles));
});
test("roleSatisfies: lead-only for sensitive, technician or lead for normal, never an employee, never unknown", () => {
  assert.equal(roleSatisfies(["lead"], "lead"), true); assert.equal(roleSatisfies(["lead"], "technician"), false); assert.equal(roleSatisfies(["technician", "lead"], "technician"), true); assert.equal(roleSatisfies(["technician", "lead"], "lead"), true);
  for (const r of ["employee", "admin", "", null, undefined, 5, {}, "LEAD"]) assert.equal(roleSatisfies(["technician", "lead"], r), false, String(r));
  for (const req of [[], undefined, null, "lead", {}]) assert.equal(roleSatisfies(req, "lead"), false, JSON.stringify(req));
  assert.deepEqual([...ROLES], ["employee", "technician", "lead"]);
});
test("owner decision on roles: HIGH sensitivity => lead only; NORMAL => technician or lead; anything else => nobody; and the lists cannot be widened", () => {
  assert.deepEqual([...requiredRolesFor("high")], ["lead"]); assert.deepEqual([...requiredRolesFor("normal")], ["technician", "lead"]);
  for (const x of [null, undefined, "", "HIGH", "low", "__proto__", 1, {}]) assert.deepEqual([...requiredRolesFor(x)], [], String(x));
  assert.ok(Object.isFrozen(requiredRolesFor("high")) && Object.isFrozen(requiredRolesFor("normal")));
  assert.equal(roleSatisfies(requiredRolesFor("high"), "technician"), false); assert.equal(roleSatisfies(requiredRolesFor("high"), "lead"), true); assert.equal(roleSatisfies(requiredRolesFor("bogus"), "lead"), false);
});
test("classification rule on synthetic entries: cleared ONLY if local-agent + ownerConfirmed === true + high/normal + reviewed + not automatic", () => {
  const e = (o) => ({ engine: "local-agent", ownerConfirmed: true, sensitivity: "normal", review: "reviewed", automatic: false, ...o });
  assert.equal(agentApprovalFor(e(), "x").allowed, true); assert.deepEqual([...agentApprovalFor(e({ sensitivity: "high" }), "x").requiredRoles], ["lead"]);
  for (const [o, reason] of [[{ review: "pending" }, "not_reviewed"], [{ review: "n/a" }, "not_reviewed"], [{ review: undefined }, "not_reviewed"], [{ sensitivity: null }, "unclassified"], [{ sensitivity: "low" }, "unclassified"], [{ engine: "sd" }, "not_an_agent_fix"], [{ automatic: true }, "automatic_not_allowed_for_agent"]])
    assert.deepEqual([agentApprovalFor(e(o), "x").allowed, agentApprovalFor(e(o), "x").reason], [false, reason], JSON.stringify(o));
  for (const bad of [null, undefined, "x", 5]) assert.equal(agentApprovalFor(bad, "x").allowed, false);
});
test("OWNER GATE on the rule: ownerConfirmed anything but the boolean true => refused, whatever the classification, review or sensitivity says", () => {
  for (const sensitivity of ["normal", "high", null, "low"]) for (const review of ["reviewed", "pending", "proposed", undefined]) for (const oc of [false, undefined, null, "true", "yes", 1, 0, {}, [], "", NaN]) {
    const r = agentApprovalFor({ engine: "local-agent", ownerConfirmed: oc, sensitivity, review, automatic: false }, "x");
    assert.equal(r.allowed, false, JSON.stringify([sensitivity, review, oc])); assert.equal(r.reason, "not_owner_confirmed", JSON.stringify([sensitivity, review, oc]));
  }
});
