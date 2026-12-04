import test from "node:test";
import assert from "node:assert/strict";
import { verifyRequest, recordStep, OFFBOARDING_STEPS, ACCESS_TOKEN_RESIDUAL_MS, JUDGMENT, JUDGMENT_CASES, judgmentProblems } from "../lib/business/offboarding.mjs";
import { REGISTRY } from "../lib/business/fix-registry.mjs";

const T = "acme-corp";
const P = (id, role, extra = {}) => ({ personId: id, tenantId: T, role, active: true, ...extra });
const base = (o = {}) => ({ tenantId: T, requester: P("pr_tech", "technician"), approver: P("pr_lead", "lead"), subject: P("pr_sub", "employee", { email: "sub@acme.tn", synced: false }), activeLeadCount: 2, ...o });
const open = (o) => { const r = verifyRequest(base(o)); assert.equal(r.ok, true, JSON.stringify(r)); return r.run; };

/* ---- the simulated company (ENVIRONMENT CARD). Written by the executor of this task (Claude), NOT by an independent hand; sealed (frozen) before any scenario and never edited by a scenario.
   Label of every result below: محاكاة تنفيذ. Facts: AD domain contoso-like "acme.local", Entra tenant, Entra Connect sync every 30 minutes, access tokens 1 hour. */
const CARD = Object.freeze({ syncLagMs: 30 * 60 * 1000, accessTokenMs: ACCESS_TOKEN_RESIDUAL_MS, users: Object.freeze({
  "sub@acme.tn": Object.freeze({ synced: true }), "cloud@acme.tn": Object.freeze({ synced: false }) }) });
function company(clock) { // state accumulates; the environment only answers what is asked
  const st = {}; for (const [k, v] of Object.entries(CARD.users)) st[k] = { synced: v.synced, adEnabled: true, entraEnabled: true, entraPendingSince: null, refreshOk: true };
  const settle = (u) => { if (u.synced && u.entraPendingSince !== null && clock.t - u.entraPendingSince >= CARD.syncLagMs) { u.entraEnabled = u.adEnabled; u.entraPendingSince = null; } };
  return {
    disableAtAd(e) { const u = st[e]; u.adEnabled = false; u.entraPendingSince = clock.t; },
    disableAtEntra(e) { const u = st[e]; u.entraEnabled = false; if (u.synced) u.entraPendingSince = u.entraPendingSince ?? clock.t; /* sync will re-assert AD's value later */ },
    revoke(e) { st[e].refreshOk = false; },
    readAd(e) { return { source: "readback", at: clock.t, where: "on_prem_ad", accountEnabled: st[e].adEnabled }; },
    readEntra(e) { const u = st[e]; settle(u); return { source: "readback", at: clock.t, where: "entra", accountEnabled: u.entraEnabled }; },
    readTokens(e) { return { source: "readback", at: clock.t, refreshTokensRevoked: !st[e].refreshOk }; },
  };
}
const access = (clock) => ({ source: "readback", at: clock.t, remainingGroups: 0, remainingRoles: 0, ownedItemsUnassigned: 0 });

test("OB-01 a well-formed request starts with only verify_request done", () => { const r = open(); assert.deepEqual([...r.done], ["verify_request"]); assert.equal(r.status, "in_progress"); assert.equal(r.subjectEmail, "sub@acme.tn"); });
test("OB-02 request refusals: every condition alone is refused with its own reason", () => {
  const cases = [
    ["bad_tenant", { tenantId: "../x" }], ["bad_tenant", { tenantId: [T] }],
    ["requester_other_tenant", { requester: P("pr_tech", "technician", { tenantId: "globex-inc" }) }],
    ["approver_other_tenant", { approver: P("pr_lead", "lead", { tenantId: "globex-inc" }) }],
    ["subject_other_tenant", { subject: P("pr_sub", "employee", { email: "sub@acme.tn", tenantId: "globex-inc" }) }],
    ["requester_not_active", { requester: P("pr_tech", "technician", { active: false }) }],
    ["approver_not_active", { approver: P("pr_lead", "lead", { active: false }) }],
    ["subject_not_active", { subject: P("pr_sub", "employee", { email: "sub@acme.tn", active: false }) }],
    ["requester_role_insufficient", { requester: P("pr_e", "employee") }],
    ["approver_must_be_lead", { approver: P("pr_t2", "technician") }],
    ["self_approval", { approver: P("pr_tech", "lead") }],
    ["subject_is_participant", { subject: P("pr_lead", "employee", { email: "sub@acme.tn" }) }],
    ["subject_is_participant", { subject: P("pr_tech", "employee", { email: "sub@acme.tn" }) }],
    ["last_lead_escalate", { subject: P("pr_l2", "lead", { email: "sub@acme.tn" }), activeLeadCount: 1 }],
    ["last_lead_escalate", { subject: P("pr_l2", "lead", { email: "sub@acme.tn" }), activeLeadCount: undefined }],
    ["subject_email_invalid", { subject: P("pr_sub", "employee", { email: "not-an-email" }) }],
    ["requester_unknown", { requester: null }], ["approver_unknown", { approver: {} }],
  ];
  for (const [reason, o] of cases) assert.equal(verifyRequest(base(o)).reason, reason, reason + " " + JSON.stringify(o).slice(0, 80));
  assert.equal(verifyRequest(null).reason, "bad_request"); assert.equal(verifyRequest("x").reason, "bad_request");
  assert.equal(verifyRequest(base({ subject: P("pr_l2", "lead", { email: "sub@acme.tn" }), activeLeadCount: 2 })).ok, true, "non-vacuity: a lead may be offboarded when another remains");
});
test("OB-03 steps cannot be skipped, reordered, repeated or recorded without source evidence", () => {
  const clock = { t: 1_000_000 }; const env = company(clock); let r = open({ subject: P("pr_sub", "employee", { email: "cloud@acme.tn", synced: false }) });
  assert.equal(recordStep(r, "revoke_sessions", env.readTokens("cloud@acme.tn")).reason, "out_of_order");
  assert.equal(recordStep(r, "verify_document", {}).reason, "out_of_order");
  assert.equal(recordStep(r, "verify_request", {}).reason, "unknown_step"); assert.equal(recordStep(r, "wipe_everything", {}).reason, "unknown_step");
  assert.equal(recordStep(r, "disable_account", { ...env.readEntra("cloud@acme.tn"), source: "executor_claim", accountEnabled: false }).reason, "evidence_not_from_source");
  assert.equal(recordStep(r, "disable_account", env.readEntra("cloud@acme.tn")).reason, "account_still_enabled", "account really is enabled: the read-back says so");
  env.disableAtEntra("cloud@acme.tn");
  assert.equal(recordStep(r, "disable_account", { ...env.readEntra("cloud@acme.tn"), at: 0 }).reason, "evidence_untimed");
  r = recordStep(r, "disable_account", env.readEntra("cloud@acme.tn")).run;
  assert.equal(recordStep(r, "disable_account", env.readEntra("cloud@acme.tn")).reason, "step_already_done");
  assert.equal(recordStep(r, "revoke_sessions", env.readTokens("cloud@acme.tn")).reason, "tokens_not_revoked", "nothing revoked yet");
  assert.equal(recordStep(null, "disable_account", {}).reason, "run_not_open");
});
test("OB-04 SCENARIO cloud-only user: full run reaches 'complete' and reports the access-token residual", () => {
  const clock = { t: 1_000_000 }; const env = company(clock); let r = open({ subject: P("pr_sub", "employee", { email: "cloud@acme.tn", synced: false }) });
  env.disableAtEntra("cloud@acme.tn"); r = recordStep(r, "disable_account", env.readEntra("cloud@acme.tn")).run;
  clock.t += 1000; env.revoke("cloud@acme.tn"); r = recordStep(r, "revoke_sessions", env.readTokens("cloud@acme.tn")).run;
  clock.t += 1000; r = recordStep(r, "handle_access", access(clock)).run;
  clock.t += 1000; const f = recordStep(r, "verify_document", env.readEntra("cloud@acme.tn")); assert.equal(f.ok, true, JSON.stringify(f));
  assert.equal(f.run.status, "complete"); assert.deepEqual([...f.run.done], [...OFFBOARDING_STEPS]);
  assert.equal(f.run.residual.accessTokensValidUntil, 1_001_000 + ACCESS_TOKEN_RESIDUAL_MS, "never 'no active sessions': a documented residual is reported");
  assert.equal(f.run.residual.openAccessItems, 0);
});
test("OB-05 SCENARIO synced user: disabling in Entra instead of AD is refused; disabling in AD passes; Entra lags behind (state accumulates) so an early final check FAILS and a later one passes", () => {
  const clock = { t: 5_000_000 }; const env = company(clock); const E = "sub@acme.tn";
  let r = open({ subject: P("pr_sub", "employee", { email: E, synced: true }) });
  const wrongPlace = company(clock); wrongPlace.disableAtEntra(E); // a separate company instance: disabling in Entra is the wrong place for a synced account
  assert.equal(recordStep(r, "disable_account", wrongPlace.readEntra(E)).reason, "wrong_source"); assert.equal(recordStep(r, "disable_account", wrongPlace.readEntra(E)).expected, "on_prem_ad");
  env.disableAtAd(E); const ad = env.readAd(E); r = recordStep(r, "disable_account", ad).run;
  clock.t += 1000; env.revoke(E); r = recordStep(r, "revoke_sessions", env.readTokens(E)).run;
  clock.t += 1000; r = recordStep(r, "handle_access", access(clock)).run;
  clock.t += 1000; const early = recordStep(r, "verify_document", env.readEntra(E)); // Entra has not synced yet: it still says enabled?
  assert.equal(early.ok, false); assert.equal(early.reason, "account_enabled_at_final_check", "verdict: fails at step 5 (verify) while the sync lag has not elapsed");
  clock.t += CARD.syncLagMs; const late = recordStep(r, "verify_document", env.readEntra(E)); assert.equal(late.ok, true, JSON.stringify(late)); assert.equal(late.run.status, "complete");
});
test("OB-06 SCENARIO revoking before disabling is refused (the user could mint fresh tokens), and revoke evidence older than the disable is refused", () => {
  const clock = { t: 2_000_000 }; const env = company(clock); const E = "cloud@acme.tn"; let r = open({ subject: P("pr_sub", "employee", { email: E, synced: false }) });
  env.revoke(E); assert.equal(recordStep(r, "revoke_sessions", env.readTokens(E)).reason, "out_of_order");
  clock.t += 5000; env.disableAtEntra(E); r = recordStep(r, "disable_account", env.readEntra(E)).run;
  assert.equal(recordStep(r, "revoke_sessions", { ...env.readTokens(E), at: clock.t - 1 }).reason, "revoked_before_disabled");
});
test("OB-07 leftover access or an unassigned owned item makes the run 'incomplete_handover', never 'complete'", () => {
  for (const patch of [{ remainingGroups: 1 }, { remainingRoles: 1 }, { ownedItemsUnassigned: 2 }]) {
    const clock = { t: 3_000_000 }; const env = company(clock); const E = "cloud@acme.tn"; let r = open({ subject: P("pr_sub", "employee", { email: E, synced: false }) });
    env.disableAtEntra(E); r = recordStep(r, "disable_account", env.readEntra(E)).run; clock.t += 10; env.revoke(E); r = recordStep(r, "revoke_sessions", env.readTokens(E)).run;
    clock.t += 10; r = recordStep(r, "handle_access", { ...access(clock), ...patch }).run; clock.t += 10;
    const f = recordStep(r, "verify_document", env.readEntra(E)); assert.equal(f.run.status, "incomplete_handover", JSON.stringify(patch)); assert.ok(f.run.residual.openAccessItems > 0);
  }
  const clock = { t: 3_000_000 }; const env = company(clock); let r = open({ subject: P("pr_sub", "employee", { email: "cloud@acme.tn", synced: false }) });
  env.disableAtEntra("cloud@acme.tn"); r = recordStep(r, "disable_account", env.readEntra("cloud@acme.tn")).run; clock.t += 10; env.revoke("cloud@acme.tn"); r = recordStep(r, "revoke_sessions", env.readTokens("cloud@acme.tn")).run;
  for (const bad of [{ remainingGroups: -1 }, { remainingRoles: 1.5 }, { ownedItemsUnassigned: "0" }, { ownedItemsUnassigned: -1 }, { remainingRoles: -1 }, { remainingGroups: undefined }]) assert.equal(recordStep(r, "handle_access", { ...access(clock), ...bad }).reason, "access_counts_invalid", JSON.stringify(bad));
});
test("OB-08 the final check must be taken after the other steps, and a run is immutable", () => {
  const clock = { t: 4_000_000 }; const env = company(clock); const E = "cloud@acme.tn"; const r0 = open({ subject: P("pr_sub", "employee", { email: E, synced: false }) });
  env.disableAtEntra(E); const r1 = recordStep(r0, "disable_account", env.readEntra(E)).run; clock.t += 10; env.revoke(E); const r2 = recordStep(r1, "revoke_sessions", env.readTokens(E)).run;
  clock.t += 10; const r3 = recordStep(r2, "handle_access", access(clock)).run;
  assert.equal(recordStep(r3, "verify_document", { ...env.readEntra(E), at: r3.evidence.handle_access.at - 1 }).reason, "final_check_not_after_steps");
  assert.deepEqual([...r0.done], ["verify_request"], "earlier states are not mutated"); assert.ok(Object.isFrozen(r3)); assert.ok(Object.isFrozen(r3.evidence));
  const f = recordStep(r3, "verify_document", env.readEntra(E)).run; assert.equal(recordStep(f, "handle_access", access(clock)).reason, "run_not_open", "a finished run accepts nothing");
});
test("OB-09 judgment table: five cases, each executes/routes/escalates, consistent with the registry", () => {
  assert.deepEqual([...JUDGMENT_CASES].sort(), ["disable_account", "mfa_reset", "revoke_sessions", "role_management", "sync_repair"]);
  assert.deepEqual(Object.fromEntries(Object.entries(JUDGMENT).map(([k, v]) => [k, v.verdict])), { disable_account: "executes", revoke_sessions: "executes", mfa_reset: "routes", role_management: "escalates", sync_repair: "escalates" });
  assert.deepEqual(judgmentProblems(), []);
  for (const r of Object.values(JUDGMENT)) { assert.ok(r.evidence.length >= 1 && r.why.length > 20); assert.ok(Object.isFrozen(r)); }
  for (const k of ["disable_account", "revoke_sessions", "mfa_reset"]) { const e = REGISTRY[JUDGMENT[k].fixId]; assert.equal(e.sensitivity, "high"); assert.equal(e.automatic, false); assert.equal(e.available, false, "no real executor today: the row's executorToday must say so"); assert.equal(JUDGMENT[k].executorToday, "501_not_implemented"); }
});
test("OB-10 judgment checker rejects bad tables (mutation targets for each rule)", () => {
  const good = JUDGMENT;
  const mut = (k, patch) => judgmentProblems({ ...good, [k]: { ...good[k], ...patch } });
  assert.ok(mut("disable_account", { verdict: "automatic" }).length);
  assert.ok(mut("sync_repair", { fixId: "sd.user_offboarding" }).length, "escalates with a fixId");
  assert.ok(mut("disable_account", { fixId: "sd.nope" }).length);
  assert.ok(mut("disable_account", { fixId: "sd.user_onboarding" }).length, "normal sensitivity");
  assert.ok(mut("disable_account", { approverRole: "technician" }).length);
  assert.ok(mut("disable_account", { attestation: false }).length);
  assert.ok(mut("disable_account", { executorToday: "available" }).length, "claims an executor the registry denies");
  assert.ok(judgmentProblems({ x: { ...good.disable_account } }, { "sd.user_offboarding": { ...REGISTRY["sd.user_offboarding"], available: true } }).length, "registry says available but row says 501");
  assert.ok(judgmentProblems({ x: { ...good.disable_account } }, { "sd.user_offboarding": { ...REGISTRY["sd.user_offboarding"], automatic: true } }).length);
});
