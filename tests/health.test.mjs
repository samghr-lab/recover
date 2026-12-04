import assert from "node:assert/strict";
await import("../public/health/checks.js");
await import("../public/health/graph.js");
const { VDChecks: C, VDGraph: G } = globalThis;
let n = 0; const t = async (name, fn) => { await fn(); n++; console.log("ok -", name); };

await t("PKCE challenge matches RFC 7636 example", async () => {
  assert.equal(await G.challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
});

// Fake Microsoft Graph
function fakeGraph(over = {}) {
  const users = [];
  for (let i = 0; i < 6; i++) users.push({ id: "u" + i, userPrincipalName: "u" + i + "@c.test", accountEnabled: true, userType: "Member", createdDateTime: "2024-01-01T00:00:00Z", assignedLicenses: [{ skuId: "sku1" }], signInActivity: { lastSuccessfulSignInDateTime: "2026-11-01T00:00:00Z" }, manager: { id: "m" } });
  users[1].signInActivity.lastSuccessfulSignInDateTime = "2026-02-01T00:00:00Z";
  users[2].manager = null;
  users.push({ id: "g1", userPrincipalName: "guest@x.test", accountEnabled: true, userType: "Guest", assignedLicenses: [], signInActivity: null, manager: null });
  const routes = {
    "/subscribedSkus": { value: [{ skuId: "sku1", skuPartNumber: "ENTERPRISEPACK", prepaidUnits: { enabled: 10 }, consumedUnits: 6 }] },
    "/identity/conditionalAccess/policies": { value: [{ displayName: "Block legacy", state: "enabledForReportingButNotEnforced", conditions: { clientAppTypes: ["exchangeActiveSync", "other"], users: { includeUsers: ["All"], excludeUsers: ["bg"] } }, grantControls: { builtInControls: ["block"] } }] },
    "/policies/identitySecurityDefaultsEnforcementPolicy": { isEnabled: false },
    "/policies/authorizationPolicy": { allowInvitesFrom: "everyone" },
    "/directoryRoles": { value: [{ id: "r1", displayName: "Global Administrator" }] },
    "/directoryRoles/r1/members": { value: [{ id: "u0" }, { id: "u1" }] },
    "/reports/authenticationMethods/userRegistrationDetails": { value: users.filter((u) => u.userType === "Member").map((u, i) => ({ id: u.id, isMfaRegistered: i !== 0 })) },
    ...over,
  };
  const calls = [];
  const f = async (url, opt) => {
    calls.push(url);
    assert.equal(opt.headers.Authorization, "Bearer TOKEN");
    const path = url.replace("https://graph.microsoft.com/v1.0", "");
    if (path.startsWith("/users?")) {
      const r = over["/users"] ? over["/users"](path) : null; if (r) return r;
      const page = path.includes("PAGE2") ? { value: users.slice(4) } : { value: users.slice(0, 4), "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?PAGE2" };
      return { ok: true, status: 200, json: async () => page };
    }
    if (path.startsWith("/users")) return { ok: true, status: 200, json: async () => ({ value: users.slice(4) }) };
    const key = Object.keys(routes).find((k) => path === k || path.startsWith(k + "?"));
    const v = key ? routes[key] : null;
    if (v && v.__status) return { ok: false, status: v.__status, headers: new Map(), json: async () => ({ error: { message: "denied" } }) };
    if (!v) return { ok: false, status: 404, headers: new Map(), json: async () => ({ error: { message: "nf" } }) };
    return { ok: true, status: 200, json: async () => v };
  };
  return { f, calls };
}

await t("collectFacts maps Graph data, pages users, and the checks run on it", async () => {
  const { f } = fakeGraph(); const facts = await G.collectFacts("TOKEN", f);
  assert.equal(facts.users.length, 7); assert.equal(facts.users[0].roles[0], "Global Administrator"); assert.deepEqual(facts.users[0].licenses, ["ENTERPRISEPACK"]);
  assert.equal(facts.users[0].mfa, false); assert.equal(facts.users[2].manager, false); assert.equal(facts.ca_policies[0].exclude_users_count, 1);
  const r = Object.fromEntries(C.run(facts).map((x) => [x.id, x]));
  assert.equal(r["vd.mfa_coverage"].status, "fail"); assert.equal(r["vd.legacy_auth"].status, "fail"); assert.match(r["vd.legacy_auth"].obs, /report-only/);
  assert.equal(r["vd.guests"].status, "fail"); assert.equal(r["vd.dormant_accounts"].n, 1); assert.equal(r["vd.orphaned_accounts"].n, 1);
});
await t("a 403 on a section becomes an error, never a pass", async () => {
  const { f } = fakeGraph({ "/identity/conditionalAccess/policies": { __status: 403 } });
  const facts = await G.collectFacts("TOKEN", f); assert.ok(facts.ca_policies.error);
  const r = Object.fromEntries(C.run(facts).map((x) => [x.id, x])); assert.equal(r["vd.legacy_auth"].status, "error"); assert.equal(r["vd.ca_mfa"].status, "error");
});
await t("missing MFA report (no P1) gives error, not pass", async () => {
  const { f } = fakeGraph({ "/reports/authenticationMethods/userRegistrationDetails": { __status: 403 } });
  const facts = await G.collectFacts("TOKEN", f); assert.equal(facts.users[0].mfa, null);
  assert.equal(C.run(facts).find((x) => x.id === "vd.mfa_coverage").status, "error");
});
await t("users read falls back when signInActivity is refused, and dormant check says data is missing", async () => {
  let first = true;
  const { f } = fakeGraph({ "/users": (path) => { if (path.includes("signInActivity") && first) { first = false; return { ok: false, status: 403, headers: new Map(), json: async () => ({ error: { message: "needs P1" } }) }; } return null; } });
  const facts = await G.collectFacts("TOKEN", f); assert.equal(facts.users.length, 7); assert.equal(facts.users[0].last_signin, null);
  assert.equal(C.run(facts).find((x) => x.id === "vd.dormant_accounts").status, "error");
});
await t("unreadable users (or roles) make the whole users section an error", async () => {
  const { f } = fakeGraph({ "/users": () => ({ ok: false, status: 500, headers: new Map(), json: async () => ({ error: { message: "boom" } }) }) });
  const facts = await G.collectFacts("TOKEN", f); assert.ok(facts.users.error);
  assert.equal(C.run(facts).find((x) => x.id === "vd.priv_holders").status, "error");
  const g = fakeGraph({ "/directoryRoles": { __status: 403 } }); const f2 = await G.collectFacts("TOKEN", g.f); assert.ok(f2.users.error);
});
await t("no token or secret ends up inside facts", async () => {
  const { f } = fakeGraph(); const s = JSON.stringify(await G.collectFacts("TOKEN", f)); assert.ok(!s.includes("TOKEN") && !/bearer/i.test(s));
});
console.log(n + " passed");
