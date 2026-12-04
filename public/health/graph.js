"use strict";
/* Sign in with Microsoft (OAuth 2.0 authorization code + PKCE, no library) and read tenant settings from Microsoft Graph
   directly from the visitor's browser. The token lives in memory only. Nothing is sent to VeloDesk. */
(function (root) {
const GRAPH = "https://graph.microsoft.com/v1.0";
const SCOPES = ["User.Read.All", "Policy.Read.All", "Directory.Read.All", "AuditLog.Read.All", "Reports.Read.All"].map((s) => "https://graph.microsoft.com/" + s);
const b64u = (buf) => btoa(String.fromCharCode.apply(null, Array.from(new Uint8Array(buf)))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const rand = (n) => b64u(crypto.getRandomValues(new Uint8Array(n)));
async function challenge(verifier) { return b64u(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))); }
function redirectUri() { return location.origin + "/health/"; }

async function startLogin(cfg) {
  const verifier = rand(48), state = rand(16);
  sessionStorage.setItem("vd_pkce", JSON.stringify({ verifier, state }));
  const q = new URLSearchParams({ client_id: cfg.clientId, response_type: "code", redirect_uri: redirectUri(), response_mode: "query",
    scope: ["openid", "profile"].concat(SCOPES).join(" "), state, code_challenge: await challenge(verifier), code_challenge_method: "S256", prompt: "select_account" });
  location.assign(cfg.authority + "/oauth2/v2.0/authorize?" + q);
}
/* Returns {token, tid, name} when the page was opened by the redirect back from Microsoft, otherwise null. */
async function handleRedirect(cfg, fetchImpl) {
  const p = new URLSearchParams(location.search);
  if (!p.has("code") && !p.has("error")) return null;
  const saved = JSON.parse(sessionStorage.getItem("vd_pkce") || "null"); sessionStorage.removeItem("vd_pkce");
  history.replaceState(null, "", location.pathname);
  if (p.has("error")) throw new Error((p.get("error_description") || p.get("error")).split("\n")[0].slice(0, 300));
  if (!saved || saved.state !== p.get("state")) throw new Error("Sign-in state mismatch. Please try again.");
  const r = await (fetchImpl || fetch)(cfg.authority + "/oauth2/v2.0/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: cfg.clientId, grant_type: "authorization_code", code: p.get("code"), redirect_uri: redirectUri(), code_verifier: saved.verifier, scope: ["openid", "profile"].concat(SCOPES).join(" ") }) });
  const j = await r.json();
  if (!r.ok) throw new Error(String(j.error_description || j.error || "token error").split("\n")[0].slice(0, 300));
  let claims = {}; try { claims = JSON.parse(atob(j.id_token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/"))); } catch (e) {}
  return { token: j.access_token, tid: claims.tid || "", name: claims.preferred_username || claims.name || "" };
}

function makeClient(token, fetchImpl) {
  const f = fetchImpl || fetch;
  async function get(url, retry) {
    const r = await f(url.startsWith("http") ? url : GRAPH + url, { headers: { Authorization: "Bearer " + token } });
    if (r.status === 429 && !retry) { await new Promise((ok) => setTimeout(ok, Math.min(5, +r.headers.get("Retry-After") || 2) * 1000)); return get(url, true); }
    if (!r.ok) { let m = ""; try { m = ((await r.json()).error || {}).message || ""; } catch (e) {} const e = new Error("HTTP " + r.status + (m ? " " + m.slice(0, 120) : "")); e.status = r.status; throw e; }
    return r.json();
  }
  async function all(url, maxPages) { const out = []; let n = 0, next = url, more = false; while (next) { const j = await get(next); out.push.apply(out, j.value || []); next = j["@odata.nextLink"]; if (next && ++n >= maxPages) { more = true; break; } } out.truncated = more; return out; }
  return { get, all };
}

async function collectFacts(token, fetchImpl, onProgress) {
  const c = makeClient(token, fetchImpl), facts = { collected_at: new Date().toISOString().slice(0, 19) + "Z" };
  const step = (m) => onProgress && onProgress(m), msg = (e) => String((e && e.message) || e).slice(0, 160);
  let skuMap = {};
  const sections = {
    skus: async () => { const v = await c.all("/subscribedSkus", 3); v.forEach((s) => (skuMap[s.skuId] = s.skuPartNumber)); return v.map((s) => ({ part: s.skuPartNumber, purchased: (s.prepaidUnits || {}).enabled, assigned: s.consumedUnits })); },
    ca_policies: async () => (await c.all("/identity/conditionalAccess/policies", 3)).map((p) => ({ name: p.displayName, state: p.state,
      client_app_types: (p.conditions || {}).clientAppTypes || [], grant_controls: ((p.grantControls || {}).builtInControls) || [],
      include_users: (((p.conditions || {}).users) || {}).includeUsers || [], exclude_users_count: ((((p.conditions || {}).users) || {}).excludeUsers || []).length })),
    security_defaults: async () => !!(await c.get("/policies/identitySecurityDefaultsEnforcementPolicy")).isEnabled,
    auth_policy: async () => ({ guest_invite_from: (await c.get("/policies/authorizationPolicy")).allowInvitesFrom || "" }),
  };
  const roles = {}, mfa = {};
  const pr = Object.keys(sections).map(async (k) => { try { facts[k] = await sections[k](); } catch (e) { facts[k] = k === "security_defaults" ? null : { error: msg(e) }; } });
  const rolesP = (async () => { const rs = await c.all("/directoryRoles", 2); await Promise.all(rs.map(async (r) => { (await c.all("/directoryRoles/" + r.id + "/members?$select=id", 3)).forEach((m) => (roles[m.id] = (roles[m.id] || []).concat(r.displayName))); })); })();
  const mfaP = (async () => { try { (await c.all("/reports/authenticationMethods/userRegistrationDetails?$top=999", 8)).forEach((d) => (mfa[d.id] = !!d.isMfaRegistered)); facts._mfa_ok = true; } catch (e) { facts._mfa_ok = false; } })();
  const usersP = (async () => {
    const sel = "id,userPrincipalName,accountEnabled,userType,createdDateTime,assignedLicenses";
    let list, haveSign = true;
    try { list = await c.all("/users?$select=" + sel + ",signInActivity&$expand=manager($select=id)&$top=500", 8); }
    catch (e) { if (e.status === 403 || e.status === 400) { haveSign = false; list = await c.all("/users?$select=" + sel + "&$expand=manager($select=id)&$top=500", 8); } else throw e; }
    return { list, haveSign };
  })();
  step("read");
  await Promise.all(pr);
  let U = null, uerr = null;
  try { U = await usersP; await rolesP; await mfaP; } catch (e) { uerr = e.message ? ((e.message.indexOf("directoryRoles") >= 0 ? "" : "") + msg(e)) : String(e); }
  if (uerr) { facts.users = { error: uerr }; }
  else {
    facts.users = U.list.map((u) => ({ id: u.id, upn: u.userPrincipalName, enabled: !!u.accountEnabled, type: u.userType || "Member", created: u.createdDateTime || null,
      last_signin: U.haveSign && u.signInActivity ? (u.signInActivity.lastSuccessfulSignInDateTime || null) : null, manager: !!(u.manager && u.manager.id),
      licenses: (u.assignedLicenses || []).map((l) => skuMap[l.skuId] || l.skuId), roles: roles[u.id] || [], mfa: facts._mfa_ok && u.id in mfa ? mfa[u.id] : null }));
    if (U.list.truncated) facts.users_truncated = true;
  }
  delete facts._mfa_ok;
  return facts;
}
root.VDGraph = { startLogin, handleRedirect, collectFacts, challenge, SCOPES };
})(typeof window !== "undefined" ? window : globalThis);
