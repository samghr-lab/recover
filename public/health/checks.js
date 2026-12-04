"use strict";
/* Browser port of velodesk_health/checks.py + analyzer.py (same rules, same ids). Runs locally; nothing is uploaded. */
(function (root) {
const DORMANT_DAYS = 90, ALL_LEGACY = ["exchangeactivesync", "other"];
const SEV_W = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }, EFF = { low: 0, medium: 1, high: 2 };
const lc = (x) => String(x == null ? "" : x).toLowerCase();
function dt(s) { const m = String(s || "").match(/(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2}):(\d{2}))?/); return m ? Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)) : null; }
function sec(f, k) { const v = f[k]; if (v && !Array.isArray(v) && typeof v === "object" && "error" in v) return [null, String(v.error).slice(0, 160)]; if (v === undefined || v === null) return [null, "section missing from the collector output"]; return [v, null]; }
const MANUAL = ["vd.breakglass", "vd.oauth_consents", "vd.email_auth", "vd.forwarding", "vd.sharing", "vd.password_sspr", "vd.audit_log"];
function run(f) {
  const out = [], now = dt(f.collected_at) || Date.now();
  const add = (id, area, status, sev, obs, n, sample, effort) => out.push({ id, area, status, sev, obs, n: n || 0, sample: (sample || []).slice(0, 5), effort: effort || "low" });
  const err = (id, area, sev, e) => add(id, area, "error", sev, "Could not read the data: " + e);
  const [users, uerr] = sec(f, "users"), [cas, cerr] = sec(f, "ca_policies"), sd = f.security_defaults;
  const members = (users || []).filter((u) => (u.type || "Member") !== "Guest"), enabled = members.filter((u) => u.enabled), upn = (L) => L.map((u) => u.upn || "?");
  if (uerr) err("vd.mfa_coverage", "identity", "high", uerr);
  else if (!enabled.length) add("vd.mfa_coverage", "identity", "not_applicable", "info", "No enabled member accounts found");
  else if (enabled.every((u) => u.mfa == null)) add("vd.mfa_coverage", "identity", "error", "high", "MFA registration data is missing (it needs Entra ID P1 and the Reports permission)");
  else { const no = enabled.filter((u) => u.mfa === false), adm = no.filter((u) => (u.roles || []).length);
    if (no.length) add("vd.mfa_coverage", "identity", "fail", adm.length || no.length * 5 >= enabled.length ? "high" : "medium", no.length + " of " + enabled.length + " enabled users have no MFA registered (" + adm.length + " with admin roles)", no.length, upn(no));
    else add("vd.mfa_coverage", "identity", "pass", "info", "All " + enabled.length + " enabled users have MFA registered"); }
  const usable = (p) => p.state === "enabled", allU = (p) => (p.include_users || []).map(lc).includes("all"), gc = (p) => (p.grant_controls || []).map(lc);
  if (cerr) [["vd.ca_mfa", "high"], ["vd.legacy_auth", "high"], ["vd.ca_report_only", "medium"]].forEach(([i, s]) => err(i, "identity", s, cerr));
  else {
    if (cas.some((p) => usable(p) && allU(p) && gc(p).includes("mfa")) || sd === true) add("vd.ca_mfa", "identity", "pass", "info", "A policy or security defaults require MFA for all users");
    else add("vd.ca_mfa", "identity", "fail", "high", "No enabled policy requires MFA for all users, and security defaults are " + (sd === false ? "off" : "unknown"));
    const bl = (p) => { const ct = (p.client_app_types || []).map(lc); return allU(p) && ALL_LEGACY.every((x) => ct.includes(x)) && gc(p).includes("block"); };
    if (cas.some((p) => usable(p) && bl(p)) || sd === true) add("vd.legacy_auth", "identity", "pass", "info", "Legacy authentication is blocked");
    else add("vd.legacy_auth", "identity", "fail", "high", cas.some((p) => p.state === "enabledForReportingButNotEnforced" && bl(p)) ? "A blocking policy exists but is in report-only mode" : "No enabled policy blocks legacy authentication");
    const rep = cas.filter((p) => p.state === "enabledForReportingButNotEnforced").map((p) => p.name || "?");
    if (rep.length) add("vd.ca_report_only", "identity", "fail", "medium", rep.length + " policies are in report-only mode", rep.length, rep); else add("vd.ca_report_only", "identity", "pass", "info", "No policy is left in report-only mode");
    if (sd === true || cas.some((p) => usable(p) && allU(p))) add("vd.baseline", "identity", "pass", "info", "Baseline protection is in place");
    else add("vd.baseline", "identity", "fail", "high", "Security defaults are " + (sd === false ? "off" : "unknown") + " and no enabled policy covers all users");
  }
  if (uerr) err("vd.priv_holders", "identity", "high", uerr);
  else { const ga = enabled.filter((u) => (u.roles || []).includes("Global Administrator"));
    if (ga.length > 4) add("vd.priv_holders", "identity", "fail", "high", ga.length + " Global Administrators (recommended: 2 to 4)", ga.length, upn(ga), "medium");
    else if (ga.length < 2) add("vd.priv_holders", "identity", "fail", "medium", ga.length + " Global Administrator (single point of failure)", ga.length, upn(ga));
    else add("vd.priv_holders", "identity", "pass", "info", ga.length + " Global Administrators"); }
  const [ap, aerr] = sec(f, "auth_policy");
  if (aerr) err("vd.guests", "identity", "medium", aerr);
  else { const ng = (users || []).filter((u) => u.type === "Guest").length, inv = lc(ap.guest_invite_from);
    if (inv === "everyone") add("vd.guests", "identity", "fail", "medium", "Guest invitations allowed for everyone; " + ng + " guest accounts exist", ng);
    else if (!inv) add("vd.guests", "identity", "error", "medium", "Guest invitation setting not found");
    else add("vd.guests", "identity", "pass", "info", "Guest invitations are restricted (" + ap.guest_invite_from + "); " + ng + " guest accounts"); }
  if (uerr) [["vd.dormant_accounts", "medium"], ["vd.orphaned_accounts", "low"], ["vd.unused_licenses", "low"]].forEach(([i, s]) => err(i, "identity", s, uerr));
  else {
    const cut = now - DORMANT_DAYS * 864e5, last = (u) => dt(u.last_signin), old = (u) => (last(u) && last(u) < cut) || (!last(u) && dt(u.created) && dt(u.created) < cut);
    if (enabled.length && enabled.every((u) => !u.last_signin)) add("vd.dormant_accounts", "identity", "error", "medium", "Sign-in dates are missing (they need Entra ID P1 and the AuditLog permission)");
    else { const d = enabled.filter(old); if (d.length) add("vd.dormant_accounts", "identity", "fail", "medium", d.length + " enabled accounts with no sign-in for " + DORMANT_DAYS + " days", d.length, upn(d)); else add("vd.dormant_accounts", "identity", "pass", "info", "No enabled account is dormant"); }
    const o = enabled.filter((u) => !u.manager);
    if (o.length) add("vd.orphaned_accounts", "identity", "fail", "low", o.length + " enabled accounts have no manager (service and shared accounts may be expected)", o.length, upn(o)); else add("vd.orphaned_accounts", "identity", "pass", "info", "Every enabled account has a manager");
    const w = members.filter((u) => (u.licenses || []).length && (!u.enabled || (u.last_signin && old(u)))), nl = w.reduce((a, u) => a + u.licenses.length, 0);
    if (w.length) add("vd.unused_licenses", "identity", "fail", "low", nl + " licenses on " + w.length + " disabled or dormant accounts", w.length, upn(w)); else add("vd.unused_licenses", "identity", "pass", "info", "No license found on a disabled or dormant account");
  }
  MANUAL.forEach((id) => add(id, id === "vd.oauth_consents" ? "apps" : id === "vd.email_auth" || id === "vd.forwarding" ? "mail" : id === "vd.sharing" ? "collaboration" : id === "vd.audit_log" ? "logging" : "identity", "manual", "info", "Not automated yet: review manually", 0, [], "medium"));
  return out;
}
const CHAINS = [{ id: "chain.admin-takeover", needs: ["vd.mfa_coverage", "vd.legacy_auth", "vd.priv_holders"] }, { id: "chain.stale-access", needs: ["vd.dormant_accounts", "vd.mfa_coverage"] }];
function analyze(F) {
  const by = {}; F.forEach((x) => (by[x.id] = x));
  const fail = (i) => by[i] && by[i].status === "fail", chains = CHAINS.filter((c) => c.needs.every(fail)), mem = new Set(); chains.forEach((c) => c.needs.forEach((i) => mem.add(i)));
  const cand = F.filter((x) => x.status === "fail").sort((a, b) => (SEV_W[b.sev] + (mem.has(b.id) ? 1 : 0)) - (SEV_W[a.sev] + (mem.has(a.id) ? 1 : 0)) || EFF[a.effort] - EFF[b.effort] || (a.id < b.id ? -1 : 1));
  const c = { pass: 0, fail: 0, error: 0, manual: 0, not_applicable: 0 }; F.forEach((x) => c[x.status]++);
  const sf = new Set(cand.map((x) => x.sev)); let posture;
  if (sf.has("critical") || sf.has("high") || chains.length) posture = "attention"; else if (sf.has("medium") || sf.has("low")) posture = "improve"; else posture = c.error || c.manual ? "incomplete" : "baseline";
  return { chains: chains.map((x) => x.id), top: cand.slice(0, 5), counts: c, posture };
}
root.VDChecks = { run, analyze, MANUAL };
if (typeof module !== "undefined") module.exports = root.VDChecks;
})(typeof window !== "undefined" ? window : globalThis);
