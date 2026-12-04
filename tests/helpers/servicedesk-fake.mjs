/* TEST-ONLY model of the REAL Service Desk, written from its source (main.py, services.py, missions.py, schemas.py, triage.py) and CHECKED against recorded
   behaviour: tests/sd-golden.test.mjs replays tests/fixtures/sd-golden.json against it case by case, so it cannot silently drift from the recording.
   It speaks HTTP-shaped answers ({status, body}) because that is what the real Service Desk speaks. It is NOT the Service Desk: everything the golden
   file does not cover is not modelled (login, audit hash chain, roi numbers, rate-limit windows, PowerShell, Active Directory, Windows).
   It lives under tests/helpers so production code cannot ship it; tests/edition-boundary.test.mjs enforces that nothing outside tests imports it. */
const EMAIL_RE = /^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}$/, DEVICE_RE = /^[A-Za-z0-9][A-Za-z0-9._#-]{0,62}$/;
const CATEGORIES = ["Identity/Password", "Software/M365", "Hardware/Endpoint", "Network/Connectivity", "Security", "General", "Other"];
const STAFF_CHANNELS = ["Phone", "Walk-up", "Monitoring alert", "Internal escalation"], STAFF = ["technician", "lead"];
const STEP_NAMES = ["Health check", "State verification", "Execution", "Post-check"];
/* Two contracts. "recorded" = the Service Desk exactly as it behaved when sd-golden.json was recorded (free-text claim list, INCLUDING the manager claim); used ONLY by the golden replay, whose fixtures are historical and stay unmodified.
   "current" (default) = the patched backend: the claim must be one of the two structural attestation keys (the attestation record itself is enforced by the real backend and by the B4 gate on our side). */
const VERIFIED_RECORDED = ["Called back on the number on file", "Confirmed by the user's manager", "Verified in person with ID"];
const VERIFIED_CURRENT = ["verified_in_person", "verified_by_phone"];
const L = { email: "User email (UPN)", device: "Computer name / asset tag" };
const f = (k, l, t, o) => ({ k, l, t, o });
const EM = [f("email", L.email, "email")], DV = [f("device", L.device, "device")];
const M = (name, tier, min, self, fields) => ({ name, tier, min, self, fields });
const missionsFor = (VERIFIED) => ({
  1: M("Password Reset", 3, 10, false, [...EM, f("verified", "Requester identity verified by", "select", VERIFIED)]), 2: M("Account Unlock", 1, 8, false, EM), 3: M("MFA Reset & Re-registration", 3, 15, false, EM),
  4: M("Session Invalidation", 3, 6, false, EM), 5: M("User Onboarding", 3, 25, false, [f("name", "Full name", "text"), f("dept", "Department", "text"), f("manager", "Manager email", "email")]),
  6: M("User Offboarding", 3, 25, false, EM), 7: M("Group Access Management", 3, 7, false, [f("email", "User email", "email"), f("group", "Group name", "text"), f("op", "Operation", "select", ["Add", "Remove"])]),
  8: M("Shared Mailbox Delegation", 3, 9, false, [f("mailbox", "Shared mailbox", "email"), f("email", "Delegate email", "email"), f("perm", "Permission", "select", ["FullAccess", "SendAs"])]),
  9: M("Disk Space Emergency Clean", 1, 20, true, DV), 10: M("Print Spooler & Queue Clear", 1, 12, true, DV),
  11: M("Frozen Service Auto-Restart", 1, 10, false, [...DV, f("service", "Service (allow-list only)", "select", ["Spooler", "Dnscache", "wuauserv", "W32Time"])]),
  12: M("BitLocker Key Retrieval", 3, 15, false, DV), 13: M("Approved Software Push", 3, 15, false, [...DV, f("sw", "Software (whitelist)", "select", ["Google Chrome", "Zoom", "7-Zip"])]),
  14: M("Graceful Remote Reboot", 3, 8, false, DV), 15: M("Flush & Register DNS", 1, 6, true, DV), 16: M("DHCP Release & Renew", 1, 8, true, DV), 17: M("Network Adapter Reset", 1, 8, true, DV),
  18: M("M365 Cloud Endpoint Ping", 1, 3, true, []), 19: M("Domain Trust Relationship Fix", 3, 20, false, DV), 20: M("Out-of-Office Auto-Reply", 3, 6, false, [...EM.map((x) => ({ ...x, l: "User email" })), f("msg", "Reply message", "text")]),
});
const REAL_IN_PRODUCTION = [1, 2, 18];
/* triage.py, ported rule by rule (checked by the golden triage cases, including the Arabic and French ones that fall through to General/P4) */
const RULES = [[/ransomware|virus|malware|breach|hacked|phishing|encrypted files/i, "Security", "P1", null, 0.9], [/outage|everyone|all users|whole office|server down|company.?wide|vpn (is )?down/i, "Network/Connectivity", "P1", 18, 0.8],
  [/bitlocker|recovery key|recovery screen/i, "Hardware/Endpoint", "P2", 12, 0.9], [/mfa|authenticator|new phone|lost (my )?phone/i, "Identity/Password", "P2", 3, 0.85], [/locked out|account (is )?locked|too many attempts/i, "Identity/Password", "P2", 2, 0.9],
  [/password|credentials|can.?t (log|sign) ?in|cannot (log|sign) ?in|expired/i, "Identity/Password", "P2", 1, 0.8], [/print|spooler|printer/i, "Hardware/Endpoint", "P3", 10, 0.85], [/disk|storage (is )?full|no space|c: ?drive/i, "Hardware/Endpoint", "P3", 9, 0.85],
  [/169\.254|no ip|dhcp/i, "Network/Connectivity", "P3", 16, 0.8], [/dns|can.?t reach|cannot reach|share (is )?down/i, "Network/Connectivity", "P3", 15, 0.7], [/wi-?fi|internet|network|ethernet/i, "Network/Connectivity", "P3", 17, 0.65],
  [/outlook|teams|office|license|m365|onedrive|mailbox/i, "Software/M365", "P3", null, 0.6], [/how (do|to|can)|request|feature|question/i, "General", "P4", null, 0.7]];
const classify = (t) => { for (const [re, c, p, m, k] of RULES) if (re.test(t)) return { category: c, priority: p, mission: m, confidence: k }; return { category: "General", priority: "P4", mission: null, confidence: 0.3 }; };
const now = () => new Date().toISOString().slice(0, 19).replace("T", " ");
const text = (s, n) => [...String(s)].filter((c) => c >= " " || c === "\n" || c === "\t").join("").trim().slice(0, n);
const res = (status, body) => ({ status, body }), err = (status, detail) => res(status, { detail });
const fieldsErr = (bad) => err(422, "Invalid input: " + [...new Set(bad)].sort().join(", "));
const isStr = (x) => typeof x === "string";

export function createFakeServiceDesk({ production = false, fourEyes = true, seed = !production, contract = "current" } = {}) {
  if (contract !== "current" && contract !== "recorded") throw new Error("unknown contract");
  const MISSIONS = missionsFor(contract === "recorded" ? VERIFIED_RECORDED : VERIFIED_CURRENT);
  const tenants = { default: 1, sousse: 2 };
  const U = { employee: { id: 1, tenant: 1, email: "samer@company.local", name: "Samer Gharbi", role: "employee" }, technician: { id: 2, tenant: 1, email: "amine@company.local", name: "Amine Trabelsi", role: "technician" },
    lead: { id: 3, tenant: 1, email: "rim@company.local", name: "Rim Ben Salah", role: "lead" }, technician2: { id: 4, tenant: 1, email: "tech2@x.local", name: "Tech Two", role: "technician" },
    "other-tenant lead": { id: 5, tenant: 2, email: "boss@sousse.local", name: "Boss Two", role: "lead" } };
  const calls = []; let tid = 0, rid = 0, aid = 0; const tickets = [], runs = [], audit = [];
  const log = (tenant, actor, action, detail, status = "OK") => audit.push({ id: ++aid, tenant, ts: now(), actor, action, detail: String(detail).slice(0, 500), status, hash: "h" + aid });
  if (seed) {
    for (const [name, email, asset, ch, d] of [["Samer Gharbi", "samer@company.local", "DESKTOP-AB123", "Portal", "Outlook keeps saying credentials failed, I think I am locked out."], ["Leila Mansour", "leila@company.local", "PRN-402", "Portal", "Printer is offline, documents stuck in the queue."],
      ["Karim Jlassi", "karim@company.local", "", "Phone", "VPN is down for the whole sales team."], ["Samer Gharbi", "samer@company.local", "", "Portal", "How do I share a calendar with my assistant?"]]) {
      const c = classify(d); tickets.push({ id: ++tid, tenant: 1, name, email, asset, category: c.category, description: d, priority: c.priority, ai_priority: c.priority, ai_mission: c.mission, ai_confidence: c.confidence, status: tid === 4 ? "Resolved" : "Open", channel: ch, created_at: now(), overrides: [] });
    }
    for (let i = 0; i < 11; i++) runs.push({ id: ++rid, tenant: 1, mission: [1, 1, 2, 2, 2, 10, 10, 15, 16, 3, 9][i], target: "seed", params: {}, steps: [], status: "completed", real: false, ticket: null, by: null, created: now(), finished: now() });
  }
  const tick = (t, staff) => { const d = { id: t.id, name: t.name, email: t.email, asset: t.asset, category: t.category, description: t.description, priority: t.priority, status: t.status, channel: t.channel, created_at: t.created_at }; return staff ? { ...d, ai_priority: t.ai_priority, ai_mission: t.ai_mission, ai_confidence: t.ai_confidence, overrides: t.overrides.slice() } : d; };
  const runView = (r) => { const m = MISSIONS[r.mission]; return { id: r.id, mission_id: r.mission, mission_name: m.name, tier: m.tier, status: r.status, steps: r.steps.map((s) => ({ ...s })), params: { ...r.params }, plan: m.name + ": step 3 (" + JSON.stringify(r.params) + ")", ticket_id: r.ticket, dry_run: !r.real, created_at: r.created, finished_at: r.finished, minutes_saved: m.min }; };
  const newSteps = () => STEP_NAMES.map((n, i) => ({ n: i + 1, name: n, status: "pending", detail: "" }));
  const exec = (steps, idxs) => { for (const i of idxs) { steps[i].status = "pass"; steps[i].detail = "ok"; } };
  const validateParams = (m, raw) => {
    const want = Object.fromEntries(m.fields.map((x) => [x.k, x])), keys = Object.keys(raw).sort(), wk = Object.keys(want).sort();
    if (keys.length !== wk.length || keys.some((k, i) => k !== wk[i])) return err(422, "Invalid parameters for this mission");
    const clean = {};
    for (const x of m.fields) {
      if (contract === "current" && x.k === "verified") { /* patched backend: exact string, no trimming, no coercion */ if (typeof raw[x.k] !== "string" || !x.o.includes(raw[x.k])) return err(422, "Invalid value for: " + x.l); clean[x.k] = raw[x.k]; continue; }
      const v = String(raw[x.k]).trim(); if (!v) return err(422, x.l + " is required");
      const ok = x.t === "email" ? v.length <= 254 && EMAIL_RE.test(v) : x.t === "device" ? DEVICE_RE.test(v) : x.t === "select" ? x.o.includes(v) : v.length <= 200 && [...v].every((c) => c >= " " && c !== "\x7f");
      if (!ok) return err(422, "Invalid value for: " + x.l); clean[x.k] = v;
    }
    return { clean };
  };
  const targetOf = (m, p) => { for (const k of ["email", "device", "mailbox", "name"]) if (p[k]) return p[k].toLowerCase(); return m.name.toLowerCase(); };
  const ticketModel = (b, bad = []) => { if (!isObj(b)) return ["body"]; for (const k of Object.keys(b)) if (!["description", "asset", "category", "requester_name", "requester_email", "channel"].includes(k)) bad.push(k);
    if (!isStr(b.description) || b.description.length < 5 || b.description.length > 2000) bad.push("description"); for (const [k, n] of [["asset", 64], ["category", 40], ["requester_name", 100], ["requester_email", 254], ["channel", 30]]) if (k in b && b[k] !== null && (!isStr(b[k]) || b[k].length > n)) bad.push(k); return bad; };
  const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
  const handle = (who, method, path, body, { csrf = true } = {}) => {
    calls.push({ who, method, path });
    path = path.split("?")[0]; const u = who === "none" || who == null ? null : U[who];
    if (path.startsWith("/api/") && method !== "GET" && !csrf) return err(403, "Cross-site request blocked");
    let m; const route = (re) => (m = re.exec(path));
    const needAuth = () => (u ? null : err(401, "Not authenticated"));
    const needRole = (roles) => { if (!roles.includes(u.role)) { log(u.tenant, u.email, "ACCESS_DENIED", path + " role=" + u.role, "DENIED"); return err(403, "Forbidden"); } return null; };
    const intId = (s) => (/^\d+$/.test(s) ? Number(s) : null);
    if (route(/^\/api\/tickets$/) && method === "GET") { const a = needAuth(); if (a) return a; const staff = STAFF.includes(u.role);
      return res(200, { tickets: tickets.filter((t) => t.tenant === u.tenant && (staff || t.email === u.email)).sort((a, b) => b.id - a.id).slice(0, staff ? 500 : 200).map((t) => tick(t, staff)) }); }
    if (route(/^\/api\/tickets$/) && method === "POST") { const a = needAuth(); if (a) return a; const bad = ticketModel(body); if (bad.length) return fieldsErr(bad);
      const staff = STAFF.includes(u.role); let name, email, ch;
      if (staff) { name = text(body.requester_name || "", 100); email = (body.requester_email || "").trim().toLowerCase(); ch = body.channel; if (!name || !EMAIL_RE.test(email)) return err(422, "Requester name and a valid email are required"); if (!STAFF_CHANNELS.includes(ch)) return err(422, "Invalid channel"); } else { name = u.name; email = u.email; ch = "Portal"; }
      const desc = text(body.description, 2000); if (desc.length < (staff ? 5 : 10)) return err(422, "Please describe the problem");
      const asset = (body.asset || "").trim(); if (asset && !DEVICE_RE.test(asset)) return err(422, "Invalid computer name / asset tag");
      const c = classify(desc), cat = CATEGORIES.includes(body.category) ? body.category : c.category;
      const t = { id: ++tid, tenant: u.tenant, name, email, asset, category: cat, description: desc, priority: c.priority, ai_priority: c.priority, ai_mission: c.mission, ai_confidence: c.confidence, status: "Open", channel: ch, created_at: now(), overrides: [] };
      tickets.push(t); log(u.tenant, u.email, "TICKET_CREATED", "#" + t.id + " via " + ch); return res(201, { ticket: tick(t, staff) }); }
    if (route(/^\/api\/tickets\/([^/]+)\/(priority|status)$/) && ((m[2] === "priority" && method === "PATCH") || (m[2] === "status" && method === "POST"))) {
      const a = needAuth(); if (a) return a; const r = needRole(STAFF); if (r) return r; const kind = m[2], id = intId(m[1]);
      const bad = []; if (!isObj(body)) bad.push("body"); else { for (const k of Object.keys(body)) if (!(kind === "priority" ? ["priority", "reason"] : ["status"]).includes(k)) bad.push(k);
        if (kind === "priority") { if (!["P1", "P2", "P3", "P4"].includes(body.priority)) bad.push("priority"); if (!isStr(body.reason) || body.reason.length < 3 || body.reason.length > 300) bad.push("reason"); } else if (!["Open", "Resolved"].includes(body.status)) bad.push("status"); }
      if (bad.length) return fieldsErr(bad); const t = id === null ? null : tickets.find((x) => x.id === id && x.tenant === u.tenant); if (!t) return err(404, id === null ? "Not found" : "Ticket not found");
      if (kind === "priority") { const reason = text(body.reason, 300); if (reason.length < 3) return err(422, "A reason is required"); if (t.priority === body.priority) return err(409, "Priority unchanged"); t.overrides.push(t.priority + " to " + body.priority + " by " + u.name + ": " + reason); t.priority = body.priority; log(u.tenant, u.email, "PRIORITY_OVERRIDE", "#" + id); }
      else { t.status = body.status; log(u.tenant, u.email, "TICKET_STATUS", "#" + id + " is now " + body.status); } return res(200, { ticket: tick(t, true) }); }
    if (route(/^\/api\/runs$/) && method === "POST") { const a = needAuth(); if (a) return a;
      const bad = []; if (!isObj(body)) bad.push("body"); else { for (const k of Object.keys(body)) if (!["mission_id", "params", "ticket_id", "demo_outcome"].includes(k)) bad.push(k);
        if (!Number.isInteger(body.mission_id) || body.mission_id < 1 || body.mission_id > 1000) bad.push("mission_id"); if ("params" in body && !(isObj(body.params) && Object.values(body.params).every(isStr))) bad.push("params");
        if (body.ticket_id != null && !(Number.isInteger(body.ticket_id) && body.ticket_id >= 1)) bad.push("ticket_id"); if ("demo_outcome" in body && !["ok", "1", "2", "3", "4"].includes(body.demo_outcome)) bad.push("demo_outcome"); }
      if (bad.length) return fieldsErr(bad); const mm = MISSIONS[body.mission_id]; if (!mm) return err(404, "Unknown mission"); const staff = STAFF.includes(u.role);
      if (!staff && !mm.self) return err(403, "A technician must run this mission"); const ticket = staff ? body.ticket_id ?? null : null;
      const v = validateParams(mm, body.params || {}); if (v.status) return v; const real = production && REAL_IN_PRODUCTION.includes(body.mission_id);
      if (production && !real) return err(501, "This mission has no real executor yet (available in DEMO mode only).");
      if (real && mm.tier === 3 && ticket === null) return err(422, "Link a ticket to this request first (every real Tier 3 action needs a ticket).");
      if (ticket !== null && !tickets.find((x) => x.id === ticket && x.tenant === u.tenant)) return err(404, "Ticket not found");
      const target = targetOf(mm, v.clean), recent = runs.filter((r) => r.tenant === u.tenant && r.mission === body.mission_id && r.target === target && r.status !== "rejected" && r.seededNot !== true).length;
      if (recent >= 3) return err(429, "Too many runs of this mission on the same target. Try again in 15 minutes.");
      const r = { id: ++rid, tenant: u.tenant, mission: body.mission_id, target, params: v.clean, steps: newSteps(), status: "running", real, ticket, by: u.id, created: now(), finished: null }; runs.push(r); log(u.tenant, u.email, "MISSION_START", "run#" + r.id);
      exec(r.steps, [0, 1]); if (mm.tier === 3) r.status = "awaiting_approval"; else { exec(r.steps, [2, 3]); r.status = "completed"; r.finished = now(); } log(u.tenant, u.email, r.status === "completed" ? "MISSION_DONE" : "MISSION_AWAITING_APPROVAL", "run#" + r.id);
      return res(201, { run: runView(r) }); }
    if (route(/^\/api\/runs\/([^/]+)$/) && method === "GET") { const a = needAuth(); if (a) return a; const id = intId(m[1]); const r = id === null ? null : runs.find((x) => x.id === id && x.tenant === u.tenant);
      if (id === null) return err(404, "Not found"); if (!r || (!STAFF.includes(u.role) && r.by !== u.id)) return err(404, "Run not found"); return res(200, { run: runView(r) }); }
    if (route(/^\/api\/runs\/([^/]+)\/(approve|reject)$/) && method === "POST") { const a = needAuth(); if (a) return a; const rr = needRole(STAFF); if (rr) return rr; const id = intId(m[1]); if (id === null) return err(404, "Not found");
      const r = runs.find((x) => x.id === id && x.tenant === u.tenant); if (!r) return err(404, "Run not found"); if (r.status !== "awaiting_approval") return err(409, "This run is not waiting for approval");
      if (m[2] === "reject") { r.steps.slice(2).forEach((s) => { s.status = "skipped"; }); r.status = "rejected"; r.approver = u.id; r.finished = now(); log(u.tenant, u.email, "MISSION_REJECTED", "run#" + id, "REJECTED"); return res(200, { run: runView(r) }); }
      if (fourEyes && r.by === u.id) return err(403, "Four-eyes rule: another technician must approve this run");
      r.approver = u.id; log(u.tenant, u.email, "MISSION_APPROVED", "run#" + id); exec(r.steps, [2, 3]); r.status = "completed"; r.finished = now(); log(u.tenant, u.email, "MISSION_DONE", "run#" + id);
      const out = runView(r); if (r.real && r.mission === 1) out.secret = { label: "Temporary password", value: "x".repeat(16), shown_once: true }; return res(200, { run: out }); }
    if (route(/^\/api\/audit$/) && method === "GET") { const a = needAuth(); if (a) return a; const r = needRole(STAFF); if (r) return r; return res(200, { entries: audit.filter((e) => e.tenant === u.tenant).slice(-60).reverse().map(({ tenant, ...e }) => e) }); }
    if (route(/^\/api\/audit\/verify$/) && method === "GET") { const a = needAuth(); if (a) return a; const r = needRole(STAFF); if (r) return r; const n = audit.filter((e) => e.tenant === u.tenant).length; return res(200, { ok: true, checked: n, broken_at: null, head: n ? "h" : null }); }
    if (route(/^\/api\/reports\/roi$/) && method === "GET") { const a = needAuth(); if (a) return a; const r = needRole(["lead"]); if (r) return r; return res(200, { minutes_saved: 0, runs: 0, tier1_runs: 0, tickets_total: 0, open_by_priority: {}, per_mission: [] }); }
    return res(404, "Not Found");
  };
  return {
    handle, calls, users: U, tenants,
    transport: (who = "technician", tenantSlug = U[who] && U[who].tenant === 2 ? "sousse" : "default") => ({ tenantSlug, request: async (method, path, body) => handle(who, method, path, body) }),
    _tickets: () => tickets.map((t) => ({ ...t })), _runs: () => runs.map((r) => ({ ...r })), _approveAs: (who, id) => handle(who, "POST", "/api/runs/" + id + "/approve"),
  };
}
