"use strict";
/* VeloDesk IT - frontend. Talks to the server for EVERYTHING that matters.
   Hiding a screen here is cosmetic: the server enforces roles and returns 403. */

/* ---------- tiny DOM helper: data always goes through textContent, never innerHTML ---------- */
function h(tag, props) {
  const e = document.createElement(tag);
  for (const k in (props || {})) {
    const v = props[k];
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.slice(0, 2) === "on") e.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (let i = 2; i < arguments.length; i++) {
    [].concat(arguments[i]).forEach(c => {
      if (c == null || c === false) return;
      e.append(c.nodeType ? c : document.createTextNode(String(c)));
    });
  }
  return e;
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
const STAFF = ["technician", "lead"];
const CATS = { A: "A - Identity & Microsoft 365", B: "B - Endpoint & system health", C: "C - Network & connectivity" };
const root = document.getElementById("app");

/* ---------- state ---------- */
const S = { user: null, demo: false, view: "queue", tickets: [], sel: null, missions: [], mission: null, prefill: {}, audit: [], roi: null };

let toastT;
function toast(msg) {
  document.querySelectorAll(".toast").forEach(n => n.remove());
  const t = h("div", { class: "toast", text: msg });
  document.body.append(t);
  clearTimeout(toastT);
  toastT = setTimeout(() => t.remove(), 4000);
}

/* ---------- API ---------- */
async function api(method, path, body) {
  const opts = { method, credentials: "same-origin", headers: { "X-Requested-With": "VeloDesk" } };
  if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
  let res;
  try { res = await fetch(path, opts); } catch (e) { throw new Error("Cannot reach the server"); }
  let data = null;
  try { data = await res.json(); } catch (e) { /* empty body */ }
  if (res.status === 401 && path !== "/api/login") { S.user = null; render(); throw new Error("Session expired, please sign in again"); }
  if (!res.ok) throw new Error((data && data.detail) || ("Error " + res.status));
  return data;
}
const fail = e => toast(e.message || String(e));

/* ---------- boot / navigation ---------- */
async function enter(data) {
  S.user = data.user; S.demo = data.demo;
  S.view = STAFF.indexOf(S.user.role) >= 0 ? "queue" : "portal";
  S.sel = null; S.mission = null;
  await Promise.all([loadTickets(), loadMissions()]);
  render();
}
async function loadTickets() { S.tickets = (await api("GET", "/api/tickets")).tickets; }
async function loadMissions() { S.missions = (await api("GET", "/api/missions")).missions; }
const mById = id => S.missions.find(m => m.id === id);

async function go(view) {
  S.view = view;
  try {
    if (view === "queue") await loadTickets();
    if (view === "audit") S.audit = (await api("GET", "/api/audit?limit=200")).entries;
    if (view === "roi") S.roi = await api("GET", "/api/reports/roi");
  } catch (e) { fail(e); }
  render();
}

/* ---------- render ---------- */
function render() {
  root.textContent = "";
  if (!S.user) return root.append(viewLogin());
  root.append(topbar());
  root.append(STAFF.indexOf(S.user.role) < 0 ? viewEmployee() : viewStaff());
}

function topbar() {
  return h("div", { class: "top" },
    h("div", { class: "logo" }, "Velo", h("b", { text: "Desk" }), " IT"),
    S.demo ? h("span", { class: "badge demo", text: "DEMO MODE - simulated actions" }) : h("span", { class: "badge p1", text: "LIVE - real execution" }),
    h("div", { class: "spacer" }),
    h("span", { class: "muted small", text: S.user.name }),
    h("span", { class: "badge st", text: S.user.role }),
    h("button", { text: "Sign out", onclick: async () => { try { await api("POST", "/api/logout"); } catch (e) { /* ignore */ } S.user = null; render(); } }));
}

/* ----- login ----- */
function viewLogin() {
  const email = h("input", { type: "email", placeholder: "you@company.com", autocomplete: "username" });
  const pw = h("input", { type: "password", placeholder: "Password", autocomplete: "current-password" });
  const site = h("input", { placeholder: "default", autocomplete: "off", maxlength: "40" });
  const err = h("div", { class: "err" });
  const btn = h("button", { class: "primary", text: "Sign in", style: "width:100%;margin-top:14px" });
  async function submit() {
    err.textContent = ""; btn.disabled = true;
    try {
      const body = { email: email.value.trim(), password: pw.value };
      if (site.value.trim()) body.tenant = site.value.trim().toLowerCase();
      await enter(await api("POST", "/api/login", body));
    }
    catch (e) { err.textContent = e.message; btn.disabled = false; pw.value = ""; }
  }
  btn.addEventListener("click", submit);
  [email, pw, site].forEach(i => i.addEventListener("keydown", e => { if (e.key === "Enter") submit(); }));
  return h("div", { class: "login" },
    h("div", { class: "logo", style: "font-size:30px" }, "Velo", h("b", { text: "Desk" }), " IT"),
    h("p", { class: "muted", text: "One website, two faces: the interface adapts to your role." }),
    h("div", { class: "card loginbox" },
      h("label", { text: "Email" }), email, h("label", { text: "Password" }), pw,
      h("label", { text: "Site / plant code (optional)" }), site, err, btn,
      h("div", { class: "hint" }, "First start: the demo passwords are printed once in the server console. ",
        "Lost them? ", h("code", { text: "python -m backend.database reset-password EMAIL" }))));
}

/* ----- démarche timeline (animates a run that the server already executed) ----- */
function stepNode(i, name) {
  return h("div", { class: "step" }, h("div", { class: "dot" }),
    h("div", null, h("div", { class: "nm", text: (i + 1) + ". " + name }), h("div", { class: "dt", text: "Pending" })));
}
function setStep(node, cls, detail) { node.className = "step " + cls; node.querySelector(".dt").textContent = detail; }

/* One-time secret (for example a temporary password). It lives only in this panel and in the one HTTP response. */
function secretPanel(secret) {
  const MASK = "\u2022".repeat(16);
  let shown = false;
  const val = h("code", { class: "secret", text: MASK });
  const panel = h("div", { class: "approve" },
    h("h3", { text: secret.label + " (shown once)" }), val,
    h("div", { class: "row", style: "margin-top:10px" },
      h("button", { text: "Show", onclick: e => { shown = !shown; val.textContent = shown ? secret.value : MASK; e.target.textContent = shown ? "Hide" : "Show"; } }),
      h("button", { text: "Copy", onclick: async () => { try { await navigator.clipboard.writeText(secret.value); toast("Copied. Clear this panel after you hand it over."); } catch (e) { toast("Copy failed: show it and copy by hand."); } } }),
      h("button", { class: "danger", text: "Clear now", onclick: () => { secret.value = ""; panel.remove(); } })),
    h("div", { class: "small muted", style: "margin-top:8px", text: "Give it to the user through a different channel than the ticket (phone call or in person). The user must change it at the next sign-in. It is not stored anywhere and cannot be shown again; if it is lost, run the reset again. This panel clears itself after 2 minutes." }));
  setTimeout(() => { secret.value = ""; panel.remove(); }, 120000);
  return panel;
}

async function playRun(run, box, from) {
  box.textContent = "";
  const nodes = run.steps.map((s, i) => stepNode(i, s.name));
  box.append(h("div", { class: "tl" }, nodes));
  const res = h("div"); box.append(res);
  for (let i = 0; i < run.steps.length; i++) {
    const s = run.steps[i], n = nodes[i];
    if (s.status === "pending") { setStep(n, "", "Pending"); continue; }
    if (s.status === "skipped") { setStep(n, "", "Skipped"); continue; }
    if (i >= from) { setStep(n, "running", "Running..."); await sleep(550); }
    setStep(n, s.status === "pass" ? "pass" : "fail", s.detail);
  }
  if (run.status === "awaiting_approval") {
    const canApprove = STAFF.indexOf(S.user.role) >= 0;
    const act = path => async () => {
      panel.querySelectorAll("button").forEach(b => b.disabled = true);
      try { await playRun((await api("POST", "/api/runs/" + run.id + "/" + path)).run, box, 2); }
      catch (e) { fail(e); panel.querySelectorAll("button").forEach(b => b.disabled = !canApprove); }
    };
    const panel = h("div", { class: "approve" },
      h("h3", { text: "Tier 3 - technician approval required" }),
      h("div", { text: "Planned action: " + run.plan }),
      h("div", { class: "small muted", text: canApprove ? "Checks 1-2 passed. Nothing has been changed yet." : "A technician will review this request." }),
      h("div", { class: "row", style: "margin-top:10px" },
        h("button", { class: "ok", text: "Approve & Execute", disabled: canApprove ? null : "disabled", onclick: act("approve") }),
        h("button", { class: "danger", text: "Reject", disabled: canApprove ? null : "disabled", onclick: act("reject") })));
    res.append(panel);
  } else if (run.status === "precheck_ok") {
    res.append(h("div", { class: "ai", text: "Pre-check passed (read-only). Nothing was changed. You can now run the mission." + (run.dry_run ? " (Simulation)" : "") }));
  } else if (run.status === "failed") {
    res.append(h("div", { class: "warnbox", text: "Stopped. Nothing after the failed step was executed." }));
  } else if (run.status === "rejected") {
    res.append(h("div", { class: "warnbox", text: "Rejected. No change was made." }));
  } else {
    res.append(h("div", { class: "ai", text: "Done. Approx. " + run.minutes_saved + " minutes of manual work saved." + (run.dry_run ? " (Simulation: no real system was touched.)" : "") }));
  }
  if (run.secret) { res.append(secretPanel(run.secret)); }
}

/* ----- employee portal ----- */
function viewEmployee() {
  const me = S.user, f = {};
  const sugBox = h("div"), runBox = h("div");
  const field = (label, el) => h("div", null, h("label", { text: label }), el);
  f.asset = h("input", { placeholder: "e.g. DESKTOP-AB123 or #402 (optional)" });
  f.cat = h("select", null, ["Auto-detect", "Identity/Password", "Software/M365", "Hardware/Endpoint", "Network/Connectivity", "Other"].map(c => h("option", { text: c })));
  f.desc = h("textarea", { placeholder: "Tell us what is wrong, e.g. \"My Outlook won't sync\" or \"I need a password reset\"", maxlength: "2000" });

  let seq = 0;
  async function suggest() {
    const text = f.desc.value.trim(), mine = ++seq;
    if (text.length < 8) { sugBox.textContent = ""; return; }
    let r; try { r = await api("GET", "/api/suggest?text=" + encodeURIComponent(text)); } catch (e) { return; }
    if (mine !== seq) return;
    sugBox.textContent = "";
    const box = h("div", { class: "ai" }, h("b", { text: "Instant suggestion" }),
      h("div", { class: "small muted", text: "Category: " + r.category + " - the AI will set the priority when you submit." }));
    if (r.mission) {
      box.append(h("div", { style: "margin:8px 0", text: "This looks like it can be fixed automatically: " + r.mission.name + "." }));
      const m = mById(r.mission.id);
      const btn = h("button", { class: "primary", text: "Fix it now", onclick: async () => {
        const params = {};
        for (const fd of (m ? m.fields : [])) {
          if (fd.k === "device") params.device = f.asset.value.trim();
          else if (fd.t === "select") params[fd.k] = fd.o[0];
        }
        if (m && m.fields.some(x => x.k === "device") && !params.device) return toast("Enter your computer number first.");
        btn.disabled = true;
        try { await playRun((await api("POST", "/api/runs", { mission_id: m.id, params })).run, runBox, 0); toast("Not solved? Submit the ticket below."); }
        catch (e) { fail(e); btn.disabled = false; }
      } });
      if (m) box.append(btn);
    } else if (r.needs_technician) {
      box.append(h("div", { style: "margin-top:8px", text: "This needs a technician. Submit the ticket and we will handle it." }));
    }
    sugBox.append(box);
  }
  let deb; f.desc.addEventListener("input", () => { clearTimeout(deb); deb = setTimeout(suggest, 500); });

  const errBox = h("div", { class: "err" });
  const submit = h("button", { class: "primary", text: "Submit ticket", onclick: async () => {
    errBox.textContent = "";
    const body = { description: f.desc.value.trim(), asset: f.asset.value.trim() };
    if (f.cat.value !== "Auto-detect") body.category = f.cat.value;
    if (body.description.length < 10) { errBox.textContent = "Please describe the problem (at least 10 characters)."; return; }
    submit.disabled = true;
    try {
      const t = (await api("POST", "/api/tickets", body)).ticket;
      toast("Ticket #" + t.id + " sent. Priority set automatically: " + t.priority);
      await loadTickets(); render();
    } catch (e) { errBox.textContent = e.message; submit.disabled = false; }
  } });

  const list = S.tickets.length ? h("table", null,
    h("tr", null, ["#", "Issue", "Status", "Sent (UTC)"].map(x => h("th", { text: x }))),
    S.tickets.map(t => h("tr", null, h("td", { text: t.id }), h("td", { text: t.description }),
      h("td", null, h("span", { class: "badge " + (t.status === "Resolved" ? "t1" : "st"), text: t.status })),
      h("td", { class: "muted small", text: t.created_at })))) : h("p", { class: "muted", text: "No tickets yet." });

  return h("div", { class: "center" },
    h("div", { class: "card" }, h("h2", { text: "How can we help you today?" }),
      h("p", { class: "muted small", text: "Signed in as " + me.name + " (" + me.email + ")" }),
      h("div", { class: "row" }, field("Computer number / asset tag", f.asset), field("Issue category", f.cat)),
      field("Describe the problem", f.desc), sugBox, runBox, errBox,
      h("div", { style: "margin-top:12px" }, submit),
      h("p", { class: "small muted", text: "Tip: never type your password in a ticket." })),
    h("div", { class: "card", style: "margin-top:16px" }, h("h2", { text: "My tickets" }), list));
}

/* ----- staff shell ----- */
function viewStaff() {
  const items = [["queue", "Ticket queue"], ["new", "New ticket"], ["missions", "Missions"], ["audit", "Audit log"]];
  if (S.user.role === "lead") items.push(["roi", "Reports & ROI"]);
  const views = { queue: vQueue, new: vNew, missions: vMissions, audit: vAudit, roi: vRoi };
  return h("div", { class: "shell" },
    h("div", { class: "side" }, items.map(([k, l]) => h("button", { class: S.view === k ? "on" : "", text: l, onclick: () => go(k) }))),
    h("div", { class: "main" }, (views[S.view] || vQueue)()));
}
const priBadge = p => h("span", { class: "badge " + p.toLowerCase(), text: p });
const statusBadge = s => h("span", { class: "badge " + (s === "Resolved" ? "t1" : "st"), text: s });

function vQueue() {
  const order = { P1: 1, P2: 2, P3: 3, P4: 4 };
  const rows = S.tickets.slice().sort((a, b) => (a.status === "Resolved") - (b.status === "Resolved") || order[a.priority] - order[b.priority] || b.id - a.id);
  const open = S.tickets.filter(t => t.status !== "Resolved");
  const kpi = h("div", { class: "kpi" }, ["P1", "P2", "P3", "P4"].map(p =>
    h("div", { class: "card" }, h("div", { class: "muted small", text: "Open " + p }), h("div", { class: "v", text: open.filter(t => t.priority === p).length }))));
  const table = h("table", null, h("tr", null, ["#", "Priority", "Requester", "Issue", "Category", "Status"].map(x => h("th", { text: x }))),
    rows.map(t => h("tr", { class: "click" + (S.sel === t.id ? " sel" : ""), onclick: () => { S.sel = t.id; render(); } },
      h("td", { text: t.id }), h("td", null, priBadge(t.priority)), h("td", { text: t.name }),
      h("td", { text: t.description.length > 60 ? t.description.slice(0, 60) + "..." : t.description }),
      h("td", { class: "muted small", text: t.category }), h("td", null, statusBadge(t.status)))));
  return h("div", null, h("h2", { text: "Ticket queue" }), kpi,
    h("div", { class: "grid2" }, h("div", { class: "card", style: "overflow-x:auto" }, table), detail()));
}

function detail() {
  const t = S.tickets.find(x => x.id === S.sel);
  if (!t) return h("div", { class: "card muted", text: "Select a ticket to see the AI analysis." });
  const m = t.ai_mission ? mById(t.ai_mission) : null;
  const ai = h("div", { class: "ai" }, h("b", { text: "AI triage" }),
    h("div", { class: "small", text: "Suggested priority: " + t.ai_priority + "  |  Confidence: " + Math.round(t.ai_confidence * 100) + "%" }),
    h("div", { class: "small muted", text: "Suggestion only. The technician decides." }));
  if (m) {
    ai.append(h("div", { style: "margin-top:8px" }, "Suggested mission: " + m.name + " ", h("span", { class: "badge " + (m.tier === 1 ? "t1" : "t3"), text: "Tier " + m.tier })));
    ai.append(h("button", { class: "primary", style: "margin-top:8px", text: "Open in Mission Launcher", onclick: () => {
      S.mission = m.id; S.prefill = { email: t.email, device: t.asset, ticket: t.id }; go("missions"); } }));
  } else ai.append(h("div", { class: "small muted", style: "margin-top:6px", text: "No automated mission matches. Handle manually." }));
  const sel = h("select", null, ["P1", "P2", "P3", "P4"].map(p => h("option", { value: p, text: p + ({ P1: " - Critical", P2: " - High", P3: " - Medium", P4: " - Low" })[p], selected: p === t.priority ? "selected" : null })));
  const why = h("input", { placeholder: "Reason for the change (required)", maxlength: "300" });
  return h("div", { class: "card" }, h("h3", { text: "#" + t.id + " - " + t.name }),
    h("div", { class: "small muted", text: t.email + (t.asset ? "  |  " + t.asset : "") + "  |  via " + t.channel + "  |  " + t.created_at + " UTC" }),
    h("p", { text: t.description }), ai,
    h("label", { text: "Priority (manual override)" }), sel, h("label", { text: "Reason" }), why,
    h("div", { class: "row", style: "margin-top:10px" },
      h("button", { text: "Save priority", onclick: async () => {
        if (sel.value === t.priority) return toast("Priority unchanged.");
        if (why.value.trim().length < 3) return toast("Please give a reason.");
        try { await api("PATCH", "/api/tickets/" + t.id + "/priority", { priority: sel.value, reason: why.value.trim() }); await loadTickets(); render(); } catch (e) { fail(e); }
      } }),
      h("button", { class: "ok", text: t.status === "Resolved" ? "Reopen" : "Mark resolved", onclick: async () => {
        try { await api("POST", "/api/tickets/" + t.id + "/status", { status: t.status === "Resolved" ? "Open" : "Resolved" }); await loadTickets(); render(); } catch (e) { fail(e); }
      } })),
    t.overrides.length ? h("div", { class: "small muted", style: "margin-top:6px" }, t.overrides.map(o => h("div", { text: o }))) : null);
}

function vNew() {
  const f = {
    name: h("input", { placeholder: "Requester name" }), email: h("input", { type: "email", placeholder: "requester@company.com" }),
    asset: h("input", { placeholder: "Computer / asset tag (optional)" }),
    ch: h("select", null, ["Phone", "Walk-up", "Monitoring alert", "Internal escalation"].map(x => h("option", { text: x }))),
    desc: h("textarea", { placeholder: "What is the issue?", maxlength: "2000" })
  };
  const err = h("div", { class: "err" });
  return h("div", { class: "card", style: "max-width:720px" }, h("h2", { text: "Create a ticket for someone" }),
    h("p", { class: "muted small", text: "For phone calls, walk-ups and monitoring alerts. The AI sets the priority the same way." }),
    h("label", { text: "Channel" }), f.ch,
    h("div", { class: "row" }, h("div", null, h("label", { text: "Requester" }), f.name), h("div", null, h("label", { text: "Email" }), f.email)),
    h("label", { text: "Asset tag" }), f.asset, h("label", { text: "Description" }), f.desc, err,
    h("div", { style: "margin-top:12px" }, h("button", { class: "primary", text: "Create ticket", onclick: async () => {
      err.textContent = "";
      try {
        const t = (await api("POST", "/api/tickets", { description: f.desc.value.trim(), asset: f.asset.value.trim(),
          requester_name: f.name.value.trim(), requester_email: f.email.value.trim(), channel: f.ch.value })).ticket;
        S.sel = t.id; toast("Ticket #" + t.id + " created, priority " + t.priority); await go("queue");
      } catch (e) { err.textContent = e.message; }
    } })));
}

function vMissions() {
  const cur = S.mission ? mById(S.mission) : null;
  const list = h("div");
  ["A", "B", "C"].forEach(c => {
    list.append(h("div", { class: "catgrp", text: CATS[c] }));
    S.missions.filter(m => m.cat === c).forEach(m => list.append(
      h("div", { class: "mi" + (cur && cur.id === m.id ? " on" : ""), onclick: () => { S.mission = m.id; S.prefill = {}; render(); } },
        h("span", { text: m.id + ". " + m.name }), h("span", { class: "badge " + (m.tier === 1 ? "t1" : "t3"), text: "Tier " + m.tier }))));
  });
  return h("div", null, h("h2", { text: "Mission launcher" }),
    h("p", { class: "muted small", text: "Every mission follows the 4-step démarche: Health check, State verification, Execution, Post-check. Tier 1 runs automatically; Tier 3 pauses for 1-click technician approval." }),
    h("div", { class: "grid2" }, h("div", { class: "card" }, list), cur ? runnerPanel(cur) : h("div", { class: "card muted", text: "Choose a mission on the left." })));
}

/* Identity attestation (the ONLY identity evidence the server accepts): a structural choice recorded per ticket. A phone attestation needs the warning confirmed first. */
const ATTEST_LABELS = { verified_in_person: "Verified in person (ID checked)", verified_by_phone: "Verified by phone (call-back)" };
const PHONE_WARNING = "A phone call is the weakest proof of identity: an attacker can imitate a voice or a number. Call back ONLY on a number already recorded in the directory, never one the caller gives you, and stop if anything feels wrong.\n\nDo you confirm you have read this?";
async function recordAttestation(ticketId, choice) {
  const cur = (await api("GET", "/api/tickets/" + ticketId + "/attestation")).attestation;
  if (cur) { if (cur.choice !== choice) throw new Error("This ticket already has a recorded attestation (" + (ATTEST_LABELS[cur.choice] || cur.choice) + "); it cannot be changed."); return; }
  if (choice === "verified_by_phone") {
    if (!window.confirm(PHONE_WARNING)) throw new Error("Phone attestation cancelled: the warning was not confirmed.");
    await api("POST", "/api/tickets/" + ticketId + "/warning-seen", { version: "1" });
  }
  await api("POST", "/api/tickets/" + ticketId + "/attestation", { choice });
}

function runnerPanel(m) {
  const inputs = {};
  const fields = m.fields.map(fd => {
    const el = fd.t === "attest" ? h("select", null, fd.o.map(o => h("option", { value: o, text: ATTEST_LABELS[o] || o })))
      : fd.t === "select" ? h("select", null, fd.o.map(o => h("option", { text: o })))
      : h("input", { placeholder: fd.ph || "", value: S.prefill[fd.k] || "", maxlength: "200" });
    inputs[fd.k] = el; return h("div", null, h("label", { text: fd.l }), el);
  });
  const out = S.demo ? h("select", null, [["ok", "Everything succeeds"], ["1", "Fail at step 1 (unreachable)"], ["2", "Fail at step 2 (not found)"],
    ["3", "Fail at step 3 (rejected)"], ["4", "Fail at step 4 (not confirmed)"]].map(([v, l]) => h("option", { value: v, text: l }))) : null;
  const box = h("div");
  const collect = () => {
    const params = {}; let missing = false;
    m.fields.forEach(fd => { params[fd.k] = inputs[fd.k].value.trim(); if (!params[fd.k]) missing = true; });
    return missing ? null : params;
  };
  const pre = h("button", { text: "Pre-check only (read-only)", style: "margin-left:8px", onclick: async () => {
    const params = collect(); if (!params) return toast("Please fill in all fields.");
    pre.disabled = true;
    try {
      const d = await api("POST", "/api/diagnose", { mission_id: m.id, params, demo_outcome: out ? out.value : "ok" });
      const steps = d.steps.concat(m.fields ? [{ name: "Execution", status: "pending", detail: "" }, { name: "Post-check", status: "pending", detail: "" }] : []);
      await playRun({ steps, status: d.ok ? "precheck_ok" : "failed", dry_run: d.dry_run }, box, 0);
    } catch (e) { fail(e); }
    pre.disabled = false;
  } });
  const run = h("button", { class: "primary", text: m.tier === 1 ? "Run now" : "Run diagnostics & request approval", onclick: async () => {
    const params = collect();
    if (!params) return toast("Please fill in all fields.");
    run.disabled = true;
    try {
      const body = { mission_id: m.id, params, demo_outcome: out ? out.value : "ok" };
      if (S.prefill.ticket) body.ticket_id = S.prefill.ticket;
      const ak = (m.fields.find(fd => fd.t === "attest") || {}).k;
      if (ak) { if (!body.ticket_id) { run.disabled = false; return toast("Open this mission from a ticket: an identity attestation is recorded per ticket."); } await recordAttestation(body.ticket_id, params[ak]); }
      await playRun((await api("POST", "/api/runs", body)).run, box, 0);
    } catch (e) { fail(e); }
    run.disabled = false;
  } });
  return h("div", { class: "card" }, h("h3", { text: m.name }),
    h("span", { class: "badge " + (m.tier === 1 ? "t1" : "t3"), text: m.tier === 1 ? "Tier 1 - auto-run" : "Tier 3 - technician approval" }),
    h("div", { class: "small muted", style: "margin-top:6px", text: "Use case: " + m.use }),
    h("div", { class: "small muted", text: "Executor: " + m.executor }), fields,
    out ? [h("label", { text: "Demo outcome (to preview the failure view)" }), out] : null,
    h("div", { style: "margin-top:12px" }, run, pre), box);
}

function vAudit() {
  const res = h("div", { class: "small", style: "margin:8px 0" });
  const rows = S.audit.map(r => h("tr", null, h("td", { text: r.id }), h("td", { class: "small", text: r.ts }), h("td", { class: "small", text: r.actor }),
    h("td", null, h("span", { class: "badge st", text: r.action })), h("td", { class: "small", text: r.detail }),
    h("td", null, h("span", { class: "badge " + (r.status === "OK" ? "t1" : "p1"), text: r.status })), h("td", { class: "hash", text: r.hash.slice(0, 16) + "..." })));
  return h("div", null, h("h2", { text: "Audit log (HMAC-SHA256 hash chain)" }),
    h("p", { class: "muted small", text: "Each entry's hash covers its content plus the previous hash, keyed with a server secret. The database refuses edits and deletes; any tampering breaks the chain." }),
    h("button", { text: "Verify chain", onclick: async () => {
      try {
        const v = await api("GET", "/api/audit/verify");
        res.textContent = v.ok ? "Chain intact: " + v.checked + " entries verified. Head: " + (v.head || "").slice(0, 16) + "..." : "Chain BROKEN at entry #" + v.broken_at;
        res.style.color = v.ok ? "var(--ok)" : "var(--bad)";
      } catch (e) { fail(e); }
    } }), res,
    h("div", { class: "card", style: "overflow-x:auto" }, rows.length ? h("table", null,
      h("tr", null, ["#", "Time (UTC)", "Actor", "Action", "Detail", "Status", "Hash"].map(x => h("th", { text: x }))), rows) : h("p", { class: "muted", text: "No entries yet." })));
}

function vRoi() {
  const r = S.roi; if (!r) return h("p", { class: "muted", text: "Loading..." });
  const max = Math.max.apply(null, r.per_mission.map(x => x.count).concat([1]));
  const bars = r.per_mission.map(x => h("div", { style: "margin:8px 0" },
    h("div", { class: "small", text: x.name + " - " + x.count + " run(s)" }),
    h("div", { class: "bar", style: "width:" + Math.round(x.count / max * 100) + "%" })));
  const kp = (l, v) => h("div", { class: "card" }, h("div", { class: "muted small", text: l }), h("div", { class: "v", text: v }));
  return h("div", null, h("h2", { text: "Automation ROI" }),
    h("p", { class: "muted small", text: "Estimated from the average manual time per completed mission." + (S.demo ? " Demo data includes sample past runs." : "") }),
    h("div", { class: "kpi" }, kp("Time saved", (r.minutes_saved / 60).toFixed(1) + " h"), kp("Missions completed", r.runs),
      kp("Tier 1 auto-resolved", r.tier1_runs), kp("Tickets total", r.tickets_total)),
    h("div", { class: "card" }, h("h3", { text: "Runs per mission" }), bars));
}

/* ---------- start: is there already a valid session cookie? ---------- */
(async function boot() {
  try { await enter(await api("GET", "/api/me")); } catch (e) { S.user = null; render(); }
})();
