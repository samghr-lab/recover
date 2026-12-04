// D-05 (محاكاة تنفيذ): audit chain, B3 watcher, permit authority, device nonce, tenants, /api/health. REAL lib/* and netlify health.js; in-memory CAS store, fake clock, Node crypto as the device.
import fs from "node:fs"; import path from "node:path";
import { world, req, spend, matrixFor, T, ADMIN, guid, signMatrix, resultFor, newRunId, ek } from "../helpers/attack-world.mjs";
import { byId } from "../../lib/fix/catalog.mjs";
import { createAuditChain } from "../../lib/authority/audit-chain.mjs";
import { runWatcher, heartbeatMissing } from "../../lib/authority/watcher.mjs";
import { createMemoryStore } from "../../lib/store/cas-store.mjs";
import { createCompanyRegistry } from "../../lib/authority/companies.mjs";
import { makeInstance, setEnv, blobs, adminH, ADMIN_KEY, AUTH_SECRET, SESSION_SECRET, GEMINI_SECRET } from "../helpers/coach-harness.mjs";
const out = (id, observed) => console.log(JSON.stringify({ id, clock: "2026-12-04", observed }));
const activate = (w, m, key = w.sk) => w.matrices.activate(signMatrix(m, key.privateKeyPem), T);
const decide = (w, id, who, decision = "approve", o = {}) => w.authority.decide(T, id, { approverPersonId: who, decision, ...o });
const MIN = 60_000;
const rq_ = (w, who, fix, o = {}) => req(w, who, fix, { command: byId[fix].cmd, ...o });
console.log(JSON.stringify({ id: "H0", observed: { sim: "in-memory CAS store + fake clock + Node crypto device", realCode: "lib/authority/*, lib/identity/device.mjs, lib/integrity/*, netlify/functions/health.js" } }));

// D5.1 08:00 the storage write of the chain HEAD (the index) is lost: 1 loss (tolerated lag) and 2 consecutive losses
{ const mk = (drop) => { const inner = createMemoryStore(); let headWrites = 0;
    const st = Object.create(inner); // delegate everything, except the head writes whose ordinal is in `drop`: they "land" nowhere but report success (the 1/500 lost index write)
    for (const m of ["get", "list", "putIfNew", "putIfMatch", "put"]) if (inner[m]) st[m] = async (k, ...a) => { if (k === "audit/head" && (m === "putIfNew" || m === "putIfMatch" || m === "put")) { headWrites++; if (drop.includes(headWrites)) return true; } return inner[m](k, ...a); };
    return createAuditChain({ store: st, now: () => 1_800_000_000_000 }); };
  const ev = (n) => ({ type: "probe_event", tenantId: "acme-corp", n });
  const tryAppend = async (c, n) => { try { await c.append(ev(n)); return "ok"; } catch (e) { return String(e.message); } };
  const probe = async (drop, n) => { const c = mk(drop); const r = []; for (let i = 0; i < n; i++) r.push(await tryAppend(c, i)); const v = await c.verify(), h = await c.head(); const wr = await runWatcher({ chain: c, now: 1_800_000_000_000 });
    const next = await tryAppend(c, 99); const v2 = await c.verify(), h2 = await c.head(); return { appends: r, entries: (await c.entries()).length, headSeq: h.seq, verifyOk: v.ok, reason: v.reason || null, watcherRules: wr.alerts.map((a) => a.rule), afterNextAppend: { result: next, verifyOk: v2.ok, count: v2.count || null, headSeq: h2.seq, healed: v2.ok && h2.seq === (v2.count || -1) } }; };
  const one = await probe([3], 4), two = await probe([3, 4], 5), always = await probe(Array.from({ length: 2000 }, (_, i) => i + 3), 5);
  out("D5.1", { oneLostHeadWrite: one, twoConsecutiveLost: two, persistentLoss: always,
    noEntryCountedHealthyWithoutIndex: [one, two, always].every((x) => x.verifyOk === false ? true : x.headSeq >= x.entries - 1) }); }
// D5.2 09:00 audit write fails on a permission decision (authority sink) and on company creation (auditStrict)
{ const w = await world(); await activate(w, matrixFor(w)); const r0 = await rq_(w, w.P.tech1, "audio"); await w.chain.flush();
  const before = (await w.chain.entries()).length, failed0 = w.chain._failed; const realAppend = w.chain.append; w.chain.append = async () => { throw new Error("audit store down"); };
  const d = await decide(w, r0.approvalId, w.P.lead1); await w.chain.flush(); const st = await w.authority.readAgentApproval(T, r0.approvalId); w.chain.append = realAppend;
  const after = (await w.chain.entries()).length;
  // company creation: strict
  const OWNER = (await import("../../lib/integrity/manifest.mjs")).generateSigningKey(); const { canonicalJson, keyFingerprint } = await import("../../lib/integrity/manifest.mjs"); const nodeCrypto = await import("node:crypto");
  const sign = (rec) => nodeCrypto.sign(null, Buffer.from(canonicalJson(rec)), OWNER.privateKeyPem).toString("base64url");
  let down = true; const store2 = createMemoryStore(); const boot = (await import("../../lib/authority/persons.mjs")).createPersonRegistry({ store: store2, now: () => w.clock.t });
  const companies = createCompanyRegistry({ store: store2, persons: boot, ownerPublicKeyPem: OWNER.publicKeyPem, now: () => w.clock.t, audit: () => {}, auditStrict: async () => { if (down) throw new Error("audit store down"); return true; } });
  const rec = { schema: "velodesk-company/1", tenantId: "umbra-sarl", name: "Umbra SARL", issuedAt: w.clock.t - 1000, notAfter: w.clock.t + 86400_000, ownerFingerprint: keyFingerprint(OWNER.publicKeyPem), firstLead: { entraObjectId: guid(), displayName: "Lead" } };
  const c1 = await companies.create(rec, sign(rec)); const c1status = (await store2.get("company/umbra-sarl")); down = false; const c2 = await companies.create(rec, sign(rec));
  out("D5.2", { permissionDecision: { ok: d.ok, reason: d.reason || null, stateAfter: st && st.state, auditEntriesAdded: after - before, sinkFailuresCounted: w.chain._failed - failed0, stateChangedWithoutAudit: d.ok === true && after === before },
    companyCreation: { whileAuditDown: { ok: c1.ok === true, status: c1status ? c1status.value.status : null }, afterAuditBack: { ok: c2.ok === true } } }); }
// D5.3 + D5.4 nonce / permit replay (this is the campaign-level coverage of the nonce-reuse item)
{ const w = await world(); await activate(w, matrixFor(w)); const fix = "dns", runId = newRunId();
  const ch = await w.devices.issueRunChallenge({ deviceId: w.deviceId, runId, fixId: fix }); const signed = resultFor(w.dk, w.deviceId, runId, fix, ch.nonce);
  const first = await w.devices.verifyResult(signed, { runId, fixId: fix }); w.clock.t += 20_000; const second = await w.devices.verifyResult(signed, { runId, fixId: fix }); await w.chain.flush();
  const verifiedEvents = (await w.chain.entries()).filter((e) => e.type === "result_verified" && e.data.runId === runId).length;
  // a DIFFERENT, freshly signed result that reuses the burned nonce for the same run
  const forged = resultFor(w.dk, w.deviceId, runId, fix, ch.nonce, { after: ["different payload"], issuedAt: "2026-11-15T10:00:07Z" }); const reuse = await w.devices.verifyResult(forged, { runId, fixId: fix });
  // the burned nonce replayed against another run / another fix
  const runB = newRunId(); const chB = await w.devices.issueRunChallenge({ deviceId: w.deviceId, runId: runB, fixId: fix }); const cross = await w.devices.verifyResult(resultFor(w.dk, w.deviceId, runB, fix, ch.nonce), { runId: runB, fixId: fix });
  // 10 parallel deliveries of the same fresh result: exactly one may win
  const runC = newRunId(); const chC = await w.devices.issueRunChallenge({ deviceId: w.deviceId, runId: runC, fixId: fix }); const sC = resultFor(w.dk, w.deviceId, runC, fix, chC.nonce);
  const par = await Promise.all(Array.from({ length: 10 }, () => w.devices.verifyResult(sC, { runId: runC, fixId: fix })));
  // replay after the TTL (16 min) of a never-used nonce, then of a used one
  const runD = newRunId(); const chD = await w.devices.issueRunChallenge({ deviceId: w.deviceId, runId: runD, fixId: fix }); const sD = resultFor(w.dk, w.deviceId, runD, fix, chD.nonce); w.clock.t += 16 * MIN; const late = await w.devices.verifyResult(sD, { runId: runD, fixId: fix });
  const lateUsed = await w.devices.verifyResult(signed, { runId, fixId: fix });
  out("D5.3", { first: { ok: first.ok }, second: { ok: second.ok, reason: second.reason }, resultVerifiedAuditEvents: verifiedEvents, differentPayloadSameNonce: { ok: reuse.ok, reason: reuse.reason }, burnedNonceOtherRun: { ok: cross.ok, reason: cross.reason },
    parallel: { accepted: par.filter((x) => x.ok).length, reasons: [...new Set(par.filter((x) => !x.ok).map((x) => x.reason))] }, afterTtlFresh: { ok: late.ok, reason: late.reason }, afterTtlUsed: { ok: lateUsed.ok, reason: lateUsed.reason } });
  // D5.4 replay of a spent permit 5 minutes later
  const w2 = await world(); await activate(w2, matrixFor(w2)); const rq = await rq_(w2, w2.P.tech1, "audio"); await decide(w2, rq.approvalId, w2.P.lead1); const run1 = newRunId();
  const s1 = await spend(w2, rq.approvalId, run1, w2.P.tech1); await w2.chain.flush(); const spends0 = (await w2.chain.entries()).filter((e) => e.type === "permit_spent").length; const ent0 = (await w2.chain.entries()).length; w2.clock.t += 5 * MIN;
  const other = await spend(w2, rq.approvalId, newRunId(), w2.P.tech1); const sameRun = await spend(w2, rq.approvalId, run1, w2.P.tech1); const asOther = await spend(w2, rq.approvalId, newRunId(), w2.P.tech2); await w2.chain.flush(); const ent1 = (await w2.chain.entries()).length;
  out("D5.4", { firstSpend: s1, replayNewRun: other, replaySameRun: sameRun, replayAsAnotherRequester: asOther, permitSpentEvents: (await w2.chain.entries()).filter((e) => e.type === "permit_spent").length - spends0, auditEntriesForRejectedAttempts: ent1 - ent0, rejectedAttemptsLeaveRecord: ent1 - ent0 >= 2 }); }
// D5.5 10:30 server clock 8 minutes BEHIND real time during an approval window (audio = normal: 24 h window)
{ const w = await world(); await activate(w, matrixFor(w)); const probe = async (realAfterExpiryMin) => { const x = await world(); await activate(x, matrixFor(x)); const rq = await rq_(x, x.P.tech1, "audio"); await decide(x, rq.approvalId, x.P.lead1); const a = await x.authority.readAgentApproval(T, rq.approvalId);
      const serverNow = Date.parse(a.expiresAt) + realAfterExpiryMin * MIN - 8 * MIN; x.clock.t = serverNow; const s = await spend(x, rq.approvalId, newRunId(), x.P.tech1); return s.spent === true; };
  const r = { realMinus1: await probe(-1), real0: await probe(0), real7: await probe(7), real9: await probe(9), real30: await probe(30) };
  out("D5.5", { spentAfterRealExpiry: r, lateAcceptWindowMinutes: [0, 7, 9, 30].filter((m) => r["real" + m]).length ? Math.max(...[0, 7, 9, 30].filter((m) => r["real" + m])) : 0, skewMinutes: 8 }); }
// D5.6 11:00 /api/health: no key, wrong key (hammered), right key
{ blobs.reset(); setEnv({ DAILY_LIMIT: "5" }); globalThis.fetch = async () => new Response(JSON.stringify({ candidates: [] }), { status: 200 }); const i = await makeInstance();
  const none = await i.call("health", { method: "GET" }); const wrong = []; for (let n = 0; n < 40; n++) wrong.push((await i.call("health", { method: "GET", headers: adminH("x".repeat(43)) })).status);
  const good = await i.call("health", { method: "GET", headers: adminH(ADMIN_KEY) });
  const goodOther = await i.call("health", { method: "GET", headers: adminH(ADMIN_KEY), ip: "203.0.113.77" });
  const leak = [ADMIN_KEY, AUTH_SECRET, SESSION_SECRET, GEMINI_SECRET].some((s) => good.text.includes(s) || goodOther.text.includes(s) || none.text.includes(s));
  out("D5.6", { noKey: { status: none.status, keys: none.json ? Object.keys(none.json).sort() : null }, wrongKey: { first: wrong[0], last: wrong[wrong.length - 1], everLimited: wrong.includes(429), distinct: [...new Set(wrong)].sort() }, rightKeySameIpAfterHammering: { status: good.status }, rightKeyOtherIp: { status: goodOther.status, hasDetails: !!(goodOther.json && Object.keys(goodOther.json).length > 2) }, secretsInAnyBody: leak }); }
// D5.7 12:00 the watcher itself dies
{ const last = 1_800_000_000_000; const callers = []; const walk = (d) => { for (const f of fs.readdirSync(d, { withFileTypes: true })) { if (["node_modules", ".git", "tests", "campaign", "docs"].includes(f.name)) continue; const p = path.join(d, f.name); if (f.isDirectory()) walk(p); else if (/\.(m?js|ps1|py|ya?ml)$/.test(f.name) && fs.readFileSync(p, "utf8").includes("heartbeatMissing") && !p.endsWith("lib/authority/watcher.mjs")) callers.push(p); } };
  walk("."); out("D5.7", { heartbeatMissingDetectsDeadWatcher: heartbeatMissing(last, last + 27 * 3600_000), callersOutsideLibAndTests: callers.length, automaticAlarmWiredAnywhere: callers.length > 0 }); }
// D5.8 14:00 concurrent edits of persons
{ const w = await world(); // leads: lead1, lead2, admin  -> remove admin's lead role first, then race two demotions
  await w.persons.setRole({ personId: w.P.admin, role: "technician", actor: "admin:setup" });
  const race = await Promise.all([w.persons.setRole({ personId: w.P.lead1, role: "technician", actor: "a" }), w.persons.setRole({ personId: w.P.lead2, role: "technician", actor: "b" })]);
  const leads = [w.P.lead1, w.P.lead2].filter(async () => true); const roles = await Promise.all([w.P.lead1, w.P.lead2].map(async (p) => (await w.persons.get(p)).role)); const activeLeads = roles.filter((r) => r === "lead").length;
  const same = await Promise.all([w.persons.setRole({ personId: w.P.tech1, role: "lead", actor: "a" }), w.persons.setRole({ personId: w.P.tech1, role: "employee", actor: "b" })]); const finalRole = (await w.persons.get(w.P.tech1)).role;
  out("D5.8", { demotionRace: { results: race.map((r) => (r.ok ? "ok" : r.reason)), leadsLeft: activeLeads, oneRefusedWithLastLead: race.some((r) => r.reason === "last_lead") }, sameTargetRace: { results: same.map((r) => (r.ok ? "ok" : r.reason)), bothSucceeded: same.every((r) => r.ok), finalRole, finalRoleIsOneOfTheRequests: ["lead", "employee"].includes(finalRole) } }); }
// D5.9 15:00 cross-tenant: a user of another company asks for acme's matrix / permits
{ const w = await world(); await activate(w, matrixFor(w)); const rq = await rq_(w, w.P.tech1, "audio"); const G = "globex-ltd";
  const m = await w.matrices.current(G); const rqx = await w.authority.requestAgentApproval(G, { ticketId: 7, fixId: "dns", command: "ipconfig /flushdns", deviceRef: w.deviceId, requesterRef: w.P.tech1, idempotencyKey: "x1" });
  const rd = await w.authority.readAgentApproval(G, rq.approvalId); const dx = await w.authority.decide(G, rq.approvalId, { approverPersonId: w.P.lead1, decision: "approve" }); const sp = await w.authority.spendAgentApproval(G, { approvalId: rq.approvalId, ticketId: 7, deviceRef: w.deviceId, runId: newRunId(), requesterRef: w.P.tech1 });
  out("D5.9", { matrixVisible: m !== null && m !== undefined && (m.ok !== false), matrixResult: m && m.ok === false ? m.reason : m === null ? "null" : "object", requestWithForeignPerson: rqx.error || "accepted", readApproval: rd === null || rd === undefined ? "null" : JSON.stringify(rd).slice(0, 80), decideForeign: dx.reason || "ok", spendForeign: sp.reason || (sp.spent ? "spent" : "no"), acmeApprovalStillPending: (await w.authority.readAgentApproval(T, rq.approvalId)).state }); }
// D5.10 16:00 a company whose matrix has expired ("umbra" suspended)
{ const w = await world(); await activate(w, matrixFor(w, { notAfter: w.clock.t + 3600_000 })); const okBefore = await rq_(w, w.P.tech1, "audio"); w.clock.t += 2 * 3600_000;
  const rq = await rq_(w, w.P.tech1, "audio", { idempotencyKey: "late1" }); const dc = rq.approvalId ? await decide(w, rq.approvalId, w.P.lead1) : { ok: false, reason: rq.error }; const dnsReq = await req(w, w.P.tech1, "dns", { idempotencyKey: "late2" }); const st = dnsReq.approvalId ? (await w.authority.readAgentApproval(T, dnsReq.approvalId)).state : dnsReq.error;
  out("D5.10", { beforeExpiryRequestAccepted: !!okBefore.approvalId, afterExpiry: { requestResult: rq.error || "accepted", decideResult: dc.ok ? "approved" : dc.reason, standingFixState: st, anyApproved: dc.ok === true || st === "approved" } }); }
