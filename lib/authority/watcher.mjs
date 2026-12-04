/* B3: the independent watcher. DETERMINISTIC rules run first over the audit chain; they produce alerts with evidence (seq numbers). An optional AI summariser may only
   turn the ALREADY-DECIDED alerts into prose: it receives alerts without raw data, cannot add, remove or change an alert, and its failure or nonsense changes nothing.
   It is meant to run with READ-ONLY access, from a process that does not share write keys with the authority (where it runs is a deployment-day decision).
   Heartbeat: every run yields a heartbeat ("all quiet" is a positive statement: N events seen, head hash, checkpoint verified). A MISSING heartbeat is itself an alert (heartbeatMissing). */
export const DEFAULT_LIMITS = Object.freeze({ denialsPerHour: 10, onBehalfPerActorPerHour: 10, windowMs: 3600_000 });

export async function runWatcher({ chain, checkpoints = [], checkpointPublicKeyPem = null, now = Date.now(), limits = DEFAULT_LIMITS, summarise = null, since = 1 } = {}) {
  const alerts = []; const add = (rule, severity, evidence, detail = "") => alerts.push({ rule, severity, evidence, detail });
  const v = await chain.verify();
  if (!v.ok) add("chain_broken", "critical", [v.at], v.reason);
  for (const cp of checkpoints) { const c = await chain.verifyCheckpoint(cp, checkpointPublicKeyPem); if (!c.ok) add("checkpoint_mismatch", "critical", [cp.seq], c.reason); }
  const es = await chain.entries(since);
  const d = (e) => e.data || {};
  const approvals = new Map(), spends = new Map(), revokedAt = new Map(); let lastMatrix = new Map(); const denials = [], onBehalf = new Map();
  for (const e of es) {
    const x = d(e);
    if (e.type === "approval_requested") approvals.set(x.approvalId, { req: e.seq, requester: x.requesterPersonId });
    if (e.type === "standing_authorized") { const a = approvals.get(x.approvalId) || {}; a.standing = e.seq; a.expiresAt = x.expiresAt; approvals.set(x.approvalId, a); }
    if (e.type === "approval_decided") {
      const a = approvals.get(x.approvalId) || {}; a.decided = e.seq; a.decision = x.decision; a.expiresAt = x.expiresAt; approvals.set(x.approvalId, a);
      if (x.approverPersonId && x.approverPersonId === x.requesterPersonId) add("self_approval", "critical", [e.seq], x.approvalId);
      if (x.decision === "deny") denials.push(e.ts);
    }
    if (e.type === "approval_refused") denials.push(e.ts);
    if (e.type === "permit_spent") {
      const a = approvals.get(x.approvalId);
      if (!a || !(a.standing || (a.decided && a.decision === "approve"))) add("spend_without_approval", "critical", [e.seq], x.approvalId);
      if (x.approverPersonId && x.approverPersonId === x.requesterPersonId) add("self_approval", "critical", [e.seq], x.approvalId);
      if (Number.isFinite(x.expiresAt) && e.ts >= x.expiresAt) add("spend_after_expiry", "high", [e.seq], x.approvalId);
      const prior = spends.get(x.approvalId); if (prior && prior.runId !== x.runId) add("double_spend", "critical", [prior.seq, e.seq], x.approvalId); else spends.set(x.approvalId, { seq: e.seq, runId: x.runId });
      const dev = revokedAt.get(x.deviceRef); if (dev !== undefined) add("revoked_device_activity", "critical", [dev, e.seq], x.deviceRef);
    }
    if (e.type === "device_revoked") revokedAt.set(x.deviceId, e.seq);
    if (e.type === "result_verified" && revokedAt.has(x.deviceId)) add("revoked_device_activity", "critical", [revokedAt.get(x.deviceId), e.seq], x.deviceId);
    if (e.type === "matrix_activated") { const prev = lastMatrix.get(e.tenantId) || 0; if (x.version <= prev) add("matrix_rollback", "critical", [e.seq], "v" + x.version); lastMatrix.set(e.tenantId, Math.max(prev, x.version)); }
    if (e.type === "matrix_rejected") add("matrix_rejected", "medium", [e.seq], x.reason || "");
    if (e.type === "onbehalf_ticket_created") { const k = x.actorPersonId; const l = onBehalf.get(k) || []; l.push({ ts: e.ts, seq: e.seq }); onBehalf.set(k, l); }
    if (e.type === "attestation_recorded" && x.choice === "verified_by_phone" && x.warningShown !== true) add("phone_attestation_without_warning", "high", [e.seq], String(x.ticketId));
    if (e.type === "device_enrolled" && x.state === "active" && x.class !== "managed") add("active_without_approval", "high", [e.seq], x.deviceId);
  }
  const win = limits.windowMs, cutoff = now - win;
  const recentDen = denials.filter((t) => t >= cutoff).length; if (recentDen > limits.denialsPerHour) add("denial_spike", "medium", [], String(recentDen));
  for (const [actor, l] of onBehalf) { const r = l.filter((x) => x.ts >= cutoff); if (r.length > limits.onBehalfPerActorPerHour) add("onbehalf_spike", "medium", r.map((x) => x.seq), actor); }
  const heartbeat = { type: "heartbeat", at: now, ok: v.ok && !alerts.some((a) => a.severity === "critical"), eventsSeen: es.length, chainCount: v.ok ? v.count : null, headHash: v.ok ? v.headHash : null, checkpointsVerified: checkpoints.length, alerts: alerts.length };
  let summary = null, summaryError = null;
  if (typeof summarise === "function") { try { const s = await summarise(alerts.map(({ rule, severity, evidence }) => ({ rule, severity, count: evidence.length }))); summary = typeof s === "string" ? s.slice(0, 2000) : null; } catch (e) { summaryError = "summariser_failed"; } }
  return { alerts, heartbeat, summary, summaryError };
}

/* The heartbeat of the watcher itself: if nothing arrives for maxGapMs, THAT is an alert (checked by a different channel than the watcher). */
export const heartbeatMissing = (lastHeartbeatAt, now = Date.now(), maxGapMs = 26 * 3600_000) => !Number.isFinite(lastHeartbeatAt) || now - lastHeartbeatAt > maxGapMs;
