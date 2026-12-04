/* B3: the signed per-tenant matrix = STANDING authorization for ordinary fixes.
   A named signer (a person with the sign_matrix capability and a registered public key) signs { tenantId, version, notBefore, notAfter, fixes, namedApprovers }.
   Rules enforced on activation AND re-checked on every read (so a tampered store, an expired matrix, a disabled signer or an old version never grants anything):
     - version must be higher than the high-water mark (no rollback), validity window, tenant match, signature by the signer's registered key;
     - "standing" is allowed ONLY for fixes the registry classifies as sensitivity "normal"; a sensitive (high) fix can never be standing and needs ONE named approver;
     - a fix not listed is per_request (the default stays: every repair needs an approval). */
import { canonicalJson, signBytes, verifyBytes } from "../integrity/manifest.mjs";
import { isPersonId } from "./persons.mjs";
import { IDS, byId } from "../fix/catalog.mjs";
import { CLASSES, fixAllowedForClass } from "../identity/device.mjs";
import { ruleAllowed } from "../fix/restore-policy.mjs";

export const MATRIX_SCHEMA = "velodesk-matrix/1";
const MODES = ["standing", "per_request", "blocked"], RISKS = ["low", "medium", "high"];
const RANK = { low: 1, medium: 2, high: 3 };

export const signMatrix = (matrix, privateKeyPem) => ({ matrix, sig: signBytes(canonicalJson(matrix), privateKeyPem) });

export function createMatrixService({ store, persons, classify, now = () => Date.now(), audit = () => {} } = {}) {
  if (!store || !persons || typeof classify !== "function") throw new Error("store, persons and classify are required");
  const cur = (t) => "matrix/" + t + "/current", ver = (t, v) => "matrix/" + t + "/v" + v;
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* ignore */ } };
  const no = (reason, extra = {}) => ({ ok: false, reason, ...extra });

  async function check(signed, tenantId) { // pure validation against the registry + clock; does not touch the high-water mark
    if (!signed || typeof signed !== "object" || !signed.matrix || typeof signed.sig !== "string") return no("bad_shape");
    const m = signed.matrix;
    if (m.schema !== MATRIX_SCHEMA || m.tenantId !== tenantId || !Number.isInteger(m.version) || m.version < 1) return no("bad_header");
    if (!Number.isFinite(m.notBefore) || !Number.isFinite(m.notAfter) || m.notAfter <= m.notBefore) return no("bad_window");
    if (now() < m.notBefore) return no("not_yet_valid"); if (now() >= m.notAfter) return no("expired");
    if (!m.fixes || typeof m.fixes !== "object" || Array.isArray(m.fixes)) return no("bad_fixes");
    for (const [fixId, r] of Object.entries(m.fixes)) {
      if (!IDS.includes(fixId) || !r || !MODES.includes(r.mode)) return no("bad_fix_rule", { fixId });
      if (r.mode === "standing") {
        const c = classify(fixId); if (!c || c.allowed !== true) return no("standing_not_cleared", { fixId });
        if (c.sensitivity !== "normal") return no("standing_not_allowed_for_sensitive", { fixId });
        if (!Array.isArray(r.deviceClasses) || !r.deviceClasses.length || r.deviceClasses.some((x) => !CLASSES.includes(x))) return no("bad_device_classes", { fixId });
        if (!RISKS.includes(r.maxRisk)) return no("bad_max_risk", { fixId });
      }
    }
    if (m.restorePoint !== undefined) { if (!m.restorePoint || typeof m.restorePoint !== "object" || Array.isArray(m.restorePoint)) return no("bad_restore_rules"); for (const [fixId, rule] of Object.entries(m.restorePoint)) if (!ruleAllowed(fixId, rule)) return no("bad_restore_rule", { fixId }); }
    const na = m.namedApprovers || {};
    for (const [fixId, list] of Object.entries(na)) if (!IDS.includes(fixId) || !Array.isArray(list) || !list.length || list.length > 10 || list.some((p) => !isPersonId(p))) return no("bad_named_approvers", { fixId });
    if (!isPersonId(m.signedBy)) return no("bad_signer");
    const signer = await persons.getActive(m.signedBy, tenantId);
    if (!signer || !signer.capabilities.includes("sign_matrix") || !signer.signingPublicKeyPem) return no("signer_not_authorised");
    let canon; try { canon = canonicalJson(m); } catch { return no("not_canonicalisable"); } /* NaN/Infinity/cycles must be a refusal, not an exception (fuzz finding) */
    if (!verifyBytes(canon, signed.sig, signer.signingPublicKeyPem)) return no("bad_signature");
    return { ok: true, matrix: m, signer };
  }

  return {
    async activate(signed, tenantId) {
      const c = await check(signed, tenantId); if (!c.ok) { ev("matrix_rejected", { tenantId, reason: c.reason }); return c; }
      const v = c.matrix.version;
      for (let i = 0; i < 20; i++) {
        const e = await store.get(cur(tenantId)); const prevV = e ? e.value.matrix.version : 0;
        const hw = await store.get("matrix/" + tenantId + "/hw"); const high = Math.max(prevV, hw ? hw.value.v : 0);
        if (v <= high) { ev("matrix_rejected", { tenantId, reason: "rollback", version: v }); return no("rollback", { version: v, highWater: high }); }
        const ok = e ? await store.putIfMatch(cur(tenantId), signed, e.etag) : await store.putIfNew(cur(tenantId), signed);
        if (!ok) continue;
        if (hw) await store.putIfMatch("matrix/" + tenantId + "/hw", { v }, hw.etag); else await store.putIfNew("matrix/" + tenantId + "/hw", { v });
        await store.putIfNew(ver(tenantId, v), signed);
        ev("matrix_activated", { tenantId, version: v, signer: c.matrix.signedBy, previous: prevV || null }); return { ok: true, version: v };
      }
      return no("contention");
    },
    /* Re-verified at EVERY read. null = no valid matrix = nothing is standing. */
    async current(tenantId) {
      const e = await store.get(cur(tenantId)); if (!e) return null; const c = await check(e.value, tenantId); if (!c.ok) return null;
      /* Storage rollback (break-it finding): an authentic, still-in-window OLD matrix written back over a newer one must not become effective again. */
      const hw = await store.get("matrix/" + tenantId + "/hw"); if (hw && Number.isInteger(hw.value.v) && c.matrix.version < hw.value.v) {
        ev("matrix_storage_rollback", { tenantId, version: c.matrix.version, highWater: hw.value.v });
        const keep = await store.get(ver(tenantId, hw.value.v)); const kc = keep ? await check(keep.value, tenantId) : null; // the immutable record of the newest activation, re-verified like any other
        return kc && kc.ok && kc.matrix.version === hw.value.v ? kc.matrix : null;
      }
      return c.matrix;
    },
    /* May this fix, on this device class, run under standing authorization? Returns { standing, matrix, signer } or { standing:false, reason }. */
    async standing(tenantId, fixId, deviceClass) {
      const m = await this.current(tenantId); if (!m) return { standing: false, reason: "no_valid_matrix" };
      if (!IDS.includes(fixId)) return { standing: false, reason: "not_listed" };
      const r = m.fixes[fixId]; if (!r) return { standing: false, reason: "not_listed" };
      if (r.mode === "blocked") return { standing: false, blocked: true, reason: "blocked_by_matrix" };
      if (r.mode !== "standing") return { standing: false, reason: "per_request" };
      if (!r.deviceClasses.includes(deviceClass) || !fixAllowedForClass(deviceClass, fixId)) return { standing: false, reason: "device_class_not_covered" };
      if (RANK[byId[fixId].risk] > RANK[r.maxRisk]) return { standing: false, reason: "risk_above_matrix_limit" };
      return { standing: true, matrix: m, signedBy: m.signedBy, version: m.version };
    },
    async namedApprovers(tenantId, fixId) { const m = await this.current(tenantId); return m && m.namedApprovers && m.namedApprovers[fixId] ? [...m.namedApprovers[fixId]] : null; },
    /* the signed restore-point rule for a fix: "block" (the default whenever nothing valid says otherwise) or "log_override" */
    async restoreRule(tenantId, fixId) { const m = await this.current(tenantId); const r = m && m.restorePoint && Object.prototype.hasOwnProperty.call(m.restorePoint, fixId) ? m.restorePoint[fixId] : "block"; return ruleAllowed(fixId, r) ? r : "block"; },
    rank: RANK,
  };
}
