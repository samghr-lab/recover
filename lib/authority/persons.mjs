/* B3: canonical person ids. The AUTHORITY issues them (pr_ + 128 random bits); every comparison in the approval flow (requester, approver, self-approval, roles, named approvers)
   is on the personId and NEVER on a name, UPN, e-mail or display name. The external identity (Entra objectId, the immutable GUID) is only the lookup key that maps to ONE personId.
   Edition note: this is not a Business module (lib/business must not import it); roles are mirrored from lib/business/fix-registry.mjs and a test keeps them in step. */
import crypto from "node:crypto";
import { parsePublicKey } from "../identity/device.mjs";

export const PERSON_RE = /^pr_[0-9a-f]{32}$/;
export const ROLES = Object.freeze(["employee", "technician", "lead"]);
export const CAPABILITIES = Object.freeze(["sign_matrix", "revoke_approval"]);
export const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TENANT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$/;
export const isPersonId = (x) => typeof x === "string" && PERSON_RE.test(x);
export const samePerson = (a, b) => isPersonId(a) && isPersonId(b) && a === b;

export function createPersonRegistry({ store, now = () => Date.now(), audit = () => {}, companies = null } = {}) { // companies (optional): when given, a person can only be created in a REGISTERED, active company
  if (!store) throw new Error("store required");
  const pk = (id) => "person/" + id, ik = (t, oid) => "pidx/" + t + "/" + oid;
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* sink failure never changes a decision */ } };
  const no = (reason, extra = {}) => ({ ok: false, reason, ...extra });
  /* the active leads of a tenant (a scan: tenants are small; there is no per-tenant index) */
  const activeLeads = async (tenantId) => (await store.list("person/")).map((e) => e.value).filter((p) => p && p.tenantId === tenantId && p.role === "lead" && p.status === "active");
  async function update(id, fn) {
    for (let i = 0; i < 20; i++) {
      const e = await store.get(pk(id)); if (!e) return no("not_found");
      const nv = fn(e.value); if (nv && nv.__refuse) return no(nv.__refuse);
      if (await store.putIfMatch(pk(id), nv, e.etag)) return { ok: true, value: nv };
    }
    return no("contention");
  }
  return {
    /* Idempotent per (tenant, Entra objectId): the same external identity always maps to the same personId, whatever spelling of name/UPN comes with it. */
    async ensurePerson({ tenantId, entraObjectId, role, displayName = "", capabilities = [], signingPublicKeyPem = null, actor }) {
      if (!(typeof tenantId === "string" && TENANT_RE.test(tenantId)) || typeof actor !== "string" || !actor) return no("bad_request");
      const oid = String(entraObjectId || "").toLowerCase(); if (!GUID_RE.test(oid)) return no("bad_external_id");
      if (!ROLES.includes(role)) return no("bad_role");
      if (companies && !(await companies.isActive(tenantId))) return no("company_not_registered");
      if (companies && role === "lead") return no("lead_by_promotion_only"); // in a registered company the first lead comes from the signed creation record; later leads arrive only by promoting an existing person (setRole)
      if (!Array.isArray(capabilities) || capabilities.some((c) => !CAPABILITIES.includes(c))) return no("bad_capability");
      if (capabilities.includes("sign_matrix") && !parsePublicKey(signingPublicKeyPem)) return no("signing_key_required");
      const existing = await store.get(ik(tenantId, oid)); if (existing) return { ok: true, personId: existing.value.personId, created: false };
      const personId = "pr_" + crypto.randomBytes(16).toString("hex");
      if (!(await store.putIfNew(ik(tenantId, oid), { personId }))) { const again = await store.get(ik(tenantId, oid)); return { ok: true, personId: again.value.personId, created: false }; }
      await store.putIfNew(pk(personId), { personId, tenantId, entraObjectId: oid, role, capabilities, signingPublicKeyPem: signingPublicKeyPem ? signingPublicKeyPem.trim() + "\n" : null, status: "active", displayName: String(displayName).slice(0, 80), createdAt: now(), createdBy: actor });
      ev("person_created", { tenantId, personId, role, actor }); return { ok: true, personId, created: true };
    },
    async get(personId) { if (!isPersonId(personId)) return null; const e = await store.get(pk(personId)); return e ? e.value : null; },
    async getActive(personId, tenantId) { const p = await this.get(personId); return p && p.status === "active" && p.tenantId === tenantId ? p : null; },
    async disable({ personId, actor, reason }) {
      if (!isPersonId(personId) || !actor) return no("bad_request");
      const cur = await this.get(personId);
      if (cur && cur.role === "lead" && cur.status === "active" && (await activeLeads(cur.tenantId)).every((p) => p.personId === personId)) return no("last_lead"); // a company never loses its last active lead
      const r = await update(personId, (p) => (p.status === "disabled" ? { __refuse: "already_disabled" } : { ...p, status: "disabled", disabledAt: now(), disabledBy: actor }));
      if (r.ok && r.value.role === "lead" && (await activeLeads(r.value.tenantId)).length === 0) { // two leads disabled at the same moment both passed the check: undo (both may be refused; the tenant is never left without a lead)
        await update(personId, (p) => { const { disabledAt, disabledBy, ...rest } = p; return { ...rest, status: "active" }; }); return no("last_lead");
      }
      if (r.ok) ev("person_disabled", { tenantId: r.value.tenantId, personId, actor, reason: String(reason || "").slice(0, 80) }); return r.ok ? { ok: true } : r;
    },
    async setRole({ personId, role, actor }) {
      if (!isPersonId(personId) || !ROLES.includes(role) || !actor) return no("bad_request");
      const cur = await this.get(personId);
      if (cur && cur.role === "lead" && role !== "lead" && cur.status === "active" && (await activeLeads(cur.tenantId)).every((p) => p.personId === personId)) return no("last_lead");
      const r = await update(personId, (p) => ({ ...p, role }));
      if (r.ok && cur && cur.role === "lead" && role !== "lead" && (await activeLeads(r.value.tenantId)).length === 0) { await update(personId, (p) => ({ ...p, role: "lead" })); return no("last_lead"); }
      if (r.ok) ev("person_role_changed", { tenantId: r.value.tenantId, personId, role, actor }); return r.ok ? { ok: true } : r;
    },
  };
}
