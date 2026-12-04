/* Company registry (Phase 3, station 2). Before this, a "company" was only a well-formed id: any tenantId that matched the regex was accepted and came into existence by being used.
   Now a company exists only through ONE manual act: a record signed by the OWNER's key (the same pattern as the signed matrix and the signed catalog; no fourth platform role).
   The record names the FIRST LEAD (the tenant's first manager) and creating the company creates exactly that lead: the binding is part of the signed bytes and cannot be changed later.
   Not built here (decisions of 2026-11-22): no password for anybody, no OIDC identity->person lookup (deferred: "before OIDC is wired to any login"). The first lead is a person record keyed by the Entra objectId.
   Enforcement is OPT-IN at construction: pass `companies` to createPersonRegistry / createDeviceRegistry and they refuse an unregistered tenant. The composition root that does that does not exist yet (nothing is deployed);
   until it does, an instance built without `companies` behaves exactly as before. Compose like this (the creation path needs a persons instance WITHOUT enforcement, over the same store):
     const bootstrapPersons = createPersonRegistry({ store, now, audit });
     const companies = createCompanyRegistry({ store, persons: bootstrapPersons, ownerPublicKeyPem, now, audit });
     const persons = createPersonRegistry({ store, now, audit, companies });
   Stored entries keep the signed record AND its signature; every read verifies it again with the pinned owner key, so a storage-level edit of the name or of the first lead makes the company inactive (fail closed).
   What this does not prove: that the key holder is honest or that the key is not stolen; a storage writer can still flip `status` (unsigned) or delete an entry. */
import { canonicalJson, sha256Hex, verifyBytes, keyFingerprint } from "../integrity/manifest.mjs";
import { GUID_RE } from "./persons.mjs";

export const COMPANY_SCHEMA = "velodesk-company/1";
export const TENANT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$/;
export const MAX_RECORD_LIFE_MS = 7 * 24 * 3600 * 1000; // a signed creation record is good for at most a week
export const FUTURE_SKEW_MS = 60_000;
const KEYS = ["schema", "tenantId", "name", "issuedAt", "notAfter", "firstLead", "ownerFingerprint"];
const LEAD_KEYS = ["entraObjectId", "displayName", "signingPublicKeyPem"];
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const no = (reason, extra = {}) => ({ ok: false, reason, ...extra });
const CTRL = new RegExp("[\\u0000-\\u001f\\u007f\\u2028\\u2029]");
const cleanText = (s, max) => typeof s === "string" && s.trim() === s && s.length >= 1 && s.length <= max && !CTRL.test(s);

/* Shape only (no signature, no clock). Returns a reason string or null. */
export function recordProblem(r) {
  if (!isObj(r) || Object.keys(r).some((k) => !KEYS.includes(k)) || KEYS.some((k) => !(k in r))) return "bad_record";
  if (r.schema !== COMPANY_SCHEMA) return "bad_schema";
  if (!(typeof r.tenantId === "string" && TENANT_RE.test(r.tenantId))) return "bad_tenant";
  if (!cleanText(r.name, 100)) return "bad_name";
  if (!Number.isSafeInteger(r.issuedAt) || !Number.isSafeInteger(r.notAfter) || r.issuedAt <= 0) return "bad_times";
  if (!/^[0-9a-f]{64}$/.test(r.ownerFingerprint)) return "bad_fingerprint";
  const l = r.firstLead;
  if (!isObj(l) || Object.keys(l).some((k) => !LEAD_KEYS.includes(k))) return "bad_first_lead";
  if (!(typeof l.entraObjectId === "string" && GUID_RE.test(l.entraObjectId))) return "bad_first_lead_id"; // lower-case canonical GUID only: the signed bytes must be unambiguous
  if (l.displayName !== undefined && !cleanText(l.displayName, 80)) return "bad_first_lead_name";
  if (l.signingPublicKeyPem !== undefined && (typeof l.signingPublicKeyPem !== "string" || l.signingPublicKeyPem.length > 4096)) return "bad_first_lead_key";
  return null;
}

export function createCompanyRegistry({ store, persons, ownerPublicKeyPem, now = () => Date.now(), audit = () => {}, auditStrict } = {}) {
  if (!store || !persons || typeof persons.ensurePerson !== "function" || typeof persons.get !== "function") throw new Error("store and persons required");
  if (typeof auditStrict !== "function") throw new Error("auditStrict required: creating a company without a durable audit record is not allowed"); // e.g. (event) => chain.append(event); it must throw/reject on failure
  let ownerFp; try { ownerFp = keyFingerprint(ownerPublicKeyPem); } catch { throw new Error("a valid owner public key is required"); }
  const ck = (t) => "company/" + t;
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* the sink never changes a decision */ } };
  const flat = (r, extra = {}) => ({ tenantId: r.tenantId, company: r.name, issuedAt: r.issuedAt, notAfter: r.notAfter, firstLeadOid: r.firstLead.entraObjectId, ownerFp, recordHash: sha256Hex(Buffer.from(canonicalJson(r))), ...extra });
  const signedOk = (e) => { try { return e && isObj(e.record) && recordProblem(e.record) === null && e.record.ownerFingerprint === ownerFp && verifyBytes(canonicalJson(e.record), e.sig, ownerPublicKeyPem); } catch { return false; } };

  async function create(record, sig) {
    const fail = (reason, extra) => { if (isObj(record) && typeof record.tenantId === "string" && TENANT_RE.test(record.tenantId)) ev("company_creation_refused", { tenantId: record.tenantId, reason, ownerFp }); return no(reason, extra); };
    const p = recordProblem(record); if (p) return fail(p);
    if (record.ownerFingerprint !== ownerFp) return fail("owner_key_mismatch");
    let text; try { text = canonicalJson(record); } catch { return fail("bad_record"); }
    if (!verifyBytes(text, sig, ownerPublicKeyPem)) return fail("bad_signature");
    const t = now();
    if (record.issuedAt > t + FUTURE_SKEW_MS) return fail("not_yet_valid");
    if (record.notAfter <= t) return fail("expired");
    if (record.notAfter - record.issuedAt > MAX_RECORD_LIFE_MS || record.notAfter <= record.issuedAt) return fail("validity_too_long");
    const hash = sha256Hex(Buffer.from(text));
    let entry = await store.get(ck(record.tenantId));
    if (!entry) {
      const fresh = { tenantId: record.tenantId, record, sig, recordHash: hash, status: "creating", createdAt: t, firstLeadPersonId: null };
      await store.putIfNew(ck(record.tenantId), fresh); entry = await store.get(ck(record.tenantId)); // a lost race simply reads the winner's entry
    }
    if (!entry || entry.value.recordHash !== hash) return fail("company_exists");
    if (entry.value.status === "active") { const again = signedOk(entry.value) ? { ok: true, created: false, tenantId: record.tenantId, firstLeadPersonId: entry.value.firstLeadPersonId } : fail("stored_record_invalid"); return again; }
    /* status "creating": create (or find) the first lead, then activate. Idempotent: the same signed record resumes after a crash. */
    const l = record.firstLead;
    const caps = l.signingPublicKeyPem ? ["sign_matrix", "revoke_approval"] : [];
    const lead = await persons.ensurePerson({ tenantId: record.tenantId, entraObjectId: l.entraObjectId, role: "lead", displayName: l.displayName || "", capabilities: caps, signingPublicKeyPem: l.signingPublicKeyPem || null, actor: "owner-signed:" + ownerFp.slice(0, 16) });
    if (!lead.ok) return fail("first_lead_failed", { detail: lead.reason });
    const person = await persons.get(lead.personId);
    if (!person || person.tenantId !== record.tenantId || person.role !== "lead" || person.status !== "active") return fail("first_lead_conflict");
    const done = { ...entry.value, status: "active", firstLeadPersonId: lead.personId, activatedAt: t };
    if (!(await store.putIfMatch(ck(record.tenantId), done, entry.etag))) { const cur = await store.get(ck(record.tenantId)); return cur && cur.value.status === "active" && cur.value.recordHash === hash ? { ok: true, created: false, tenantId: record.tenantId, firstLeadPersonId: cur.value.firstLeadPersonId } : fail("contention"); }
    /* fail closed: the audit record of the creation must be durably written BEFORE the company is usable. If it cannot be written, the company goes back to "creating" (inactive) and the same signed record may be replayed later. */
    try { const w = await auditStrict({ type: "company_created", ts: t, ...flat(record, { personId: lead.personId, actor: "owner-signed:" + ownerFp.slice(0, 16) }) }); if (!w) throw new Error("not written"); }
    catch { const cur = await store.get(ck(record.tenantId)); if (cur && cur.value.status === "active" && cur.value.recordHash === hash) await store.putIfMatch(ck(record.tenantId), { ...cur.value, status: "creating", activatedAt: undefined }, cur.etag); return fail("audit_failed"); }
    return { ok: true, created: true, tenantId: record.tenantId, firstLeadPersonId: lead.personId };
  }
  async function get(tenantId) {
    if (!(typeof tenantId === "string" && TENANT_RE.test(tenantId))) return null;
    const e = await store.get(ck(tenantId)); if (!e || !signedOk(e.value) || e.value.record.tenantId !== tenantId) return null;
    return { tenantId, name: e.value.record.name, status: e.value.status, firstLeadPersonId: e.value.firstLeadPersonId, firstLeadEntraObjectId: e.value.record.firstLead.entraObjectId };
  }
  async function isActive(tenantId) { const c = await get(tenantId); return !!c && c.status === "active" && typeof c.firstLeadPersonId === "string"; }
  return Object.freeze({ create, get, isActive });
}
