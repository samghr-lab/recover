/* B2: machine identity. A device proves itself with a private key that is generated ON the device and never travels; the server keeps only the PUBLIC key.
   States: pending -> active ; pending|active -> revoked (terminal: a re-enrolment is a NEW deviceId with a NEW key).
   Classes (decided by the SERVER from the enrolment path, never by the device): managed (bulk via the client's Intune/GPO, allow-list), self (self-install, explicit admin approval), byod (explicit approval + narrowest rights).
   Storage: any lib/store/cas-store.mjs store (CAS). Evidence level: [simulated] with the in-memory store. Real Windows key generation, Intune delivery and real Blobs are deployment-day items. */
import crypto from "node:crypto";
import { keyFingerprint } from "../integrity/manifest.mjs";
import { createChallengeService, verifySignedResult, DEVICE_ID_RE } from "../integrity/signed-result.mjs";
import { randomToken, hashToken } from "../store/cas-store.mjs";
import { byId, IDS } from "../fix/catalog.mjs";

export const CLASSES = Object.freeze(["managed", "self", "byod"]);
export const TENANT_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$/; // same shape as the Service Desk company id (tests keep them in step)
export const HOST_RE = /^[a-z0-9][a-z0-9._-]{0,62}$/;
export const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
export const MAX_TOKEN_TTL_MS = 24 * 3600 * 1000, MAX_BATCH = 500;
const RISK = { low: 1, medium: 2, high: 3 };
const ACTOR_RE = /^[A-Za-z0-9_.:@-]{1,80}$/;
export const KEY_STORAGE = Object.freeze(["tpm", "software"]);

/* What each class may repair. managed: everything in the (owner-cleared) catalog; self: risk <= medium (so not "network"); byod: only low-risk repairs that need no admin rights (today: explorer). */
export function fixAllowedForClass(cls, fixId) {
  if (!IDS.includes(fixId) || !CLASSES.includes(cls)) return false; /* own-property check: byId["__proto__"] / ["constructor"] must never count as a fix */
  const f = byId[fixId];
  if (cls === "managed") return true;
  if (cls === "self") return RISK[f.risk] <= RISK.medium;
  return f.admin === false && f.risk === "low";
}

/* Only a PUBLIC key, only Ed25519 or ECDSA P-256. A private key pasted by mistake is refused (createPublicKey would happily derive from it). */
export function parsePublicKey(pem) {
  if (typeof pem !== "string" || pem.length > 2000 || !/^-----BEGIN PUBLIC KEY-----[A-Za-z0-9+/=\s]+-----END PUBLIC KEY-----\s*$/.test(pem.trim()) || /PRIVATE/.test(pem)) return null;
  try { const k = crypto.createPublicKey(pem); const t = k.asymmetricKeyType; if (t === "ed25519" || (t === "ec" && k.asymmetricKeyDetails.namedCurve === "prime256v1")) return { fingerprint: keyFingerprint(pem), type: t }; } catch { /* fall through */ }
  return null;
}

export function createDeviceRegistry({ store, now = () => Date.now(), audit = () => {}, companies = null } = {}) { // companies (optional): when given, allow-lists and enrolment tokens exist only for a REGISTERED, active company
  if (!store) throw new Error("store required");
  const challenges = createChallengeService({ store, now });
  const ev = (type, d) => { try { audit({ type, ts: now(), ...d }); } catch { /* an audit sink failure must not change an access decision */ } };
  const no = (reason, extra = {}) => ({ ok: false, reason, ...extra });
  const dkey = (id) => "dev/" + id, tkey = (h) => "enr/" + h, akey = (t, h) => "allow/" + t + "/" + h, fkey = (fp) => "fp/" + fp;
  const actorOk = (a) => typeof a === "string" && ACTOR_RE.test(a);
  async function update(key, fn) { // CAS read-modify-write; fn(value) -> new value | null (null = refuse)
    for (let i = 0; i < 20; i++) {
      const e = await store.get(key); if (!e) return { ok: false, reason: "not_found" };
      const nv = fn(e.value); if (nv === null || nv.__refuse) return { ok: false, reason: (nv && nv.__refuse) || "refused", value: e.value };
      if (await store.putIfMatch(key, nv, e.etag)) return { ok: true, value: nv };
    }
    return { ok: false, reason: "contention" };
  }

  return {
    challenges,
    /* ---- admin side ---- */
    async addAllowList({ tenantId, hostnames, actor }) { // managed fleet: the hostnames the client's admin approved for bulk enrolment
      if (!TENANT_RE.test(tenantId || "") || !actorOk(actor) || !Array.isArray(hostnames) || !hostnames.length || hostnames.length > MAX_BATCH) return no("bad_request");
      if (companies && !(await companies.isActive(tenantId))) return no("company_not_registered");
      const hs = hostnames.map((h) => String(h).toLowerCase()); if (!hs.every((h) => HOST_RE.test(h))) return no("bad_hostname");
      let added = 0; for (const h of hs) if (await store.putIfNew(akey(tenantId, h), { state: "open", addedBy: actor, addedAt: now() })) added++;
      ev("allowlist_added", { tenantId, actor, count: added }); return { ok: true, added };
    },
    async issueEnrollmentToken({ tenantId, deviceClass, maxUses = 1, ttlMs = MAX_TOKEN_TTL_MS, actor }) {
      if (!TENANT_RE.test(tenantId || "") || !CLASSES.includes(deviceClass) || !actorOk(actor)) return no("bad_request");
      if (companies && !(await companies.isActive(tenantId))) return no("company_not_registered");
      if (!Number.isInteger(maxUses) || maxUses < 1 || maxUses > MAX_BATCH || (deviceClass !== "managed" && maxUses > 50)) return no("bad_max_uses");
      const token = randomToken(32), exp = now() + (Number.isFinite(ttlMs) ? Math.min(Math.max(ttlMs, 60_000), MAX_TOKEN_TTL_MS) : MAX_TOKEN_TTL_MS); /* NaN ttl must not make a token that never expires */
      if (!(await store.putIfNew(tkey(hashToken(token)), { tenantId, deviceClass, maxUses, uses: 0, exp, createdBy: actor, createdAt: now() }))) return no("collision");
      ev("enrollment_token_issued", { tenantId, deviceClass, maxUses, actor }); return { ok: true, token, expiresAt: new Date(exp).toISOString() };
    },
    async listPending(tenantId) { return (await store.list("dev/")).map((e) => e.value).filter((d) => d.tenantId === tenantId && d.state === "pending").map(({ publicKeyPem, ...d }) => d); },
    /* The admin must pass the fingerprint they compared out-of-band: approving a different key than the one shown is impossible. */
    async approve({ deviceId, actor, expectedFingerprint }) {
      if (!DEVICE_ID_RE.test(deviceId || "") || !actorOk(actor)) return no("bad_request");
      const r = await update(dkey(deviceId), (d) => d.state !== "pending" ? { __refuse: "not_pending" } : d.fingerprint !== expectedFingerprint ? { __refuse: "fingerprint_mismatch" } : { ...d, state: "active", approvedBy: actor, approvedAt: now() });
      if (r.ok) ev("device_approved", { deviceId, actor, tenantId: r.value.tenantId }); return r.ok ? { ok: true } : no(r.reason);
    },
    async revoke({ deviceId, actor, reason }) {
      if (!DEVICE_ID_RE.test(deviceId || "") || !actorOk(actor)) return no("bad_request");
      const r = await update(dkey(deviceId), (d) => d.state === "revoked" ? { __refuse: "already_revoked" } : { ...d, state: "revoked", revokedBy: actor, revokedAt: now(), revokeReason: String(reason || "").slice(0, 120) });
      if (r.ok) ev("device_revoked", { deviceId, actor, tenantId: r.value.tenantId }); return r.ok ? { ok: true } : no(r.reason);
    },

    /* ---- device side ---- */
    async enroll({ token, publicKeyPem, keyStorage, hostname, osBuild }) {
      if (typeof token !== "string" || !TOKEN_RE.test(token)) return no("bad_token");
      const pk = parsePublicKey(publicKeyPem); if (!pk) return no("bad_public_key");
      if (!KEY_STORAGE.includes(keyStorage)) return no("bad_key_storage");
      const host = String(hostname || "").toLowerCase(); if (!HOST_RE.test(host)) return no("bad_hostname");
      const th = hashToken(token); let tok = null;
      // take one use of the token atomically (a single-use token under N parallel calls has exactly one winner)
      const u = await update(tkey(th), (t) => { if (now() >= t.exp) return { __refuse: "token_expired" }; if (t.uses >= t.maxUses) return { __refuse: "token_used" }; tok = t; return { ...t, uses: t.uses + 1 }; });
      if (!u.ok) return no(u.reason === "not_found" ? "unknown_token" : u.reason);
      let allowKey = null; // given back if a later step fails, so a legitimate enrolment is not blocked by a failed attempt
      const give = async (why) => { await update(tkey(th), (t) => ({ ...t, uses: Math.max(0, t.uses - 1) })); if (allowKey) await update(allowKey, (x) => ({ ...x, state: "open" })); return no(why); };
      if (tok.deviceClass === "managed") { // only hostnames the client's admin allow-listed, once each
        const a = await update(akey(tok.tenantId, host), (x) => (x.state === "open" ? { ...x, state: "used", usedAt: now() } : { __refuse: "allowlist_used" }));
        if (!a.ok) return give(a.reason === "not_found" ? "not_on_allowlist" : a.reason);
        allowKey = akey(tok.tenantId, host);
      }
      const deviceId = "dv_" + crypto.randomBytes(16).toString("hex");
      if (!(await store.putIfNew(fkey(pk.fingerprint), { deviceId }))) return give("key_already_enrolled"); // one key = one device
      const state = tok.deviceClass === "managed" ? "active" : "pending"; // self-install and BYOD never become active without an explicit approval
      const rec = { deviceId, tenantId: tok.tenantId, class: tok.deviceClass, state, publicKeyPem: publicKeyPem.trim() + "\n", fingerprint: pk.fingerprint, keyType: pk.type, keyStorage, hostname: host, osBuild: String(osBuild || "").slice(0, 60), createdAt: now(), tokenRef: th.slice(0, 12), ...(state === "active" ? { approvedBy: "allowlist:" + tok.createdBy, approvedAt: now() } : {}) };
      if (!(await store.putIfNew(dkey(deviceId), rec))) return give("collision");
      ev("device_enrolled", { deviceId, tenantId: tok.tenantId, class: tok.deviceClass, state, fingerprint: pk.fingerprint });
      return { ok: true, deviceId, state, class: tok.deviceClass, fingerprint: pk.fingerprint };
    },

    /* ---- use ---- */
    async getActive(deviceId) { // strong read at every use: revocation is effective on the next call
      if (!DEVICE_ID_RE.test(deviceId || "")) return no("bad_device_id");
      const e = await store.get(dkey(deviceId)); if (!e) return no("unknown_device");
      return e.value.state === "active" ? { ok: true, device: e.value } : no("device_" + e.value.state);
    },
    async issueRunChallenge({ deviceId, runId, fixId }) {
      if (!IDS.includes(fixId)) return no("bad_fix");
      const d = await this.getActive(deviceId); if (!d.ok) return d;
      if (!fixAllowedForClass(d.device.class, fixId)) return no("fix_not_allowed_for_class", { class: d.device.class });
      const c = await challenges.issue({ deviceId, runId, fixId }); ev("challenge_issued", { deviceId, runId, fixId, tenantId: d.device.tenantId }); return { ok: true, ...c };
    },
    /* raw = the signed result exactly as received. Checks: device active NOW, class still allows the fix, signature by THAT device's key, nonce burn. */
    async verifyResult(raw, { runId, fixId }) {
      const id = raw && typeof raw === "object" ? raw.deviceId : null;
      const d = await this.getActive(id); if (!d.ok) { ev("result_rejected", { deviceId: String(id).slice(0, 40), reason: d.reason }); return d; }
      if (!fixAllowedForClass(d.device.class, fixId)) return no("fix_not_allowed_for_class");
      const v = await verifySignedResult(raw, { devicePublicKeyPem: d.device.publicKeyPem, challenges, expect: { deviceId: id, runId, fixId } });
      ev(v.ok ? "result_verified" : "result_rejected", { deviceId: id, runId, fixId, reason: v.ok ? undefined : v.reason, tenantId: d.device.tenantId });
      return v.ok ? { ...v, class: d.device.class, tenantId: d.device.tenantId, keyStorage: d.device.keyStorage } : v;
    },
  };
}
