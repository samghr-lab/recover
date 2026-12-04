/* Shared fixtures for the break-it attack suites (tests/attack-*.test.mjs). [simulated]: in-memory CAS store, fake clock, Node crypto as the device. */
import crypto from "node:crypto";
import { createMemoryStore } from "../../lib/store/cas-store.mjs";
import { createPersonRegistry } from "../../lib/authority/persons.mjs";
import { createMatrixService, signMatrix, MATRIX_SCHEMA } from "../../lib/authority/matrix.mjs";
import { createPermitAuthority } from "../../lib/authority/authority.mjs";
import { createAuditChain } from "../../lib/authority/audit-chain.mjs";
import { createDeviceRegistry } from "../../lib/identity/device.mjs";
import { newDeviceKey, signResult, RESULT_SCHEMA_V2 } from "../../lib/integrity/signed-result.mjs";
import { generateSigningKey } from "../../lib/integrity/manifest.mjs";
import { requiredRolesFor } from "../../lib/business/fix-registry.mjs";
import { newRunId } from "../../lib/business/ids.mjs";

export const T = "acme-corp", ADMIN = "admin:ali", guid = () => crypto.randomUUID();
export { signMatrix, MATRIX_SCHEMA, newDeviceKey, signResult, RESULT_SCHEMA_V2, generateSigningKey, newRunId };
const NORMAL = new Set(["dns", "audio", "explorer", "update"]);
export const classify = (f) => NORMAL.has(f) ? { allowed: true, sensitivity: "normal", requiredRoles: requiredRolesFor("normal") } : f === "network" ? { allowed: true, sensitivity: "high", requiredRoles: requiredRolesFor("high") } : { allowed: false, reason: "not_owner_confirmed" };
export const CMD = { dns: "ipconfig /flushdns", network: "ipconfig /release; ipconfig /renew; ipconfig /flushdns; netsh winsock reset" };

export async function world() {
  const store = createMemoryStore(), clock = { t: 1_800_000_000_000 }, now = () => clock.t;
  const chain = createAuditChain({ store, now }), audit = chain.sink;
  const persons = createPersonRegistry({ store, now, audit }), devices = createDeviceRegistry({ store, now, audit });
  const matrices = createMatrixService({ store, persons, classify, now, audit });
  const authority = createPermitAuthority({ store, persons, matrices, devices, classify, now, audit });
  const mk = async (role, extra = {}) => (await persons.ensurePerson({ tenantId: T, entraObjectId: guid(), role, actor: "admin:setup", ...extra })).personId;
  const P = { tech1: await mk("technician"), tech2: await mk("technician"), lead1: await mk("lead"), lead2: await mk("lead"), emp: await mk("employee") };
  const sk = generateSigningKey(); P.admin = await mk("lead", { capabilities: ["sign_matrix", "revoke_approval"], signingPublicKeyPem: sk.publicKeyPem });
  const dk = newDeviceKey(); await devices.addAllowList({ tenantId: T, hostnames: ["pc-1"], actor: "admin:setup" });
  const tok = (await devices.issueEnrollmentToken({ tenantId: T, deviceClass: "managed", actor: "admin:setup" })).token;
  const en = await devices.enroll({ token: tok, publicKeyPem: dk.publicKeyPem, keyStorage: "tpm", hostname: "pc-1" });
  return { store, clock, now, chain, persons, devices, matrices, authority, P, sk, dk, deviceId: en.deviceId, mk };
}
let idem = 0;
export const req = (w, who, fixId = "dns", o = {}) => w.authority.requestAgentApproval(T, { ticketId: 7, fixId, command: CMD[fixId] || "x", deviceRef: w.deviceId, requesterRef: who, idempotencyKey: "k" + ++idem, ...o });
export const spend = (w, id, runId = newRunId(), requesterRef) => w.authority.spendAgentApproval(T, { approvalId: id, ticketId: 7, deviceRef: w.deviceId, runId, requesterRef });
export const matrixFor = (w, o = {}) => ({ schema: MATRIX_SCHEMA, tenantId: T, version: 1, notBefore: w.clock.t - 1000, notAfter: w.clock.t + 86400_000 * 30, signedBy: w.P.admin, fixes: { dns: { mode: "standing", deviceClasses: ["managed"], maxRisk: "low" }, audio: { mode: "per_request" } }, namedApprovers: { network: [w.P.lead1] }, ...o });
export const ek = (n) => "audit/e/" + String(n).padStart(12, "0");

export async function enrolled(w, cls = "self", host = "pc-" + crypto.randomBytes(3).toString("hex"), keyType = "p256") {
  const key = newDeviceKey(keyType);
  if (cls === "managed") await w.devices.addAllowList({ tenantId: T, hostnames: [host], actor: ADMIN });
  const tok = (await w.devices.issueEnrollmentToken({ tenantId: T, deviceClass: cls, actor: ADMIN })).token;
  const r = await w.devices.enroll({ token: tok, publicKeyPem: key.publicKeyPem, keyStorage: "tpm", hostname: host, osBuild: "26100" });
  if (r.ok && r.state === "pending") await w.devices.approve({ deviceId: r.deviceId, actor: ADMIN, expectedFingerprint: r.fingerprint });
  return { key, host, r };
}
export const resultFor = (key, deviceId, runId, fixId, nonce, over = {}) => signResult({ schema: RESULT_SCHEMA_V2, mode: fixId, outcome: "completed", adminRun: false, command: "x", after: ["ok"], runId, nonce, deviceId, issuedAt: "2026-11-15T10:00:00Z", ...over }, key.privateKeyPem);
