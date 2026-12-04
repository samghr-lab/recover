/* B1: signed release manifest (sign-THEN-hash). The manifest lists the SHA-256 of the FINAL bytes of every released file (after Authenticode signing),
   and is itself signed (Ed25519, node:crypto). Pure functions: no file or network access here (tools/seal.mjs does the I/O).
   What it proves: the files match what the key holder sealed. What it does not: that the key holder is honest or that the key was not stolen. */
import crypto from "node:crypto";

export const MANIFEST_SCHEMA = "velodesk-manifest/1";
const HEX64 = /^[0-9a-f]{64}$/;
const PATH_RE = /^[A-Za-z0-9._\-\/]{1,200}$/;

/* Deterministic JSON: object keys sorted recursively; only plain JSON values; no undefined / NaN / Infinity. */
export function canonicalJson(v) {
  if (v === null || typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") { if (!Number.isFinite(v)) throw new Error("non-finite number"); return JSON.stringify(v); }
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  if (typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype) {
    return "{" + Object.keys(v).sort().map((k) => { if (v[k] === undefined) throw new Error("undefined value for " + k); return JSON.stringify(k) + ":" + canonicalJson(v[k]); }).join(",") + "}";
  }
  throw new Error("not canonicalisable");
}
export const sha256Hex = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");

export function buildManifest({ files, version, builtAt }) {
  if (!Number.isInteger(version) || version < 1) throw new Error("version must be a positive integer");
  const out = {};
  for (const p of Object.keys(files).sort()) {
    if (!PATH_RE.test(p) || p.includes("..")) throw new Error("bad path: " + p);
    const b = Buffer.isBuffer(files[p]) ? files[p] : Buffer.from(files[p]);
    out[p] = { sha256: sha256Hex(b), size: b.length };
  }
  return { schema: MANIFEST_SCHEMA, version, builtAt, files: out };
}

export const keyFingerprint = (publicKeyPem) => sha256Hex(crypto.createPublicKey(publicKeyPem).export({ type: "spki", format: "der" }));
export function generateSigningKey() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  return { privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }), publicKeyPem: publicKey.export({ type: "spki", format: "pem" }) };
}
/* Two key types are supported: Ed25519 (manifest, reference device) and ECDSA P-256 (what Windows/.NET ECDsa produces: raw r||s = IEEE P1363). Both signatures are 64 bytes. */
function algoFor(key) {
  const t = key.asymmetricKeyType;
  if (t === "ed25519") return { alg: null, opts: (k) => k };
  if (t === "ec" && key.asymmetricKeyDetails && key.asymmetricKeyDetails.namedCurve === "prime256v1") return { alg: "sha256", opts: (k) => ({ key: k, dsaEncoding: "ieee-p1363" }) };
  throw new Error("unsupported key type");
}
export const signBytes = (text, privateKeyPem) => { const k = crypto.createPrivateKey(privateKeyPem), a = algoFor(k); return crypto.sign(a.alg, Buffer.from(text, "utf8"), a.opts(k)).toString("base64url"); };
export function verifyBytes(text, sig, publicKeyPem) {
  try { if (typeof sig !== "string" || !/^[A-Za-z0-9_-]{80,100}$/.test(sig)) return false; if (Buffer.from(sig, "base64url").toString("base64url") !== sig) return false; /* canonical spelling only: the last base64url character has spare bits the decoder ignores, so 15 altered spellings of a genuine signature would otherwise verify */ const k = crypto.createPublicKey(publicKeyPem), a = algoFor(k); return crypto.verify(a.alg, Buffer.from(text, "utf8"), a.opts(k), Buffer.from(sig, "base64url")); } catch { return false; }
}
export const signManifest = (manifest, privateKeyPem) => signBytes(canonicalJson(manifest), privateKeyPem);

/* Shape + signature + rollback check. `minVersion` = the lowest version the caller accepts (a stored high-water mark). */
export function verifyManifest(manifest, sig, publicKeyPem, { minVersion = 1 } = {}) {
  if (!manifest || typeof manifest !== "object" || manifest.schema !== MANIFEST_SCHEMA) return { ok: false, reason: "bad_schema" };
  if (!Number.isInteger(manifest.version) || manifest.version < 1) return { ok: false, reason: "bad_version" };
  if (typeof manifest.files !== "object" || manifest.files === null) return { ok: false, reason: "bad_files" };
  for (const [p, e] of Object.entries(manifest.files)) if (!PATH_RE.test(p) || p.includes("..") || !e || !HEX64.test(e.sha256) || !Number.isInteger(e.size) || e.size < 0) return { ok: false, reason: "bad_entry", path: p };
  let text; try { text = canonicalJson(manifest); } catch { return { ok: false, reason: "not_canonical" }; }
  if (!verifyBytes(text, sig, publicKeyPem)) return { ok: false, reason: "bad_signature" };
  if (manifest.version < minVersion) return { ok: false, reason: "rollback", version: manifest.version, minVersion };
  return { ok: true, version: manifest.version };
}

/* Compare the files on disk/at the server with the manifest. readBytes(path) -> Buffer | null. */
export function checkFiles(manifest, readBytes) {
  const mismatched = [], missing = [];
  for (const [p, e] of Object.entries(manifest.files)) {
    const b = readBytes(p);
    if (b == null) { missing.push(p); continue; }
    if (b.length !== e.size || sha256Hex(b) !== e.sha256) mismatched.push(p);
  }
  return { ok: !mismatched.length && !missing.length, mismatched, missing };
}
