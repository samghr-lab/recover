#!/usr/bin/env node
/* B1 release sealing (run AFTER tools/build-fix.mjs and AFTER Sign-VeloDesk.ps1: sign-then-hash).
     node tools/seal.mjs                       writes public/MANIFEST.json (hashes of the final files); signs it when VD_SIGNING_KEY points to the private key PEM
     node tools/seal.mjs --check               writes nothing; exit 1 when MANIFEST.json does not match the files, or its signature (if any) fails
     node tools/seal.mjs --gen-key <dir>       makes an Ed25519 key pair in <dir> (must be OUTSIDE the project); prints the PUBLIC key fingerprint to publish off-site
   The private key never lives in the repository. With no key, MANIFEST.json is written UNSIGNED and the tool says so. */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildManifest, signManifest, verifyManifest, checkFiles, generateSigningKey, keyFingerprint } from "../lib/integrity/manifest.mjs";

const HERE = fileURLToPath(import.meta.url), ROOT = path.resolve(path.dirname(HERE), "..");
export const TRACKED = ["public/fix/VeloDesk-Agent.ps1", "public/fix/catalog.js", "public/fix/integrity.js", "netlify/functions/_catalog.js", "public/health/Collect-VeloDesk.ps1", "public/health/fixes.js", "public/audit/VeloDesk-Export.ps1", "public/fr/index.html", "public/ar/index.html"];
export const MANIFEST = "public/MANIFEST.json", SIG = "public/MANIFEST.json.sig", PUBKEY = "public/assets/VeloDesk-manifest-pub.pem";
const read = (root) => (p) => { try { return fs.readFileSync(path.join(root, p)); } catch { return null; } };

export function seal({ root = ROOT, privateKeyPem = null, now = () => new Date().toISOString(), write = true } = {}) {
  const files = {};
  for (const p of TRACKED) { const b = read(root)(p); if (b == null) throw new Error("tracked file missing: " + p); files[p] = b; }
  let prev = null; try { prev = JSON.parse(fs.readFileSync(path.join(root, MANIFEST), "utf8")); } catch {}
  let m = buildManifest({ files, version: prev && Number.isInteger(prev.version) ? prev.version : 1, builtAt: prev && prev.builtAt ? prev.builtAt : now() });
  const same = prev && JSON.stringify(prev.files) === JSON.stringify(m.files);
  if (!same) m = buildManifest({ files, version: (prev && Number.isInteger(prev.version) ? prev.version : 0) + 1, builtAt: now() }); // new content => new version (rollback detection)
  const sig = privateKeyPem ? signManifest(m, privateKeyPem) : null;
  if (write) {
    fs.writeFileSync(path.join(root, MANIFEST), JSON.stringify(m, null, 1) + "\n");
    if (sig) fs.writeFileSync(path.join(root, SIG), sig + "\n"); else fs.rmSync(path.join(root, SIG), { force: true });
  }
  return { manifest: m, signed: !!sig, changed: !same };
}

export function checkSeal({ root = ROOT } = {}) {
  let m; try { m = JSON.parse(fs.readFileSync(path.join(root, MANIFEST), "utf8")); } catch { return { ok: false, reason: "manifest_missing" }; }
  const f = checkFiles(m, read(root));
  if (!f.ok) return { ok: false, reason: "files_differ", ...f };
  const extra = TRACKED.filter((p) => !m.files[p]);
  if (extra.length) return { ok: false, reason: "untracked_in_manifest", extra };
  let sig = null, pub = null; try { sig = fs.readFileSync(path.join(root, SIG), "utf8").trim(); pub = fs.readFileSync(path.join(root, PUBKEY), "utf8"); } catch {}
  if (!sig) return { ok: true, signed: false, version: m.version };
  if (!pub) return { ok: false, reason: "signature_without_public_key" };
  const v = verifyManifest(m, sig, pub);
  return v.ok ? { ok: true, signed: true, version: m.version, fingerprint: keyFingerprint(pub) } : { ok: false, reason: v.reason };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === HERE;
if (isMain) {
  const a = process.argv.slice(2);
  if (a[0] === "--gen-key") {
    const dir = path.resolve(a[1] || ""); if (!a[1]) { console.error("usage: --gen-key <dir outside the project>"); process.exit(2); }
    if (dir === ROOT || dir.startsWith(ROOT + path.sep)) { console.error("refusing: the private key must NOT be inside the project"); process.exit(2); }
    fs.mkdirSync(dir, { recursive: true }); const k = generateSigningKey();
    fs.writeFileSync(path.join(dir, "velodesk-manifest-private.pem"), k.privateKeyPem, { mode: 0o600 });
    fs.writeFileSync(path.join(dir, "velodesk-manifest-public.pem"), k.publicKeyPem);
    console.log("public key fingerprint (SHA-256 of SPKI): " + keyFingerprint(k.publicKeyPem) + "\nPublish it OFF-site. Copy the public PEM to " + PUBKEY); process.exit(0);
  }
  if (a.includes("--check")) { const r = checkSeal(); console.log(JSON.stringify(r)); process.exit(r.ok ? 0 : 1); }
  const kp = process.env.VD_SIGNING_KEY; const r = seal({ privateKeyPem: kp ? fs.readFileSync(kp, "utf8") : null });
  console.log(`manifest v${r.manifest.version} ${r.changed ? "(updated)" : "(unchanged)"} ${r.signed ? "SIGNED" : "UNSIGNED (set VD_SIGNING_KEY to sign)"}`);
}
