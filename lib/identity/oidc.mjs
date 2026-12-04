/* OIDC relying party, built ON THE SIDE (Phase 2, station 4). It is NOT wired into any login: nothing imports it, the password login is untouched.
   Authorization-code flow with PKCE (S256), state and nonce. Everything that touches the network is INJECTED (`getJson`, `postForm`), so tests run a real signing identity
   provider in-process and the code never reaches out by itself. Evidence level of everything built on this: [simulated] -- a real Entra tenant has never been contacted.
   Fail closed: every function returns { ok:false, reason } and never throws on hostile input. The only accepted algorithm is RS256 (allow-list, checked BEFORE any key is
   chosen, so "none" and HS256-with-the-public-key-as-secret never reach the verifier). The key is picked by `kid` from the provider's published key set only: a `jku`,
   `jwk`, `x5u` or `crit` header is refused, never followed.
   Scope limits (deliberate, stated): one configured issuer (single tenant); no refresh tokens; no logout; no userinfo; the e-mail claim is never used as identity
   (identity = issuer + subject, and for Entra the oid/tid pair). Mapping an identity to a person is a later step (persons.ensurePerson takes entraObjectId). */
import crypto from "node:crypto";

export const ALLOWED_ALGS = Object.freeze(["RS256"]);
export const MIN_RSA_BITS = 2048;
export const DEFAULTS = Object.freeze({ clockSkewMs: 60_000, pendingTtlMs: 10 * 60_000, maxTokenAgeMs: 24 * 3600_000, jwksMinRefetchMs: 30_000, jwksTtlMs: 10 * 60_000, maxJwtChars: 16_384 });
const B64URL = /^[A-Za-z0-9_-]+$/;
const GUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const no = (reason, extra) => ({ ok: false, reason, ...extra });
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isStr = (v) => typeof v === "string" && v.length > 0;
const b64u = (buf) => Buffer.from(buf).toString("base64url");
const sha256b64u = (s) => crypto.createHash("sha256").update(s).digest("base64url");
const safeEq = (a, b) => { if (!isStr(a) || !isStr(b)) return false; const x = crypto.createHash("sha256").update(a).digest(), y = crypto.createHash("sha256").update(b).digest(); return crypto.timingSafeEqual(x, y); };
const isHttps = (u) => { try { const p = new URL(u); return p.protocol === "https:" && !p.username && !p.password && !p.hash; } catch { return false; } };
/* canonical base64url only: the decoder ignores the unused low bits of the last character, which would let altered spellings of one signature verify */
function decodeCanonical(seg) { if (!isStr(seg) || !B64URL.test(seg)) return null; const buf = Buffer.from(seg, "base64url"); return buf.toString("base64url") === seg ? buf : null; }
function parseJsonSeg(seg) { const buf = decodeCanonical(seg); if (!buf) return null; try { const v = JSON.parse(buf.toString("utf8")); return isObj(v) ? v : null; } catch { return null; } }

/* a JWK from the provider's key set -> a usable RSA public key, or null */
function keyFromJwk(jwk) {
  if (!isObj(jwk) || jwk.kty !== "RSA" || !isStr(jwk.n) || !isStr(jwk.e)) return null;
  if (jwk.use !== undefined && jwk.use !== "sig") return null;
  if (jwk.alg !== undefined && jwk.alg !== "RS256") return null;
  try {
    const key = crypto.createPublicKey({ key: { kty: "RSA", n: jwk.n, e: jwk.e }, format: "jwk" });
    return key.asymmetricKeyDetails && key.asymmetricKeyDetails.modulusLength >= MIN_RSA_BITS ? key : null;
  } catch { return null; }
}

export function createOidcClient(cfg) {
  const { issuer, clientId, redirectUri, getJson, postForm, now = () => Date.now() } = cfg || {};
  const o = { ...DEFAULTS, ...(cfg && cfg.limits) };
  if (!isHttps(issuer) || issuer.endsWith("/") || !isStr(clientId) || !isHttps(redirectUri) && !/^http:\/\/localhost(:[0-9]{1,5})?\//.test(String(redirectUri)) || typeof getJson !== "function" || typeof postForm !== "function") throw new Error("oidc: invalid configuration");
  for (const k of Object.keys(DEFAULTS)) if (!Number.isSafeInteger(o[k]) || o[k] <= 0) throw new Error("oidc: invalid limit " + k);
  let meta = null, jwks = { keys: [], at: -Infinity };

  async function discovery() {
    if (meta) return meta;
    let d; try { d = await getJson(issuer + "/.well-known/openid-configuration"); } catch { return null; }
    if (!isObj(d) || d.issuer !== issuer) return null; // mix-up defence: the document must name exactly the issuer we asked
    for (const k of ["authorization_endpoint", "token_endpoint", "jwks_uri"]) if (!isHttps(d[k])) return null;
    if (Array.isArray(d.id_token_signing_alg_values_supported) && !d.id_token_signing_alg_values_supported.includes("RS256")) return null;
    return (meta = Object.freeze({ authorization_endpoint: d.authorization_endpoint, token_endpoint: d.token_endpoint, jwks_uri: d.jwks_uri }));
  }
  async function fetchJwks() { // unconditional fetch; the callers decide when
    const m = await discovery(); if (!m) return false;
    let d; try { d = await getJson(m.jwks_uri); } catch { return false; }
    if (!isObj(d) || !Array.isArray(d.keys)) return false;
    jwks = { keys: d.keys.filter(isObj).slice(0, 20), at: now() }; return true;
  }
  async function keyFor(kid) {
    // a cached key set expires: a key the provider has withdrawn must stop verifying within jwksTtlMs; if it cannot be refreshed we fail closed (no stale keys)
    if (!jwks.keys.length || now() - jwks.at >= o.jwksTtlMs || now() < jwks.at) { if (!(await fetchJwks())) return null; }
    let k = jwks.keys.find((x) => x.kid === kid);
    if (!k && now() - jwks.at >= o.jwksMinRefetchMs && (await fetchJwks())) k = jwks.keys.find((x) => x.kid === kid); // rotation: at most one refetch per jwksMinRefetchMs, so unknown kids cannot hammer the provider
    return k ? keyFromJwk(k) : null;
  }

  /* ---- the ID token ---- */
  async function verifyIdToken(jwt, { nonce } = {}) {
    if (!isStr(jwt) || jwt.length > o.maxJwtChars) return no("token_malformed");
    const parts = jwt.split("."); if (parts.length !== 3) return no("token_malformed");
    const header = parseJsonSeg(parts[0]), payload = parseJsonSeg(parts[1]), sig = decodeCanonical(parts[2]);
    if (!header || !payload || !sig) return no("token_malformed");
    if (typeof header.alg !== "string" || !ALLOWED_ALGS.includes(header.alg)) return no("alg_not_allowed");
    for (const h of ["jku", "jwk", "x5u", "x5c", "crit"]) if (h in header) return no("header_not_allowed", { header: h });
    if (!isStr(header.kid)) return no("kid_missing");
    const key = await keyFor(header.kid); if (!key) return no("key_unknown");
    let good = false; try { good = crypto.verify("sha256", Buffer.from(parts[0] + "." + parts[1]), key, sig); } catch { good = false; }
    if (!good) return no("signature_invalid");
    const t = now();
    if (payload.iss !== issuer) return no("iss_mismatch");
    const aud = payload.aud;
    if (typeof aud === "string") { if (aud !== clientId) return no("aud_mismatch"); }
    else if (Array.isArray(aud) && aud.length > 0 && aud.every(isStr)) { if (!aud.includes(clientId)) return no("aud_mismatch"); if (aud.length > 1 && payload.azp !== clientId) return no("azp_mismatch"); }
    else return no("aud_mismatch");
    if (payload.azp !== undefined && payload.azp !== clientId) return no("azp_mismatch");
    if (!Number.isFinite(payload.exp) || !(payload.exp * 1000 + o.clockSkewMs > t)) return no("expired");
    if (!Number.isFinite(payload.iat) || payload.iat * 1000 - o.clockSkewMs > t) return no("iat_in_future");
    if (t - payload.iat * 1000 > o.maxTokenAgeMs) return no("token_too_old");
    if (payload.nbf !== undefined && (!Number.isFinite(payload.nbf) || payload.nbf * 1000 - o.clockSkewMs > t)) return no("not_yet_valid");
    if (!isStr(nonce) || !safeEq(payload.nonce, nonce)) return no("nonce_mismatch");
    if (!isStr(payload.sub) || payload.sub.length > 255) return no("sub_missing");
    return { ok: true, claims: Object.freeze({ iss: payload.iss, sub: payload.sub, oid: typeof payload.oid === "string" ? payload.oid : null, tid: typeof payload.tid === "string" ? payload.tid : null, exp: payload.exp, iat: payload.iat }) };
  }

  /* ---- the flow ---- */
  async function begin() {
    const m = await discovery(); if (!m) return no("discovery_failed");
    const state = b64u(crypto.randomBytes(32)), nonce = b64u(crypto.randomBytes(32)), codeVerifier = b64u(crypto.randomBytes(48));
    const u = new URL(m.authorization_endpoint);
    for (const [k, v] of Object.entries({ response_type: "code", client_id: clientId, redirect_uri: redirectUri, scope: "openid", state, nonce, code_challenge: sha256b64u(codeVerifier), code_challenge_method: "S256" })) u.searchParams.set(k, v);
    return { ok: true, url: u.toString(), pending: Object.freeze({ state, nonce, codeVerifier, createdAt: now() }) };
  }
  /* `pending` MUST come from an atomic single-use take by the caller (a second take of the same state returns nothing). `params` is the query of the redirect. */
  async function complete(pending, params) {
    if (!isObj(pending) || !isStr(pending.state) || !isStr(pending.nonce) || !isStr(pending.codeVerifier) || !Number.isFinite(pending.createdAt)) return no("no_pending_login");
    if (now() - pending.createdAt > o.pendingTtlMs || now() < pending.createdAt) return no("pending_expired");
    if (!isObj(params)) return no("bad_callback");
    if (params.error !== undefined) return no("provider_error");
    if (!safeEq(params.state, pending.state)) return no("state_mismatch");
    if (!isStr(params.code) || params.code.length > 2048) return no("code_missing");
    const m = await discovery(); if (!m) return no("discovery_failed");
    let tr; try { tr = await postForm(m.token_endpoint, { grant_type: "authorization_code", code: params.code, redirect_uri: redirectUri, client_id: clientId, code_verifier: pending.codeVerifier }); } catch { return no("token_endpoint_unreachable"); }
    if (!isObj(tr) || !isStr(tr.id_token)) return no("token_response_invalid");
    return verifyIdToken(tr.id_token, { nonce: pending.nonce });
  }
  return Object.freeze({ begin, complete, verifyIdToken });
}

/* An identity ready for persons.ensurePerson: Entra object id + tenant id (both GUIDs). Anything else is refused: no e-mail-as-identity. */
export function identityFromClaims(claims) {
  if (!isObj(claims) || !isStr(claims.oid) || !GUID.test(claims.oid) || !isStr(claims.tid) || !GUID.test(claims.tid)) return no("identity_claims_missing");
  return { ok: true, entraObjectId: claims.oid.toLowerCase(), entraTenantId: claims.tid.toLowerCase(), issuer: claims.iss, subject: claims.sub };
}
