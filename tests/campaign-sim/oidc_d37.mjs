// D3.7 (محاكاة تنفيذ): fares (Global Admin in Entra) signs in through a SIMULATED IdP (in-process RSA/RS256, like tests/oidc.test.mjs). Real lib/identity/oidc.mjs + real persons registry.
import crypto from "node:crypto";
import { createOidcClient, identityFromClaims } from "../../lib/identity/oidc.mjs";
import { createMemoryStore } from "../../lib/store/cas-store.mjs";
import { createPersonRegistry } from "../../lib/authority/persons.mjs";
const card = JSON.parse((await import("node:fs")).readFileSync(process.argv[2], "utf8"));
const fares = card.directory.users.find((u) => u.key === "fares");
const TID = "11111111-2222-3333-4444-555555555555", ISS = `https://login.example.test/${TID}/v2.0`, CLIENT = "client-abc", REDIR = "https://app.example.test/cb";
const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "k1", alg: "RS256", use: "sig" };
const b64u = (x) => Buffer.from(x).toString("base64url");
let t = 1_800_000_000_000;
const getJson = async (u) => u.endsWith("openid-configuration") ? { issuer: ISS, authorization_endpoint: "https://login.example.test/authorize", token_endpoint: "https://login.example.test/token", jwks_uri: "https://login.example.test/keys" } : { keys: [jwk] };
const client = createOidcClient({ issuer: ISS, clientId: CLIENT, redirectUri: REDIR, getJson, postForm: async () => ({}), now: () => t });
const n = Math.floor(t / 1000);
const claims = { iss: ISS, aud: CLIENT, sub: "sub-fares", oid: fares.oid, tid: TID, iat: n, exp: n + 3600, nonce: "N", roles: ["Global Administrator"], wids: ["62e90394-69f5-4237-9190-012177145e10"], preferred_username: fares.upn };
const h = b64u(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "k1" })), p = b64u(JSON.stringify(claims));
const jwt = `${h}.${p}.${crypto.sign("sha256", Buffer.from(`${h}.${p}`), privateKey).toString("base64url")}`;
console.log(JSON.stringify({ id: "H0", observed: { oidcSim: "in-process RS256 IdP", realLib: "lib/identity/oidc.mjs" } }));
const v = await client.verifyIdToken(jwt, { nonce: "N" });
const idn = v.ok ? identityFromClaims(v.claims) : { ok: false };
const store = createMemoryStore(); const persons = createPersonRegistry({ store, now: () => t });
const before = (await store.list("person/")).length + (await store.list("pidx/")).length;
const pid = idn.ok ? await persons.get("pr_" + "0".repeat(32)) : null;   // there is no lookup by Entra oid that grants anything
const after = (await store.list("person/")).length + (await store.list("pidx/")).length;
console.log(JSON.stringify({ id: "D3.7", clock: "2026-12-02 07:00:00", observed: {
  idTokenAccepted: v.ok, identityResolved: idn.ok, identityKeys: idn.ok ? Object.keys(idn).sort() : [],
  roleCarriedFromEntra: idn.ok && ("role" in idn || "roles" in idn || "capabilities" in idn),
  personsCreatedByLogin: after - before, personFoundForOid: pid !== null,
  globalAdminGrantsVeloDeskRole: idn.ok && (pid !== null || ("role" in idn) || (after - before) > 0) } }));
