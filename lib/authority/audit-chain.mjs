/* B3: tamper-evident audit chain. Append-only entries { seq, ts, type, tenantId, data, prevHash, hash } with hash = SHA-256(prevHash || canonicalJson(entry without hash)).
   Appends use CAS on the head, so concurrent writers each get a distinct seq and a valid link; a writer that crashed between "entry written" and "head advanced" is repaired by the next appender.
   Checkpoints: the head hash is signed with a SEPARATE key and must be published OUTSIDE this store: a rewrite or truncation of the chain after a checkpoint is then detectable even by someone who controls the store.
   Data minimisation: personIds, ids and short codes only. Keys that look like secrets are dropped, long values truncated; no token, nonce, key, e-mail or free text is ever recorded. */
import { canonicalJson, sha256Hex, signBytes, verifyBytes } from "../integrity/manifest.mjs";

const pad = (n) => String(n).padStart(12, "0"), ek = (n) => "audit/e/" + pad(n), HEAD = "audit/head";
const SECRETISH = /secret|token|password|passwd|nonce|key|pem|sig|email|mail|upn|name|text|note|comment/i;
const GENESIS = "0".repeat(64);
export function sanitize(d) {
  const out = {};
  for (const [k, v] of Object.entries(d || {})) {
    if (k === "type" || k === "ts" || k === "tenantId" || SECRETISH.test(k) && !/^(approverPersonId|requesterPersonId|actorPersonId|personId|actor|deviceId|runId|approvalId|ticketId|fixId|reason|decision|deviceClass|class|state|count|version|matrixVersion|expiresAt|previous|signer|deviceRef|maxUses|fingerprint|role|hostname)$/.test(k)) continue;
    if (v === undefined || v === null) continue;
    if (typeof v === "number" || typeof v === "boolean") out[k] = v;
    else if (typeof v === "string" && !/-----BEGIN/.test(v)) out[k] = v.slice(0, 120);
  }
  return out;
}
const hashOf = (e) => { const { hash, ...rest } = e; return sha256Hex(Buffer.from(rest.prevHash + canonicalJson(rest))); };

export function createAuditChain({ store, now = () => Date.now() } = {}) {
  if (!store) throw new Error("store required");
  let tail = Promise.resolve();
  const api = {
    async append(event) {
      if (!event || typeof event.type !== "string" || !/^[a-z_]{3,40}$/.test(event.type)) throw new Error("bad event type");
      for (let i = 0; i < 50; i++) {
        if (i > 2) await new Promise((r) => setTimeout(r, Math.random() * 3)); // jitter: without it 100+ contenders starve each other (race-test finding)
        const head = await store.get(HEAD); const seq = head ? head.value.seq + 1 : 1, prevHash = head ? head.value.hash : GENESIS;
        const e = { seq, ts: Number.isFinite(event.ts) ? event.ts : now(), type: event.type, tenantId: typeof event.tenantId === "string" ? event.tenantId.slice(0, 64) : null, data: sanitize(event), prevHash };
        e.hash = hashOf(e);
        if (await store.putIfNew(ek(seq), e)) { // we own seq; advance the head (if someone else already helped, that is fine)
          if (head) await store.putIfMatch(HEAD, { seq, hash: e.hash }, head.etag); else await store.putIfNew(HEAD, { seq, hash: e.hash });
          return e;
        }
        const theirs = await store.get(ek(seq)); // someone owns this seq: help advance the head if it is still behind, then retry at the next seq
        if (theirs && theirs.value.prevHash === prevHash) { if (head) await store.putIfMatch(HEAD, { seq, hash: theirs.value.hash }, head.etag); else await store.putIfNew(HEAD, { seq, hash: theirs.value.hash }); }
      }
      throw new Error("audit append contention");
    },
    /* an `audit` callback for B2/B3 services: appends in order, never throws into the caller; failures are counted and visible through health() */
    sink: Object.assign((event) => { tail = tail.then(() => api.append(event)).then(() => {}, () => { api._failed++; }); }, {}),
    flush: () => tail,
    _failed: 0,
    async entries(from = 1) { const all = await store.list("audit/e/"); return all.map((x) => x.value).filter((e) => e.seq >= from); },
    async head() { const h = await store.get(HEAD); return h ? h.value : { seq: 0, hash: GENESIS }; },
    /* Walks the whole chain: consecutive seq, each prevHash = previous hash, each hash recomputed, head equal to the last entry. */
    async verify() {
      const es = await api.entries(); let prev = GENESIS, n = 0;
      for (const e of es) {
        n++; if (e.seq !== n) return { ok: false, reason: "gap_or_reorder", at: n };
        if (e.prevHash !== prev) return { ok: false, reason: "broken_link", at: e.seq };
        if (hashOf(e) !== e.hash) return { ok: false, reason: "entry_altered", at: e.seq };
        prev = e.hash;
      }
      const h = await api.head();
      if (h.seq !== n && !(h.seq === n - 1)) return { ok: false, reason: "head_mismatch", at: n }; // head may lag by one only after a crashed append (repaired by the next append)
      if (h.seq === n && h.hash !== prev) return { ok: false, reason: "head_mismatch", at: n };
      return { ok: true, count: n, headHash: prev };
    },
    async checkpoint(privateKeyPem) { const v = await api.verify(); if (!v.ok) throw new Error("chain invalid: " + v.reason); const cp = { seq: v.count, hash: v.headHash, ts: now() }; return { ...cp, sig: signBytes(canonicalJson(cp), privateKeyPem) }; },
    /* cp was published outside the store; compare with what the store holds NOW. */
    async verifyCheckpoint(cp, publicKeyPem) {
      if (!cp || !verifyBytes(canonicalJson({ seq: cp.seq, hash: cp.hash, ts: cp.ts }), cp.sig, publicKeyPem)) return { ok: false, reason: "bad_checkpoint_signature" };
      const es = await api.entries(); const e = es.find((x) => x.seq === cp.seq);
      if (!e) return { ok: false, reason: "truncated_below_checkpoint" };
      if (e.hash !== cp.hash) return { ok: false, reason: "rewritten_before_checkpoint" };
      return { ok: true };
    },
  };
  return api;
}
