/* A tiny key-value store with compare-and-set, the ONLY storage shape B1-B3 need (challenges, devices, permits, audit chain).
     get(key)                 -> { value, etag } | null
     putIfNew(key, value)     -> boolean      (true only if the key did not exist)
     putIfMatch(key, value, etag) -> boolean  (true only if the stored etag still equals `etag`)
     list(prefix)             -> [{ key, value, etag }]
   createMemoryStore(): in-process, atomic (single thread), for tests and local runs.
   fromBlobs(blobsStore): adapter over @netlify/blobs (getWithMetadata + setJSON onlyIfNew/onlyIfMatch). It is UNVERIFIED against the real library:
   it only becomes trustworthy after tools/storage-bench.mjs passes on a real deployment (deployment-day list). Do not use it in production before that. */
import crypto from "node:crypto";

export function createMemoryStore() {
  const m = new Map(); let n = 0;
  return {
    async get(k) { const e = m.get(k); return e ? { value: structuredClone(e.value), etag: e.etag } : null; },
    async putIfNew(k, v) { if (m.has(k)) return false; m.set(k, { value: structuredClone(v), etag: "e" + ++n }); return true; },
    async putIfMatch(k, v, etag) { const e = m.get(k); if (!e || e.etag !== etag) return false; m.set(k, { value: structuredClone(v), etag: "e" + ++n }); return true; },
    async list(prefix = "") { return [...m.entries()].filter(([k]) => k.startsWith(prefix)).sort(([a], [b]) => (a < b ? -1 : 1)).map(([key, e]) => ({ key, value: structuredClone(e.value), etag: e.etag })); },
    _size: () => m.size,
  };
}

export function fromBlobs(b) {
  return {
    async get(k) { const r = await b.getWithMetadata(k, { type: "json" }); return r && r.data !== undefined && r.data !== null ? { value: r.data, etag: r.etag } : null; },
    async putIfNew(k, v) { const r = await b.setJSON(k, v, { onlyIfNew: true }); return !!(r && r.modified === true); },
    async putIfMatch(k, v, etag) { if (!etag) return false; const r = await b.setJSON(k, v, { onlyIfMatch: etag }); return !!(r && r.modified === true); },
    async list(prefix = "") {
      const out = []; let cursor;
      do {
        const page = await b.list({ prefix, cursor }); cursor = page && page.cursor;
        for (const blob of (page && page.blobs) || []) { const e = await this.get(blob.key); if (e) out.push({ key: blob.key, ...e }); }
      } while (cursor);
      return out.sort((a, c) => (a.key < c.key ? -1 : 1));
    },
  };
}

export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString("base64url");
export const hashToken = (t) => crypto.createHash("sha256").update(String(t)).digest("hex");
