import { json, usersStore, safe, geminiKeys, adminGate, redact, signingKeyProblem, atomicStorageStatus } from "./_lib.js";

export const config = { path: "/api/health" };

// Without the x-admin-key header this returns {ok:true} only (nothing about configuration).
// With the header (curl -H "x-admin-key: $ADMIN_KEY" /api/health) it shows how fast your AI key and storage really are.
async function probe(model, key) {
  const t = Date.now();
  try {
    const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, {
      method: "POST",
      signal: AbortSignal.timeout(8000),
      headers: { "content-type": "application/json", "x-goog-api-key": key },
      body: JSON.stringify({
        contents: [{ role: "user", parts: [{ text: 'Write JSON {"words":[...]} with 60 short random English words.' }] }],
        generationConfig: { responseMimeType: "application/json", maxOutputTokens: 400, ...(/gemini-3\.[68]-flash/.test(model) ? { thinkingConfig: { thinkingLevel: "low" } } : {}) },
      }),
    });
    const body = await res.text();
    let detail = "";
    if (!res.ok) { try { detail = JSON.parse(body).error?.message || body; } catch { detail = body; } }
    return { status: res.status, ms: Date.now() - t, ...(detail ? { error: redact(String(detail), 160) } : {}) };
  } catch (e) {
    return { status: "no answer", ms: Date.now() - t, error: e.name === "TimeoutError" ? "no reply within 8 s" : redact(String(e.message), 120) };
  }
}

export default safe(async (req, ctx) => {
  // Public part: only a coarse state (no reason, no versions) so the owner can tell "closed because storage is not atomic" from "wrong key".
  if (!req.headers.get("x-admin-key")) return json({ ok: true, atomic_storage: (await atomicStorageStatus()).ok ? "ok" : "degraded" });
  const gate = await adminGate(req, ctx);
  if (!gate.ok) return gate.response;
  const secret = process.env.AUTH_SECRET || "";
  const configured = process.env.GEMINI_MODEL || "gemini-3.5-flash-lite";
  const info = { gemini_keys_found: geminiKeys().length, auth_secret_set: secret.length >= 16, session_secret: signingKeyProblem("session") || "ok", configured_model: configured };
  const as = await atomicStorageStatus();
  info.atomic_storage = as.ok ? "ok" : `NOT_ATOMIC (${as.reason}) - owner endpoints and password reset are closed; upgrade @netlify/blobs`;
  const t = Date.now();
  await usersStore().get("health-check-probe", { type: "json" }).catch(() => null);
  const storage_ms = Date.now() - t;
  const models = [...new Set([configured, "gemini-3.5-flash-lite", "gemini-3.1-flash-lite", "gemini-3.6-flash"])];
  const keys = geminiKeys();
  if (!keys.length) return json({ ...info, storage_ms, error: "No GEMINI_API_KEY found." });
  const results = await Promise.all(models.map(async (m) => [m, await probe(m, keys[0])]));
  // Each key is tested once with the first model, so you can see which one is out of quota. Keys are never shown.
  const perKey = await Promise.all(keys.map(async (k, i) => [`key_${i + 1}`, await probe(models[0], k)]));
  return json({ ...info, storage_ms, speed_test: Object.fromEntries(results), keys_test: Object.fromEntries(perKey) });
});
