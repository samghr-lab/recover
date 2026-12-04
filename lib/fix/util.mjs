/* Shared helpers for the VeloDesk Fix core (pure functions, no I/O). */
export const clip = (s, n) => String(s == null ? "" : s).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "").trim().slice(0, n);
export const norm = (s) => String(s == null ? "" : s).toLowerCase().replace(/\s+/g, " ").trim();
/* True when `quote` appears verbatim (ignoring case and whitespace) inside one of the `texts`. */
export const quoteIn = (quote, texts) => { const q = norm(quote); return q.length >= 3 && texts.some((t) => norm(t).includes(q)); };
export const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
export const pick = (o, keys) => { const r = {}; for (const k of keys) if (Object.prototype.hasOwnProperty.call(o, k)) r[k] = o[k]; return r; };
