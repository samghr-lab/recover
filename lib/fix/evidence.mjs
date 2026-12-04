/* Evidence model. The rule it enforces: nothing is "confirmed" unless it is literally present in material the
   employee/agent actually provided. AI wording is never promoted to fact.
     confirmed : verbatim quote found in a user answer, a scan line or an agent-result line (the stored text IS the quote)
     probable  : an AI inference; always carries a confidence, source type "ai"
     unknown   : something that could not be established
   Unsupported "confirmed" claims are downgraded to "probable" (never dropped silently, never kept as fact). */
import { clip, quoteIn, isObj } from "./util.mjs";
export const KINDS = ["confirmed", "probable", "unknown"];
export const CONFIRM_SOURCES = ["user_answer", "scan_line", "agent_result"];
export const CONFIDENCE = ["high", "medium", "low"];
/* ctx = { answers: string[]  (what the employee wrote), scanLines: string[], agentLines: string[] } */
export function validateEvidence(items, ctx = {}) {
  const material = { user_answer: ctx.answers || [], scan_line: ctx.scanLines || [], agent_result: ctx.agentLines || [] };
  const out = [], notes = []; let downgraded = 0;
  (Array.isArray(items) ? items : []).slice(0, 20).forEach((raw) => {
    if (!isObj(raw)) return;
    const text = clip(raw.text, 300); if (!text) return;
    const src = isObj(raw.source) ? raw.source : {};
    let kind = KINDS.includes(raw.kind) ? raw.kind : "unknown";
    if (kind === "confirmed") {
      const type = CONFIRM_SOURCES.includes(src.type) ? src.type : null;
      const quote = clip(src.quote, 300);
      if (type && quoteIn(quote, material[type])) {
        out.push({ kind: "confirmed", text: quote, source: { type, quote } }); // the fact is the source's own words
        return;
      }
      kind = "probable"; downgraded++; notes.push({ text, reason: type ? "quote not found in the " + type : "no valid source type" });
      out.push({ kind, text, confidence: "low", source: { type: "ai" }, downgradedFrom: "confirmed" });
      return;
    }
    if (kind === "probable") { out.push({ kind, text, confidence: CONFIDENCE.includes(raw.confidence) ? raw.confidence : "low", source: { type: "ai" } }); return; }
    out.push({ kind: "unknown", text, source: { type: "none" } });
  });
  out.forEach((e, i) => { e.id = "e" + (i + 1); });
  return { items: out, downgraded, notes };
}
