/* What the user pastes back from the VeloDesk Agent (copy/paste channel; the agent uploads nothing).
   Two accepted shapes:
     1) the plain text scan report the agent already writes ("Key: value" lines)            -> kind "scan_text"
     2) a JSON result (format below; the agent does NOT produce it yet: Phase 1, needs Windows)  -> kind "result"
        { "schema":"velodesk-agent-result/1", "mode":"scan", "report":[lines] }
        { "schema":"velodesk-agent-result/1", "mode":"<fixId>", "outcome":"completed|cancelled|needs_admin|error",
          "adminRun":true, "command":"<exact catalog command>", "startedAt":ISO, "finishedAt":ISO,
          "exitCodes":[ints], "before":[lines], "after":[lines] }
   The validator never throws. It returns {ok, kind, data, errors[], warnings[]}. Pasted text is untrusted. */
import { CATALOG, IDS, byId } from "./catalog.mjs";
import { clip, isObj } from "./util.mjs";
import { SCHEMA_V3, shapeProblems } from "./result-v3.mjs";
export const SCHEMA = "velodesk-agent-result/1";
export const SCHEMA_V2 = "velodesk-agent-result/2"; // B1: signed (verified separately by lib/integrity/signed-result.mjs; this validator only checks the SHAPE)
export const OUTCOMES = ["completed", "cancelled", "needs_admin", "error"];
export const LIMITS = { chars: 30000, lines: 200, lineChars: 300 };
const ALLOWED = ["schema", "mode", "outcome", "adminRun", "command", "startedAt", "finishedAt", "exitCodes", "before", "after", "report", "steps", "restorePoint", "services", "changesApplied", "runId", "nonce", "deviceId", "issuedAt", "sig"];
const PII = [["email", /[\w.+-]+@[\w-]+\.[\w.-]+/], ["windows_user_path", /[A-Za-z]:\\Users\\[^\\\s]+/i], ["ipv4", /\b(?:\d{1,3}\.){3}\d{1,3}\b/], ["mac", /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/]];
const fail = (errors, warnings = []) => ({ ok: false, kind: null, data: null, errors, warnings });
function lines(arr, name, errors) {
  if (!Array.isArray(arr)) { errors.push(name + " must be an array of lines"); return []; }
  if (arr.length > LIMITS.lines) errors.push(name + " has too many lines (max " + LIMITS.lines + ")");
  return arr.slice(0, LIMITS.lines).map((l) => clip(l, LIMITS.lineChars));
}
export function parseAgentPaste(input) {
  let text = String(input == null ? "" : input).replace(/^﻿/, "").trim();
  if (!text) return fail(["empty"]);
  if (text.length > LIMITS.chars) return fail(["too_large (max " + LIMITS.chars + " characters)"]);
  text = text.replace(/^```[a-z]*\s*/i, "").replace(/```\s*$/, "").trim();
  const warnings = [];
  const pii = (s) => PII.forEach(([n, re]) => { if (re.test(s) && !warnings.includes("possible_personal_info:" + n)) warnings.push("possible_personal_info:" + n); });
  if (text[0] === "{") {
    let o; try { o = JSON.parse(text); } catch { return fail(["invalid_json"]); }
    if (!isObj(o)) return fail(["not_an_object"]);
    const errors = [];
    Object.keys(o).filter((k) => !ALLOWED.includes(k)).forEach((k) => warnings.push("ignored_key:" + clip(k, 40)));
    const v3 = o.schema === SCHEMA_V3, v2 = o.schema === SCHEMA_V2 || v3;
    if (o.schema !== SCHEMA && !v2) errors.push("unsupported schema (expected " + SCHEMA + ", " + SCHEMA_V2 + " or " + SCHEMA_V3 + ")");
    const mode = o.mode === "scan" || IDS.includes(o.mode) ? o.mode : null;
    if (!mode) errors.push("unknown mode");
    const data = { schema: v3 ? SCHEMA_V3 : v2 ? SCHEMA_V2 : SCHEMA, mode };
    if (v2) {
      if (mode === "scan") errors.push("signed results are for repairs only");
      if (!/^rn_[0-9a-f]{32}$/.test(o.runId || "")) errors.push("bad runId");
      if (!/^[A-Za-z0-9_-]{43}$/.test(o.nonce || "")) errors.push("bad nonce");
      if (!/^dv_[0-9a-f]{32}$/.test(o.deviceId || "")) errors.push("bad deviceId");
      if (typeof o.sig !== "string" || !/^[A-Za-z0-9_-]{80,100}$/.test(o.sig)) errors.push("bad signature format");
      if (isNaN(new Date(o.issuedAt))) errors.push("issuedAt is not a valid date");
      Object.assign(data, { runId: o.runId, nonce: o.nonce, deviceId: o.deviceId, issuedAt: o.issuedAt, sig: o.sig, authenticated: false }); // authenticated stays false until verifySignedResult succeeds
    }
    if (mode === "scan") data.report = lines(o.report, "report", errors);
    else if (mode) {
      if (v3) { shapeProblems(o).forEach((x) => errors.push("v3: " + x)); Object.assign(data, { steps: o.steps, restorePoint: o.restorePoint, services: o.services, changesApplied: o.changesApplied }); data.outcome = o.outcome; }
      else data.outcome = OUTCOMES.includes(o.outcome) ? o.outcome : (errors.push("unknown outcome"), null);
      data.adminRun = o.adminRun === true;
      data.command = clip(o.command, 400);
      if (data.command && data.command !== byId[mode].cmd) errors.push("command does not match the reviewed command for this fix");
      if (!data.command) warnings.push("command_missing");
      for (const k of ["startedAt", "finishedAt"]) if (o[k] != null) { const d = new Date(o[k]); if (isNaN(d)) errors.push(k + " is not a valid date"); else data[k] = d.toISOString(); }
      if (o.exitCodes != null) { if (Array.isArray(o.exitCodes) && o.exitCodes.length <= 20 && o.exitCodes.every((n) => Number.isInteger(n))) data.exitCodes = o.exitCodes; else errors.push("exitCodes must be up to 20 integers"); }
      if (o.before != null) data.before = lines(o.before, "before", errors);
      data.after = lines(o.after, "after", errors);
    }
    [data.report, data.before, data.after].filter(Array.isArray).flat().forEach(pii);
    return errors.length ? fail(errors, warnings) : { ok: true, kind: "result", data, errors: [], warnings };
  }
  const ls = text.split(/\r?\n/).map((l) => clip(l, LIMITS.lineChars)).filter(Boolean);
  const kv = ls.filter((l) => /^[^:]{2,40}:\s/.test(l)).length;
  if (kv < 3 || !ls.some((l) => /^OS:\s/.test(l))) return fail(["not_a_scan_report (expected the VeloDesk scan lines, starting with 'OS: ...')"]);
  if (ls.length > LIMITS.lines) warnings.push("truncated_to_" + LIMITS.lines + "_lines");
  const kept = ls.slice(0, LIMITS.lines); kept.forEach(pii);
  return { ok: true, kind: "scan_text", data: { mode: "scan", report: kept }, errors: [], warnings };
}
export const FIX_MODES = CATALOG.map((f) => f.id);
