/* Exit-code semantics (Phase 3, station 3; Round B gap #6). PURE table: a tool's exit code is interpreted by THIS table, never by the executor's own claim.
   class: "ok" | "needs_reboot" | "failed". Anything not listed fails closed ("failed"): an unknown tool or an unlisted code is never success.
   Sources: only the DISM 3010 and chkdsk 0/1/2 rows come from a read source (WinUtil Invoke-WPFSystemRepair.ps1:14-15, 34-36, recorded in the Round B diff report).
   Every other tool is "unconfirmed": only 0 counts as ok because we have no documented table for it; that is conservative, not a claim about the tool.
   Evidence level: [source-proven] for the table logic; no tool was ever run on Windows by this code. */
export const CLASSES = Object.freeze(["ok", "needs_reboot", "failed"]);
const row = (codes, source) => Object.freeze({ codes: Object.freeze(codes), source });
const UNCONFIRMED = "unconfirmed: no documented exit-code table was read; only 0 is success";
export const EXIT_TABLE = Object.freeze({
  dism: row({ 0: "ok", 3010: "needs_reboot" }, "WinUtil Invoke-WPFSystemRepair.ps1:14-15 (3010 = restart required, not a failure)"),
  chkdsk: row({ 0: "ok", 1: "ok", 2: "ok" }, "WinUtil Invoke-WPFSystemRepair.ps1:34-36 (1 and 2 are normal results); other codes fail closed"),
  sfc: row({ 0: "ok" }, UNCONFIRMED),
  ipconfig: row({ 0: "ok" }, UNCONFIRMED),
  netsh: row({ 0: "ok" }, UNCONFIRMED),
  powershell: row({ 0: "ok" }, UNCONFIRMED), // a cmdlet step (Restart-Service, Stop-Process, Remove-Item...) reports 0 when no terminating error occurred
});
export const TOOLS = Object.freeze(Object.keys(EXIT_TABLE));
export function classifyExit(tool, code) {
  if (typeof tool !== "string" || !Object.prototype.hasOwnProperty.call(EXIT_TABLE, tool)) return { class: "failed", reason: "unknown_tool" };
  if (!Number.isInteger(code)) return { class: "failed", reason: "exit_code_not_integer" };
  const c = EXIT_TABLE[tool].codes; const k = String(code);
  return Object.prototype.hasOwnProperty.call(c, k) ? { class: c[k], reason: null } : { class: "failed", reason: "unlisted_code" };
}
