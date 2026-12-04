/* How the Endpoint Agent (station 4) splits a catalog command into steps and names each step's TOOL for the exit-code table (lib/fix/exit-codes.mjs).
   The Agent receives this table GENERATED from here (tools/build-endpoint-agent.mjs); a test keeps both in step and checks every catalog command maps to known tools. PURE. */
import { CATALOG } from "./catalog.mjs";
import { TOOLS } from "./exit-codes.mjs";
export const stepsOf = (cmd) => String(cmd).split("; ");
/* first word of a step (lower-case) -> tool. Native tools keep their own name; every PowerShell cmdlet is "powershell". */
export const FIRST_WORD_TOOL = Object.freeze({ ipconfig: "ipconfig", netsh: "netsh", sfc: "sfc", dism: "dism", chkdsk: "chkdsk", "restart-service": "powershell", "stop-service": "powershell", "start-service": "powershell", "remove-item": "powershell", "stop-process": "powershell" });
export function toolOfStep(step) {
  const w = String(step).trim().split(/\s+/)[0].toLowerCase();
  return Object.prototype.hasOwnProperty.call(FIRST_WORD_TOOL, w) ? FIRST_WORD_TOOL[w] : null; // null = unknown: the Agent refuses to run an unmapped step
}
export const catalogStepProblems = () => CATALOG.flatMap((f) => stepsOf(f.cmd).filter((s) => { const t = toolOfStep(s); return !t || !TOOLS.includes(t); }).map((s) => f.id + ": " + s));
