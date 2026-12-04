/* Services the Endpoint Agent must put back in their ORIGINAL state around a fix (Round B gap #5: stop -> change -> restart, guaranteed in every path).
   Derived from the catalog commands by name; a test requires this list to equal exactly the services the commands touch, so a new Stop-/Restart-Service in the catalog cannot ship without a guard. PURE. */
import { CATALOG } from "./catalog.mjs";
export const GUARDED_SERVICES = Object.freeze({ audio: ["Audiosrv"], printer: ["Spooler"], update: ["wuauserv", "bits"] });
export const servicesInCommand = (cmd) => [...String(cmd).matchAll(/\b(?:Stop|Restart|Start)-Service\s+([A-Za-z0-9_.-]+)/g)].map((m) => m[1]);
export const guardProblems = () => CATALOG.flatMap((f) => { const want = [...new Set(servicesInCommand(f.cmd))].sort(), have = [...(GUARDED_SERVICES[f.id] || [])].sort(); return JSON.stringify(want) === JSON.stringify(have) ? [] : [f.id + ": guard " + JSON.stringify(have) + " != command " + JSON.stringify(want)]; });
