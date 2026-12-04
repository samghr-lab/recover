/* Approval window: how long an APPROVED fix stays usable, by sensitivity. A LEAF module (imports nothing) so the authority, the Business policy
   and the Service Desk model can all share one definition.
   Owner decision (2026-11-21): sensitive (high) = 2 h, normal = 24 h. These are DEFAULTS of a parameter, not constants of the engine:
   a different value is passed in (createApprovalWindows / windowsFromEnv) and is validated. A bad value THROWS (fail closed: no silent fallback).
   Invariants a configuration can never break (they only ever tighten what B3 already had):
     - every window is a safe integer in [MIN_WINDOW_MS, HARD_CEILING_MS]; HARD_CEILING_MS is the B3 cap of 24 h and is NOT a parameter;
     - the sensitive window is never longer than the normal one;
     - only the two known sensitivities exist; approvalWindowMs() of anything else is null, and callers must refuse on null. */
export const HARD_CEILING_MS = 24 * 60 * 60 * 1000;
export const MIN_WINDOW_MS = 60 * 1000;
export const DEFAULT_WINDOWS = Object.freeze({ high: 2 * 60 * 60 * 1000, normal: 24 * 60 * 60 * 1000 });
const KEYS = ["high", "normal"];

export function createApprovalWindows(cfg = {}) {
  if (cfg === null || typeof cfg !== "object" || Array.isArray(cfg)) throw new Error("approval windows: config must be an object");
  for (const k of Object.keys(cfg)) if (!KEYS.includes(k)) throw new Error("approval windows: unknown key " + k);
  const w = { ...DEFAULT_WINDOWS, ...cfg };
  for (const k of KEYS) if (!Number.isSafeInteger(w[k]) || w[k] < MIN_WINDOW_MS || w[k] > HARD_CEILING_MS) throw new Error("approval windows: " + k + " must be an integer between " + MIN_WINDOW_MS + " and " + HARD_CEILING_MS + " ms");
  if (w.high > w.normal) throw new Error("approval windows: the sensitive window cannot be longer than the normal one");
  return Object.freeze(w);
}
/* env: VELODESK_APPROVAL_WINDOW_HIGH_MS / VELODESK_APPROVAL_WINDOW_NORMAL_MS. Absent = default. Present but malformed = throw. Nothing here changes any real environment. */
export function windowsFromEnv(env = {}) {
  const cfg = {};
  for (const [k, name] of [["high", "VELODESK_APPROVAL_WINDOW_HIGH_MS"], ["normal", "VELODESK_APPROVAL_WINDOW_NORMAL_MS"]]) {
    if (env[name] === undefined || env[name] === "") continue;
    if (!/^[0-9]{1,12}$/.test(String(env[name]))) throw new Error("approval windows: " + name + " is not a plain integer");
    cfg[k] = Number(env[name]);
  }
  return createApprovalWindows(cfg);
}
/* ms for a sensitivity, or null when the sensitivity is not one of the two known classes (callers refuse on null). */
export const approvalWindowMs = (sensitivity, windows = DEFAULT_WINDOWS) => (sensitivity === "high" || sensitivity === "normal") && windows && Number.isSafeInteger(windows[sensitivity]) ? windows[sensitivity] : null;
