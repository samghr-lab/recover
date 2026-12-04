/* Identifiers that must be STABLE and UNGUESSABLE (Business edition only).
     reportId  : created ONCE when an employee report is first started; kept for every rebuild, retry and resubmission of that report
     requestId : created once per "ask IT to approve this repair" intent (a new intent after a denial gets a new one)
     runId     : created once per attempt to run an approved repair
   128 random bits each, so two different reports/requests/runs cannot collide by accident. Validation is strict on purpose: a missing or
   malformed id is rejected, never repaired or replaced silently. */
const hex = (bytes) => {
  const a = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(a);
  return Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("");
};
export const REPORT_ID_RE = /^rp_[0-9a-f]{32}$/, REQUEST_ID_RE = /^rq_[0-9a-f]{32}$/, RUN_ID_RE = /^rn_[0-9a-f]{32}$/;
export const newReportId = () => "rp_" + hex(16);
export const newRequestId = () => "rq_" + hex(16);
export const newRunId = () => "rn_" + hex(16);
export const isReportId = (x) => typeof x === "string" && REPORT_ID_RE.test(x);
export const isRequestId = (x) => typeof x === "string" && REQUEST_ID_RE.test(x);
export const isRunId = (x) => typeof x === "string" && RUN_ID_RE.test(x);
