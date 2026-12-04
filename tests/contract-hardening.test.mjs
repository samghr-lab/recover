import test from "node:test"; import assert from "node:assert/strict";
import { mkTicket, COMPANY } from "./helpers/business-kit.mjs";
import { ticketIdempotencyKey } from "../lib/business/servicedesk-adapter.mjs";
import { buildTicket, validateTicket, TicketError } from "../lib/business/ticket.mjs";
import { newReportId, newRequestId, newRunId, isReportId, isRequestId, isRunId } from "../lib/business/ids.mjs";
const J = (x) => JSON.parse(JSON.stringify(x));

/* =========================== R1: stable report id / idempotency =========================== */
test("R1 ids: 128-bit random, strictly formatted, never colliding", () => {
  const seen = new Set(); for (let i = 0; i < 2000; i++) { const r = newReportId(); assert.ok(isReportId(r) && !isRequestId(r) && !isRunId(r)); seen.add(r); }
  assert.equal(seen.size, 2000);
  assert.ok(isRequestId(newRequestId()) && isRunId(newRunId()));
  for (const bad of [undefined, null, "", "rp_", "rp_abc", "RP_" + "a".repeat(32), "rp_" + "A".repeat(32), "rp_" + "a".repeat(31), "rp_" + "a".repeat(33), "rp_" + "g".repeat(32), " rp_" + "a".repeat(32), "rp_" + "a".repeat(32) + "\n", 5, {}, [], "../" + "a".repeat(32)])
    assert.equal(isReportId(bad), false, JSON.stringify(bad));
});
test("R1 missing or malformed reportId is rejected BEFORE the AI is called, and a ticket without a valid one is invalid", async () => {
  let called = 0; const ai = async () => { called++; return {}; };
  const base = () => ({ workspace: { companyId: COMPANY }, description: "PC has no internet", conversation: [] });
  for (const [name, id, code] of [["missing", undefined, "report_id_required"], ["null", null, "report_id_required"], ["empty", "", "report_id_required"], ["short", "rp_1", "report_id_invalid"], ["number", 7, "report_id_invalid"], ["object", {}, "report_id_invalid"], ["upper", "rp_" + "A".repeat(32), "report_id_invalid"], ["injection", "rp_'; DROP TABLE--", "report_id_invalid"]])
    await assert.rejects(() => buildTicket({ ...base(), reportId: id }, ai), (e) => e instanceof TicketError && e.code === code, name);
  assert.equal(called, 0);
  const t = await mkTicket(); assert.deepEqual(validateTicket(t), []);
  for (const mut of [(x) => { delete x.reportId; }, (x) => { x.reportId = "rp_x"; }, (x) => { x.reportId = null; }, (x) => { x.reportId = 5; }]) { const x = J(t); mut(x); assert.ok(validateTicket(x).includes("reportId")); assert.equal(ticketIdempotencyKey(x), null, "no key for a ticket that cannot be identified"); }
});
/* REMOVED (Part 1): the R1 tests that asserted a rebuilt, restarted, concurrent or retried report can NEVER create a second ticket.
   That guarantee does not exist in the real Service Desk (no reportId / idempotency key; recorded in sd-golden.json: "identical resubmission creates a
   SECOND ticket"). They are replaced by honest tests in tests/servicedesk-contract.test.mjs: duplicate protection is process-local only, and a new
   client or a lost response CAN create a second ticket. */

/* R2 (approvals and run permits) moved to tests/agent-permit-contract.test.mjs: it belongs to the Agent permit track, not to the Service Desk contract. */
