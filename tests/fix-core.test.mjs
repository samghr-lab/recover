import test from "node:test";import assert from "node:assert/strict";
import { IDS, byId } from "../lib/fix/catalog.mjs";
import { validateEvidence } from "../lib/fix/evidence.mjs";
import { SPECS, evaluate, parseReport, specsCoverCatalog, VERIFY_STATUSES } from "../lib/fix/verify.mjs";
import { parseAgentPaste, SCHEMA, LIMITS } from "../lib/fix/agent-result.mjs";

/* ---------------- evidence: nothing probable becomes confirmed ---------------- */
const ctx = { answers: ["My PC has no internet since this morning. Three colleagues have the same problem."], scanLines: ["Ping gateway ok: False", "DNS resolve ok: True"], agentLines: [] };
test("evidence: a verbatim quote from the employee is confirmed, and the stored text IS the quote", () => {
  const r = validateEvidence([{ kind: "confirmed", text: "AI reworded it", source: { type: "user_answer", quote: "no internet since this morning" } }], ctx);
  assert.equal(r.items[0].kind, "confirmed"); assert.equal(r.items[0].text, "no internet since this morning");
});
test("evidence: an invented 'confirmed' claim is downgraded to probable/low, never kept as fact", () => {
  const r = validateEvidence([{ kind: "confirmed", text: "The router firmware is outdated", source: { type: "user_answer", quote: "the router firmware is outdated" } }], ctx);
  assert.equal(r.items[0].kind, "probable"); assert.equal(r.items[0].confidence, "low"); assert.equal(r.items[0].downgradedFrom, "confirmed"); assert.equal(r.downgraded, 1);
});
test("evidence: a real quote from the WRONG source type does not confirm", () => {
  const r = validateEvidence([{ kind: "confirmed", text: "x", source: { type: "scan_line", quote: "no internet since this morning" } }], ctx);
  assert.equal(r.items[0].kind, "probable");
});
test("evidence: confirmed without any source or with a trivial quote is downgraded", () => {
  const r = validateEvidence([{ kind: "confirmed", text: "a" }, { kind: "confirmed", text: "b", source: { type: "user_answer", quote: "a" } }], ctx);
  assert.deepEqual(r.items.map((e) => e.kind), ["probable", "probable"]);
});
test("evidence: probable keeps a confidence (default low) and source 'ai'; unknown stays unknown; junk is ignored", () => {
  const r = validateEvidence([{ kind: "probable", text: "Likely DNS", confidence: "high" }, { kind: "probable", text: "Maybe cable", confidence: "sure" }, { kind: "unknown", text: "Router model" }, { kind: "weird", text: "z" }, null, "str", { kind: "probable", text: "" }], ctx);
  assert.deepEqual(r.items.map((e) => e.kind + ":" + (e.confidence || "-")), ["probable:high", "probable:low", "unknown:-", "unknown:-"]);
  assert.ok(r.items.filter((e) => e.kind === "probable").every((e) => e.source.type === "ai"));
});
test("evidence: quote matching ignores case and whitespace only", () => {
  const r = validateEvidence([{ kind: "confirmed", text: "t", source: { type: "scan_line", quote: "  ping GATEWAY   ok: false " } }], ctx); assert.equal(r.items[0].kind, "confirmed");
});

/* ---------------- verification specs (specifications only; nothing runs) ---------------- */
test("verify: every catalog fix has a spec, with a declared strength", () => {
  assert.ok(specsCoverCatalog()); for (const id of IDS) assert.ok(["objective", "partial", "unavailable"].includes(SPECS[id].strength), id);
});
test("verify: explorer and sfc read the lines the Agent will write; without them they are 'cannot_verify' (never a pass), with them at most 'partial'", () => {
  for (const id of ["explorer", "sfc"]) { const r = evaluate(id, "OS: x", "OS: x"); assert.equal(r.status, "cannot_verify"); assert.match(r.results[0].reason, /not in the after-report/); }
  assert.equal(evaluate("explorer", null, ["Process explorer: running"]).status, "partial"); assert.equal(evaluate("explorer", null, ["Process explorer: stopped"]).status, "not_verified");
  assert.equal(evaluate("sfc", null, ["Exit class sfc: ok"]).status, "partial"); assert.equal(evaluate("sfc", null, ["Exit class sfc: failed"]).status, "not_verified");
  assert.equal(evaluate("sfc", null, ["Exit class sfc: needs_reboot"]).status, "cannot_verify", "a reboot is pending: neither pass nor fail");
});
test("verify dns: failing before, passing after -> verified", () => assert.equal(evaluate("dns", ["DNS resolve ok: False"], ["DNS resolve ok: True"]).status, "verified"));
test("verify dns: still failing after -> not_verified", () => assert.equal(evaluate("dns", ["DNS resolve ok: False"], ["DNS resolve ok: False"]).status, "not_verified"));
test("verify dns: healthy before and after -> no_change_needed (not claimed as a fix)", () => assert.equal(evaluate("dns", ["DNS resolve ok: True"], ["DNS resolve ok: True"]).status, "no_change_needed"));
test("verify dns: no before-report -> state_ok_no_baseline, never 'verified'", () => assert.equal(evaluate("dns", null, ["DNS resolve ok: True"]).status, "state_ok_no_baseline"));
test("verify: a missing line in the after-report -> cannot_verify (no guessing)", () => assert.equal(evaluate("dns", ["DNS resolve ok: False"], ["OS: Windows"]).status, "cannot_verify"));
test("verify network: needs ALL checks; one failure -> not_verified", () => {
  const before = ["Gateway present: True", "Ping gateway ok: False", "Ping 8.8.8.8 ok: False", "DNS resolve ok: False", "HTTPS test status: 0"];
  const good = ["Gateway present: True", "Ping gateway ok: True", "Ping 8.8.8.8 ok: True", "DNS resolve ok: True", "HTTPS test status: 200"];
  assert.equal(evaluate("network", before, good).status, "verified");
  assert.equal(evaluate("network", before, good.map((l) => l.replace("HTTPS test status: 200", "HTTPS test status: 0"))).status, "not_verified");
});
test("verify audio/printer: service state and counts", () => {
  assert.equal(evaluate("audio", ["Service Audiosrv: Stopped", "Sound devices: 0"], ["Service Audiosrv: Running", "Sound devices: 2"]).status, "verified");
  assert.equal(evaluate("printer", ["Service Spooler: Running", "Stuck print files: 4"], ["Service Spooler: Running", "Stuck print files: 0"]).status, "verified");
  assert.equal(evaluate("printer", ["Stuck print files: 4"], ["Service Spooler: Running", "Stuck print files: 2"]).status, "not_verified");
});
test("verify slow/update: at best 'partial' (they cannot prove the symptom is gone)", () => {
  assert.equal(evaluate("slow", ["Disk C: free pct: 5"], ["Disk C: free pct: 9"]).status, "partial");
  assert.equal(evaluate("slow", ["Disk C: free pct: 9"], ["Disk C: free pct: 5"]).status, "not_verified");
  assert.equal(evaluate("slow", null, ["Disk C: free pct: 9"]).status, "cannot_verify");
  assert.equal(evaluate("update", null, ["Service wuauserv: Running", "Service bits: Running"]).status, "partial");
});
test("verify: parseReport splits on the last colon and accepts arrays or text; statuses are a closed list", () => {
  assert.equal(parseReport("Disk C: free pct: 40\nService Audiosrv : Running").get("Disk C: free pct"), "40");
  assert.equal(parseReport(["Service Audiosrv : Running"]).get("Service Audiosrv"), "Running");
  for (const id of IDS) for (const b of [null, [], ["x: y"]]) assert.ok(VERIFY_STATUSES.includes(evaluate(id, b, ["x: y"]).status));
});

/* ---------------- pasted agent output ---------------- */
const scan = "OS: Windows 11 build 22631\nRAM free pct: 40\nDisk C: free pct: 55\nDNS resolve ok: True\nHTTPS test status: 200";
test("paste: the existing plain-text scan report is accepted as scan_text", () => {
  const r = parseAgentPaste(scan); assert.equal(r.ok, true); assert.equal(r.kind, "scan_text"); assert.equal(r.data.report.length, 5);
});
test("paste: code fences, BOM and surrounding whitespace are tolerated", () => assert.equal(parseAgentPaste("\uFEFF  ```\n" + scan + "\n```  ").ok, true));
test("paste: empty, huge, random text and broken JSON are rejected without throwing", () => {
  for (const bad of ["", "   ", null, undefined, "hello world", "{not json", "x".repeat(LIMITS.chars + 1), "[1,2]", "{}"]) { const r = parseAgentPaste(bad); assert.equal(r.ok, false, String(bad).slice(0, 20)); assert.ok(r.errors.length); }
});
const okRes = () => ({ schema: SCHEMA, mode: "dns", outcome: "completed", adminRun: true, command: byId.dns.cmd, startedAt: "2026-11-09T10:00:00Z", finishedAt: "2026-11-09T10:00:02Z", exitCodes: [0], before: ["DNS resolve ok: False"], after: ["DNS resolve ok: True"] });
test("paste: a valid JSON fix result is accepted and normalized", () => {
  const r = parseAgentPaste(JSON.stringify(okRes())); assert.equal(r.ok, true); assert.equal(r.kind, "result"); assert.equal(r.data.finishedAt, "2026-11-09T10:00:02.000Z");
  assert.equal(evaluate(r.data.mode, r.data.before, r.data.after).status, "verified");
});
test("paste: a valid JSON scan result is accepted", () => assert.equal(parseAgentPaste(JSON.stringify({ schema: SCHEMA, mode: "scan", report: scan.split("\n") })).ok, true));
test("paste: wrong schema, unknown mode, unknown outcome, tampered command are rejected", () => {
  const mut = (f) => { const o = okRes(); f(o); return parseAgentPaste(JSON.stringify(o)); };
  assert.equal(mut((o) => (o.schema = "x")).ok, false);
  assert.equal(mut((o) => (o.mode = "formatdisk")).ok, false);
  assert.equal(mut((o) => (o.outcome = "great")).ok, false);
  const t = mut((o) => (o.command = "Remove-Item C:\\ -Recurse")); assert.equal(t.ok, false); assert.ok(t.errors.some((e) => /command/.test(e)));
});
test("paste: bad types are rejected (after must be an array, exitCodes integers, dates valid, too many lines)", () => {
  const mut = (f) => { const o = okRes(); f(o); return parseAgentPaste(JSON.stringify(o)); };
  assert.equal(mut((o) => (o.after = "text")).ok, false);
  assert.equal(mut((o) => (o.exitCodes = ["0"])).ok, false);
  assert.equal(mut((o) => (o.startedAt = "yesterday-ish")).ok, false);
  assert.equal(mut((o) => (o.after = Array(LIMITS.lines + 1).fill("a: b"))).ok, false);
});
test("paste: unknown keys are dropped with a warning (incl. __proto__)", () => {
  const o = okRes(); const raw = JSON.stringify(o).replace("{", '{"__proto__":{"x":1},"extra":"y",');
  const r = parseAgentPaste(raw); assert.equal(r.ok, true); assert.ok(r.warnings.includes("ignored_key:extra")); assert.equal(r.data.extra, undefined); assert.equal({}.x, undefined);
});
test("paste: possible personal information is flagged (not blocked)", () => {
  const r = parseAgentPaste(scan + "\nNote: C:\\Users\\samer\\Desktop and a@b.com 192.168.1.5 AA:BB:CC:DD:EE:FF");
  assert.equal(r.ok, true); for (const w of ["email", "windows_user_path", "ipv4", "mac"]) assert.ok(r.warnings.includes("possible_personal_info:" + w), w);
});
test("paste: control characters are stripped and long lines clipped", () => {
  const r = parseAgentPaste("OS: Win\u0000dows\nAa: " + "x".repeat(900) + "\nBb: 1\nCc: 2"); assert.equal(r.ok, true); assert.ok(!r.data.report[0].includes("\u0000")); assert.ok(r.data.report[1].length <= LIMITS.lineChars);
});
/* The ticket generator tests moved with the Business module: tests/ticket-v2.test.mjs (lib/business/ticket.mjs). */
