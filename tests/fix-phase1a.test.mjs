/* Phase 1A: failure detection in the agent (STATIC checks of the script text - no PowerShell exists here, nothing was run on
   Windows) and the verification logic (really executed). */
import test from "node:test"; import assert from "node:assert/strict"; import fs from "node:fs";
import { CATALOG, IDS } from "../lib/fix/catalog.mjs";
import { evaluate, SPECS } from "../lib/fix/verify.mjs";
const ps = fs.readFileSync("public/fix/VeloDesk-Agent.ps1", "utf8");
const flow = ps.slice(ps.indexOf("# <<< END GENERATED <<<"));
const scan = ps.slice(ps.indexOf("if($Mode -eq 'scan')"), ps.indexOf("# >>> GENERATED"));

/* ---------- agent: false success ---------- */
test("agent: no unconditional 'Finished' line; success text is only reachable after the failure branch", () => {
  assert.ok(!/Finished\./.test(ps));
  assert.ok(flow.indexOf("if($fail){") < flow.indexOf("The command ran with no errors"));
  assert.ok(flow.indexOf("Finish 'failed' 1") < flow.indexOf("Finish 'completed' 0"));
  assert.ok(!/NOT reported as fixed/.test(flow.slice(flow.indexOf("Finish 'completed'"))));
});
test("agent: success text does not claim the problem is solved", () => {
  const msg = flow.match(/'The command ran with no errors[^']*'/)[0];
  assert.match(msg, /does not prove/);
  assert.ok(!/fixed|solved|repaired successfully/i.test(msg));
});
test("agent: each step is checked for a thrown error, a native exit code and the PowerShell error list", () => {
  const loop = flow.slice(flow.indexOf("foreach($st"), flow.indexOf("if($fail){"));
  assert.match(loop, /try\{&[^}]*\}catch\{\$fail=/);
  assert.match(loop, /\$LASTEXITCODE -ne 0/);
  assert.match(loop, /\$Error\.Count -gt 0/);
  assert.match(loop, /\$Error\.Clear\(\)/); assert.match(loop, /\$global:LASTEXITCODE=0/);
  assert.equal((loop.match(/break/g) || []).length, 3, "every failure stops the remaining steps");
});
test("agent: the executed steps, joined back, are exactly the displayed command (every catalog fix)", () => {
  for (const f of CATALOG) {
    const steps = f.cmd.split("; ");
    assert.equal(steps.join("; "), f.cmd);
    for (const st of steps) { // no step may contain '; ' inside quotes, or the split would cut a string in half
      assert.equal((st.match(/"/g) || []).length % 2, 0, f.id + ": unbalanced quotes in step: " + st);
      assert.equal((st.match(/'/g) || []).length % 2, 0, f.id + ": unbalanced quotes in step: " + st);
      assert.ok(st.length > 0);
    }
  }
  assert.ok(flow.includes("$x.c -split '; '"));
});
test("agent: multi-step fixes stop at the first failed step (printer: a failed Stop-Service must not reach Remove-Item)", () => {
  const p = CATALOG.find((f) => f.id === "printer").cmd.split("; ");
  assert.ok(p[0].startsWith("Stop-Service") && p[1].startsWith("Remove-Item"));
  assert.ok(flow.includes("break}"));
});

/* ---------- agent: error handling ---------- */
test("agent: SilentlyContinue is limited to the read-only scan; fixes run with errors visible", () => {
  assert.match(ps, /\$ErrorActionPreference='Continue'/);
  const all = [...ps.matchAll(/SilentlyContinue/g)].map((m) => m.index);
  assert.equal(all.length, 1);
  assert.ok(all[0] > ps.indexOf("if($Mode -eq 'scan')") && all[0] < ps.indexOf("# >>> GENERATED"), "only inside the scan block");
  assert.ok(!/SilentlyContinue/.test(flow));
});

/* ---------- agent: exit codes ---------- */
test("agent: four distinct exit codes (0 done, 1 failed, 2 cancelled, 3 needs admin); cancel and needs-admin never exit 0", () => {
  assert.match(flow, /needs_admin' 3\}/); assert.match(flow, /cancelled' 2\}/); assert.match(flow, /failed' 1\}/); assert.match(flow, /completed' 0\n/);
  assert.match(flow, /function Finish\(\$outcome,\$code\)\{[^}]*exit \$code\}/);
  assert.ok(!/\breturn\b/.test(flow), "no bare 'return' (exit 0) left in the fix flow");
  assert.ok(ps.includes("0 = done with no errors, 1 = a step failed, 2 = you cancelled, 3 = needs Administrator"));
});
test("agent: log records the real outcome and exit code, for every path", () => {
  assert.match(flow, /\$Mode \$outcome exit=\$code/);
  assert.ok(!/ ran \$Mode/.test(ps));
  const calls = [...flow.matchAll(/Finish '(\w+)' (\d)/g)].map((m) => m[1] + ":" + m[2]).sort();
  assert.deepEqual(calls, ["cancelled:2", "completed:0", "failed:1", "needs_admin:3"]);
});
test("agent: order is show -> admin check -> YES -> run, and nothing changes before YES", () => {
  const i = (s) => flow.indexOf(s);
  assert.ok(i("Exact command") < i("IsAdmin") && i("IsAdmin") < i("Read-Host") && i("Read-Host") < i("foreach($st"));
});

/* ---------- agent: spool scan ---------- */
test("agent scan: spool folder read is not silenced and writes 'unreadable' on failure (never 0)", () => {
  assert.match(scan, /Get-ChildItem \$sp -Force -ErrorAction Stop/);
  assert.match(scan, /catch\{\$o\.Add\('Stuck print files: unreadable'\)\}/);
  assert.ok(!/Stuck print files: 0/.test(scan));
});

/* ---------- verify: network without a gateway ---------- */
const R = (o) => ["OS: Windows", ...o];
const nogw = R(["Gateway present: False", "Ping 8.8.8.8 ok: False", "DNS resolve ok: False", "HTTPS test status: failed"]);
const good = R(["Gateway present: True", "Ping gateway ok: True", "Ping 8.8.8.8 ok: True", "DNS resolve ok: True", "HTTPS test status: 200"]);
test("network: no gateway after the fix -> not_verified (a failed connection), not cannot_verify", () => {
  const r = evaluate("network", nogw, nogw); assert.equal(r.status, "not_verified");
  assert.ok(r.results.some((x) => x.pass === false && /gateway/i.test(x.label)));
});
test("network: no gateway before, healthy after -> verified (the before-report IS evidence)", () => assert.equal(evaluate("network", nogw, good).status, "verified"));
test("network: no gateway and no before-report -> never verified", () => assert.notEqual(evaluate("network", null, nogw).status, "verified"));
test("network: gateway present but its ping line missing -> still cannot_verify (absence alone is not a pass or a fail)", () => {
  const a = good.filter((l) => !l.startsWith("Ping gateway ok"));
  assert.equal(evaluate("network", nogw, a).status, "cannot_verify");
});
test("network: 'Gateway present' itself missing -> cannot_verify, the exemption needs an explicit False", () => {
  const a = good.filter((l) => !l.startsWith("Gateway present") && !l.startsWith("Ping gateway ok"));
  assert.equal(evaluate("network", nogw, a).status, "cannot_verify");
});
test("verify: a proven failure outranks missing lines (still broken is a real answer)", () => {
  assert.equal(evaluate("network", nogw, R(["Gateway present: True", "DNS resolve ok: False"])).status, "not_verified");
  assert.equal(evaluate("dns", ["DNS resolve ok: False"], ["DNS resolve ok: False"]).status, "not_verified");
});

/* ---------- verify: printer / unreadable ---------- */
const pr = (n) => R(["Service Spooler : Running", "Stuck print files: " + n]);
test("printer: unreadable spool folder -> cannot_verify, never verified", () => {
  const r = evaluate("printer", pr(4), pr("unreadable")); assert.equal(r.status, "cannot_verify");
  assert.ok(r.results.some((x) => x.pass === null && /could not read/.test(x.reason)));
});
test("printer: blank or non-numeric value is unreadable, not zero", () => {
  for (const v of ["", "n/a", "NaN", "-"]) assert.notEqual(evaluate("printer", pr(4), pr(v)).status, "verified", JSON.stringify(v));
  assert.equal(evaluate("printer", pr(4), pr("")).status, "cannot_verify");
});
test("printer: real zero is still verified; unreadable BEFORE gives no baseline (not 'verified')", () => {
  assert.equal(evaluate("printer", pr(4), pr(0)).status, "verified");
  assert.equal(evaluate("printer", pr("unreadable"), pr(0)).status, "state_ok_no_baseline");
  assert.equal(evaluate("printer", null, pr(0)).status, "state_ok_no_baseline");
  assert.equal(evaluate("printer", pr(4), pr(2)).status, "not_verified");
});
test("printer: spooler stopped with unreadable folder -> not_verified (failure outranks)", () =>
  assert.equal(evaluate("printer", pr(4), R(["Service Spooler : Stopped", "Stuck print files: unreadable"])).status, "not_verified"));
test("other numeric checks: unreadable is never healthy (audio sound devices, slow disk)", () => {
  assert.equal(evaluate("audio", R(["Service Audiosrv : Stopped", "Sound devices: 0"]), R(["Service Audiosrv : Running", "Sound devices: unreadable"])).status, "cannot_verify");
  assert.equal(evaluate("slow", R(["Disk C: free pct: 5"]), R(["Disk C: free pct: unreadable"])).status, "cannot_verify");
  assert.equal(evaluate("slow", R(["Disk C: free pct: unreadable"]), R(["Disk C: free pct: 9"])).status, "cannot_verify");
});

/* ---------- negative property: degraded evidence can never yield 'verified' ---------- */
test("negative: for every fix, reports with failed / unreadable / missing evidence are never 'verified'", () => {
  const degraded = [
    [], ["x: y"], ["Stuck print files: unreadable"], ["Stuck print files: "], ["DNS resolve ok: False"],
    ["Gateway present: False"], ["Service Spooler : Stopped", "Stuck print files: 0"],
    ["Service Audiosrv : Stopped", "Sound devices: 0"], ["Service wuauserv : Stopped", "Service bits : Running"],
  ];
  // These two are broken NETWORK reports; for a fix such as dns (which only checks the DNS line) the same text is legitimately healthy.
  const networkOnly = [
    ["Gateway present: True", "Ping gateway ok: False", "Ping 8.8.8.8 ok: True", "DNS resolve ok: True", "HTTPS test status: 200"],
    ["Gateway present: True", "Ping gateway ok: True", "Ping 8.8.8.8 ok: True", "DNS resolve ok: True", "HTTPS test status: failed"],
  ];
  const befores = [null, [], ["DNS resolve ok: False"], ["Stuck print files: 4", "Service Spooler : Running"], nogw];
  for (const id of IDS) for (const a of (id === "network" ? [...degraded, ...networkOnly] : degraded)) for (const b of befores)
    assert.notEqual(evaluate(id, b, R(a)).status, "verified", id + " / " + JSON.stringify(a) + " / " + JSON.stringify(b));
});
test("negative: explorer and sfc stay cannot_verify (their success is not measured)", () => {
  for (const id of ["explorer", "sfc"]) assert.equal(evaluate(id, null, good).status, "cannot_verify");
});
test("specs: only the gateway ping carries the absentIf exemption", () => {
  const ex = Object.values(SPECS).flatMap((s) => s.checks).filter((c) => c.absentIf).map((c) => c.key);
  assert.deepEqual(ex, ["Ping gateway ok"]);
});
