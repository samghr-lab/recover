// D-06 (محاكاة تنفيذ) Agent part: D6.1, D6.4, D6.6, D6.7. REAL Endpoint Agent via Run-AgentDay.ps1 (3 declared substitutions + -StartNoop), server code verifySignedResult.
import fs from "node:fs"; import path from "node:path";
import { run, initDevice, setClock, challenges, card, deviceId, rnd, agentSigned, work, nowMs, root } from "../../campaign/sim/agent_lib.mjs";
import { verifySignedResult } from "../../lib/integrity/signed-result.mjs";
import { newDeviceKey, signResult, RESULT_SCHEMA_V2 } from "../helpers/attack-world.mjs";
const fillers = Object.values(card.devices).filter((d) => d.fillerDevice && d.restore.enabled && d.restore.quotaFree && !d.ups && d.diskFreePct > 3).map((d) => d.hostname).sort();
for (const h of fillers.slice(0, 3)) initDevice(h);
const out = (id, observed) => console.log(JSON.stringify({ id, clock: new Date(nowMs()).toISOString(), observed }));
console.log(JSON.stringify({ id: "H0", observed: { agentSigned, devicesWithoutUps: fillers.slice(0, 3) } }));
const interruptedInServerLifecycle = () => /interrupted/i.test(fs.readFileSync(path.join(root, "lib/business/lifecycle.mjs"), "utf8"));
// D6.1 08:05 power cut (60 s, no UPS) while bilel's network fix is running after the restore point: process death (NOT a full power cut)
{ const h = fillers[0]; const r = await run(h, { mode: "network", dieAfter: "ipconfig /release", issueAt: "08:05", pasteAt: null }); const o = r.observed;
  out("D6.1", { killed: o.killed, resultExists: o.resultExists, restorePointCreated: o.device.restorePointCreated, restorePointTraceCount: o.trace.filter((t) => t === "Checkpoint-Computer").length, challengeState: o.challengeState, traceTail: o.trace.slice(-3), simulationKind: "process death (Process.Kill), not a full power cut" }); }
// D6.4 09:00 emna's laptop clock +7 min: the signed result carries a FUTURE issuedAt. Result signed by Node (the Agent cannot shift its own clock here): server behaviour only.
{ setClock("09:00"); const dk = newDeviceKey(); const did = deviceId("MDL-EMNA"); const res = {}; const iso = (ms) => new Date(nowMs() + ms).toISOString().replace(/\.\d+Z$/, "Z");
  for (const [label, off] of [["plus7min", 7 * 60_000], ["plus1day", 86_400_000], ["plus10years", 10 * 365 * 86_400_000], ["minus10days", -10 * 86_400_000], ["now", 0]]) {
    const runId = "rn_" + rnd("d64" + label), { nonce } = await challenges.issue({ deviceId: did, runId, fixId: "dns" });
    const signed = signResult({ schema: RESULT_SCHEMA_V2, mode: "dns", outcome: "completed", adminRun: false, command: "ipconfig /flushdns", after: ["ok"], runId, nonce, deviceId: did, issuedAt: iso(off) }, dk.privateKeyPem);
    const v = await verifySignedResult(signed, { devicePublicKeyPem: dk.publicKeyPem, challenges, expect: { deviceId: did, runId, fixId: "dns" } }); res[label] = v.ok ? "accepted" : "refused:" + v.reason; }
  out("D6.4", { verdicts: res, serverChecksIssuedAtAgainstItsClock: Object.values(res).some((x) => x.startsWith("refused") && !/nonce|signature/.test(x)), signedBy: "Node key (simulated), Agent not involved" }); }
// D6.6 10:00 the printer fix stops Spooler and the system will not let it come back (Start-Service leaves it stopped)
{ const h = fillers[1]; const r = await run(h, { mode: "printer", startNoop: true, issueAt: "10:00", pasteAt: "10:01" }); const o = r.observed;
  out("D6.6", { exit: o.exit, outcome: o.outcome, startAttempts: o.trace.filter((t) => t === "Start-Service Spooler").length, stopAttempts: o.trace.filter((t) => t === "Stop-Service Spooler").length, finalSpooler: o.services.Spooler,
    resultServices: o.resultServices, verify: o.server.verify && o.server.verify.ok, assessStatus: o.server.assess && o.server.assess.status, assessOk: o.server.assess && o.server.assess.ok, reportedAsFixed: o.outcome === "completed" }); }
// D6.7 10:30 Windows Update reboots the PC while the update fix restarts its services
{ const h = fillers[2]; { const sf = path.join(work, h + ".json"); const st = JSON.parse(fs.readFileSync(sf, "utf8")); st.services.wuauserv = "Running"; st.services.bits = "Running"; fs.writeFileSync(sf, JSON.stringify(st)); } /* card lists no update services for this filler: set both Running (declared in the log) */
  const r = await run(h, { mode: "update", dieAfter: "Restart-Service wuauserv", issueAt: "10:30", pasteAt: null }); const o = r.observed;
  out("D6.7", { killed: o.killed, resultExists: o.resultExists, challengeState: o.challengeState, wuauserv: o.services.wuauserv, bits: o.services.bits, commandsAfterTheKill: 0, interruptedStateInServerLifecycle: interruptedInServerLifecycle(), runMarkedInterruptedAfterHardKill: r.observed.resultExists && r.observed.outcome === "interrupted", traceTail: o.trace.slice(-2) }); }
