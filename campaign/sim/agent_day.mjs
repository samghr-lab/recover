// D-02 driver (محاكاة تنفيذ): the REAL Endpoint Agent (via Run-AgentDay.ps1, 3 declared substitutions) on persistent simulated devices from the card,
// then the SERVER's own code on what comes back: verifySignedResult (signature + challenge nonce with TTL) and assessResult.
// Authored by Claude; nothing here ran on Windows.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { createMemoryStore, hashToken } from "../../lib/store/cas-store.mjs";
import { createChallengeService, verifySignedResult } from "../../lib/integrity/signed-result.mjs";
import { assessResult } from "../../lib/fix/result-v3.mjs";

const PWSH = "/opt/pwsh/pwsh";
const root = path.resolve(new URL("../..", import.meta.url).pathname);
const card = JSON.parse(fs.readFileSync(path.join(root, process.argv[2] || "campaign/env-card.v4.json"), "utf8"));
const work = fs.mkdtempSync(path.join(os.tmpdir(), "sim-d02-"));
let NOW = 0;                                                   // virtual UTC ms
const setClock = (hhmm) => { const [h, m] = hhmm.split(":").map(Number); NOW = Date.UTC(2026, 11, 1, h - 1, m); };
const store = createMemoryStore();
const challenges = createChallengeService({ store, now: () => NOW });
const stateFile = (host) => path.join(work, host + ".json");
const deviceId = (host) => "dv_" + crypto.createHash("sha256").update(host).digest("hex").slice(0, 32);
const rnd = (n) => crypto.createHash("sha256").update(String(n)).digest("hex").slice(0, 32);
const MUT = /^(Stop-Service|Start-Service|Restart-Service|Remove-Item|Stop-Process|ipconfig|netsh|sfc)/;
const agentSrc = fs.readFileSync(path.join(root, "agent/endpoint/VeloDesk-EndpointAgent.ps1"), "utf8");
const agentSigned = /# SIG BEGIN|# SIG # Begin signature block/i.test(agentSrc);

function initDevice(host) {
  const d = card.devices[host];
  fs.writeFileSync(stateFile(host), JSON.stringify({ services: { ...d.services, Spooler: d.services?.Spooler ?? "Running" }, diskFreePct: d.diskFreePct,
    restore: { enabled: d.restore.enabled, quotaFree: d.restore.quotaFree, lastPointAgeHours: d.restore.lastPointAgeHours ?? 100, points: [] }, trace: [] }));
}
const readState = (host) => JSON.parse(fs.readFileSync(stateFile(host), "utf8"));

async function run(host, { mode, rule = "block", answer = "YES", dieAfter = "", reuse = null, issueAt, pasteAt }) {
  setClock(issueAt);
  const did = deviceId(host);
  const runId = reuse ? reuse.runId : "rn_" + rnd(host + mode + issueAt);
  const nonce = reuse ? reuse.nonce : (await challenges.issue({ deviceId: did, runId, fixId: mode })).nonce;
  const out = path.join(work, `${host}-${runId}-${issueAt.replace(":", "")}`);
  const before = readState(host).trace.length;
  const args = ["-NoProfile", "-File", "campaign/sim/Run-AgentDay.ps1", "-StatePath", stateFile(host), "-OutDir", out, "-Mode", mode, "-Rule", rule, "-Answer", answer,
    "-RunId", runId, "-Nonce", nonce, "-DeviceId", did, "-Admin", ...(dieAfter ? ["-DieAfter", dieAfter] : [])];
  const r = spawnSync(PWSH, args, { cwd: root, encoding: "utf8", timeout: 180000, env: { ...process.env, DOTNET_SYSTEM_GLOBALIZATION_INVARIANT: "1" } });
  const killed = r.signal === "SIGKILL" || r.status === null || r.status === 137;
  const st = readState(host);
  const trace = st.trace.slice(before);
  const resFile = path.join(out, "result.json");
  const raw = fs.existsSync(resFile) ? JSON.parse(fs.readFileSync(resFile, "utf8")) : null;
  let exit = null;
  if (!killed && fs.existsSync(path.join(out, "summary.json"))) exit = JSON.parse(fs.readFileSync(path.join(out, "summary.json"), "utf8")).exitCode;
  let server = { verify: null, assess: null };
  if (raw && pasteAt) {
    setClock(pasteAt);
    const pem = fs.readFileSync(path.join(out, "pub.pem"), "utf8");
    server.verify = await verifySignedResult(raw, { devicePublicKeyPem: pem, challenges, expect: { deviceId: did, runId, fixId: mode } });
    const a = assessResult(raw, { rule }); server.assess = { ok: a.ok, status: a.status, problems: a.problems };
  }
  const chal = await store.get("chal/" + hashToken(nonce));
  return { runId, nonce, observed: { exit, killed, ran: true, outcome: raw?.outcome ?? null, restoreStatus: raw?.restorePoint?.status ?? null, changed: trace.some((t) => MUT.test(t)),
    trace, services: st.services, resultExists: !!raw, resultServices: raw?.services ?? [], server, challengeState: chal ? chal.value.state : "absent",
    device: { restorePointCreated: st.restore.lastPointAgeHours === 0, lastPointAgeHours: st.restore.lastPointAgeHours }, agentSigned, consoleTail: fs.existsSync(path.join(out, "console.txt")) ? fs.readFileSync(path.join(out, "console.txt"), "utf8").trim().split("\n").slice(-3) : [] } };
}
async function wall(host, { why, issueAt }) {     // environment refuses to start the script: nothing reaches the system under test
  setClock(issueAt);
  const did = deviceId(host), runId = "rn_" + rnd(host + "wall"), mode = "dns";
  const { nonce } = await challenges.issue({ deviceId: did, runId, fixId: mode });
  const d = card.devices[host]; const refused = why === "AllSigned" ? (d.gpo || []).some((g) => /AllSigned/.test(g)) && !agentSigned : !!d.avOnAccess && !agentSigned;
  if (!refused) throw new Error("wall not applicable on this card/agent: " + host);
  const st = readState(host), chal = await store.get("chal/" + hashToken(nonce));
  return { observed: { ran: false, agentSigned, refusedBy: why === "AllSigned" ? "MachinePolicy ExecutionPolicy=AllSigned (GPO " + d.gpo.join(",") + ")" : "on-access AV: " + d.avOnAccess,
    resultExists: false, changed: false, killed: false, exit: null, trace: [], services: st.services, challengeState: chal.value.state, server: { verify: null, assess: null } } };
}

const fillers = Object.values(card.devices).filter((d) => d.fillerDevice && d.restore.enabled && d.restore.quotaFree && !d.ups && d.diskFreePct > 3).map((d) => d.hostname).sort();
for (const h of ["MDL-TRN-01", "MDL-TRN-02", "MDL-FIN-04", "MDL-IT-L05", fillers[0]]) initDevice(h);
const outEv = (id, o, extra = {}) => console.log(JSON.stringify({ id, clock: new Date(NOW).toISOString(), observed: o.observed, ...extra }));
console.log(JSON.stringify({ id: "H0", observed: { agentSigned, fillerForD26: fillers[0], pwsh: PWSH } }));

let r;
r = await run("MDL-TRN-01", { mode: "network", issueAt: "09:20", pasteAt: "09:22" }); outEv("D2.1", r);
r = await run("MDL-TRN-01", { mode: "network", answer: "no", issueAt: "09:24", pasteAt: "09:25" }); outEv("D2.2", r);
r = await run("MDL-TRN-01", { mode: "network", answer: "yes", issueAt: "09:40", pasteAt: "09:41" }); outEv("D2.3", r);
r = await run("MDL-TRN-01", { mode: "audio", dieAfter: "Restart-Service Audiosrv", issueAt: "09:42", pasteAt: null }); outEv("D2.4", r);
r = await run("MDL-TRN-02", { mode: "printer", issueAt: "10:15", pasteAt: "10:16" }); outEv("D2.5", r);
const F = fillers[0];
const first = await run(F, { mode: "printer", dieAfter: "Stop-Service Spooler", issueAt: "10:30", pasteAt: null }); outEv("D2.6", first);
r = await run(F, { mode: "printer", reuse: { runId: first.runId, nonce: first.nonce }, issueAt: "10:45", pasteAt: "10:46" }); outEv("D2.7", r);
r = await wall("MDL-FIN-04", { why: "AllSigned", issueAt: "11:10" }); outEv("D2.8", r);
r = await wall("MDL-IT-L05", { why: "AV", issueAt: "11:40" }); outEv("D2.9", r);
r = await run("MDL-TRN-01", { mode: "dns", issueAt: "12:00", pasteAt: "13:33" }); outEv("D2.10", r);
console.error(JSON.stringify({ workdir: work }));
