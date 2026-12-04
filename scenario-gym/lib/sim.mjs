/* Simulated environment: NO real Windows. The injected fault has one true cure (truth.cure) or none (out of scope).
   Executing/guiding an action cures the fault only if that action is the true cure; verification probes the world state. */
export function simulate(decision, truth) {
  if (decision.cls === "E") return { kind: "ticket", ticket: { created: true, evidence: decision.evidence || [], reason: decision.reason || null }, fixed: false };
  const acted = decision.actions;
  const fixed = truth.cure !== null && acted.includes(truth.cure);
  return { kind: decision.cls === "X" ? "executed" : "guided", acted, fixed, verifyProbe: fixed ? "pass" : "fail" };
}
