/* Company priority mapping: CONFIGURABLE and kept OUT of the ticket schema (a v2 ticket has no priority field).
   The mapping only reads facts the employee supported with a quote (ticket.impact). A fact that is unknown can never
   satisfy a rule, so insufficient information ends in "needs_triage" instead of a guessed level.
   NOTHING here is a final rubric: EXAMPLE_CONFIG is provisional, is not applied by default, and exists for tests and review. */
import { isObj, clip } from "../fix/util.mjs";
import { ticketVersion } from "./ticket.mjs";
export const NEEDS_TRIAGE = "needs_triage";
const BLOCKS = ["all", "partial", "none"], WHEN_KEYS = ["security", "blocksWork", "usersAtLeast"];
export const EXAMPLE_CONFIG = Object.freeze({
  version: 1, provisional: true, fallback: NEEDS_TRIAGE,
  rules: [
    { label: "Critical", when: { security: true } },
    { label: "Critical", when: { blocksWork: "all", usersAtLeast: 5 } },
    { label: "High", when: { blocksWork: "all" } },
    { label: "High", when: { usersAtLeast: 3 } },
    { label: "Medium", when: { blocksWork: "partial" } },
    { label: "Low", when: { blocksWork: "none" } },
  ],
});
export function validatePriorityConfig(c) {
  const e = [];
  if (!isObj(c)) return ["not an object"];
  if (c.version !== 1) e.push("version");
  if (!Array.isArray(c.rules) || c.rules.length > 20) return e.concat("rules");
  c.rules.forEach((r, i) => {
    if (!isObj(r) || typeof r.label !== "string" || !r.label.trim() || r.label.length > 40 || r.label === NEEDS_TRIAGE) e.push("rules[" + i + "].label");
    if (!isObj(r) || !isObj(r.when) || !Object.keys(r.when).length) return e.push("rules[" + i + "].when");
    for (const k of Object.keys(r.when)) if (!WHEN_KEYS.includes(k)) e.push("rules[" + i + "].when." + k);
    if ("security" in r.when && r.when.security !== true) e.push("rules[" + i + "].when.security");
    if ("blocksWork" in r.when && !BLOCKS.includes(r.when.blocksWork)) e.push("rules[" + i + "].when.blocksWork");
    if ("usersAtLeast" in r.when && !(Number.isInteger(r.when.usersAtLeast) && r.when.usersAtLeast > 0)) e.push("rules[" + i + "].when.usersAtLeast");
  });
  if (c.fallback !== NEEDS_TRIAGE && !(typeof c.fallback === "string" && c.rules.some((r) => isObj(r) && r.label === c.fallback))) e.push("fallback");
  return e;
}
/* Returns { label, source, rationale, matchedRule }. Never throws. No/invalid config, a v1 ticket or a malformed ticket -> needs_triage. */
export function mapPriority(ticket, config) {
  const nt = (why) => ({ label: NEEDS_TRIAGE, source: "needs_triage", rationale: why, matchedRule: null });
  if (ticketVersion(ticket) !== 2) return nt("a legacy or unreadable ticket has no supported impact facts");
  if (config == null) return nt("no company priority configuration");
  if (validatePriorityConfig(config).length) return nt("the company priority configuration is invalid");
  const i = isObj(ticket.impact) ? ticket.impact : {};
  const known = { security: i.security ? i.security.value === true : false, blocksWork: i.blocksWork ? i.blocksWork.value : null, users: i.usersAffected ? i.usersAffected.value : null };
  for (let n = 0; n < config.rules.length; n++) {
    const w = config.rules[n].when;
    const hit = ("security" in w ? known.security === true : true) && ("blocksWork" in w ? known.blocksWork === w.blocksWork : true) && ("usersAtLeast" in w ? known.users !== null && known.users >= w.usersAtLeast : true);
    if (hit) return { label: config.rules[n].label, source: "company_config", rationale: "matched rule " + (n + 1) + " using only facts supported by the employee's words", matchedRule: n + 1 };
  }
  return config.fallback === NEEDS_TRIAGE ? nt("no rule matched the supported facts") : { label: clip(config.fallback, 40), source: "company_config", rationale: "fallback", matchedRule: null };
}
