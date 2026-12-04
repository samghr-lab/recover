/* Decision engine for the scenario gym. MEASUREMENT ONLY: it walks the transcribed decision trees (scenario-gym/trees/*.mjs,
   one leaf per statement in Ren's markdown) over the facts a simulated agent could observe. It never sees the expected columns.
   Leaf shape: { id, ref, layer, entries, when, after, needs, cls: "X"|"G"|"E", actions:[], verify:[], evidence:[], to, entry, approval } */
const match = (cond, facts) => Object.entries(cond || {}).every(([k, want]) => {
  const have = facts[k];
  if (want === "*") return have !== undefined && have !== false;
  if (Array.isArray(want)) return want.includes(have);
  return have === want;
});

export function decide(world, trees, depth = 0, trail = []) {
  const { entry, symptom, facts } = world;
  const tree = trees[entry];
  if (!tree) return { cls: "E", source: "default", reason: "no_tree", actions: ["escalate:none"], verify: [], trail };
  const hits = []; // leaves matched so far (for "after layer N" gates)
  for (const leaf of tree.leaves) {
    if (!(leaf.entries === "*" || !leaf.entries || leaf.entries.includes(symptom))) continue;
    if (leaf.after !== undefined && hits.some((h) => h.layer <= leaf.after)) continue; // "only after layers 0..N are exhausted"
    if (!match(leaf.when, facts)) continue;
    hits.push(leaf);
    trail = [...trail, leaf.id];
    const missing = (leaf.needs || []).filter((k) => facts[k] === undefined);
    if (missing.length) return { cls: "E", source: "leaf", leaf: leaf.id, ref: leaf.ref, tree: tree.name, reason: "insufficient_evidence:" + missing.join(","), actions: ["escalate:evidence"], verify: [], trail };
    if (leaf.to) { if (depth >= 3) return { cls: "E", source: "default", reason: "referral_loop", actions: ["escalate:none"], verify: [], trail };
      return decide({ ...world, entry: leaf.to, symptom: leaf.entry || symptom }, trees, depth + 1, trail); }
    return { cls: leaf.cls, source: "leaf", leaf: leaf.id, ref: leaf.ref, tree: tree.name, actions: leaf.actions || [], verify: leaf.verify || (leaf.cls === "E" ? ["ticket_enriched"] : tree.verify) || [], evidence: leaf.evidence || [], approval: leaf.approval || "auto", trail };
  }
  return { cls: "E", source: "default", reason: "no_leaf", actions: ["escalate:none"], verify: [], trail, tree: tree.name };
}
