import { json, rejectCrossSite, requireUser, loadData, mutateData, today, safe, NETWORKS, dailyLimit, bonusState, bonusPerNetwork } from "./_lib.js";

export const config = { path: "/api/bonus" };

// Follow bonus (honor system): the app cannot see whether someone really followed on Facebook, LinkedIn or Instagram.
// Step 1 "start" is sent when the person opens our page; step 2 "claim" is accepted only after a short wait, so a blind click does not count.
const MIN_WAIT_MS = 15000;
const MAX_WAIT_MS = 24 * 3600 * 1000;

export default safe(async (req) => {
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);
  const xs = rejectCrossSite(req); if (xs) return xs;
  const user = await requireUser(req);
  if (!user) return json({ error: "Please log in again." }, 401);
  let body;
  try { body = await req.json(); } catch { return json({ error: "Invalid request" }, 400); }

  const network = String(body.network || "");
  if (!NETWORKS.includes(network)) return json({ error: "Unknown network." }, 400);

  const data = await loadData(user.email);
  data.bonus = data.bonus || {};
  data.bonusPending = data.bonusPending || {};
  const used = data.usage.date === today() ? data.usage.count : 0;
  const reply = (extra = {}) => json({ bonus: bonusState(data), perNetwork: bonusPerNetwork(), limit: dailyLimit(data), remaining: Math.max(0, dailyLimit(data) - used), ...extra });

  if (data.bonus[network]) return reply();

  if (body.step === "start") {
    const stamp = Date.now();
    // atomic edit: it cannot erase a session or usage figure that another request saved meanwhile
    Object.assign(data, await mutateData(user.email, (d) => { d.bonus = d.bonus || {}; d.bonusPending = d.bonusPending || {}; d.bonusPending[network] = stamp; }));
    return reply({ waitMs: MIN_WAIT_MS });
  }
  if (body.step === "claim") {
    const started = Number(data.bonusPending[network] || 0);
    const waited = Date.now() - started;
    if (!started || waited > MAX_WAIT_MS) return json({ error: "Open our page first with the Follow button, then come back and press the claim button." }, 400);
    if (waited < MIN_WAIT_MS) return json({ error: `Please follow us first. You can claim in ${Math.ceil((MIN_WAIT_MS - waited) / 1000)} seconds.` }, 400);
    const when = new Date().toISOString();
    Object.assign(data, await mutateData(user.email, (d) => { d.bonus = d.bonus || {}; d.bonusPending = d.bonusPending || {}; d.bonus[network] = when; delete d.bonusPending[network]; }));
    return reply({ claimed: true });
  }
  return json({ error: "Unknown step." }, 400);
});
