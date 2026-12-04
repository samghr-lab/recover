import { json, requireUser, loadData, publicUser, today, weakSpots, safe, dailyLimit, bonusState, bonusPerNetwork } from "./_lib.js";

export const config = { path: "/api/progress" };

const avg = (arr) => (arr.length ? Math.round((arr.reduce((a, b) => a + b, 0) / arr.length) * 10) / 10 : 0);

function streakOf(sessions) {
  const days = new Set(sessions.map((s) => s.ts.slice(0, 10)));
  const d = new Date();
  let cursor = d.toISOString().slice(0, 10);
  if (!days.has(cursor)) {
    d.setUTCDate(d.getUTCDate() - 1);
    cursor = d.toISOString().slice(0, 10);
  }
  let streak = 0;
  while (days.has(cursor)) {
    streak++;
    const x = new Date(cursor + "T00:00:00Z");
    x.setUTCDate(x.getUTCDate() - 1);
    cursor = x.toISOString().slice(0, 10);
  }
  return streak;
}

export default safe(async (req) => {
  if (req.method !== "GET") return json({ error: "Method not allowed" }, 405);
  const user = await requireUser(req);
  if (!user) return json({ error: "Please log in again." }, 401);

  const data = await loadData(user.email);
  const s = data.sessions;
  const last = s.slice(-20);

  const termCount = {};
  for (const x of s) for (const t of x.terms || []) termCount[t] = (termCount[t] || 0) + 1;
  const terms = Object.entries(termCount)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 60)
    .map(([term, count]) => ({ term, count }));

  const used = data.usage.date === today() ? data.usage.count : 0;
  const limit = dailyLimit(data);

  return json({
    user: publicUser(user),
    stats: {
      total: s.length,
      avgTech: avg(s.map((x) => x.tech)),
      avgLang: avg(s.map((x) => x.langScore)),
      avgWpm: avg(s.filter((x) => x.wpm).map((x) => x.wpm)),
      streak: streakOf(s),
      remainingToday: Math.max(0, limit - used),
      limit,
      bonus: bonusState(data),
      bonusPerNetwork: bonusPerNetwork(),
    },
    series: last.map((x) => ({ ts: x.ts, tech: x.tech, lang: x.langScore })),
    terms,
    weak: weakSpots(s),
    history: s.slice(-30).reverse(),
  });
});
