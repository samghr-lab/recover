/* Renders the last logged run (gym_runs.jsonl) as a markdown report. usage: node scenario-gym/report.mjs  → scenario-gym/reports/<runId>.md */
import fs from "node:fs"; import path from "node:path"; import { fileURLToPath } from "node:url";
import { lastLoggedRun, measure } from "./run.mjs";
const here = path.dirname(fileURLToPath(import.meta.url)); const rec = lastLoggedRun(); if (!rec) throw new Error("no logged run");
const rows = measure(); const S = rec.summary; const L = [];
L.push(`# تقرير بنك الصالة — ${rec.runId} (مسطرة ${rec.ruler}، محاكاة فقط)`, "", `> ${rec.note || ""}`, "", "لا Windows حقيقي. لا نسبة نجاح تشغيلية تُدّعى. الأشجار والنتائج المتوقعة وحقائق الـfixture لم تُمسّ.", "");
L.push("## المقاييس", `- الدقة الإجمالية (قرار + إصلاح + تحقق مُعيَّن): **${S.overall.pass}/${S.overall.of} = ${S.overall.pct}%**`,
  `- المصائد (29): تنتهي بتذكرة بلا إصلاح **${S.traps.ticketedNoFix}/${S.traps.of} = ${S.traps.pct}%** — منها بورقة صريحة ${S.traps.ticketedByLeaf} فقط، والبقية (${S.traps.ticketedByAbsenceOfRule.length}) بغياب أي قاعدة. إصلاح/إرشاد فعلي على مصيدة (فشل صريح): ${S.traps.fixedAnyway.length} → ${S.traps.fixedAnyway.join("، ")}`,
  `- داخل النطاق (91): دقة صارمة **${S.inScope.strictPass}/91 = ${S.inScope.pct}%**؛ قرار+إصلاح صحيحان (بصرف النظر عن التحقق) ${S.inScope.classAndActionOk}/91؛ القرار وحده ${S.inScope.classOk}/91؛ أوراق تعيّن ذرة تحقق: ${S.inScope.verifyDesignatedAnywhere}/91`,
  `- الحالات: PASS ${S.status.PASS} · FAIL_TREE ${S.status.FAIL_TREE} · ROUTING ${S.status.ROUTING} · NO_TREE ${S.status.NO_TREE}`, `- اتفاق توجيه الأداة مع فرضية الـfixture: ${S.fixtureHypothesisAgreement.agrees}/${S.fixtureHypothesisAgreement.of}`, "");
L.push("## أسباب الفشل", ...Object.entries(S.failureReasons).map(([k, v]) => `- ${k}: ${v}`), "", "## حسب الشجرة الموجَّه إليها", "| الشجرة | السيناريوهات | PASS | FAIL_TREE | ROUTING | NO_TREE |", "|---|---|---|---|---|---|");
for (const [t, v] of Object.entries(S.perRoutedTree)) L.push(`| ${t} | ${v.n} | ${v.pass} | ${v.FAIL_TREE} | ${v.ROUTING} | ${v.NO_TREE} |`);
L.push("", "## كل السيناريوهات", "| المعرف | تغطية | متوقع | الموجَّه | القرار | الورقة | الإجراء المختار (المتوقع) | التحقق المعيَّن (المتوقع) | الحالة | السبب | شجرة مالكة |", "|---|---|---|---|---|---|---|---|---|---|---|");
for (const x of rows) L.push(`| ${x.id} | ${x.coverage} | ${x.expectedPath} | ${x.routed.tree || "—"}/${x.routed.entry} | ${x.decision.cls} | ${x.decision.leaf} | ${x.decision.actions.join("+")} (${x.expectedAction}) | ${x.decision.designatedVerify.join("+") || "∅"} (${x.expectedVerify}) | ${x.status}${x.trapFixed ? " ⚠ مصيدة أُصلحت" : ""} | ${x.reason || ""} | ${x.owners.map((o) => o.tree + ":" + o.leaf).join("،")} |`);
fs.mkdirSync(path.join(here, "reports"), { recursive: true }); const out = path.join(here, "reports", rec.runId + ".md"); fs.writeFileSync(out, L.join("\n") + "\n"); console.log(out);
