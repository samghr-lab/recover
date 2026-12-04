# م3-4 — الـEndpoint Agent (PowerShell) — تقرير
التاريخ: 2026-11-23. **الـAgent مكتوب وغير مختبر على Windows.** لا ادعاء أنه يوقّع على جهاز حقيقي قبل أن يشتغل workflow الـWindows أو المالك.
أحكام المالك المطبَّقة: `slow` يتطلب نقطة استعادة؛ منع التجاوز المسجَّل للخطر العالي (network) قاعدة منصة. (إضافة: `restore_point_before_stop` في العقد: cancelled/needs_admin تُقبل فقط مع `not_attempted` ولا خطوات ولا تغييرات — عيب وجدته أثناء البناء وأصلحته باختبار RV3-09.)

## 1) منفَّذ
- `agent/endpoint/VeloDesk-EndpointAgent.ps1` (جنب الـAgent القديم، غير مخدوم من الموقع؛ `public/fix/VeloDesk-Agent.ps1` والختم لم يُمسّا — EA-03).
  التسلسل: عرض الأمر ← Administrator إن لزم ← كتابة YES ← **نقطة استعادة** (المنع افتراضي؛ `-RestoreRule log_override` يأتي من الخادم) ← حفظ حالة الخدمات الأصلية ← الخطوات (tool + exitCode خام) ← **`finally`**: إعادة الخدمات لحالتها الأصلية وتوقيع النتيجة وكتابتها (يشمل Ctrl+C) ← نتيجة `velodesk-agent-result/3` موقّعة بمفتاح **CNG ECDSA P-256 غير قابل للتصدير** (`-Tpm` اختياري ويفشل علنًا). وضع `enroll` يطبع طلب التسجيل (المفتاح العام + اسم الجهاز).
  أكواد خروج العملية: 0 اكتمل، 1 فشل، 2 إلغاء، 3 يحتاج Administrator، 4 محجوب (نقطة استعادة)، 5 اكتمل مع حاجة لإعادة تشغيل، 6 مقاطَع.
- كتلة بيانات مولَّدة من كود الخادم (`tools/build-endpoint-agent.mjs`، فحص `--check`): الكتالوج، جدول أكواد الخروج، سياسة الاستعادة، الخدمات المحروسة (`lib/fix/service-guard.mjs`)، وأداة كل خطوة (`lib/fix/step-tools.mjs`). اختبارات تمنع الانحراف (EA-01).
- `tools/verify-agent-result.mjs`: يتحقق من أي ملف نتيجة بكود الخادم نفسه (توقيع + شكل canonical + محلل اللصق + `assessResult`).
- `.github/workflows/endpoint-agent.yml`: `windows-2025`، أكشنات مثبّتة بـSHA كامل (قيم من `git ls-remote` على المصدر لا من الذاكرة)، `timeout-minutes`، `permissions: contents: read`، cache لـnpm (لا lockfile في المستودع فمفتاح الكاش هو `package.json`؛ لا يوجد pip في هذا المستودع)، بلا أسرار ولا نشر.
- `Test-AgentCore.ps1` (نقي، يعمل على أي نظام) و`Test-AgentWindows.ps1` (Windows فقط).

## 2) اختبارات محلية — [simulated]
- بيئة PowerShell: نزّلتُ PowerShell 7.4.6 **لـLinux** من GitHub؛ هذا ليس Windows ولا PS 5.1. مفتاح P-256 برمجي يقوم مقام CNG.
- Node: **747 اختبارًا، 744 نجح، 0 فشل، 3 متخطاة** (3 تشغيلات كاملة متتالية نظيفة)؛ Python 89 نجح. جديد: `result-v3` RV3-01..09 و`endpoint-agent` EA-01..08.
- تكافؤ مع كود الخادم: canonical JSON **بايتًا ببايت** على 8 متجهات (ترتيب ordinal، escapes، unicode، surrogates، أعداد…)؛ شبكة قرارات من 221 صفًا (أكواد خروج، قرار الاستعادة، أداة الخطوة، الحصيلة، كود خروج العملية)؛ نتائج موقّعة بالـAgent تُقبل في `verifyBytes` وفي محلّل اللصق و`assessResult` وتفشل عند أي تعديل.
- طفرات: 30 على السكربت، 5+ على الـworkflow، 10 على أداة التحقق. قُتلت كلها عدا **مكافئتين**: `return $ToolOf[$w]` (hashtable يعيد `$null` للمفتاح الغائب)، وفحص `typeof sig` في أداة التحقق (`verifyBytes` يرفض غير النص أصلًا). طفرتان NOMATCH أعدتهما بنص صحيح فقُتلتا. ثلاثة أخطاء في سكربت الاختبار نفسه وجدتُها وأصلحتها (اسم متغير `$f` يطمس `$F` لأن PowerShell غير حساس لحالة الأحرف؛ دمج hashtables بمفاتيح مكرّرة؛ `ConvertFrom-Json` يرفض مفاتيح تختلف بالحالة فقط ويستبدل surrogates المنفردة، فبُنيت الأخيرة داخل السكربت).
- حدود الاختبار: الاختبارات تتخطى بشكل ظاهر إن لم يوجد pwsh (`VELODESK_REQUIRE_PWSH=1` يجعل غيابه فشلًا؛ الـworkflow يفعل ذلك).

## 3) غير مُتحقَّق منه / إجراء المالك
1. **كل ما هو Windows-only لم يُشغَّل**: إنشاء مفتاح CNG وعدم قابلية تصديره، `Checkpoint-Computer` واكتشاف التقييد (`1440` دقيقة في نص التحذير، يعتمد على لغة النظام)، حرس الخدمات الفعلي، فحص Administrator، `Set-Clipboard`، سلوك `Remove-Item` على مجلد spool فارغ (قد يُعدّ فشلًا: خطأ "path not found").
2. لم يُختبر: Ctrl+C فعليًا، `-Tpm`، PowerShell 7 على Windows لنقطة الاستعادة (`Checkpoint-Computer` قد لا يعمل خارج 5.1 → يُسجَّل failed فيمنع، فشل مغلق).
3. سطور verify الجديدة (`Process explorer`, `Exit class sfc`, `Service X`) يكتبها الـAgent الآن، لكن لم تُقرأ على جهاز حقيقي. بقية الإصلاحات (dns/network/slow/audio/printer/update) لا تكتب سطور فحص بعد → `cannot_verify` (لا تغيير).
4. لا composition root: لا شيء يمرّر `RestoreRule` أو يستدعي `assessResult` في مسار حي؛ حالة `interrupted` في دورة الإجراء لم تُبنَ (تبقى مؤجَّلة بمحفّزها: قبل أول بيانات حقيقية).
5. **إجراء المالك**: تشغيل workflow `endpoint-agent` يدويًا (أو `Test-AgentWindows.ps1` كمسؤول) ثم إرسال المخرجات. حتى ذلك: لا ادعاء أن الـAgent يوقّع على Windows.

## نقطة الاستئناف
م3-5: بطاقات Windows-in-the-Loop لسيناريوهات الـAgent (أكتبها أنا وأصرّح بذلك؛ نتائجها «محاكاة تنفيذ»)، ثم م3-6 (التقرير النهائي والبوابات).
