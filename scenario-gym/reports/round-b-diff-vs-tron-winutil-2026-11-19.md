# الجولة ب — فروقات على مستوى الأوامر: أشجار v4 مقابل Tron وWinUtil
تاريخ: 2026-11-19 · النوع: قراءة مرجعية فقط [source-proven للمصادر المقروءة] · لم يُنفَّذ أي أمر على Windows ولم يُعدَّل أي كود أو شجرة · لم يُنسخ كود من المصدرين إلى أي ملف (أسماء الأوامر فقط).

## 1) ما الذي قرأته بالضبط (المصادر والتثبيت)
| المصدر | التثبيت | ما قرأته |
|---|---|---|
| Tron (`bmrf/tron`) | commit `552aa363` (2026-10-30)، `SCRIPT_VERSION` 1.2.4 (2026-10-17) | `tron.bat` (لافتة المراحل)، سكربتات المراحل 0–6 (`stage_0_prep` … `stage_6_optimize`)، `repair_wmi.bat` |
| WinUtil (`ChrisTitusTech/winutil`) | commit `70c23c80` (2026-11-18) | `functions/public/Invoke-WPFSystemRepair`, `…FixesNetwork`, `…FixesUpdate`, `…FixesNTPPool`، و`config/tweaks.json` (69 مدخلًا، فهرسة أسماء + بحث نصي) |
| Microsoft (للتحقق) | تاريخ الصفحة كما ظهر وقت الجلب | KB 929833 (SFC/DISM)، Learn «windows-update-resources» (إعادة ضبط مكونات التحديث)، دعم Microsoft «WMIC removal»، Learn «defrag»، مدونة مؤرشفة بتاريخ 2017-11-09 عن `wuauclt` |

**حدود لازمة:** (أ) نسخ shallow = آخر commit فقط، بلا تاريخ. (ب) «وثائق مراحل Tron» = لافتة `tron.bat` وسكربتات المراحل؛ لم أقرأ `README` بالتفصيل. (ج) أشجارنا تصف الإجراءات غالبًا بالكلمات لا بالأوامر الحرفية؛ حيث لا أمر حرفي عندنا كتبتُ ذلك صراحة، فالمقارنة جزئية بطبيعتها. (د) صفحة Learn «deprecated-features» لم تكن على قائمة السماح؛ استبدلتُها بصفحة دعم WMIC. (هـ) أي سلوك على Windows «حقيقي» غير مؤكد ما لم يُكتب خلاف ذلك: لا بيئة Windows هنا.

مواضعنا = أرقام أسطر ملف `all-decision-trees-2026-11-19-v4.md`.

## 2) جدول الفروقات
الخطورة تُقاس **على أشجارنا** (ينكسر على Windows الحالي / دون الأمثل / شكلي). «لا أثر» = الفرق في كودهم وليس عندنا.

### أ) مهجور/محذوف في Windows 10/11 الحالي
| # | الفرق (الأمر) | المصدر | موضعه عندنا | الخطورة | الثقة |
|---|---|---|---|---|---|
| 1 | `wuauclt /detectnow /updatenow` لفرض فحص التحديثات | Tron `stage_5_patch.bat:124` | لا يوجد (لا ورود له في v4؛ طبقات التحديث 886–898) | **لا أثر** (عند Tron: لا فعل على Win10+ حسب المدونة) | مدونة Microsoft مؤرشفة 2017-11-09: «لا يفعل شيئًا» على Win10/Server 2016+، والبديل `UsoClient startscan`. صلاحية البديل على 24H2: **غير مؤكد** |
| 2 | `wmic` | Tron: ترحيل داخل الكود إلى PowerShell/CIM (تعليقات `stage_0_prep.bat:163`، `stage_2_de-bloat.bat:232`، `stage_6_optimize.bat:51`) | صفر ورود في v4 | **لا أثر** | صفحة دعم Microsoft: معطّل افتراضيًا في 23H2/24H2 (FoD)، يُزال عند الترقية إلى 25H2، مُهمَل منذ Win10 21H2 ولم يُحذف من Win10 |
| 3 | `inetcpl.cpl,ClearMyTracksByProcess` (مسح آثار IE) | Tron `stage_1_tempclean.bat:87` | لا يوجد | **لا أثر** | سلوكه على Windows الحالي: **غير مؤكد** |

### ب) خطوة غائبة عندنا يعاملها المجتمع كقياسية
| # | الفرق | المصدر | موضعه عندنا | الخطورة | الثقة |
|---|---|---|---|---|---|
| 4 | **نقطة استعادة قبل التغيير** | Tron `stage_0_prep.bat:94–115` (+ تجاوز تقييد التكرار سطر 107)؛ WinUtil `WPFTweaksRestorePoint` (Essential) | عندنا فقط في الإقلاع خطوة 10 (1285) وإشارة في الدخول (253، 278)؛ خطوات DISM/SFC (892–893، 765–769) وإعادة ضبط الشبكة (435–445) تذكر «خطة تراجع/نسخة» بلا خطوة نقطة استعادة | **دون الأمثل** | وجودها عندهم [source-proven]. فعاليتها لكل نوع خطوة (مثل Winsock): **غير مؤكد** |
| 5 | **إيقاف BITS/wuauserv/cryptsvc قبل إعادة التسمية وإعادة تشغيلها بعدها** + حذف ملفات طابور BITS | WinUtil `FixesUpdate.ps1:45–50, 58, 179–180`؛ Tron يوقف wuauserv وحدها `stage_1_tempclean.bat:293–296`؛ Microsoft Learn الخطوات 2،3،9 | طبقة 1 (886–891) تضبط شروط إعادة التسمية والموافقة لكن لا تذكر إيقاف الخدمات ولا إعادة تشغيلها ولا طابور BITS | **دون الأمثل** | الترتيب موثّق في Learn [source-proven]. أن إعادة التسمية **تفشل** بلا إيقاف الخدمات: **غير مؤكد** (المصدر لا يذكر نمط الفشل) |
| 6 | **دلالة أكواد الخروج:** DISM 3010 = «يلزم إعادة تشغيل» لا فشل؛ chkdsk 1/2 نتائج عادية | WinUtil `Invoke-WPFSystemRepair.ps1:14–15, 34–36` | طبقة 2 (892–893) وخطوة 12 (765–769) والتحقق (938) صامتة عن أكواد الخروج | **دون الأمثل** (سوء قراءة 3010 كفشل يدفع لتكرار محاولات) | [source-proven] |
| 7 | إعادة تسجيل مكتبات DLL ضمن إعادة ضبط مكونات التحديث | WinUtil `FixesUpdate.ps1:~95–108`؛ Learn الخطوة 6 | لا يوجد | **دون الأمثل** | وجودها في Learn [source-proven]؛ صلاحيتها على Win11 24H2: **غير مؤكد** |
| 8 | تنبيه «يلزم إعادة تشغيل» بعد `netsh winsock reset` | WinUtil `FixesNetwork.ps1` (رسالة النهاية) | خطوة 11 (435–445) تطلب «نافذة انقطاع» دون النص على إعادة التشغيل | **شكلي** | من نص رسالة WinUtil؛ مرجع Microsoft: لم أجلبه → **غير مؤكد** |
| 9 | مسح ذاكرة ARP (`netsh interface ip delete arpcache`) | Tron `stage_4_repair.bat:282–284` | لا يوجد (DNS flush مذكور كمفهوم 412، 428) | **شكلي** | تعليق مطوّر Tron نفسه: «ربما غير ضروري» ⇒ **ليست قياسية** |
| 10 | فحص/إصلاح مستودع WMI (verify ← salvage ← reset) | Tron `repair_wmi.bat:85–91, 146–152`؛ غائب في WinUtil | لا يوجد (WMI يرد فقط في سياق الطابعات 545) | **شكلي** | هل هي «قياسية في المجتمع»؟ **غير مؤكد** (Tron وحده ينفّذها، وبلا تشخيص) |
| 11 | إزالة `WindowsUpdate.log` القديم | WinUtil `FixesUpdate.ps1:74` | لا يوجد | **شكلي** | صلة الملف بـWindows الحالي (سجل ETL عبر `Get-WindowsUpdateLog`): **غير مؤكد** (الأمر غير موجود في المستودعين) |
| 12 | تحسين/Defrag صريح للـHDD | Tron `stage_6_optimize.bat:81–90` (HDD فقط، وبعد فحص SMART) | لا خطوة؛ عندنا SysMain للـHDD (834–842) | **شكلي** | Microsoft (صفحة defrag): المهمة المجدولة تُجري التحسين/retrim تلقائيًا (شهريًا لـSSD) ⇒ الغياب مبرَّر |
| 13 | تفعيل .NET 3.5 (NetFX3) بمحاولة محلية أولًا ثم احتياط | Tron `stage_0_prep.bat:258–271`؛ WinUtil `feature.json` | خطأ .dll/.NET (921–924) يقول «ثبّت المكوّن المطابق» دون تسمية الطريق | **شكلي** | [source-proven] وجودها عندهم |

### ج) ترتيب مختلف (مع السبب الموثّق)
| # | الفرق | المصدر | موضعه عندنا | الخطورة | السبب |
|---|---|---|---|---|---|
| 14 | **DISM ثم SFC** (عندنا وTron) مقابل **chkdsk ← SFC ← DISM** (WinUtil) | Tron `stage_4_repair.bat:86–118`؛ WinUtil `SystemRepair.ps1:19–34` | 892–893، 946، 765–769، 923 | **لا أثر** (الفرق في WinUtil؛ عند اتباع ترتيبه: دون الأمثل) | KB 929833 نصًّا: «You should run DISM prior to running the System File Checker» [source-proven] |
| 15 | موضع chkdsk: Tron بعد SFC ويُجدول فحصًا كاملًا عند إعادة التشغيل (`stage_4:126–133`)؛ WinUtil أولًا بـ`/scan` | كما بالتفصيل | بوابة صحة القرص (SMART) قبل أي إصلاح كتابي (730–735، 768–769) ولا chkdsk على قرص متدهور (1619–1621) | **شكلي** | تعليل WinUtil: chkdsk يكشف أخطاء قرص قد تُفسد ملفات النظام (تعليق الدالة). تعليلنا داخلي (حماية البيانات) — لا مرجع Microsoft جلبته |
| 16 | `SoftwareDistribution\Download`: Tron **يحذفها** (بعد إيقاف wuauserv)؛ WinUtil وLearn **يعيدان تسميتها** وتُقفل إعادة تسمية DataStore/Catroot2 خلف شرط (وضع «Aggressive» عند WinUtil؛ «إن فشلت الخطوات الأخرى» عند Learn) | Tron `stage_1_tempclean.bat:293–296`؛ WinUtil `FixesUpdate.ps1:64–70`؛ Learn الخطوة 4 | إعادة تسمية بشرط دليل فساد/تعليق + موافقة + خطة تراجع (886–891) | **لا أثر** | عندنا مطابق لـLearn (قابل للعكس ومشروط) [source-proven] |

### د) عندنا فقط (للتبرير لا للحذف)
| # | الإجراء | غيابه عندهم | موضعه | ملاحظة |
|---|---|---|---|---|
| 17 | بوابة SMART قبل كل إصلاح كتابي | Tron يفحص SMART قبل defrag فقط (`stage_6:84–85`، `tron.bat:438`)؛ WinUtil: لا | 730–735، 768–769، 1277–1279 | |
| 18 | تعطيل SysMain على HDD فقط وبقياس قبل/بعد وإعادة التفعيل عند عدم التحسن | لا ورود لـSysMain في المستودعين (بحث نصي) | 834–842 | |
| 19 | فحص خدمة Windows Search وإعادة بناء الفهرس حسب نوع الحساب | WinUtil عكسه: تعطيل الفهرسة (`WPFTweaksDisableSearchIndexing`)؛ Tron: ذكر عابر داخل سكربت telemetry | 35–38، 712 | |
| 20 | مقارنة WinHTTP/PAC/Hosts/NRPT قبل أي تعديل | Tron: لا؛ WinUtil: ورود `winhttp` في إصلاح التحديث فقط (سياقه لم أقرأه) | 417–432 | الجزء الخاص بـWinUtil: **غير مؤكد** |
| 21 | تصدير ملفات Wi-Fi وتسجيل IP قبل إعادة ضبط الشبكة | لا `netsh wlan export` في المستودعين | 442–443، 497 | |
| 22 | مزامنة الوقت من المصدر المعتمد فقط وحدّ السماح من سياسة الدومين | Tron وWinUtil يضبطان نظراء NTP عامين (`stage_0:208–213`، `FixesNTPPool.ps1`) | 188 | سبب الاختلاف تصميمي؛ مرجع Microsoft لتسلسل وقت الدومين: لم أجلبه → **غير مؤكد** |
| 23 | فحص فعالية استثناء Defender تحت Tamper Protection | لا ورود (Tamper عند Tron داخل قوائم تنظيف طرف ثالث فقط) | 905–910 | |
| 24 | تحويل ملف الشبكة إلى «خاص» على شبكة موثوقة وبموافقة فقط | لا `Set-NetConnectionProfile` في المستودعين | 480–489 | |
| 25 | منع حذف ملفات rollback/servicing والاسترداد | Tron: `StartComponentCleanup /ResetBase` (`stage_5:143`) وحذف/تصغير shadow copies (`stage_0:396–411`)؛ WinUtil: ورود الأمرين في `tweaks.json` | 740–743 | سبب «ResetBase يمنع إلغاء تحديثات سابقة»: من معرفتي العامة، لم يُجلب مصدر ⇒ **غير مؤكد** |

## 3) ما فحصته ولم أجد فيه فرقًا
- بدائل WMIC: صفر ورود عندنا (البند 2).
- ملف الصفحات: ورقة WIN-11 عندنا (802–808) تقابل إعادة Tron للإدارة التلقائية (`stage_6_optimize.bat:46–55`) — تطابق في الفعل.
- خطة الطاقة العالية: WinUtil يضعها تحت «ليست للابتوب»، وورقة WIN-05 عندنا مكتبية فقط (818–824) — تطابق في النطاق.
- مراحل Tron 2–3 (debloat/disinfect/telemetry) وحزم تطبيقات/Registry في WinUtil: اختلاف فلسفة بتصميمكم، لم أحصِها.

## 4) الخلاصة
- **أي أمر ينكسر على Windows الحالي عندنا؟ لم أجد.** الفروقات عندنا «دون الأمثل» (أرقام 4،5،6،7) أو «شكلي» أو «لا أثر».
- الأمور الوحيدة التي ينكسر فيها شيء على Windows الحالي موجودة **عندهم**: `wuauclt` (بند 1) بحسب مدونة 2017 فقط.
- المرشحات الأعلى أثرًا لو أردتَ لاحقًا: 5 (إيقاف/إعادة الخدمات قبل إعادة التسمية)، 6 (دلالة أكواد الخروج)، 4 (نقطة استعادة قبل DISM/Winsock). **لم أعدّل شيئًا**، وكلها تُسجَّل «مؤجَّل» بمحفِّز مكتوب: قرار مالك لإضافة ورقة/سطر، لا قبل اختبار حقيقي على Windows.
- كل ما سبق [source-proven] للقراءة، **لا** [real-environment].

## 5) المصادر
- Tron: https://github.com/bmrf/tron (commit `552aa363`)
- WinUtil: https://github.com/ChrisTitusTech/winutil (commit `70c23c80`)
- Microsoft KB 929833: https://support.microsoft.com/kb/929833
- Microsoft Learn، Windows Update resources: https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-resources
- Microsoft Support، WMIC removal: https://support.microsoft.com/en-US/servicing/os/windows/docs/2025/09/windows-management-instrumentation-command-line-wmic-removal-from-windows
- Microsoft Learn، defrag: https://learn.microsoft.com/windows-server/administration/windows-commands/defrag
- مدونة Microsoft مؤرشفة (wuauclt، 2017-11-09): https://learn.microsoft.com/ja-jp/archive/blogs/yongrhee/wuauclt-detectnow-in-windows-10-and-windows-server-2016
