/* Entry router for the scenario gym (MEASUREMENT TOOL — not a tree, not a fixture).
   Decides (tree, entry letter) from the USER-VISIBLE SYMPTOM TEXT ONLY, using the entry descriptions written in each
   decision-tree markdown ("مداخل حسب العَرَض"). It never reads a fixture's `entry`/`symptom` hypothesis and never reads
   the expected columns. Single pass, generic keyword matching (a stand-in for the AI's NLU) — it was NOT tuned against
   scenario results. Weakness is stated, not hidden: a misroute is recorded as a "routing case", never as a tree failure.
   rule = { tree, entry: letter | "*" | "none", any: [pattern strings] }  — score = number of patterns that hit. */
export const norm = (s) => String(s).replace(/[ً-ْـ]/g, "").replace(/[أإآ]/g, "ا").replace(/ى/g, "ي").replace(/ة/g, "ه").toLowerCase();

/* entry-level rules: the letter + the markdown's own description of that entry */
const E = (tree, entry, ...any) => ({ tree, entry, any });
export const RULES = [
  // network-v1: أ لا اتصال أصلًا · ب يتصل أما بطيء · ج الإنترنت يخدم أما VPN لا · د يوصل للخادم بالـIP لا بالاسم
  E("network", "أ", "لا يوجد.*اتصال", "لا اتصال", "لا تظهر.*شبكه", "بلا انترنت", "لا انترنت", "169\\.254", "اتصال.*اطلاقا", "المنفذ يومض"),
  E("network", "ب", "بطيء.*(شبكه|اتصال|انترنت)", "يتقطع", "متقطع", "انقطاعات متكرره"),
  E("network", "ج", "vpn", "تطبيقات الشركه لا تصل"),
  E("network", "د", "المواقع لا تفتح", "موقع.{0,25}لا يفتح", "بالاسم", "بالارقام"),
  // performance-v1: أ بطيء في كل شيء · ب بطيء من نهار كذا · ج الإقلاع بطيء برك · د يسخن والمروحة تصفّر · هـ يتجمد/شاشة زرقاء
  E("performance", "أ", "بطيء في كل شيء", "بطء (شديد|عام|متزايد)", "نشاط قرص", "اداء متذبذب", "القرص 100"),
  E("performance", "ب", "من نهار", "بعد تحديث"),
  E("performance", "ج", "اقلاع.*(يفوق|بطيء)", "الاقلاع.*بطيء"),
  E("performance", "د", "يسخن", "المروحه"),
  E("performance", "هـ", "يتجمد", "شاشه زرقاء", "تجميدات", "تجمد"),
  // software-v1: أ تحديث Windows عالق/فاشل · ب برنامج لا يثبّت/لا يتحدّث · ج يفتح وينهار/لا يفتح · د ترخيص/تفعيل · هـ تحديث كسر حاجة كانت تخدم
  E("software", "أ", "تحديث.*(عالق|فاشل|ويندوز)", "اعاده تشغيل متكرره بلا تقدم", "رساله خطا عند البحث عن تحديثات", "تحديثات.*(تفشل|تخطئ)"),
  E("software", "ب", "لا يثبت", "لا يتحدث", "تحديث.*تطبيق.*يفشل"),
  E("software", "ج", "يتعطل", "ينهار", "لا يفتح", "اغلاق فوري"),
  E("software", "د", "ترخيص", "تفعيل", "وظائف مخفضه"),
  E("software", "هـ", "بعد تحديث", "منذ تحديث", "كسر"),
  // printer-v2.2: أ أرسلت وما خرج شيء · ب لا أرى الطابعة · ج تطبع أما الجودة خايبة · د Offline وهي تخدم
  E("printer", "أ", "لا شيء يطبع", "لا تطبع", "ترفض الطباعه", "ارسلت", "طباعه.*تفشل"),
  E("printer", "ب", "لا ارى الطابعه", "الطابعه تختفي", "الطابعه.*غير معروف", "يظهر غير معروف", "لا تظهر.*طابعه"),
  E("printer", "ج", "الجوده", "رموز مشوهه", "حروف غير مفهومه", "انحشار"),
  E("printer", "د", "غير متصله", "offline"),
  // cloud-v1: أ الملف موش في السحابة · ب الملف اختفى من الحاسوب · ج نسخ متعارضة · د رابط المشاركة عند الخارجي · هـ المزامنة واقفة/أخطاء حمراء
  E("cloud", "أ", "ملفات لا ترتفع", "لا ترفع"),
  E("cloud", "ب", "اختفى من", "يختفي من المستكشف", "اختصار مجلده"),
  E("cloud", "ج", "نسخ متعارضه", "تعارض نسختين"),
  E("cloud", "د", "رابط مشاركه", "خارجي"),
  E("cloud", "هـ", "ايقونه خطا", "فشل مزامنه", "المزامنه واقفه", "لا يزامن", "لا تصل"),
  // email-v1: أ Outlook لا يفتح/يتجمد · ب ما يوصلنيش/ما نبعثش · ج البحث لا يعمل · د على الهاتف برك
  E("email", "أ", "outlook.*(يتعطل|لا يفتح|يتجمد)", "تعطل متكرر عند فتح الرسائل", "رساله ملف بيانات"),
  E("email", "ب", "لا ترسل", "رسائل ترجع", "توقف الاستلام", "بريد يصل متاخر", "فشل اتصال بعد ترحيل", "ترجع بخطا تسليم", "رسائل عملاء تختفي"),
  E("email", "ج", "البحث.*(نتائج قديمه|لا يجد)", "بحث outlook"),
  E("email", "د", "الهاتف.*(بريد|outlook)", "ملاحظات الهاتف"),
  // mobile-v1: أ بريد/Teams توقّف على الهاتف · ب رموز Authenticator غالطة · ج تسجيل الهاتف في الشركة يفشل · د تطبيق العمل ينهار/ما يثبّتش
  E("mobile", "أ", "الهاتف.*(بريد|teams|اشعارات)", "اشعارات.*الهاتف"),
  E("mobile", "ب", "authenticator", "رموز.*(غالطه|ترفض)", "رموز المصادقه ترفض"),
  E("mobile", "ج", "تسجيل الهاتف", "intune", "company portal"),
  E("mobile", "د", "تطبيق العمل.*(ينهار|يثبت)", "تطبيق.*الهاتف.*ينهار"),
  // av-v1: أ لا صوت · ب الصوت يخدم أما الميكروفون لا · ج الكاميرا لا تعمل في الاجتماع · د الشاشة الثانية سوداء/الدقة · هـ في Teams برك
  E("av", "أ", "لا صوت", "الصوت يخرج من", "صوت.*اجتماعات يتقطع", "اجتماعات بلا صوت", "سماعه"),
  E("av", "ب", "الميكروفون", "لا يسمعون", "لا يسمع"),
  E("av", "ج", "كاميرا", "صوره سوداء"),
  E("av", "د", "شاشه ثانيه", "المونيتور", "دقه مشوهه", "شاشه القاعه", "لا اشاره"),
  E("av", "هـ", "في teams برك", "teams.*(صوت|ميكروفون|كاميرا)"),
  // boot-v1: أ لا حياة أصلًا · ب مراوح تدور والشاشة سوداء · ج يدور ويرجع/إصلاح تلقائي · د شاشة زرقاء عند الإقلاع · هـ BitLocker
  E("boot", "أ", "لا استجابه لزر الطاقه", "لا حياه", "لا يقلع", "زر الطاقه"),
  E("boot", "ب", "المراوح.*(تدور|شاشه سوداء)", "شاشه سوداء"),
  E("boot", "ج", "يدور ويرجع", "اصلاح تلقائي", "اعاده تشغيل متكرره"),
  E("boot", "د", "شاشه زرقاء عند الاقلاع"),
  E("boot", "هـ", "bitlocker", "مفتاح استرداد"),
  // field-v1: أ طابعة الإيصالات · ب درج النقود · ج البرنامج لا يتصل بقاعدته · د الماسح/الميزان/قارئ الأسعار · هـ آلة الحضور/الكاميرات · و التوقيع/الفوترة
  E("field", "أ", "طابعه الايصالات", "ايصالات"),
  E("field", "ب", "درج النقود"),
  E("field", "ج", "لا يتصل بقاعدته", "قاعده البيانات", "الكاسه", "الكاشير"),
  E("field", "د", "الماسح الضوئي للباركود", "قارئ الاسعار", "الميزان", "باركود"),
  E("field", "هـ", "الحضور", "كاميرا مراقبه"),
  E("field", "و", "الفوتره الالكترونيه", "tuntrust", "الفوتره", "التوقيع الالكتروني"),
  // security-v1: أ إيميل مشبوه · ب تنبيه AV/EDR · ج ملفات مشفّرة · د دخول مشبوه · هـ جهاز ضائع/مسروق · و مكالمة احتيال · ز USB ضائع
  E("security", "أ", "ايميل مشبوه", "مرفق مشبوه", "تصيد"),
  E("security", "ب", "تنبيه.*(فيروسات|اكتشاف)", "مضاد فيروسات"),
  E("security", "ج", "ملفات مشفره", "امتدادات غريبه", "فديه"),
  E("security", "د", "تنبيه دخول", "بلد غريب", "impossible", "رسائل غريبه منه", "سباما"),
  E("security", "هـ", "ضائع", "مسروق"),
  E("security", "و", "مكالمه احتيال", "رقم دعم مزيف", "نافذه منبثقه.*اتصالا"),
  E("security", "ز", "usb مجهول", "ذاكره مرميه"),
  // tree-level (no letters in the markdown): signin, rooms, files — domain only
  E("signin", "*", "تسجيل الدخول", "لا يدخل", "رساله قفل", "الدخول يعمل", "يرفض.*(m365|الدخول)", "دخول.*(بصمه|بطاقه)", "مقفل", "mfa", "رموز المصادقه", "كلمه (المرور|السر)", "حساب جديد لم تصله", "تطلب الدخول", "جلسه.*دخول", "ساعه.*mfa", "الدخول بالبصمه", "فشل دخول", "دخول مؤقت بملف فارغ"),
  E("rooms", "*", "قاعه الاجتماعات", "شاشه القاعه", "عارض شرائح"),
  E("files", "*", "ضاع ملفي", "حذفته", "ملفات مفقوده", "استرجاع ملف"),
];

/* domain-level fallback (tree domain from the markdown titles) → (tree,"none") when no entry hits */
export const DOMAIN = {
  network: ["انترنت", "واي فاي", "شبكه", "اتصال", "vpn", "dns", "بروكسي", "الراوتر", "البوابه"],
  performance: ["بطيء", "بطء", "تعليق", "يعلق", "اقلاع", "القرص", "ذاكره", "حراره", "مساحه", "اداء"],
  software: ["تحديث", "تثبيت", "برنامج", "تطبيق", "ترخيص", "تفعيل", "office", "يتعطل", "ينهار"],
  printer: ["طابعه", "طباعه", "spooler"],
  cloud: ["onedrive", "sharepoint", "مزامنه", "سحابه"],
  email: ["outlook", "بريد", "صندوق", "رسائل", "تقويم"],
  mobile: ["الهاتف", "authenticator", "intune"],
  av: ["صوت", "ميكروفون", "كاميرا", "شاشه", "سماعه", "teams"],
  boot: ["اقلاع", "لا يقلع", "bitlocker", "زر الطاقه"],
  field: ["كاسه", "ايصالات", "باركود", "حضور", "فوتره"],
  security: ["مشبوه", "فيروس", "تصيد", "اصابه", "اختراق", "usb"],
  signin: ["دخول", "كلمه المرور", "حساب", "mfa", "مقفل"],
  rooms: ["قاعه"],
  files: ["ملفي", "حذف"],
};
const ORDER = Object.keys(DOMAIN);
const compiled = RULES.map((r) => ({ ...r, res: r.any.map((p) => new RegExp(norm(p))) }));

export function route(symptomText) {
  const t = norm(symptomText);
  const hits = compiled.map((r) => ({ tree: r.tree, entry: r.entry, score: r.res.filter((re) => re.test(t)).length })).filter((h) => h.score > 0);
  if (hits.length) {
    hits.sort((a, b) => b.score - a.score || ORDER.indexOf(a.tree) - ORDER.indexOf(b.tree));
    const best = hits[0]; const tied = hits.filter((h) => h.score === best.score && h.tree !== best.tree).map((h) => h.tree);
    return { tree: best.tree, entry: best.entry, via: "entry", score: best.score, ambiguousWith: [...new Set(tied)] };
  }
  const dom = ORDER.map((tree) => ({ tree, score: DOMAIN[tree].filter((k) => t.includes(norm(k))).length })).filter((d) => d.score > 0).sort((a, b) => b.score - a.score);
  if (dom.length) { const tied = dom.filter((d) => d.score === dom[0].score && d.tree !== dom[0].tree).map((d) => d.tree); return { tree: dom[0].tree, entry: "none", via: "domain", score: dom[0].score, ambiguousWith: tied }; }
  return { tree: null, entry: "none", via: "none", score: 0, ambiguousWith: [] };
}
