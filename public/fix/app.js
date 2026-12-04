"use strict";
/* VeloDesk IT - client logic. All UI text is inserted with textContent (no innerHTML), so AI output can never inject markup. */
const LI="https://www.linkedin.com/company/velodesk-it",FB="https://www.facebook.com/profile.php?id=61595917792430",IG="https://www.instagram.com/velodesk_it/",ANY="https://anydesk.com/en/downloads/windows";
const CAT=window.VDFixCatalog; // generated from lib/fix/catalog.mjs (tools/build-fix.mjs): commands, admin flags and the agent hash
let AGENT_SHA="(checking the sealed manifest...)";
const PS=id=>'powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\\Downloads\\VeloDesk-Agent.ps1" -Mode '+id;
const MANUAL=Object.fromEntries(CAT.ids.map(i=>[i,CAT.fixes[i].manual]));
const ADMIN=id=>!!(CAT.fixes[id]&&CAT.fixes[id].admin);
const ICONS=["📶","🌐","🐢","🔵","🔊","🖨️","🧊","🔄"];
const INITIAL_LIMIT=10,BONUS_CREDITS=10; // free AI credits; +BONUS_CREDITS once after all 3 channels are opened
const COST_PER_DIAGNOSIS=1;

const T={
en:{hist_h:"My diagnostic history",hist_note:"Saved only in this browser, on this device. It is never uploaded. It is not a support ticket.",hist_empty:"No saved diagnoses yet.",hist_export:"Export (JSON)",hist_clear:"Delete all",hist_clear2:"Click again to delete all",hist_del:"Delete",hist_unavail:"This browser is blocking local storage, so history cannot be saved.",hist_o_open:"Open",hist_o_resolved:"Solved",hist_o_unresolved:"Not solved",hist_failed:"Could not save the history on this device.",hist_dropped:"Some saved entries were unreadable and were ignored.",nav_privacy:"Privacy",nav_coach:"Interview coach",nav_b2b:"For business",cta1:"Start diagnosing",cta2:"Free remote help",chip1:"Read-only scan",chip2:"AI never writes code",chip3:"Free human backup",diag_h:"What's wrong with your PC?",how_h:"How it works",s1t:"Describe it",s1d:"Tap a symptom or type the problem in any language.",s2t:"Isolate it",s2d:"Quick questions or a read-only scan find the exact cause.",s3t:"Fix it safely",s3d:"Run one reviewed fix, or get free help from Samer.",hero_h:"Find the exact problem. Fix it safely.",hero_p:"Tell us what's wrong. Our AI asks a few quick questions to isolate the cause, then guides you to a safe fix. Still broken? Get free help from a human expert.",credits_label:"Free AI credits left",restart:"Start over",or:"Or describe it in your own words (any language)",ph:"e.g. my laptop shows a blue screen",diagnose:"Diagnose",
syms:["No internet","Websites won't open","PC is slow","Blue screen or crashes","No sound","Printer stuck","Screen or taskbar frozen","Windows Update stuck"],
scan_h:"Deep scan for an exact analysis",scan_p:"The scan is read-only. Its report contains no username, PC name, IP address or personal files, and the report is never uploaded. To test your connection it does contact your gateway, 8.8.8.8 (ping), example.com (DNS lookup) and microsoft.com (one HTTPS request); those servers can see your public IP like any connection. You decide whether to paste the report here.",dl_agent:"Download VeloDesk-Agent.ps1",sha_p:"Check the file is genuine. In PowerShell run the first line and compare the result with the code below (letters may be lower case, that is fine):",smart_p:"If Windows or your browser warns you, this is expected for a new unsigned file. Choose Keep, then More info, then Run anyway:",run_p:"Open PowerShell and run:",copy_cmd:"Copy command",paste_p:"The report is copied automatically. Paste it below.",paste_ph:"Paste the scan report here (Ctrl+V)",analyze:"Analyze report",
unlock_h:"Unlock 10 more free AI credits",unlock_p:"Open all 3 official channels below to unlock +10 AI credits. One diagnosis uses 1 credit.",nopii:"Do not type passwords, bank details or personal information. Free AI services may use text to improve their products and people may review it.",winnote:"Steps are for Windows. Run commands at your own risk: back up your files and create a restore point first.",unlock_note:"This works on the honor system and can be unlocked once. Thank you for helping VeloDesk grow.",li_btn:"Follow on LinkedIn",fb_btn:"Like our Facebook page",ig_btn:"Follow on Instagram",unlock_prog:"Channels opened",unlock_done:"+10 AI credits unlocked. Thank you!",more:"Get more credits",close:"Close",noleft_final:"You have used all your AI credits and the bonus is already unlocked. Please request free remote help below.",
help_h:"Still broken? Get free remote help",help_p:"Our expert Samer can fix it with you through AnyDesk. Install AnyDesk, then send us your ID on LinkedIn.",any_h:"Step 1: Install AnyDesk (free, official)",any_dl:"Download AnyDesk",any_1:"Open the file. You can run it without installing.",any_2:"If Windows asks, the publisher must be AnyDesk Software GmbH.",any_3:"Note the 9-digit number under \"This Desk\". That is your ID.",id_h:"Step 2: Send your details",id_ph:"Your AnyDesk ID (e.g. 123 456 789)",nt_ph:"Briefly describe the problem (optional)",legal_h:"Legal and security disclaimer",
legal:"By requesting remote help you authorize VeloDesk IT to connect to your computer through AnyDesk only to fix the problem you described. You must be present and may end the session at any time. We will not open personal files, ask for passwords, banking details or verification codes, or install software without telling you. We never contact you first: only accept a connection that you requested through our LinkedIn page. Help is free and provided as-is, with no warranty; please back up important files. Your message and ID are shared through LinkedIn and are not stored by VeloDesk. See the Privacy Policy.",
consent:"I have read the disclaimer and I consent to a remote session for this problem only.",handoff:"Copy details and open LinkedIn",handoff_ok:"Details copied. Paste them in a LinkedIn message to VeloDesk IT and send.",bad_id:"Enter a valid AnyDesk ID (9 to 10 digits).",copy_fail:"Copy failed. Select the text manually.",foot:"Free guidance, no warranty. Back up your files before repairs.",
analyzing:"Analyzing…",ai_down:"The AI is unavailable right now. You can still run the deep scan or ask for remote help below.",offline:"You are offline. The deep scan still works on your PC; reconnect to analyze it.",notsure:"Not sure",conf:{high:"High confidence",medium:"Medium confidence",low:"Low confidence"},cause:"Most likely cause",precheck:"Try this first",
use_fix:"Show the fix",nofix:"No safe automatic fix matches this. A deep scan or remote help is the best next step.",fix_h:"Fix",fix_p:"Use the VeloDesk Agent. It shows exactly what it will do and waits for your YES.",s_dl:"Download the agent",s_ver:"Verify it (optional, recommended)",s_run:"Open PowerShell as administrator and run:",s_run2:"Open PowerShell and run:",s_end:"Read what it will do, type YES, wait for it to finish, then restart your PC.",manual:"No download? Use the manual command",copied:"Copied",
did:"Did it work?",yes:"Yes, fixed",no:"No, still broken",thanks:"Great! Please share VeloDesk with a friend.",nocredit:"You have no AI credits left. Open our 3 channels to unlock +10, or request free remote help.",
fixes:{dns:"Clear DNS cache",network:"Renew network connection",slow:"Delete temporary files",audio:"Restart audio service",explorer:"Restart desktop and taskbar",sfc:"Repair system files (10-20 min)",printer:"Clear stuck printing",update:"Restart update services"},
hello:"Hello VeloDesk IT (Samer), I need free remote help.",idl:"AnyDesk ID",prob:"Problem",cons:"I consent to a remote session for this problem only."},
fr:{hist_h:"Mon historique de diagnostics",hist_note:"Enregistré uniquement dans ce navigateur, sur cet appareil. Jamais envoyé. Ce n'est pas un ticket de support.",hist_empty:"Aucun diagnostic enregistré.",hist_export:"Exporter (JSON)",hist_clear:"Tout supprimer",hist_clear2:"Cliquez encore pour tout supprimer",hist_del:"Supprimer",hist_unavail:"Ce navigateur bloque le stockage local : l'historique ne peut pas être enregistré.",hist_o_open:"En cours",hist_o_resolved:"Résolu",hist_o_unresolved:"Non résolu",hist_failed:"Impossible d'enregistrer l'historique sur cet appareil.",hist_dropped:"Certaines entrées illisibles ont été ignorées.",nav_privacy:"Confidentialité",nav_coach:"Coach d'entretien",nav_b2b:"Pour les entreprises",cta1:"Lancer le diagnostic",cta2:"Aide à distance gratuite",chip1:"Analyse en lecture seule",chip2:"L'IA n'écrit jamais de code",chip3:"Aide humaine gratuite",diag_h:"Qu'est-ce qui ne va pas avec votre PC ?",how_h:"Comment ça marche",s1t:"Décrivez",s1d:"Touchez un symptôme ou décrivez le problème dans n'importe quelle langue.",s2t:"Isolez",s2d:"Des questions rapides ou une analyse en lecture seule trouvent la cause exacte.",s3t:"Réparez en sécurité",s3d:"Lancez une réparation vérifiée, ou obtenez l'aide gratuite de Samer.",hero_h:"Trouvez le vrai problème. Réparez-le en sécurité.",hero_p:"Dites-nous ce qui ne va pas. Notre IA pose quelques questions rapides pour isoler la cause, puis vous guide vers une réparation sûre. Toujours en panne ? Obtenez l'aide gratuite d'un expert.",credits_label:"Crédits IA gratuits restants",restart:"Recommencer",or:"Ou décrivez le problème avec vos mots (toute langue)",ph:"ex. mon portable affiche un écran bleu",diagnose:"Diagnostiquer",
syms:["Pas d'internet","Les sites ne s'ouvrent pas","PC lent","Écran bleu ou plantages","Pas de son","Imprimante bloquée","Écran ou barre des tâches figé","Mise à jour Windows bloquée"],
scan_h:"Analyse approfondie pour un diagnostic précis",scan_p:"L'analyse est en lecture seule. Son rapport ne contient ni nom d'utilisateur, ni nom du PC, ni adresse IP, ni fichiers personnels, et n'est jamais envoyé. Pour tester votre connexion, elle contacte bien votre passerelle, 8.8.8.8 (ping), example.com (requête DNS) et microsoft.com (une requête HTTPS) ; ces serveurs voient votre IP publique comme pour toute connexion. Vous décidez de coller le rapport ici.",dl_agent:"Télécharger VeloDesk-Agent.ps1",sha_p:"Vérifiez que le fichier est authentique. Dans PowerShell, exécutez la première ligne et comparez le résultat avec le code ci-dessous (minuscules acceptées) :",smart_p:"Si Windows ou votre navigateur affiche un avertissement, c'est normal pour un nouveau fichier non signé. Choisissez Conserver, puis Informations complémentaires, puis Exécuter quand même :",run_p:"Ouvrez PowerShell et exécutez :",copy_cmd:"Copier la commande",paste_p:"Le rapport est copié automatiquement. Collez-le ci-dessous.",paste_ph:"Collez le rapport ici (Ctrl+V)",analyze:"Analyser le rapport",
unlock_h:"Débloquez 10 crédits IA gratuits de plus",unlock_p:"Ouvrez les 3 canaux officiels ci-dessous pour débloquer +10 crédits IA. Un diagnostic utilise 1 crédit.",nopii:"Ne saisissez ni mots de passe, ni coordonnées bancaires, ni informations personnelles. Les services IA gratuits peuvent utiliser les textes pour améliorer leurs produits et des personnes peuvent les relire.",winnote:"Les étapes concernent Windows. Exécutez les commandes à vos risques : sauvegardez vos fichiers et créez un point de restauration avant.",unlock_note:"Sur la base de la confiance, déblocage unique. Merci d'aider VeloDesk à grandir.",li_btn:"Suivre sur LinkedIn",fb_btn:"Aimer notre page Facebook",ig_btn:"Suivre sur Instagram",unlock_prog:"Canaux ouverts",unlock_done:"+10 crédits IA débloqués. Merci !",more:"Obtenir plus de crédits",close:"Fermer",noleft_final:"Vous avez utilisé tous vos crédits IA et le bonus est déjà débloqué. Demandez une aide à distance gratuite ci-dessous.",
help_h:"Toujours en panne ? Aide à distance gratuite",help_p:"Notre expert Samer peut réparer avec vous via AnyDesk. Installez AnyDesk, puis envoyez-nous votre ID sur LinkedIn.",any_h:"Étape 1 : installer AnyDesk (gratuit, officiel)",any_dl:"Télécharger AnyDesk",any_1:"Ouvrez le fichier. Vous pouvez l'exécuter sans l'installer.",any_2:"Si Windows demande, l'éditeur doit être AnyDesk Software GmbH.",any_3:"Notez le numéro à 9 chiffres sous « Ce poste ». C'est votre ID.",id_h:"Étape 2 : envoyez vos informations",id_ph:"Votre ID AnyDesk (ex. 123 456 789)",nt_ph:"Décrivez brièvement le problème (facultatif)",legal_h:"Avertissement juridique et de sécurité",
legal:"En demandant une aide à distance, vous autorisez VeloDesk IT à se connecter à votre ordinateur via AnyDesk uniquement pour résoudre le problème décrit. Vous devez être présent et pouvez mettre fin à la session à tout moment. Nous n'ouvrirons pas de fichiers personnels, ne demanderons ni mots de passe, ni données bancaires, ni codes de vérification, et n'installerons aucun logiciel sans vous prévenir. Nous ne vous contactons jamais en premier : n'acceptez qu'une connexion demandée via notre page LinkedIn. L'aide est gratuite et fournie telle quelle, sans garantie ; sauvegardez vos fichiers importants. Votre message et votre ID transitent par LinkedIn et ne sont pas conservés par VeloDesk. Voir la Politique de confidentialité.",
consent:"J'ai lu l'avertissement et je consens à une session à distance pour ce problème uniquement.",handoff:"Copier les détails et ouvrir LinkedIn",handoff_ok:"Détails copiés. Collez-les dans un message LinkedIn à VeloDesk IT et envoyez.",bad_id:"Entrez un ID AnyDesk valide (9 à 10 chiffres).",copy_fail:"Copie impossible. Sélectionnez le texte manuellement.",foot:"Conseils gratuits, sans garantie. Sauvegardez vos fichiers avant toute réparation.",
analyzing:"Analyse en cours…",ai_down:"L'IA est indisponible pour le moment. Vous pouvez lancer l'analyse approfondie ou demander une aide à distance ci-dessous.",offline:"Vous êtes hors ligne. L'analyse fonctionne sur votre PC ; reconnectez-vous pour l'analyser.",notsure:"Je ne sais pas",conf:{high:"Confiance élevée",medium:"Confiance moyenne",low:"Confiance faible"},cause:"Cause la plus probable",precheck:"Essayez d'abord",
use_fix:"Afficher la solution",nofix:"Aucune réparation automatique sûre ne correspond. Une analyse approfondie ou l'aide à distance est la meilleure suite.",fix_h:"Réparation",fix_p:"Utilisez l'agent VeloDesk. Il montre exactement ce qu'il va faire et attend votre OUI (YES).",s_dl:"Téléchargez l'agent",s_ver:"Vérifiez-le (facultatif, recommandé)",s_run:"Ouvrez PowerShell en administrateur et exécutez :",s_run2:"Ouvrez PowerShell et exécutez :",s_end:"Lisez ce qu'il va faire, tapez YES, attendez la fin, puis redémarrez le PC.",manual:"Pas de téléchargement ? Utilisez la commande manuelle",copied:"Copié",
did:"Est-ce que ça a marché ?",yes:"Oui, réparé",no:"Non, toujours en panne",thanks:"Super ! Partagez VeloDesk avec un ami.",nocredit:"Vous n'avez plus de crédits IA. Ouvrez nos 3 canaux pour débloquer +10, ou demandez une aide à distance gratuite.",
fixes:{dns:"Vider le cache DNS",network:"Renouveler la connexion réseau",slow:"Supprimer les fichiers temporaires",audio:"Redémarrer le service audio",explorer:"Redémarrer le bureau et la barre des tâches",sfc:"Réparer les fichiers système (10-20 min)",printer:"Débloquer l'impression",update:"Redémarrer les services de mise à jour"},
hello:"Bonjour VeloDesk IT (Samer), j'ai besoin d'une aide à distance gratuite.",idl:"ID AnyDesk",prob:"Problème",cons:"Je consens à une session à distance pour ce problème uniquement."},
ar:{hist_h:"سجل تشخيصاتي",hist_note:"يُحفظ فقط في هذا المتصفح على هذا الجهاز، ولا يُرفع إلى أي خادم. وهو ليس تذكرة دعم.",hist_empty:"لا توجد تشخيصات محفوظة بعد.",hist_export:"تصدير (JSON)",hist_clear:"حذف الكل",hist_clear2:"اضغط مرة أخرى لحذف الكل",hist_del:"حذف",hist_unavail:"هذا المتصفح يمنع التخزين المحلي، لذلك لا يمكن حفظ السجل.",hist_o_open:"مفتوح",hist_o_resolved:"تم الحل",hist_o_unresolved:"لم يُحل",hist_failed:"تعذّر حفظ السجل على هذا الجهاز.",hist_dropped:"تم تجاهل بعض الإدخالات غير القابلة للقراءة.",nav_privacy:"الخصوصية",nav_coach:"مدرب المقابلات",nav_b2b:"للشركات",cta1:"ابدأ التشخيص",cta2:"دعم مجاني عن بُعد",chip1:"فحص للقراءة فقط",chip2:"الذكاء الاصطناعي لا يكتب كوداً",chip3:"دعم بشري مجاني",diag_h:"ما المشكلة في جهازك؟",how_h:"كيف يعمل",s1t:"صف المشكلة",s1d:"اضغط على عَرَض أو اكتب المشكلة بأي لغة.",s2t:"اعزل السبب",s2d:"أسئلة سريعة أو فحص للقراءة فقط يحددان السبب الدقيق.",s3t:"أصلحها بأمان",s3d:"شغّل إصلاحاً واحداً مراجَعاً، أو احصل على مساعدة سامر المجانية.",hero_h:"اعرف المشكلة بدقة. أصلحها بأمان.",hero_p:"أخبرنا بما يحدث. يطرح الذكاء الاصطناعي بضعة أسئلة سريعة لعزل السبب، ثم يرشدك إلى إصلاح آمن. لم تُحل المشكلة؟ احصل على مساعدة مجانية من خبير حقيقي.",credits_label:"رصيد الذكاء الاصطناعي المجاني المتبقي",restart:"ابدأ من جديد",or:"أو صف المشكلة بكلماتك (بأي لغة)",ph:"مثال: الشاشة زرقاء في حاسوبي",diagnose:"شخّص",
syms:["لا يوجد إنترنت","المواقع لا تفتح","الجهاز بطيء","شاشة زرقاء أو انهيار","لا يوجد صوت","الطابعة عالقة","الشاشة أو شريط المهام متجمد","تحديث ويندوز عالق"],
scan_h:"فحص عميق لتحليل دقيق",scan_p:"الفحص للقراءة فقط. تقريره لا يحوي اسم المستخدم ولا اسم الجهاز ولا عنوان IP ولا ملفات شخصية، ولا يُرفع التقرير أبداً. لكنه لاختبار اتصالك يتصل فعلاً ببوابة الشبكة وبـ 8.8.8.8 (ping) وexample.com (استعلام DNS) وmicrosoft.com (طلب HTTPS واحد)، وهذه الخوادم ترى عنوان IP العام لديك كأي اتصال. أنت تقرر هل تلصق التقرير هنا.",dl_agent:"حمّل VeloDesk-Agent.ps1",sha_p:"تأكد أن الملف أصلي. في PowerShell شغّل السطر الأول وقارن النتيجة بالرمز أدناه (لا يهم إن كانت الأحرف صغيرة):",smart_p:"إذا ظهر تحذير من ويندوز أو المتصفح فهذا متوقع لملف جديد غير موقّع. اختر «الاحتفاظ» ثم «مزيد من المعلومات» ثم «التشغيل على أي حال»:",run_p:"افتح PowerShell وشغّل:",copy_cmd:"انسخ الأمر",paste_p:"يُنسخ التقرير تلقائياً. الصقه أدناه.",paste_ph:"الصق تقرير الفحص هنا (Ctrl+V)",analyze:"حلّل التقرير",
unlock_h:"افتح 10 رصيد ذكاء اصطناعي مجاني إضافي",unlock_p:"افتح القنوات الرسمية الثلاث أدناه لفتح +10 رصيد. كل تشخيص يستهلك رصيداً واحداً.",nopii:"لا تكتب كلمات سر أو بيانات بنكية أو معلومات شخصية. قد تستخدم خدمات الذكاء الاصطناعي المجانية النصوص لتحسين منتجاتها، وقد يراجعها أشخاص.",winnote:"الخطوات خاصة بنظام Windows. نفّذ الأوامر على مسؤوليتك: انسخ ملفاتك احتياطيا وأنشئ نقطة استعادة أولا.",unlock_note:"يعتمد هذا على الثقة ويُفتح مرة واحدة فقط. شكراً لمساعدتك VeloDesk على النمو.",li_btn:"تابعنا على LinkedIn",fb_btn:"أعجبك صفحتنا على Facebook",ig_btn:"تابعنا على Instagram",unlock_prog:"القنوات المفتوحة",unlock_done:"تم فتح +10 رصيد. شكراً لك!",more:"احصل على رصيد إضافي",close:"إغلاق",noleft_final:"استهلكت كل رصيدك وتم فتح المكافأة مسبقاً. اطلب دعماً مجانياً عن بُعد أدناه.",
help_h:"لم تُحل المشكلة؟ احصل على دعم مجاني عن بُعد",help_p:"يستطيع خبيرنا سامر إصلاحها معك عبر AnyDesk. ثبّت AnyDesk ثم أرسل لنا رقمك على LinkedIn.",any_h:"الخطوة 1: ثبّت AnyDesk (مجاني ورسمي)",any_dl:"حمّل AnyDesk",any_1:"افتح الملف. يمكنك تشغيله دون تثبيت.",any_2:"إذا سألك ويندوز فيجب أن يكون الناشر AnyDesk Software GmbH.",any_3:"دوّن الرقم المكوّن من 9 أرقام تحت «This Desk». هذا هو رقمك.",id_h:"الخطوة 2: أرسل بياناتك",id_ph:"رقم AnyDesk (مثال: 123 456 789)",nt_ph:"صف المشكلة باختصار (اختياري)",legal_h:"إخلاء المسؤولية القانوني والأمني",
legal:"بطلبك المساعدة عن بُعد تأذن لـ VeloDesk IT بالاتصال بحاسوبك عبر AnyDesk لإصلاح المشكلة التي وصفتها فقط. يجب أن تكون حاضراً ويمكنك إنهاء الجلسة في أي وقت. لن نفتح ملفات شخصية، ولن نطلب كلمات مرور أو بيانات بنكية أو رموز تحقق، ولن نثبّت برامج دون إخبارك. لا نتواصل معك أولاً أبداً: اقبل فقط اتصالاً طلبته عبر صفحتنا على LinkedIn. المساعدة مجانية وتُقدَّم كما هي دون ضمان؛ يرجى نسخ ملفاتك المهمة احتياطياً. تُرسل رسالتك ورقمك عبر LinkedIn ولا تحتفظ بهما VeloDesk. راجع سياسة الخصوصية.",
consent:"قرأت إخلاء المسؤولية وأوافق على جلسة عن بُعد لهذه المشكلة فقط.",handoff:"انسخ التفاصيل وافتح LinkedIn",handoff_ok:"تم النسخ. الصقها في رسالة على LinkedIn إلى VeloDesk IT وأرسلها.",bad_id:"أدخل رقم AnyDesk صحيحاً (من 9 إلى 10 أرقام).",copy_fail:"فشل النسخ. حدد النص يدوياً.",foot:"إرشاد مجاني دون ضمان. انسخ ملفاتك احتياطياً قبل الإصلاح.",
analyzing:"جارٍ التحليل…",ai_down:"الذكاء الاصطناعي غير متاح الآن. يمكنك تشغيل الفحص العميق أو طلب دعم عن بُعد أدناه.",offline:"أنت غير متصل. الفحص يعمل على جهازك؛ أعد الاتصال لتحليله.",notsure:"لست متأكداً",conf:{high:"ثقة عالية",medium:"ثقة متوسطة",low:"ثقة منخفضة"},cause:"السبب الأرجح",precheck:"جرّب هذا أولاً",
use_fix:"اعرض الحل",nofix:"لا يوجد إصلاح تلقائي آمن مناسب. أفضل خطوة تالية هي الفحص العميق أو الدعم عن بُعد.",fix_h:"الإصلاح",fix_p:"استخدم وكيل VeloDesk. يعرض بالضبط ما سيفعله وينتظر موافقتك بكتابة YES.",s_dl:"حمّل الوكيل",s_ver:"تحقق منه (اختياري ومستحسن)",s_run:"افتح PowerShell كمسؤول وشغّل:",s_run2:"افتح PowerShell وشغّل:",s_end:"اقرأ ما سيفعله، واكتب YES، وانتظر حتى ينتهي، ثم أعد تشغيل جهازك.",manual:"لا تريد التحميل؟ استخدم الأمر اليدوي",copied:"تم النسخ",
did:"هل نجح الحل؟",yes:"نعم، تم الإصلاح",no:"لا، ما زال معطلاً",thanks:"رائع! شارك VeloDesk مع صديق.",nocredit:"لا يوجد رصيد متبقٍ. افتح قنواتنا الثلاث لفتح +10، أو اطلب دعماً مجانياً عن بُعد.",
fixes:{dns:"مسح ذاكرة DNS",network:"تجديد اتصال الشبكة",slow:"حذف الملفات المؤقتة",audio:"إعادة تشغيل خدمة الصوت",explorer:"إعادة تشغيل سطح المكتب وشريط المهام",sfc:"إصلاح ملفات النظام (10-20 دقيقة)",printer:"تفريغ الطباعة العالقة",update:"إعادة تشغيل خدمات التحديث"},
hello:"مرحباً VeloDesk IT (سامر)، أحتاج مساعدة مجانية عن بُعد.",idl:"رقم AnyDesk",prob:"المشكلة",cons:"أوافق على جلسة عن بُعد لهذه المشكلة فقط."}
};

const $=id=>document.getElementById(id);
const el=(t,x,c)=>{const n=document.createElement(t);if(x!=null)n.textContent=x;if(c)n.className=c;return n};
let lang="en";try{const s=localStorage.getItem("vd_lang");if(T[s])lang=s;else{const n=(navigator.language||"en").slice(0,2);if(T[n])lang=n}}catch{}
const t=k=>T[lang][k];
let st={used:0,unlocked:false,clicks:{li:0,fb:0,ig:0}};
try{const s=JSON.parse(localStorage.getItem("vd_state")||"null");
 if(s&&Number.isFinite(s.used)){const c=s.clicks||s.bonus||{};
  st={used:Math.max(0,s.used|0),unlocked:!!s.unlocked||!!(c.li&&c.fb&&c.ig&&s.bonus&&!s.clicks),clicks:{li:c.li?1:0,fb:c.fb?1:0,ig:c.ig?1:0}}}}catch{}
const save=()=>{try{localStorage.setItem("vd_state",JSON.stringify(st))}catch{}};
const total=()=>INITIAL_LIMIT+(st.unlocked?BONUS_CREDITS:0);
const left=()=>Math.max(0,total()-st.used);
let hist=[],busy=false,active=false,charged=false,lastFocus=null;

function renderCredits(){const c=$("credits");c.textContent=left()+" / "+total();c.classList.toggle("zero",left()===0)}
function renderSocial(){
 const box=$("soc");box.textContent="";
 const n=st.clicks.li+st.clicks.fb+st.clicks.ig;
 $("prog").textContent=st.unlocked?"✓ "+t("unlock_done"):t("unlock_prog")+": "+n+"/3";
 [["li","li_btn",LI],["fb","fb_btn",FB],["ig","ig_btn",IG]].forEach(([k,lb,u])=>{
  const a=el("a",(st.clicks[k]?"✓ ":"")+t(lb),st.clicks[k]?"btn alt":"btn blue");
  a.href=u;a.target="_blank";a.rel="noopener noreferrer";
  a.onclick=()=>{if(st.unlocked)return;st.clicks[k]=1;save();setTimeout(checkUnlock,500)}; // opened = counted (cannot be verified)
  box.append(a)});
}
function checkUnlock(){
 if(!st.unlocked&&st.clicks.li&&st.clicks.fb&&st.clicks.ig){st.unlocked=true;save();renderCredits()}
 renderSocial();$("lockmsg").textContent=left()<1?lockText():"";
}
function lockText(){return st.unlocked?t("noleft_final"):t("nocredit")}
function openUnlock(){
 lastFocus=document.activeElement;renderSocial();$("lockmsg").textContent=left()<1?lockText():"";
 $("lockmsg").classList.toggle("hide",left()>=1);
 $("modal").classList.remove("hide");const f=$("soc").querySelector("a");(f||$("close")).focus();
}
function closeUnlock(){$("modal").classList.add("hide");if(lastFocus&&lastFocus.focus)lastFocus.focus()}
$("more").onclick=openUnlock;$("close").onclick=closeUnlock;
$("modal").addEventListener("click",e=>{if(e.target===$("modal"))closeUnlock()});
document.addEventListener("keydown",e=>{if(e.key==="Escape"&&!$("modal").classList.contains("hide"))closeUnlock()});
function applyLang(){
 const d=T[lang];document.documentElement.lang=lang;document.documentElement.dir=lang==="ar"?"rtl":"ltr";
 document.querySelectorAll("[data-i18n]").forEach(n=>{if(d[n.dataset.i18n]!=null&&typeof d[n.dataset.i18n]==="string")n.textContent=d[n.dataset.i18n]});
 document.querySelectorAll("[data-i18n-ph]").forEach(n=>{n.placeholder=d[n.dataset.i18nPh]});
 $("legal").textContent=d.legal;
 document.querySelectorAll(".lang button").forEach(b=>b.setAttribute("aria-pressed",String(b.dataset.lang===lang)));
 const g=$("symptoms");g.textContent="";d.syms.forEach((l,i)=>{const b=el("button",null,"sym");b.append(el("span",ICONS[i]),document.createTextNode(l));b.onclick=()=>begin(l);g.append(b)});
 $("close").setAttribute("aria-label",d.close);renderSocial();renderCredits();renderHist();
}
document.querySelectorAll(".lang button").forEach(b=>b.onclick=()=>{lang=b.dataset.lang;try{localStorage.setItem("vd_lang",lang)}catch{}applyLang()});

function pre(x){return el("pre",x)}
function copyBtn(text,label){const b=el("button",label||t("copy_cmd"),"btn alt");b.onclick=async()=>{try{await navigator.clipboard.writeText(text);b.textContent=t("copied")}catch{b.textContent=t("copy_fail")}};return b}
function bubble(w,x){const m=el("div",x,"msg "+w);$("chat").append(m);m.scrollIntoView({behavior:"smooth",block:"nearest"});return m}
function spend(){ // one credit per diagnosis session; follow-up questions in the same session are free
 if(active)return true;
 if(left()<COST_PER_DIAGNOSIS){openUnlock();return false}
 st.used+=COST_PER_DIAGNOSIS;save();renderCredits();active=true;charged=true;return true;
}
function begin(x){if(!spend())return;$("start").classList.add("hide");hist=[];hNew(x);push("user",x)}
function push(role,text,report){hist.push({role,text});hMsg(role,text);if(role==="user")bubble("u",text);ask(report)}
$("go").onclick=()=>{const v=$("txt").value.trim();if(v)begin(v)};
$("txt").addEventListener("keydown",e=>{if(e.key==="Enter")$("go").click()});
$("reset").onclick=()=>{hist=[];rec=null;active=false;charged=false;$("chat").textContent="";$("start").classList.remove("hide");$("txt").value="";window.scrollTo({top:0,behavior:"smooth"})};

async function ask(report){
 if(busy)return;
 if(!navigator.onLine){bubble("a",t("offline"));return}
 busy=true;const w=bubble("a",t("analyzing"));
 try{
  const r=await fetch("/api/diagnose",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({history:hist,report:report||"",lang})});
  if(!r.ok)throw new Error("x");const d=await r.json();w.remove();
  charged=false;
  if(d.status==="question"){hist.push({role:"ai",text:d.question});hMsg("ai",d.question);const m=bubble("a",d.question),o=el("div",null,"opts");
   d.options.concat([t("notsure")]).forEach(x=>{const b=el("button",x,"btn alt");b.onclick=()=>{o.remove();push("user",x)};o.append(b)});m.append(o)}
  else dx(d);
 }catch{w.remove();bubble("a",t("ai_down"));if(charged){st.used=Math.max(0,st.used-COST_PER_DIAGNOSIS);save();renderCredits();charged=false;active=false}}
 busy=false;
}
function dx(d){
 const c=el("div",null,"card");
 hMsg("ai",[d.title,d.cause||d.explain].filter(Boolean).join(": "));if(rec&&d.fixId&&MANUAL[d.fixId]){hx(()=>H.addFix(rec,d.fixId));hSave()}
 c.append(el("div",t("conf")[d.confidence]||t("conf").low,"tag"),el("h2",d.title||"VeloDesk"));
 if(d.cause)c.append(el("p",t("cause")+": "+d.cause));
 c.append(el("p",d.explain));
 if(d.microSteps&&d.microSteps.length){c.append(el("h3",t("precheck")));const u=el("ul");d.microSteps.forEach(s=>u.append(el("li",s)));c.append(u)}
 if(d.fixId==="none"||!MANUAL[d.fixId])c.append(el("div",t("nofix"),"note"));
 else{
  c.append(el("h3",t("fix_h")+": "+T[lang].fixes[d.fixId]));
  const holder=el("div"),b=el("button",t("use_fix"),"btn");
  b.onclick=()=>{holder.replaceChildren(fixBlock(d.fixId));if(rec){hx(()=>H.markShown(rec,d.fixId));hSave()}};
  holder.append(b);c.append(holder);
 }
 c.append(el("h3",t("did")));const o=el("div",null,"opts"),y=el("button",t("yes"),"btn"),n=el("button",t("no"),"btn alt");o.append(y,n);c.append(o);
 y.onclick=()=>{o.replaceWith(el("p",t("thanks"),"ok"));hOutcome("resolved")};
 n.onclick=()=>{o.remove();$("scan").scrollIntoView({behavior:"smooth"});hOutcome("unresolved")};
 if(left()<1){const z=el("div",null,"note");z.append(el("span",lockText()+" "));const mb=el("button",t("more"),"btn blue");mb.onclick=openUnlock;z.append(mb);c.append(z)}
 $("chat").append(c);c.scrollIntoView({behavior:"smooth",block:"start"});
}
function fixBlock(id){
 const w=el("div");w.append(el("p",t("fix_p")));const ol=el("ol");
 const a=el("a",t("s_dl"),"btn blue");a.href="/fix/VeloDesk-Agent.ps1";a.setAttribute("download","");const l1=el("li");l1.append(a);
 const l2=el("li",t("s_ver"));l2.append(pre('certutil -hashfile "$env:USERPROFILE\\Downloads\\VeloDesk-Agent.ps1" SHA256'),pre(AGENT_SHA));
 const l3=el("li",ADMIN(id)?t("s_run"):t("s_run2"));l3.append(pre(PS(id)),copyBtn(PS(id)));
 ol.append(l1,l2,l3,el("li",t("s_end")));w.append(ol);
 const dt=el("details");dt.append(el("summary",t("manual")),pre(MANUAL[id]),copyBtn(MANUAL[id]));w.append(dt);return w;
}

/* Deep scan section */
$("sha").textContent='certutil -hashfile "$env:USERPROFILE\\Downloads\\VeloDesk-Agent.ps1" SHA256\n'+AGENT_SHA;
/* B1: the hash comes from the sealed /MANIFEST.json (sign-then-hash), never from a value computed before signing. */
if(window.VDIntegrity)VDIntegrity.run().then(r=>{
 AGENT_SHA=r.agentSha||"(manifest unavailable: do not run an agent you cannot verify)";
 let n="";if(r.agentSha&&!r.catalogOk)n+="\nWARNING: this page's catalog does not match the sealed manifest. Do not use it.";
 if(r.signature==="valid")n+="\nManifest v"+r.version+" signature valid. Key fingerprint: "+r.fingerprint+" (compare it with the one published by VeloDesk).";
 else if(r.signature==="invalid")n+="\nWARNING: manifest signature is INVALID. Do not run the agent.";
 else n+="\nManifest signature: "+(r.signature==="unsupported"?"this browser cannot check it":"not published yet");
 $("sha").textContent='certutil -hashfile "$env:USERPROFILE\\Downloads\\VeloDesk-Agent.ps1" SHA256\n'+AGENT_SHA+n;
});
$("cmd-scan").textContent=PS("scan");
$("cp-scan").onclick=async()=>{try{await navigator.clipboard.writeText(PS("scan"));$("cp-scan").textContent=t("copied")}catch{$("cp-scan").textContent=t("copy_fail")}};
$("an").onclick=()=>{const v=$("rep").value.trim();if(v.length<40){$("rep").focus();return}
 if(!spend())return;
 if(!rec&&!hist.length)hNew("Scan report pasted");if(rec){hx(()=>H.setScan(rec,v));hSave()}
 $("start").classList.add("hide");if(!hist.length)hist.push({role:"user",text:"Scan report pasted"});bubble("u","Scan report pasted");ask(v);$("chat").scrollIntoView({behavior:"smooth"})};

/* Remote help handoff */
$("any").href=ANY;
const consent=$("consent"),hand=$("hand");consent.onchange=()=>{hand.disabled=!consent.checked};
hand.onclick=async()=>{
 const id=$("ad").value.replace(/\D/g,"");const hm=$("hmsg");
 if(id.length<9||id.length>10){hm.textContent=t("bad_id");$("ad").focus();return}
 if(!consent.checked)return;
 const spaced=id.replace(/(\d{3})(?=\d)/g,"$1 ");
 const msg=[t("hello"),t("idl")+": "+spaced,t("prob")+": "+(($("nt").value||(hist[0]&&hist[0].text)||"").trim().slice(0,300)),t("cons")].join("\n");
 try{await navigator.clipboard.writeText(msg);hm.textContent=t("handoff_ok")}catch{hm.textContent=t("copy_fail")+"\n"+msg}
 window.open(LI,"_blank","noopener,noreferrer");
};

/* Personal diagnostic history: this device only (VDHistory -> localStorage). Never sent anywhere, never a ticket. */
const H=window.VDHistory||null,HS=H?H.defaultStore():null;
let rec=null,clearArm=false,histNote="";
const hx=f=>{try{return f()}catch{}}; // history must never break a diagnosis
function hSave(){if(!H||!rec)return;const r=hx(()=>H.upsert(HS,rec));histNote=r&&!r.ok?t(r.error==="unavailable"?"hist_unavail":"hist_failed"):"";renderHist()}
function hNew(problem){if(!H)return;rec=hx(()=>H.create({lang,problem}))||null;hSave()}
function hMsg(role,text){if(!H||!rec)return;hx(()=>H.addMessage(rec,role,text));hSave()}
function hOutcome(o){if(!H||!rec)return;hx(()=>H.setOutcome(rec,o));hSave()}
function renderHist(){
 const sec=$("hist");if(!sec)return;if(!H){sec.hidden=true;return}
 const box=$("hist-list");box.textContent="";
 const cur=hx(()=>H.load(HS))||{items:[],dropped:0,error:"unavailable"};
 $("hist-msg").textContent=histNote||(cur.error==="unavailable"?t("hist_unavail"):(cur.dropped||cur.error==="malformed")?t("hist_dropped"):"");
 $("hist-clear").textContent=t(clearArm?"hist_clear2":"hist_clear");
 if(!cur.items.length)box.append(el("p",t("hist_empty"),"note"));
 cur.items.forEach(r=>{
  const row=el("div",null,"row");row.style.cssText="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:8px 0";
  row.append(el("span",new Date(r.updatedAt).toLocaleString(lang)+" · "+(r.problem||"-").slice(0,80)),el("span",t("hist_o_"+r.outcome),"pill"));
  const d=el("button",t("hist_del"),"btn alt");d.onclick=()=>{hx(()=>H.remove(HS,r.id));if(rec&&rec.id===r.id)rec=null;renderHist()};row.append(d);box.append(row)});
}
if($("hist-export"))$("hist-export").onclick=()=>hx(()=>{const cur=H.load(HS),u=URL.createObjectURL(new Blob([H.exportJSON(cur.items)],{type:"application/json"})),a=el("a");a.href=u;a.download="velodesk-history.json";document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),1000)});
if($("hist-clear"))$("hist-clear").onclick=()=>{if(!clearArm){clearArm=true;renderHist();return}clearArm=false;hx(()=>H.clear(HS));rec=null;renderHist()};

applyLang();
if("serviceWorker" in navigator)window.addEventListener("load",()=>navigator.serviceWorker.register("/fix/sw.js",{scope:"/fix/"}).catch(()=>{}));
