تفعيل الفحص المباشر /health/ (خطوة واحدة تفعلها أنت، لمرة واحدة)
===============================================================
الفكرة: تطبيق واحد متعدد المستأجرات تسجّله أنت في Microsoft. العميل يدخل بحسابه فيقرأ متصفحه إعدادات مستأجره من Graph مباشرة ويحللها هناك.
لا خادم ولا تخزين ولا سر (secret) عندك. لا يُرسَل شيء إليك.

1) سجّل التطبيق (في مستأجرك أنت، مركز إدارة Entra: entra.microsoft.com)
   Identity > Applications > App registrations > New registration
   - Name: VeloDesk Health Check
   - Supported account types: "Accounts in any organizational directory (Any Microsoft Entra ID tenant - Multitenant)"
   - Redirect URI: اختر نوع "Single-page application (SPA)" واكتب: https://موقعك/health/   (بالضبط، مع / في النهاية)
     (للتجربة المحلية أضف أيضاً http://localhost:8888/health/ إن احتجت)
   اضغط Register، ثم انسخ "Application (client ID)".
2) الأذونات: API permissions > Add a permission > Microsoft Graph > Delegated permissions، أضف:
   User.Read.All , Policy.Read.All , Directory.Read.All , AuditLog.Read.All , Reports.Read.All
   (كلها للقراءة فقط. لا تحتاج "Grant admin consent" في مستأجرك؛ كل عميل يوافق في مستأجره.)
3) ضع الـ client ID في الملف public/health/config.js (حقل clientId) ثم انشر الموقع.
4) جرّبه: افتح /health/ وسجّل الدخول بحساب Global Administrator في مستأجر تجريبي.

ما يجب أن تعرفه بصراحة
 - لم أستطع اختبار الدخول الحقيقي مع Microsoft من هنا. اختبرت التدفق كاملاً بمحاكاة لنقاط Microsoft (الدخول، الرمز، Graph) في متصفح حقيقي، لكن لا بد من تجربة واحدة حقيقية منك.
 - أول مرة في أي مستأجر: مدير عام (Global Administrator) هو من يستطيع الموافقة على الأذونات. حساب Global Reader وحده قد لا يكفي للموافقة الأولى.
 - ستظهر شاشة الموافقة بعبارة "غير موثّق" (unverified publisher) إلى أن توثّق الناشر في Microsoft (يتطلب حساب MPN). تحقق من شروط ذلك على موقع Microsoft، فلا أضمن تفاصيله. المدير ما زال يستطيع غالباً الموافقة رغم التحذير، لكن بعض المؤسسات تمنعه بسياساتها.
 - MFA وتواريخ الدخول تحتاج ترخيص Entra ID P1 عند العميل؛ بدونه تظهر تلك الفحوصات "خطأ" (لا "نجح").
 - المستأجرات الكبيرة جداً: يقرأ أول نحو 4000 حساب فقط ويذكر ذلك في الصفحة.
 - الأذونات تُمنح للتطبيق باسمك. راقب من يستعمله، وأضف سياسة خصوصية قبل الإطلاق الواسع.
