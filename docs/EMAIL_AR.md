# مراقبة حسابات الإيميل (Google Workspace و Microsoft 365)

## ليش مهم
أغلب الاختراقات بالشركات الصغيرة بتبلّش من الإيميل: كلمة سر مسروقة أو مخمّنة، وبعدين بيتحوّل البريد بالسر لعند المهاجم (لحتى يقرأ الفواتير ويبعت طلبات دفع مزيفة).

## شو بيكشف Warden
- تخمين كلمة السر، والدخول بعد كذا محاولة فاشلة.
- تحذيرات Google نفسها: دخول مريب، كلمة سر مسرّبة، حساب مخترق.
- **تحويل البريد لعنوان برّا الشركة**، وقواعد بتخبّي الرسائل.
- إيقاف التحقق بخطوتين.
- طلبات موافقة متكررة على الدخول (MFA fatigue): يعني حدا عارف كلمة السر.
- إعطاء صلاحيات مدير، وإنشاء حسابات جديدة.

**كل شي قراءة فقط.** Warden ما بيقرأ الرسائل نفسها وما بيغيّر شي. والأسرار بتنحفظ مشفّرة.

## Google Workspace
بتحتاج حساب مدير Workspace. الخطوات مكتوبة بـ Sources ← Email accounts (حوالي 10 دقايق، مرة وحدة):
1. console.cloud.google.com ← مشروع جديد.
2. فعّل **Admin SDK API**.
3. شاشة الموافقة (OAuth consent screen): **Internal**.
4. Create client ← **Desktop app** ← انسخ Client ID و Client secret.
5. الصقهم بـ Warden ← **Sign in with Google**.

## Microsoft 365
بتحتاج Global administrator:
1. Purview ← Audit: تأكد إنو التسجيل شغّال.
2. Entra ← App registrations ← New registration.
3. API permissions ← Office 365 Management APIs ← Application ← **ActivityFeed.Read** ← Grant admin consent.
4. Certificates & secrets ← New client secret ← انسخ الـ Value.
5. الصق Tenant ID و Client ID و Secret بـ Warden ← **Connect**.

**ملاحظة:** Microsoft ممكن تاخد لحد 12 ساعة لتوصل أول أحداث بعد الربط.

## إذا ما عندك حساب شركة هلأ
فيك تجرّب الكشف برفع ملف JSON من Sources ← Upload a log file. اختار «Google Workspace login audit» أو «Microsoft 365 audit records».
