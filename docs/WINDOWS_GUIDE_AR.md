# دليل تجربة Warden على جهازك (Windows)

في طريقتين. ابدأ بالأولى: ما بتحتاج تركّب شي، وبتشتغل خلال دقائق.

---

## الطريقة الأولى: سجلات Windows مباشرة (موصى بها للبداية)

Warden بيقرأ سجل الأمان في Windows (Security Log). ما بيغيّر أي شي على جهازك.

### الخطوات

1. **شغّل Warden** كالعادة (النافذة السوداء اللي فيها `uvicorn`).
2. افتح المجلد:
   `C:\My_Projects\SOC\warden\collectors\windows`
3. اضغط مرتين على **`Send-To-Warden.bat`**.
   - Windows رح يسألك عن صلاحيات المدير، اضغط **Yes / نعم**.
   - رح تنفتح نافذة PowerShell، بتشغّل إعدادات التسجيل اللي Warden بيحتاجها، وبعدين بتبعت آخر ٢٤ ساعة من الأحداث.
   - بالآخر لازم تشوف: `Warden received ... events`
4. ارجع للمتصفح على `http://127.0.0.1:8000` وحدّث الصفحة. جهازك رح يطلع بصفحة **Sources**، وأي شي بيستاهل الانتباه رح يطلع بالصفحة الرئيسية.

### بدك تشوفه بيتفاعل؟

1. اقفل الشاشة: **زر Windows + L**.
2. اكتب كلمة سر **غلط** مرتين أو ثلاث، وبعدين ادخل بالكلمة الصح.
3. شغّل `Send-To-Warden.bat` مرة تانية.
4. رح تطلع حادثة **منخفضة الخطورة**: «3 wrong passwords for "اسمك"»، وWarden بيفهم إنها غلطة كتابة عادية، مش هجوم، فبيسكّرها لحاله.

### تحديث تلقائي كل ١٥ دقيقة

افتح **PowerShell كمسؤول** (كليك يمين > Run as administrator) واكتب:

```powershell
cd C:\My_Projects\SOC\warden\collectors\windows
powershell -ExecutionPolicy Bypass -File .\Collect-WindowsEvents.ps1 -InstallSchedule
```

ولإلغائه لاحقاً:

```powershell
powershell -ExecutionPolicy Bypass -File .\Collect-WindowsEvents.ps1 -UninstallSchedule
```

> ملاحظة: Warden لازم يكون شغّال حتى يستقبل. إذا كان مسكّر، السكربت بيحاول مرة تانية بعد ١٥ دقيقة، وما بيضيع شي لأنه بيبعت آخر ساعة كل مرة.

### شو بيراقب بالضبط؟

| الحدث | رقمه | ليش مهم |
|---|---|---|
| دخول ناجح / فاشل | 4624 / 4625 | تخمين كلمات السر، الدخول عن بعد (Remote Desktop) |
| قفل حساب | 4740 | محاولات كثيرة غلط |
| إنشاء حساب جديد | 4720 | المهاجم بيعمل حساب ليرجع فيه |
| إضافة لمجموعة المدراء | 4728 / 4732 / 4756 | إعطاء صلاحيات كاملة |
| مسح سجل الأمان | 1102 | إخفاء الآثار، خطير جداً |
| تركيب خدمة جديدة | 7045 | برنامج بيشتغل مع كل تشغيل للجهاز |
| أوامر PowerShell مخفية | 4688 | حيلة شائعة عند البرامج الخبيثة |

حسابات النظام الداخلية (SYSTEM وحسابات الأجهزة) بتنحذف تلقائياً لأنها آلاف الأحداث بلا فايدة.

### حفظ الأحداث بملف بدل إرسالها

```powershell
powershell -ExecutionPolicy Bypass -File .\Collect-WindowsEvents.ps1 -OutFile events.json
```

وبعدين ارفع `events.json` من صفحة **Sources** > **Upload a log file**، واختار النوع **Windows computer**.

---

## الطريقة الثانية: Wazuh (لما تكون جاهز)

Wazuh بيراقب أكثر من جهاز وخادم من مكان واحد. بس **الخادم تبعه ما بيشتغل مباشرة على Windows**، بيحتاج Docker.

**المتطلبات:** ذاكرة ٨ غيغا على الأقل، ومساحة فاضية ٥٠ غيغا تقريباً.

1. ركّب **Docker Desktop** (بيركّب WSL2 لحاله).
2. اتبع دليل Wazuh الرسمي لتشغيل **single-node** بـ Docker:
   https://documentation.wazuh.com → Installation → Docker
3. من لوحة Wazuh (عادةً `https://localhost`) اختار **Deploy new agent** وركّب الـ Agent على جهازك Windows.
4. خلّي Warden يقرأ تنبيهات Wazuh:

```powershell
cd C:\My_Projects\SOC\warden
set PYTHONPATH=backend
set WARDEN_DEV_MODE=1
python -m warden.cli pull-wazuh --tenant demo --url https://localhost:9200 --user admin --password كلمة_السر --insecure
```

`--insecure` معناها اقبل الشهادة الذاتية تبع Wazuh الجديد. استعملها بس لما يكون Wazuh على جهازك أو شبكتك.

**بديل أسرع بدون اتصال:** انسخ ملف `/var/ossec/logs/alerts/alerts.json` من Wazuh وارفعه من صفحة Sources بنوع **Wazuh alerts**.

---

## مشاكل شائعة

| المشكلة | الحل |
|---|---|
| «Please run this as Administrator» | شغّل الملف بكليك يمين > Run as administrator، أو استعمل `Send-To-Warden.bat` |
| «Could not reach Warden» | تأكد إنه نافذة `uvicorn` شغّالة على المنفذ 8000 |
| «Found 0 security events» | شغّل مرة مع `-EnableAuditing` (الملف `.bat` بيعملها لحاله)، وجرّب تقفل الشاشة وتدخل من جديد |
| Windows Defender بيحذّر من السكربت | السكربت بيقرأ السجلات بس. تقدر تفتحه بـ Notepad وتشوف كل سطر فيه |
| Execution Policy | استعمل `-ExecutionPolicy Bypass` كما بالأوامر فوق، وهو ما بيغيّر إعدادات جهازك الدائمة |
