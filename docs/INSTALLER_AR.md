# ملف التثبيت `Warden-Setup.exe` والتحديث التلقائي

## 1) بناء ملف التثبيت (مرة لكل نسخة، على كمبيوترك)
1. نزّل **Inno Setup 6** (مجاني). من Terminal اكتب: `winget install JRSoftware.InnoSetup`
2. من مجلد warden شغّل:
   `powershell -ExecutionPolicy Bypass -File tools\Build-Installer.ps1`
3. أول مرة بياخد كم دقيقة لأنو بينزّل Python والحزم. بعدها بيطلع الملف بـ `dist\Warden-Setup-0.2.0.exe`.

الملف فيه Python جوّاته، فالشخص ما بيحتاج يركّب أي شي.

## 2) تجربته على ويندوز نضيف
- **Windows Sandbox** (بنسخة Pro): فعّله من «Turn Windows features on or off» ← Windows Sandbox. افتحه، اسحب الملف لجوّاته، وشغّله. لما تسكّره بينمسح كل شي.
- **أو ويندوز وهمي بـ VirtualBox**: نفس الشي.

**شو لازم تشوف:** نافذة تثبيت عادية ← Finish ← بيفتح Warden بالمتصفح ← Create your account ← بـ Settings: «watching live».

## 3) وين بتنحفظ الأشياء بعد التثبيت
- البرنامج: `C:\Program Files\Warden`
- بياناتك: `%LOCALAPPDATA%\Warden\data` (ما بتنمسح إذا شلت البرنامج)
- إذا كان عندك نسخة الـ zip شغّالة، بتنتقل بياناتك لحالها أول مرة.

## 4) التحديث التلقائي (لما تصير جاهز تنشر)
1. **مرة وحدة بس:** اعمل مفتاح التوقيع:
   `python tools\release\make_signing_key.py`
   - المفتاح السري بينحفظ بـ `%USERPROFILE%\.warden\`. **خبّيه وخلّي منه نسخة احتياطية.** أي حدا معه بيقدر ينشر تحديثات بيثق فيها كل Warden.
   - المفتاح العام بينحفظ بـ `installer\release-public-key.txt` وبيندمج بالبرنامج.
2. اعمل مستودع **عام** على GitHub للإصدارات بس (مثلاً `warden-releases`). الكود ممكن يضل خاص.
3. ابنِ وقّع:
   ```
   powershell -ExecutionPolicy Bypass -File tools\Build-Installer.ps1 `
     -UpdateFeed https://github.com/<اسمك>/warden-releases/releases/latest/download/latest.json `
     -DownloadBase https://github.com/<اسمك>/warden-releases/releases/download/v{version} `
     -SigningKey $HOME\.warden\release-signing-key.pem -Notes "شو الجديد"
   ```
4. اعمل Release جديد اسمه `v0.2.0` وارفع عليه الملفين من `dist`: الـ exe و`latest.json`.

كل Warden بيفحص كل 12 ساعة. إذا في نسخة أحدث **وموقّعة بمفتاحك**، بيطلع بـ Settings زر **Update now** وإشعار. ما بيتركّب شي إلا إذا كان التوقيع صحيح وبصمة الملف (SHA-256) مطابقة، وويندوز بيطلب إذن قبل التثبيت.

**قبل كل نسخة جديدة:** غيّر رقم النسخة بـ `backend\warden\__init__.py`.
