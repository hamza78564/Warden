# ربط كمبيوتر تاني (لينكس / كالي)

## الفكرة
- Warden على ويندوز بيستقبل أحداث أمنية من كمبيوترات تانية عبر **مدخل مشفّر** (المنفذ 8443).
- كل كمبيوتر إلو **مفتاح خاص فيه**. إذا شلته من الإعدادات، مفتاحه بيوقف فوراً.
- القارئ على لينكس بيتأكد من **بصمة شهادة** Warden قبل ما يبعت أي شي، فما حدا بيقدر يتنكّر إنو هو Warden.
- صفحات Warden نفسها بتضل مفتوحة بس من كمبيوترك.

## الخطوات (كالي بـ VirtualBox)
1. على ويندوز: شغّل `Install-Warden.bat` مرة وحدة بعد هالتحديث (بيضيف حزمة التشفير وقاعدة الجدار الناري).
2. افتح Warden ← **Settings** ← **Other computers** ← اضغط **Let other computers send events**.
3. اكتب اسم للكمبيوتر (مثلاً `kali`) واضغط **Get the install command**، وبعدين **Copy command**.
4. بكالي: افتح Terminal، الصق الأمر واضغط Enter، واكتب كلمة سر كالي لما يطلبها.
5. لازم يطلعلك **Connected**، وبيصير كالي «Connected · reporting live» بالإعدادات.

إعداد الشبكة الافتراضي بـ VirtualBox (NAT) بيكفي.

## شو بيقرا من لينكس
- محاولات الدخول عبر SSH (الفاشلة والناجحة).
- كلمات السر الغلط بـ sudo وsu وشاشة الدخول.
- الحسابات الجديدة، والإضافة لمجموعة المدراء (sudo).
- حذف السجلات، وتشغيل خدمات جديدة، وأوامر sudo الخطيرة.

الأوامر العادية ما بتنبعت.

## أوامر مفيدة على لينكس
- الحالة: `sudo python3 /usr/local/lib/warden-collector/warden-collector.py status`
- الإزالة: `sudo python3 /usr/local/lib/warden-collector/warden-collector.py uninstall`

## إذا ما اتصل
- تأكد إنو Warden شغّال على ويندوز وإنو «Receiving» مفعّل.
- لكمبيوتر حقيقي على نفس الشبكة: خلّي شبكة ويندوز **Private** (Settings ← Network).

## لابتوب ويندوز تاني بالفريق
1. بـ Warden: Settings ← Other computers ← اختار **Windows**، اكتب اسم (مثلاً `sara-laptop`)، واضغط **Get the install command**، وبعدين **Copy command**.
2. عاللابتوب: كبسة يمين على **Start** ← **Terminal (Admin)** أو **Windows PowerShell (Admin)**.
3. الصق السطر واضغط Enter، واستنى **Connected**.

الأمر بينزّل ملفين من Warden، وبيتأكد من بصمتهم (SHA-256) قبل ما يشغّل شي. بعدين بيشغّل مهمة مخفية بتبعت الأحداث كل 10 ثواني، وبتتأكد من شهادة Warden بكل اتصال.

**للإزالة عاللابتوب (كمسؤول):**
`powershell -ExecutionPolicy Bypass -File C:\ProgramData\Warden\remote\Join-Warden.ps1 -Uninstall`

**ملاحظة:** فيك تجرّبه على نفس كمبيوترك. الأحداث المكررة ما بتنحسب مرتين.
