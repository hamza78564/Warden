# شو صار Warden يشوف على Windows (النسخة 0.2.4)

## الجديد
| الإشارة | من وين | شو بيعمل Warden |
|---|---|---|
| **Microsoft Defender لقى شي** | سجل Defender (1116/1117/1118/1119) | بيكتب اسم الشي والملف، وإذا Defender شاله أو لأ. إذا ما قدر يشيله، بيعطيك أمر فحص كامل وفحص قبل ما يقلع Windows |
| **حماية Defender انطفت** | 5001/5010/5012 وتغيير الإعدادات (5007) | إنذار High، وأمر لترجيعها |
| **Defender طُلب منه يتجاهل مجلد (Exclusion)** | 5007 | بيكتب أي مجلد، وبيعطيك أمر لتشيله |
| **شي حاول يغيّر إعدادات Defender وانمنع** | 5013 (Tamper Protection) | إنذار High |
| **مهمة مجدولة جديدة** | Security 4698/4702 | إذا الأمر مشبوه (PowerShell مخفي، تنزيل من الإنترنت، أو من AppData/Temp) بيطلع High مع أوامر تشوفها وتمحيها. والبرامج العادية (Google Update…) ما بتعمل إزعاج |
| **حدا طفّى Warden** | حذف أو تعطيل مهام Warden (4699/4701) | Critical. وإذا انحذفت وانعملت من جديد بنفس اللحظة (تحديث أو إعادة تثبيت)، ما بيعمل إنذار |
| **PowerShell شغّل كود Windows اعتبره مشبوه** | 4104 (تحذيرات بس) | High إذا الكود عم ينزّل أو يخفي شي |
| **Remote Desktop من الإنترنت** | 4624 نوع 10 من عنوان عام | Medium، مع نصيحة VPN، وأمر يطفي RDP إذا ما بتحتاجه |
| **علامات Ransomware** | الـ collector بيراقب الملفات | 30 ملف أو أكتر انغيّر امتدادهم بدقيقة وحدة، أو ملفات بتشبه رسائل الفدية بـ 5 مجلدات → **Critical**، وأمر يقطع الجهاز عن الشبكة |
| **حذف نسخ Windows الاحتياطية** | 4688 (vssadmin / wbadmin / bcdedit) | Critical، لأنها الخطوة اللي قبل التشفير |
| **Warden نفسه سكت** | كل دقيقة | بيوصلك تنبيه بالجرس وعلى تيليغرام، ولما يرجع بيوصلك كمان |

### متى بينبّه إذا حدا سكت؟
- **الـ collector على هالكمبيوتر:** بعد 5 دقايق.
- **سيرفر Linux:** بعد 15 دقيقة.
- **لابتوب زميل:** بعد يوم كامل، لأنو طبيعي ينطفي بالليل.
- بعد ما الكمبيوتر يصحى من النوم، أو بعد ما Warden يشتغل، بيستنى 5 دقايق قبل ما يحكم، لحتى ما يطلع إنذار كاذب.

## كيف تجرّب (كلها آمنة)
**قبل كل شي:** شغّل `Install-Warden.bat` مرة تانية، لأنو بيفعّل مراقبة المهام المجدولة، وبيشغّل الـ collector الجديد.

1. **Defender:** نزّل ملف الاختبار **EICAR** من موقع eicar.org. هو مش فيروس، بس كل برامج الحماية متفقة تعتبره فيروس للتجربة. Defender رح يمسكه دغري، وWarden رح يكتب: «Microsoft Defender found and removed Virus:DOS/EICAR_Test_File».
2. **مهمة مجدولة مشبوهة:** بـ PowerShell كـ Administrator:
   ```powershell
   schtasks /create /tn "Updater test task" /tr "powershell.exe -w hidden -enc AAAA" /sc once /st 23:59 /f
   ```
   رح يطلع إنذار High. بعدين امحيها:
   ```powershell
   schtasks /delete /tn "Updater test task" /f
   ```
3. **Exclusion بـ Defender:**
   ```powershell
   New-Item C:\WardenTest -ItemType Directory -Force; Add-MpPreference -ExclusionPath C:\WardenTest
   ```
   رح يطلع إنذار، فيه أمر الحذف جاهز.
4. **علامات Ransomware (بمجلد تجربة بس):**
   ```powershell
   $d="$env:USERPROFILE\Documents\WardenRansomTest"; New-Item $d -ItemType Directory -Force | Out-Null
   1..40 | % { Set-Content "$d\file$_.txt" "test" }
   Start-Sleep 2; Get-ChildItem $d *.txt | Rename-Item -NewName { $_.Name + ".locked" }
   ```
   خلال دقيقة رح يطلع إنذار Critical. بعدها امحي المجلد.
5. **Warden سكت:** وقّف مهمة «Warden - live collector» من Task Scheduler، واستنى 6 دقايق، رح توصلك رسالة. بعدين رجّع شغّلها.
