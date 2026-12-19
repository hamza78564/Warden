; Warden installer (Inno Setup 6). Built by tools\Build-Installer.ps1, which passes:
;   /DAppVersion=0.2.0  /DSourceDir=<staged files with embedded Python>  /DOutputDir=<dist folder>

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\build\Warden"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif

[Setup]
AppId={{6F1C2B9E-5D4A-4C3B-9E7F-2A1B3C4D5E6F}
AppName=Warden
AppVersion={#AppVersion}
AppVerName=Warden {#AppVersion}
AppPublisher=Warden
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\Warden
DefaultGroupName=Warden
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir={#OutputDir}
OutputBaseFilename=Warden-Setup-{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
CloseApplications=no
UninstallDisplayName=Warden
UsePreviousAppDir=yes

[Messages]
FinishedLabel=Warden is installed and running. It starts by itself when you sign in to Windows and watches this computer's security events.

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
; extracted early so a running Warden can be stopped before its files are replaced
Source: "{#SourceDir}\Stop-Warden.ps1"; Flags: dontcopy

[INI]
Filename: "{app}\Open Warden.url"; Section: "InternetShortcut"; Key: "URL"; String: "http://127.0.0.1:8000"

[Icons]
Name: "{group}\Warden"; Filename: "{app}\Open Warden.url"
Name: "{autodesktop}\Warden"; Filename: "{app}\Open Warden.url"; Tasks: desktopicon
Name: "{group}\Reset a forgotten password"; Filename: "{app}\Reset-Password.bat"
Name: "{group}\Uninstall Warden"; Filename: "{uninstallexe}"

[Tasks]
Name: "desktopicon"; Description: "Put a Warden shortcut on the desktop"; Flags: unchecked

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\Install-Warden.ps1"" -Python ""{app}\python\python.exe"""; \
  StatusMsg: "Starting Warden and turning on Windows security auditing (about a minute)..."; Flags: runhidden waituntilterminated 64bit
Filename: "http://127.0.0.1:8000"; Description: "Open Warden now"; Flags: shellexec postinstall nowait skipifsilent

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
  Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\Install-Warden.ps1"" -Uninstall"; \
  RunOnceId: "RemoveWardenTasks"; Flags: runhidden waituntilterminated 64bit

[UninstallDelete]
; the program folder only; your data in %LOCALAPPDATA%\Warden\data is kept
Type: filesandordirs; Name: "{app}"
Type: files; Name: "{commonappdata}\Warden\collector.key"
Type: files; Name: "{commonappdata}\Warden\collector-state.txt"
Type: files; Name: "{commonappdata}\Warden\collector.log"
Type: files; Name: "{commonappdata}\Warden\collector.log.old"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  { an update: stop the running Warden first, so its files can be replaced }
  ExtractTemporaryFile('Stop-Warden.ps1');
  Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
       '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + ExpandConstant('{tmp}\Stop-Warden.ps1') + '"',
       '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;
