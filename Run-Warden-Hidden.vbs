' Starts the Warden server with no window at all (a plain "hidden" PowerShell still shows up in Windows Terminal).
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
root = fso.GetParentFolderName(WScript.ScriptFullName)
py = "python"
port = "8000"
If WScript.Arguments.Count > 0 Then py = WScript.Arguments(0)
If WScript.Arguments.Count > 1 Then port = WScript.Arguments(1)
cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & root & "\Run-Warden-Server.ps1"" -Python """ & py & """ -Port " & port
sh.Run cmd, 0, False
