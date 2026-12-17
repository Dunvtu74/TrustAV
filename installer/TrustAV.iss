; TrustAV installer (Inno Setup 6.7+). Requires administrator rights to install
; the LocalSystem protection service, register the AMSI provider COM classes
; and add Explorer context-menu entries.

#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef PayloadDir
  #define PayloadDir "..\dist\payload"
#endif
#define AppName "TrustAV"
#define AppPublisher "TrustAV"
#define AmsiClsid "6F1D7C2A-9B34-4E8A-A1C5-2D8E4F7B0A61"

[Setup]
AppId={{A61F02F4-6B3B-4C3F-9F0B-5D8C6A1F0E27}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\TrustAV
DefaultGroupName=TrustAV
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=TrustAV-Setup-{#AppVersion}
SetupIconFile=..\assets\icons\trustav.ico
UninstallDisplayIcon={app}\TrustAV.exe
UninstallDisplayName={#AppName} {#AppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
DisableWelcomePage=no
CloseApplications=yes
RestartApplications=no
MinVersion=10.0.17763
VersionInfoVersion={#AppVersion}.0
VersionInfoProductName={#AppName}
VersionInfoDescription=TrustAV — быстрый и спокойный антивирус для Windows

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Files]
Source: "{#PayloadDir}\TrustAV.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\trustav-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#PayloadDir}\x64\trustav_amsi.dll"; DestDir: "{app}\x64"; Flags: ignoreversion
Source: "{#PayloadDir}\x86\trustav_amsi.dll"; DestDir: "{app}\x86"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\assets\icons\trustav.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\docs\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\TrustAV"; Filename: "{app}\TrustAV.exe"; IconFilename: "{app}\trustav.ico"; WorkingDir: "{app}"; Comment: "Открыть TrustAV"
Name: "{group}\Удалить TrustAV"; Filename: "{uninstallexe}"
Name: "{autodesktop}\TrustAV"; Filename: "{app}\TrustAV.exe"; IconFilename: "{app}\trustav.ico"; WorkingDir: "{app}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; GroupDescription: "Дополнительно:"; Flags: unchecked

[Registry]
; Tray autostart for every user at logon (the service itself starts at boot).
Root: HKLM64; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "TrustAV"; ValueData: """{app}\TrustAV.exe"" --tray"; Flags: uninsdeletevalue
Root: HKLM64; Subkey: "Software\Microsoft\Windows\CurrentVersion\App Paths\TrustAV.exe"; ValueType: string; ValueName: ""; ValueData: "{app}\TrustAV.exe"; Flags: uninsdeletekey

; Explorer context menu: scan files, folders, drives and folder background.
Root: HKLM64; Subkey: "Software\Classes\*\shell\TrustAV"; ValueType: string; ValueName: ""; ValueData: "Проверить в TrustAV"; Flags: uninsdeletekey
Root: HKLM64; Subkey: "Software\Classes\*\shell\TrustAV"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\trustav.ico"
Root: HKLM64; Subkey: "Software\Classes\*\shell\TrustAV\command"; ValueType: string; ValueName: ""; ValueData: """{app}\TrustAV.exe"" --scan ""%1"""
Root: HKLM64; Subkey: "Software\Classes\Directory\shell\TrustAV"; ValueType: string; ValueName: ""; ValueData: "Проверить в TrustAV"; Flags: uninsdeletekey
Root: HKLM64; Subkey: "Software\Classes\Directory\shell\TrustAV"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\trustav.ico"
Root: HKLM64; Subkey: "Software\Classes\Directory\shell\TrustAV\command"; ValueType: string; ValueName: ""; ValueData: """{app}\TrustAV.exe"" --scan ""%1"""
Root: HKLM64; Subkey: "Software\Classes\Directory\Background\shell\TrustAV"; ValueType: string; ValueName: ""; ValueData: "Проверить в TrustAV"; Flags: uninsdeletekey
Root: HKLM64; Subkey: "Software\Classes\Directory\Background\shell\TrustAV"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\trustav.ico"
Root: HKLM64; Subkey: "Software\Classes\Directory\Background\shell\TrustAV\command"; ValueType: string; ValueName: ""; ValueData: """{app}\TrustAV.exe"" --scan ""%V"""
Root: HKLM64; Subkey: "Software\Classes\Drive\shell\TrustAV"; ValueType: string; ValueName: ""; ValueData: "Проверить в TrustAV"; Flags: uninsdeletekey
Root: HKLM64; Subkey: "Software\Classes\Drive\shell\TrustAV"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\trustav.ico"
Root: HKLM64; Subkey: "Software\Classes\Drive\shell\TrustAV\command"; ValueType: string; ValueName: ""; ValueData: """{app}\TrustAV.exe"" --scan ""%1"""

; AMSI provider for 64-bit processes.
Root: HKLM64; Subkey: "SOFTWARE\Classes\CLSID\{{6F1D7C2A-9B34-4E8A-A1C5-2D8E4F7B0A61}\InprocServer32"; ValueType: string; ValueName: ""; ValueData: "{app}\x64\trustav_amsi.dll"; Flags: uninsdeletekey
Root: HKLM64; Subkey: "SOFTWARE\Classes\CLSID\{{6F1D7C2A-9B34-4E8A-A1C5-2D8E4F7B0A61}\InprocServer32"; ValueType: string; ValueName: "ThreadingModel"; ValueData: "Both"
Root: HKLM64; Subkey: "SOFTWARE\Microsoft\AMSI\Providers\{{6F1D7C2A-9B34-4E8A-A1C5-2D8E4F7B0A61}"; ValueType: string; ValueName: ""; ValueData: "{{6F1D7C2A-9B34-4E8A-A1C5-2D8E4F7B0A61}"; Flags: uninsdeletekey

; AMSI provider for 32-bit processes (when the x86 DLL is shipped).
Root: HKLM32; Subkey: "SOFTWARE\Classes\CLSID\{{6F1D7C2A-9B34-4E8A-A1C5-2D8E4F7B0A61}\InprocServer32"; ValueType: string; ValueName: ""; ValueData: "{app}\x86\trustav_amsi.dll"; Flags: uninsdeletekey; Check: HasAmsiX86
Root: HKLM32; Subkey: "SOFTWARE\Classes\CLSID\{{6F1D7C2A-9B34-4E8A-A1C5-2D8E4F7B0A61}\InprocServer32"; ValueType: string; ValueName: "ThreadingModel"; ValueData: "Both"; Check: HasAmsiX86
Root: HKLM32; Subkey: "SOFTWARE\Microsoft\AMSI\Providers\{{6F1D7C2A-9B34-4E8A-A1C5-2D8E4F7B0A61}"; ValueType: string; ValueName: ""; ValueData: "{{6F1D7C2A-9B34-4E8A-A1C5-2D8E4F7B0A61}"; Flags: uninsdeletekey; Check: HasAmsiX86

[Run]
Filename: "{sys}\sc.exe"; Parameters: "create TrustAVService binPath= ""\""{app}\trustav-service.exe\"""" start= delayed-auto DisplayName= ""TrustAV Protection Service"""; Flags: runhidden waituntilterminated; StatusMsg: "Регистрация службы защиты…"
Filename: "{sys}\sc.exe"; Parameters: "description TrustAVService ""Проверяет файлы и сценарии в реальном времени и работает рядом с Microsoft Defender."""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "failure TrustAVService reset= 86400 actions= restart/5000/restart/30000/restart/60000"; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "start TrustAVService"; Flags: runhidden waituntilterminated; StatusMsg: "Запуск службы защиты…"
Filename: "{app}\TrustAV.exe"; Description: "Запустить TrustAV"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/IM TrustAV.exe /F"; Flags: runhidden waituntilterminated; RunOnceId: "KillTray"
Filename: "{sys}\sc.exe"; Parameters: "stop TrustAVService"; Flags: runhidden waituntilterminated; RunOnceId: "StopService"
Filename: "{sys}\sc.exe"; Parameters: "delete TrustAVService"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteService"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\x64"
Type: filesandordirs; Name: "{app}\x86"
Type: dirifempty; Name: "{app}"

[Code]
var
  DeleteDataOnUninstall: Boolean;

function HasAmsiX86: Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\x86\trustav_amsi.dll'));
end;

function InitializeUninstall(): Boolean;
begin
  DeleteDataOnUninstall := MsgBox(
    'Удалить также карантин, журнал, правила и настройки TrustAV?' + #13#10 +
    'Если выбрать «Нет», эти данные останутся в папке C:\ProgramData\TrustAV.',
    mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if (CurUninstallStep = usPostUninstall) and DeleteDataOnUninstall then
    DelTree(ExpandConstant('{commonappdata}\TrustAV'), True, True, True);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  // Upgrade path: stop and remove the previous version's service and tray so
  // the binaries can be replaced; both are restarted again after copying files.
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM TrustAV.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop TrustAVService', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1500);
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete TrustAVService', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1000);
  Result := '';
end;
