; Halcyon Windows Installer Script (Inno Setup 6)
; Compiled automatically by build.ps1 and GitHub Actions release workflow:
;   ISCC.exe /DMyAppVersion=3.4.0 /DStageDir=..\dist\Halcyon /DOutDir=..\dist installer\halcyon.iss

#ifndef MyAppVersion
  #define MyAppVersion "3.4.0"
#endif
#ifndef StageDir
  #define StageDir "..\dist\Halcyon"
#endif
#ifndef OutDir
  #define OutDir "..\dist"
#endif

[Setup]
AppId={{B4E7C1A2-8D9F-4E3B-A6C5-1F2E3D4C5B6A}
AppName=Halcyon
AppVersion={#MyAppVersion}
AppVerName=Halcyon {#MyAppVersion}
AppPublisher=likeisall
AppPublisherURL=https://github.com/likeisall/Halcyon
AppSupportURL=https://github.com/likeisall/Halcyon/issues
AppUpdatesURL=https://github.com/likeisall/Halcyon/releases
DefaultDirName={code:GetDefaultInstallDir}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir={#OutDir}
OutputBaseFilename=Halcyon-{#MyAppVersion}-win-x64-setup
SetupIconFile=..\assets\icons\app.ico
UninstallDisplayIcon={app}\Halcyon.exe
UninstallDisplayName=Halcyon
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
#define MyAppCoreVersion Copy(MyAppVersion, 1, Pos("-", MyAppVersion + "-") - 1)
VersionInfoVersion={#MyAppCoreVersion}.0
VersionInfoProductName=Halcyon
VersionInfoDescription=Halcyon 校园网自动登录与断网守护客户端

[Languages]
Name: "chinesesimplified"; MessagesFile: "ChineseSimplified.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
chinesesimplified.TaskAutostart=开机自动启动 Halcyon（登录桌面后静默驻留托盘）
chinesesimplified.LaunchAfterInstall=立即启动 Halcyon
chinesesimplified.DeleteUserDataPrompt=是否同时删除本地配置文件与已保存的校园网账号？%n%n选择「否」将保留 config.json 与 accounts.txt，日后重装可直接复用。
english.TaskAutostart=Start Halcyon automatically when signing in (minimized to tray)
english.LaunchAfterInstall=Launch Halcyon
english.DeleteUserDataPrompt=Also remove saved configuration and campus-network accounts?%n%nChoose No to keep config.json and accounts.txt for future reinstalls.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "{cm:TaskAutostart}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#StageDir}\Halcyon.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\Halcyon.com"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#StageDir}\WebView2Loader.dll"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Halcyon"; Filename: "{app}\Halcyon.exe"
Name: "{autodesktop}\Halcyon"; Filename: "{app}\Halcyon.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Halcyon"; ValueData: """{app}\Halcyon.exe"" -background"; Flags: uninsdeletevalue; Tasks: autostart
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "CampusNet"; Flags: deletevalue; Tasks: autostart

[Run]
Filename: "{app}\Halcyon.exe"; Description: "{cm:LaunchAfterInstall}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\Halcyon.com"; Parameters: "uninstall"; Flags: runhidden skipifdoesntexist; RunOnceId: "HalcyonCleanAutostart"

[Code]
var
  DetectedOnce: Boolean;
  HadServiceBeforeInstall: Boolean;
  ExistingServiceExeDir: String;
  ExistingServiceDataDir: String;
  ExistingRunDir: String;
  ExistingInnoDir: String;

function TrimDirPath(const P: String): String;
begin
  Result := RemoveBackslashUnlessRoot(Trim(P));
end;

function ExtractFirstArg(const Cmd: String): String;
var
  S: String;
  QPos, SpPos: Integer;
begin
  S := Trim(Cmd);
  if S = '' then
  begin
    Result := '';
    Exit;
  end;
  if S[1] = '"' then
  begin
    Delete(S, 1, 1);
    QPos := Pos('"', S);
    if QPos > 0 then
      Result := Trim(Copy(S, 1, QPos - 1))
    else
      Result := Trim(S);
  end
  else
  begin
    SpPos := Pos(' ', S);
    if SpPos > 0 then
      Result := Trim(Copy(S, 1, SpPos - 1))
    else
      Result := Trim(S);
  end;
end;

function ExtractExeDirFromCmd(const Cmd: String): String;
var
  ExePath: String;
begin
  ExePath := ExtractFirstArg(Cmd);
  if ExePath <> '' then
    Result := TrimDirPath(ExtractFileDir(ExePath))
  else
    Result := '';
end;

function ExtractDataDirFromCmd(const Cmd: String): String;
var
  LowCmd, Rest: String;
  Idx: Integer;
begin
  LowCmd := Lowercase(Cmd);
  Idx := Pos('--data-dir', LowCmd);
  if Idx > 0 then
  begin
    Rest := Trim(Copy(Cmd, Idx + Length('--data-dir'), MaxInt));
    if (Length(Rest) > 0) and (Rest[1] = '=') then
      Rest := Trim(Copy(Rest, 2, MaxInt));
    Result := TrimDirPath(ExtractFirstArg(Rest));
    if Result <> '' then
      Exit;
  end;
  Result := ExtractExeDirFromCmd(Cmd);
end;

procedure DetectExistingDirs();
var
  Val: String;
begin
  if DetectedOnce then
    Exit;
  DetectedOnce := True;

  if RegQueryStringValue(HKEY_LOCAL_MACHINE, 'SYSTEM\CurrentControlSet\Services\HalcyonService', 'ImagePath', Val) then
  begin
    ExistingServiceExeDir := ExtractExeDirFromCmd(Val);
    ExistingServiceDataDir := ExtractDataDirFromCmd(Val);
  end;

  if RegQueryStringValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Halcyon', Val) then
    ExistingRunDir := ExtractExeDirFromCmd(Val);

  if RegQueryStringValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{B4E7C1A2-8D9F-4E3B-A6C5-1F2E3D4C5B6A}_is1', 'InstallLocation', Val) then
    ExistingInnoDir := TrimDirPath(Val);
end;

function GetDefaultInstallDir(Param: String): String;
begin
  DetectExistingDirs();
  if (ExistingServiceExeDir <> '') and DirExists(ExistingServiceExeDir) then
    Result := ExistingServiceExeDir
  else if (ExistingRunDir <> '') and DirExists(ExistingRunDir) then
    Result := ExistingRunDir
  else
    Result := ExpandConstant('{autopf}\Halcyon');
end;

function ServiceExists(): Boolean;
begin
  Result := RegKeyExists(HKEY_LOCAL_MACHINE, 'SYSTEM\CurrentControlSet\Services\HalcyonService');
end;

procedure WaitForFileRemoved(const FilePath: String; MaxMs: Integer);
var
  Waited: Integer;
begin
  Waited := 0;
  while (Waited < MaxMs) and FileExists(FilePath) do
  begin
    Sleep(200);
    Waited := Waited + 200;
  end;
end;

procedure WaitForFileCreated(const FilePath: String; MaxMs: Integer);
var
  Waited: Integer;
begin
  Waited := 0;
  while (Waited < MaxMs) and (not FileExists(FilePath)) do
  begin
    Sleep(200);
    Waited := Waited + 200;
  end;
end;

procedure StopRunningHalcyon(UninstallSvc: Boolean);
var
  ResultCode, ErrorCode: Integer;
  SvcIpc: String;
begin
  DetectExistingDirs();
  if ServiceExists() then
  begin
    if UninstallSvc then
    begin
      if FileExists(ExpandConstant('{app}\Halcyon.com')) then
        Exec(ExpandConstant('{app}\Halcyon.com'), 'service uninstall', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    end
    else
    begin
      HadServiceBeforeInstall := True;
      if (not Exec(ExpandConstant('{sys}\sc.exe'), 'stop HalcyonService', '', SW_HIDE, ewWaitUntilTerminated, ResultCode)) or (ResultCode = 5) then
        ShellExec('runas', ExpandConstant('{sys}\sc.exe'), 'stop HalcyonService', '', SW_HIDE, ewWaitUntilTerminated, ErrorCode);
    end;
    SvcIpc := ExistingServiceDataDir;
    if SvcIpc = '' then
      SvcIpc := TrimDirPath(ExpandConstant('{app}'));
    WaitForFileRemoved(SvcIpc + '\.ipc.json', 4000);
    Sleep(400);
  end;

  if FileExists(ExpandConstant('{app}\Halcyon.com')) then
  begin
    Exec(ExpandConstant('{app}\Halcyon.com'), 'quit', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(350);
  end;
  if (ExistingRunDir <> '') and (Lowercase(ExistingRunDir) <> Lowercase(TrimDirPath(ExpandConstant('{app}')))) and FileExists(ExistingRunDir + '\Halcyon.com') then
  begin
    Exec(ExistingRunDir + '\Halcyon.com', 'quit', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(350);
  end;

  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /T /IM Halcyon.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(250);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopRunningHalcyon(False);
  Result := '';
end;

procedure CopyUserDataIfMissing(const SrcDir, DstDir: String);
begin
  if (SrcDir = '') or (Lowercase(TrimDirPath(SrcDir)) = Lowercase(TrimDirPath(DstDir))) then
    Exit;
  if (not FileExists(DstDir + '\config.json')) and FileExists(SrcDir + '\config.json') then
    FileCopy(SrcDir + '\config.json', DstDir + '\config.json', True);
  if (not FileExists(DstDir + '\accounts.txt')) and FileExists(SrcDir + '\accounts.txt') then
    FileCopy(SrcDir + '\accounts.txt', DstDir + '\accounts.txt', True);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir, Params: String;
  ResultCode, ErrorCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    DetectExistingDirs();
    AppDir := TrimDirPath(ExpandConstant('{app}'));

    // Carry over existing user config/accounts when installing to a different folder (read-only copy).
    CopyUserDataIfMissing(ExistingServiceDataDir, AppDir);
    CopyUserDataIfMissing(ExistingRunDir, AppDir);
    CopyUserDataIfMissing(ExistingInnoDir, AppDir);

    // If Windows service was installed prior to upgrade, update its binary/data path and restart it.
    if HadServiceBeforeInstall and FileExists(AppDir + '\Halcyon.exe') then
    begin
      Params := 'service restart-worker --data-dir "' + AppDir + '"';
      if (ExistingServiceDataDir <> '') and (Lowercase(TrimDirPath(ExistingServiceDataDir)) <> Lowercase(AppDir)) then
        Params := Params + ' --path "' + TrimDirPath(ExistingServiceDataDir) + '"';
      if IsAdmin then
        Exec(AppDir + '\Halcyon.exe', Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode)
      else
        ShellExec('runas', AppDir + '\Halcyon.exe', Params, '', SW_HIDE, ewWaitUntilTerminated, ErrorCode);
      WaitForFileCreated(AppDir + '\.ipc.json', 3500);
    end;
  end;
end;

function InitializeUninstall(): Boolean;
begin
  StopRunningHalcyon(True);
  Result := True;
end;

procedure DeleteMatchingDirs(const BaseDir, Pattern: String);
var
  FindRec: TFindRec;
begin
  if FindFirst(BaseDir + '\' + Pattern, FindRec) then
  begin
    try
      repeat
        if (FindRec.Name <> '.') and (FindRec.Name <> '..') then
        begin
          if (FindRec.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0 then
            DelTree(BaseDir + '\' + FindRec.Name, True, True, True)
          else
            DeleteFile(BaseDir + '\' + FindRec.Name);
        end;
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  AppDir: String;
begin
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent) then
  begin
    AppDir := ExpandConstant('{app}');
    if FileExists(AppDir + '\config.json') or FileExists(AppDir + '\accounts.txt') or FileExists(AppDir + '\service-accounts.txt') then
    begin
      if MsgBox(CustomMessage('DeleteUserDataPrompt'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
      begin
        DeleteFile(AppDir + '\config.json');
        DeleteFile(AppDir + '\accounts.txt');
        DeleteFile(AppDir + '\service-accounts.txt');
        DeleteFile(AppDir + '\service-owner.sid');
        DeleteFile(AppDir + '\halcyon.log');
        DeleteFile(AppDir + '\.ipc.json');
        DeleteMatchingDirs(AppDir, 'backup-before-migrate-*');
        DeleteMatchingDirs(AppDir, 'diag-*.json');
        DelTree(AppDir + '\.webview2', True, True, True);
        RemoveDir(AppDir);
      end;
    end;
  end;
end;
