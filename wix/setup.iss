; The .exe installer, built with Inno Setup 6 around the .msi:
;
;   ISCC /DAppVersion=1.0.0 /DNumericVersion=1.0.0.0 /DMsiFile=C:\full\path.msi
;        /DArchitectures=x64compatible /O<directory> /F<name> wix\setup.iss
;
; It shows the license and has Windows Installer install the .msi, so there is
; one installation either way: upgrades, "Installed apps" and uninstalling work
; the same whichever of the two files was used.

#define MsiName ExtractFileName(MsiFile)

[Setup]
AppName=statorius
AppVersion={#AppVersion}
AppPublisher=statorius
VersionInfoVersion={#NumericVersion}
ArchitecturesAllowed={#Architectures}
PrivilegesRequired=admin
; What is installed belongs to the .msi, which has its own uninstaller.
CreateAppDir=no
Uninstallable=no
LicenseFile=License.rtf
SetupIconFile=..\ico\statorius.ico
WizardStyle=modern

[Files]
; Compressed already.
Source: "{#MsiFile}"; Flags: dontcopy nocompression

[Code]
const
  SuccessRebootRequired = 3010;

var
  RebootRequired: Boolean;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  UserInterface: String;
  ExitCode: Integer;
begin
  Result := '';
  ExtractTemporaryFile('{#MsiName}');

  if WizardSilent then
    UserInterface := '/quiet'
  else
    UserInterface := '/passive';

  if not Exec(ExpandConstant('{sys}\msiexec.exe'),
      '/i "' + ExpandConstant('{tmp}\{#MsiName}') + '" ' + UserInterface + ' /norestart',
      '', SW_SHOWNORMAL, ewWaitUntilTerminated, ExitCode) then
    Result := 'Windows Installer could not be started: ' + SysErrorMessage(ExitCode)
  else if ExitCode = SuccessRebootRequired then
    RebootRequired := True
  else if ExitCode <> 0 then
    Result := 'Windows Installer could not install statorius (error ' + IntToStr(ExitCode) + '). '
      + 'This also happens if a newer version is installed already. '
      + 'The reason is in the Windows event log, under Application, source MsiInstaller.';
end;

function NeedRestart(): Boolean;
begin
  Result := RebootRequired;
end;
