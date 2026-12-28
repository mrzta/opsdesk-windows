#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\artifacts\publish\win-x64"
#endif
#ifndef OutputDir
  #define OutputDir "..\artifacts\dist"
#endif
#ifndef OutputBaseFilename
  #define OutputBaseFilename "OpsDesk-win-x64-setup"
#endif
#ifndef AppUrl
  #define AppUrl ""
#endif

[Setup]
AppId={{8F6C8C4E-5B91-4B3C-9B83-2A6D7D4E91A2}
AppName=OpsDesk
AppVersion={#AppVersion}
AppPublisher=Zeshan Tariq
AppPublisherURL={#AppUrl}
LicenseFile=..\LICENSE
DefaultDirName={autopf}\OpsDesk
DefaultGroupName=OpsDesk
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
MinVersion=10.0.26100
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseFilename}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=force
UninstallDisplayIcon={app}\OpsDesk.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\OpsDesk.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\OpsDesk"; Filename: "{app}\OpsDesk.exe"
Name: "{autodesktop}\OpsDesk"; Filename: "{app}\OpsDesk.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\OpsDesk.exe"; Description: "{cm:LaunchProgram,OpsDesk}"; Flags: nowait postinstall skipifsilent
; An update from inside OpsDesk runs silently and starts it again.
Filename: "{app}\OpsDesk.exe"; Flags: nowait skipifnotsilent runasoriginaluser
