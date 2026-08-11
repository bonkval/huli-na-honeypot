; Inno Setup script. Build the executable first, then compile this file.
#define AppName "Huli na!"
#define AppVersion "1.0.0"
#define AppExeName "Huli na!.exe"

[Setup]
AppId={{9F798E37-0E46-43E2-9400-E11A339B70A5}
AppName={#AppName}
AppVersion={#AppVersion}
DefaultDirName={autopf}\Huli na!
DefaultGroupName=Huli na!
OutputDir=dist\installer
OutputBaseFilename=Huli-na-Setup
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=assets\huli_na_tripwire.ico

[Files]
Source: "dist\{#AppExeName}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Huli na!"; Filename: "{app}\{#AppExeName}"
Name: "{autodesktop}\Huli na!"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"

[Run]
Filename: "{app}\{#AppExeName}"; Description: "Launch Huli na!"; Flags: nowait postinstall skipifsilent
