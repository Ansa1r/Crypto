[Setup]
AppId=Ansa1r.CryptoSafeManager
AppName=CryptoSafe Manager
AppVersion=1.0.0
AppPublisher=Ansa1r
AppPublisherURL=https://github.com/Ansa1r/Crypto
DefaultDirName={localappdata}\Programs\CryptoSafe
DefaultGroupName=CryptoSafe Manager
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=installer-output
OutputBaseFilename=CryptoSafe-Setup
SetupIconFile=assets\cryptosafe.ico
UninstallDisplayIcon={app}\assets\cryptosafe.ico
Compression=lzma2
SolidCompression=yes
DiskSpanning=no
WizardStyle=modern

[Files]
Source: "dist\CryptoSafe\*"; DestDir: "{app}"; Excludes: "*.db,*.db-*,*.sqlite,*.sqlite-*,*.sqlite3,*.sqlite3-*,*.log,*.pem,*.key"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "assets\cryptosafe.ico"; DestDir: "{app}\assets"; Flags: ignoreversion

[Icons]
Name: "{userdesktop}\CryptoSafe"; Filename: "{app}\CryptoSafe.exe"; WorkingDir: "{app}"; IconFilename: "{app}\assets\cryptosafe.ico"
Name: "{userprograms}\CryptoSafe Manager\CryptoSafe"; Filename: "{app}\CryptoSafe.exe"; WorkingDir: "{app}"; IconFilename: "{app}\assets\cryptosafe.ico"

[Run]
Filename: "{app}\CryptoSafe.exe"; Description: "Launch CryptoSafe Manager"; Flags: nowait postinstall skipifsilent
