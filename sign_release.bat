@echo off
setlocal
cd /d "%~dp0"
if "%HULI_NA_CERT_SHA1%"=="" (
  echo Set HULI_NA_CERT_SHA1 to your code-signing certificate thumbprint.
  exit /b 1
)
where signtool.exe >nul 2>&1 || (
  echo signtool.exe was not found. Install the Windows SDK.
  exit /b 1
)
signtool.exe sign /sha1 "%HULI_NA_CERT_SHA1%" /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 "dist\Huli na!.exe"
if errorlevel 1 exit /b 1
if exist "dist\installer\Huli-na-Setup.exe" signtool.exe sign /sha1 "%HULI_NA_CERT_SHA1%" /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 "dist\installer\Huli-na-Setup.exe"
