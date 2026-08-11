@echo off
setlocal
cd /d "%~dp0"
python -m unittest -q || goto failed
python -m PyInstaller --noconfirm --clean HuliNa.spec || goto failed
set "HULI_ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if exist "%HULI_ISCC%" "%HULI_ISCC%" installer.iss || goto failed
echo.
echo Release created in dist\Huli na!.exe
if exist "dist\installer\Huli-na-Setup.exe" echo Installer created in dist\installer\Huli-na-Setup.exe
exit /b 0
:failed
echo Build failed.
pause
exit /b 1
