@echo off
cd /d "%~dp0"
where pythonw.exe >nul 2>&1
if errorlevel 1 goto console
start "Huli na!" pythonw.exe "%~dp0honeypot_gui.py"
exit /b 0

:console
python "%~dp0honeypot_gui.py"
if errorlevel 1 pause
