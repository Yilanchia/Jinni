@echo off
setlocal
set "UV_LINK_MODE=copy"
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-jinni.ps1"
exit /b %ERRORLEVEL%
