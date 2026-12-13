@echo off
setlocal
chcp 65001 >nul
set "PYTHONUTF8=1"
set "UV_LINK_MODE=copy"
cd /d "%~dp0"
where uv >nul 2>&1
if errorlevel 1 (
    echo [jinni] uv was not found. Install uv from https://docs.astral.sh/uv/getting-started/installation/
    pause
    exit /b 1
)
if exist "C:\Program Files\Docker\Docker\resources\bin" (
    set "PATH=C:\Program Files\Docker\Docker\resources\bin;%PATH%"
)
uv run jinni start %*
if errorlevel 1 (
    echo.
    echo [jinni] exited with code %errorlevel%.
    pause
    exit /b %errorlevel%
)
