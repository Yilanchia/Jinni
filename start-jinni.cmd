@echo off
setlocal
set "UV_LINK_MODE=copy"
cd /d "%~dp0"
if exist "C:\Program Files\Docker\Docker\resources\bin" (
    set "PATH=C:\Program Files\Docker\Docker\resources\bin;%PATH%"
)
uv run jinni start %*
if errorlevel 1 (
    echo.
    echo [jinni] exited with code %errorlevel%.
    pause
)
