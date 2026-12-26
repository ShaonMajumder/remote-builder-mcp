@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"

set "ENV_FILE=%~dp0.env"
if not exist "%ENV_FILE%" (
    echo [ERROR] Missing .env at "%ENV_FILE%". 1>&2
    exit /b 1
)

set "TUNNEL_TOKEN="
for /f "usebackq tokens=1* delims==" %%A in ("%ENV_FILE%") do (
    set "KEY=%%A"
    set "VAL=%%B"
    if /i "!KEY!"=="CLOUDFLARE_TUNNEL_RUN_TOKEN" set "TUNNEL_TOKEN=!VAL!"
    if /i "!KEY!"=="TUNNEL_TOKEN" if "!TUNNEL_TOKEN!"=="" set "TUNNEL_TOKEN=!VAL!"
)

rem Strip optional surrounding single/double quotes
if defined TUNNEL_TOKEN (
    if "!TUNNEL_TOKEN:~0,1!"=="\"" if "!TUNNEL_TOKEN:~-1!"=="\"" set "TUNNEL_TOKEN=!TUNNEL_TOKEN:~1,-1!"
    if "!TUNNEL_TOKEN:~0,1!"=="'" if "!TUNNEL_TOKEN:~-1!"=="'" set "TUNNEL_TOKEN=!TUNNEL_TOKEN:~1,-1!"
)

if "!TUNNEL_TOKEN!"=="" (
    echo [ERROR] CLOUDFLARE_TUNNEL_RUN_TOKEN or TUNNEL_TOKEN is empty in .env. 1>&2
    exit /b 1
)

set "CLOUDFLARE_EXE=cloudflared.exe"
if exist "C:\Program Files\cloudflared\cloudflared.exe" set "CLOUDFLARE_EXE=C:\Program Files\cloudflared\cloudflared.exe"

powershell.exe -NoProfile -NonInteractive -Command "$env:TUNNEL_TOKEN = $env:TUNNEL_TOKEN; & '%CLOUDFLARE_EXE%' tunnel run"
set "RC=%ERRORLEVEL%"
set "TUNNEL_TOKEN="
exit /b %RC%
