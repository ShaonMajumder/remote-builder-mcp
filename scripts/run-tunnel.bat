@echo off
setlocal EnableDelayedExpansion
for %%I in ("%~dp0..") do set "REPO_ROOT=%%~fI\"
cd /d "%REPO_ROOT%"

set "ENV_FILE=%REPO_ROOT%.env"
if not exist "%ENV_FILE%" (
    echo [ERROR] Missing .env at "%ENV_FILE%". 1>&2
    exit /b 1
)

set "TUNNEL_TOKEN="
for /f "usebackq eol=# tokens=1* delims==" %%A in ("%ENV_FILE%") do (
    set "KEY=%%~A"
    set "VAL=%%~B"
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

set "LOG_DIR=%REPO_ROOT%logs"
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%" >nul 2>&1

set "STAMP="
for /f %%I in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss"') do set "STAMP=%%I"
if "!STAMP!"=="" set "STAMP=run"

set "LOG_FILE=%LOG_DIR%\cloudflared-!STAMP!.log"
echo [INFO] Logging cloudflared output to "%LOG_FILE%" 1>&2

set "TUNNEL_TOKEN=!TUNNEL_TOKEN!"
"%CLOUDFLARE_EXE%" tunnel --logfile "%LOG_FILE%" --loglevel info run
set "RC=%ERRORLEVEL%"
set "TUNNEL_TOKEN="
exit /b %RC%
