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

rem Strip optional surrounding single/double quotes.
if defined TUNNEL_TOKEN (
    if "!TUNNEL_TOKEN:~0,1!"=="\" if "!TUNNEL_TOKEN:~-1!"=="\" set "TUNNEL_TOKEN=!TUNNEL_TOKEN:~1,-1!"
    if "!TUNNEL_TOKEN:~0,1!"=="'" if "!TUNNEL_TOKEN:~-1!"=="'" set "TUNNEL_TOKEN=!TUNNEL_TOKEN:~1,-1!"
)

if "!TUNNEL_TOKEN!"=="" (
    echo [ERROR] CLOUDFLARE_TUNNEL_RUN_TOKEN or TUNNEL_TOKEN is empty in .env. 1>&2
    exit /b 1
)

rem Resolve cloudflared from a project-local install, common install paths, or PATH.
set "CLOUDFLARE_EXE="
if exist "%REPO_ROOT%bin\cloudflared.exe" set "CLOUDFLARE_EXE=%REPO_ROOT%bin\cloudflared.exe"
if not defined CLOUDFLARE_EXE if exist "%ProgramFiles%\cloudflared\cloudflared.exe" set "CLOUDFLARE_EXE=%ProgramFiles%\cloudflared\cloudflared.exe"
if not defined CLOUDFLARE_EXE if exist "%ProgramFiles(x86)%\cloudflared\cloudflared.exe" set "CLOUDFLARE_EXE=%ProgramFiles(x86)%\cloudflared\cloudflared.exe"
if not defined CLOUDFLARE_EXE if exist "%LOCALAPPDATA%\Microsoft\WinGet\Links\cloudflared.exe" set "CLOUDFLARE_EXE=%LOCALAPPDATA%\Microsoft\WinGet\Links\cloudflared.exe"
if not defined CLOUDFLARE_EXE (
    for /f "delims=" %%I in ('where cloudflared.exe 2^>nul') do if not defined CLOUDFLARE_EXE set "CLOUDFLARE_EXE=%%~I"
)

rem Install Cloudflare Tunnel automatically when it is not available.
if not defined CLOUDFLARE_EXE (
    echo [SETUP] cloudflared.exe not found. Installing Cloudflare Tunnel with winget...
    where winget.exe >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] winget is not available. Install App Installer or install cloudflared manually. 1>&2
        exit /b 1
    )

    winget install --id Cloudflare.cloudflared --exact --accept-source-agreements --accept-package-agreements
    if errorlevel 1 (
        echo [ERROR] winget could not install Cloudflare Tunnel. Check the output above and retry. 1>&2
        exit /b 1
    )

    rem Winget updates PATH only for new processes; check known locations explicitly.
    if exist "%LOCALAPPDATA%\Microsoft\WinGet\Links\cloudflared.exe" set "CLOUDFLARE_EXE=%LOCALAPPDATA%\Microsoft\WinGet\Links\cloudflared.exe"
    if not defined CLOUDFLARE_EXE if exist "%ProgramFiles%\cloudflared\cloudflared.exe" set "CLOUDFLARE_EXE=%ProgramFiles%\cloudflared\cloudflared.exe"
    if not defined CLOUDFLARE_EXE if exist "%ProgramFiles(x86)%\cloudflared\cloudflared.exe" set "CLOUDFLARE_EXE=%ProgramFiles(x86)%\cloudflared\cloudflared.exe"
    if not defined CLOUDFLARE_EXE (
        for /f "delims=" %%I in ('where cloudflared.exe 2^>nul') do if not defined CLOUDFLARE_EXE set "CLOUDFLARE_EXE=%%~I"
    )
    if not defined CLOUDFLARE_EXE (
        echo [ERROR] Installation completed, but cloudflared.exe could not be located. Open a new terminal and retry. 1>&2
        exit /b 1
    )
)

echo [INFO] Using cloudflared: "%CLOUDFLARE_EXE%"

set "LOG_DIR=%REPO_ROOT%logs"
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%" >nul 2>&1

set "STAMP="
for /f %%I in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss"') do set "STAMP=%%I"
if "!STAMP!"=="" set "STAMP=run"

set "LOG_FILE=%LOG_DIR%\cloudflared-!STAMP!.log"
echo [INFO] Logging cloudflared output to "%LOG_FILE%" 1>&2

set "TUNNEL_TOKEN=!TUNNEL_TOKEN!"
"%CLOUDFLARE_EXE%" tunnel --logfile "%LOG_FILE%" --loglevel info run
set "RC=!ERRORLEVEL!"
set "TUNNEL_TOKEN="
exit /b !RC!
