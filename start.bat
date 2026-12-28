@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"

set "REPO_ROOT=%~dp0"
set "BUILDER_MCP_DIR=%REPO_ROOT%"
set "MCP_BAT=%REPO_ROOT%scripts\start-mcp.bat"
set "TUNNEL_BAT=%REPO_ROOT%scripts\run-tunnel.bat"
set "TRAY_SCRIPT=%REPO_ROOT%tray_dashboard.py"
set "VENV_PY=%REPO_ROOT%.venv\Scripts\pythonw.exe"
if not exist "%VENV_PY%" set "VENV_PY=%REPO_ROOT%.venv\Scripts\python.exe"
set "ENV_FILE=%REPO_ROOT%.env"

if not exist "%MCP_BAT%" (
    echo [ERROR] Missing "%MCP_BAT%". 1>&2
    exit /b 1
)
if not exist "%TUNNEL_BAT%" (
    echo [ERROR] Missing "%TUNNEL_BAT%". 1>&2
    exit /b 1
)
if not exist "%ENV_FILE%" (
    echo [WARN] Missing "%ENV_FILE%"; start-mcp.bat may bootstrap from .env.example. 1>&2
)

rem Pass "stdio" to run MCP locally without starting the Cloudflare Tunnel
if /i "%~1"=="stdio" (
    call "%MCP_BAT%" stdio
    exit /b %ERRORLEVEL%
)

set "MCP_PORT=8000"
if exist "%ENV_FILE%" (
    for /f "usebackq eol=# tokens=1* delims==" %%A in ("%ENV_FILE%") do (
        set "K=%%~A"
        set "V=%%~B"
        if /i "!K!"=="BUILDER_MCP_PORT" set "MCP_PORT=!V!"
        if /i "!K!"=="MCP_PORT" set "MCP_PORT=!V!"
    )
)

if exist "%TRAY_SCRIPT%" (
    echo [START] Launching Tray Guard Dashboard...
    start "" "%VENV_PY%" "%TRAY_SCRIPT%"
)

echo [START] Launching MCP server window (port !MCP_PORT!)...
start "RemoteBuilderMCP" /D "%REPO_ROOT%" cmd /k call "%MCP_BAT%" %*

rem Brief pause so uvicorn finishes binding before cloudflared connects
timeout /t 2 /nobreak >nul

echo [START] Launching Cloudflare Tunnel window...
start "RemoteBuilderTunnel" /D "%REPO_ROOT%" cmd /k call "%TUNNEL_BAT%"

echo [OK] Tray dashboard, MCP server, and tunnel started.
exit /b 0
