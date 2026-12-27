@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"

set "MCP_BAT=%~dp0start-mcp.bat"
set "TUNNEL_BAT=%~dp0run-tunnel.bat"
set "ENV_FILE=%~dp0.env"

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

echo [START] Launching MCP server window (port !MCP_PORT!)...
start "RemoteBuilderMCP" /D "%~dp0" cmd /k call "%MCP_BAT%" %*

rem Brief pause so uvicorn finishes binding before cloudflared connects
timeout /t 2 /nobreak >nul

echo [START] Launching Cloudflare Tunnel window...
start "RemoteBuilderTunnel" /D "%~dp0" cmd /k call "%TUNNEL_BAT%"

echo [OK] Both windows started. Close either window to stop that service.
exit /b 0
