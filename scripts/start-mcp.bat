@echo off
setlocal EnableDelayedExpansion
for %%I in ("%~dp0..") do set "REPO_ROOT=%%~fI\"
cd /d "%REPO_ROOT%"
set "BUILDER_MCP_DIR=%REPO_ROOT%"

set "VENV_DIR=%REPO_ROOT%.venv"
set "VENV_PY=%VENV_DIR%\Scripts\python.exe"
set "REQ_FILE=%REPO_ROOT%requirements.txt"
set "REQ_STAMP=%VENV_DIR%\.req_installed"
set "ENV_FILE=%REPO_ROOT%.env"
set "ENV_EXAMPLE=%REPO_ROOT%.env.example"
set "PKG_DIR=%REPO_ROOT%src\remote_builder_mcp"
set "ROTATE_SCRIPT=%PKG_DIR%\rotate_token.py"
set "SERVER_SCRIPT=%PKG_DIR%\server.py"
set "PYTHONPATH=%REPO_ROOT%src"

rem Prepare logs directory and timestamped log file
set "LOG_DIR=%REPO_ROOT%logs"
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%" >nul 2>&1

set "STAMP="
for /f %%I in ('powershell -NoProfile -Command "Get-Date -Format yyyyMMdd-HHmmss"') do set "STAMP=%%I"
if "!STAMP!"=="" set "STAMP=run"

set "LOG_FILE=%LOG_DIR%\start-mcp-!STAMP!.log"

call :log "[INFO] Logging start-mcp.bat output to "%LOG_FILE%""

rem 1. Initialize virtual environment if missing
if not exist "%VENV_PY%" (
    call :log "[SETUP] Creating virtual environment in .venv..."
    call :run_logged python -m venv "%VENV_DIR%"
    if errorlevel 1 (
        call :log "[ERROR] Failed to create .venv. Ensure Python 3.12+ is in PATH."
        exit /b 1
    )
)

rem 2. Install/update requirements on first run or if requirements.txt changed
set "NEED_INSTALL=0"
set "REQ_TIME="
set "OLD_TIME="

if not exist "%REQ_STAMP%" set "NEED_INSTALL=1"
if exist "%REQ_FILE%" (
    for %%F in ("%REQ_FILE%") do set "REQ_TIME=%%~tF"
)
if exist "%REQ_STAMP%" (
    set /p "OLD_TIME="<"%REQ_STAMP%"
)
if not "!REQ_TIME!"=="!OLD_TIME!" set "NEED_INSTALL=1"

if "!NEED_INSTALL!"=="1" (
    call :log "[SETUP] Installing dependencies from requirements.txt..."
    call :run_logged "%VENV_PY%" -m pip install --upgrade pip
    if errorlevel 1 (
        call :log "[ERROR] Failed to upgrade pip."
        exit /b 1
    )
    call :run_logged "%VENV_PY%" -m pip install -r "%REQ_FILE%"
    if errorlevel 1 (
        call :log "[ERROR] Failed to install requirements.txt."
        exit /b 1
    )
    >"%REQ_STAMP%" echo(!REQ_TIME!
)

rem 3. Auto-create .env from .env.example if missing
if not exist "%ENV_FILE%" (
    if exist "%ENV_EXAMPLE%" (
        copy /y "%ENV_EXAMPLE%" "%ENV_FILE%" >nul
        call :log "[SETUP] Created .env from .env.example."
    ) else (
        call :log "[WARN] Neither .env nor .env.example found at "%REPO_ROOT%"."
    )
)

rem 4. Load non-comment KEY=VALUE lines from .env into process env (without overriding explicit shell vars)
if exist "%ENV_FILE%" (
    for /f "usebackq eol=# tokens=1* delims==" %%A in ("%ENV_FILE%") do (
        set "KEY=%%~A"
        set "VAL=%%~B"
        if not "!KEY!"=="" (
            if not defined !KEY! (
                set "!KEY!=!VAL!"
            )
        )
    )
)

rem 5. Optional OAuth client secret bootstrapper (only runs if rotate_token.py exists)
if exist "%ROTATE_SCRIPT%" (
    call :run_logged "%VENV_PY%" "%ROTATE_SCRIPT%" --env-file "%ENV_FILE%" --key MCP_OAUTH_CLIENT_SECRET
    if errorlevel 1 (
        call :log "[ERROR] Failed to initialize MCP_OAUTH_CLIENT_SECRET in .env."
        exit /b 1
    )
)

rem 6. Start server (pass "stdio" as arg 1 for local MCP clients; defaults to Streamable HTTP)
if /i "%~1"=="stdio" (
    "%VENV_PY%" "%SERVER_SCRIPT%" --stdio 2>>"%LOG_FILE%"
    set "RC=!ERRORLEVEL!"
) else (
    set "SHOW_HOST=!BUILDER_MCP_HOST!"
    set "SHOW_PORT=!BUILDER_MCP_PORT!"
    if "!SHOW_HOST!"=="" set "SHOW_HOST=127.0.0.1"
    if "!SHOW_PORT!"=="" set "SHOW_PORT=8000"
    call :log "[START] Starting RemoteBuilderMCP at http://!SHOW_HOST!:!SHOW_PORT! using "%ENV_FILE%"..."
    call :run_logged "%VENV_PY%" -u "%SERVER_SCRIPT%"
    set "RC=!ERRORLEVEL!"
)

call :log "[EXIT] Server exited with code !RC!."
endlocal & exit /b %RC%

:log
set "MSG=%~1"
for /f %%T in ('powershell -NoProfile -Command "Get-Date -Format \"yyyy-MM-dd HH:mm:ss\""') do set "NOW=%%T"
set "LINE=[!NOW!] !MSG!"
echo !LINE! 1>&2
>>"%LOG_FILE%" echo(!LINE!
exit /b 0

:run_logged
set "LOG_EXE=%~1"
shift
set "ARGS_FILE=%TEMP%\mcp_args_%RANDOM%_%RANDOM%.txt"
>nul type nul >"%ARGS_FILE%"
:collect_args
if "%~1"=="" goto run_ps
>>"%ARGS_FILE%" echo(%~1
shift
goto collect_args

:run_ps
set "LOG_FILE_PS=%LOG_FILE%"
powershell -NoProfile -Command "$ErrorActionPreference='Continue'; $argList=@(Get-Content -LiteralPath $env:ARGS_FILE -Encoding UTF8); & $env:LOG_EXE @argList 2>&1 | ForEach-Object { $ts=Get-Date -Format 'yyyy-MM-dd HH:mm:ss'; $line=\"[$ts] $_\"; [Console]::Error.WriteLine($line); Add-Content -LiteralPath $env:LOG_FILE_PS -Value $line -Encoding UTF8 }; exit $LASTEXITCODE"
set "CMD_RC=%ERRORLEVEL%"
del /q "%ARGS_FILE%" >nul 2>&1
set "LOG_EXE="
set "ARGS_FILE="
set "LOG_FILE_PS="
exit /b %CMD_RC%
