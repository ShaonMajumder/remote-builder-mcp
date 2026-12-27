@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"

set "VENV_DIR=%~dp0.venv"
set "VENV_PY=%VENV_DIR%\Scripts\python.exe"
set "REQ_FILE=%~dp0requirements.txt"
set "REQ_STAMP=%VENV_DIR%\.req_installed"
set "ENV_FILE=%~dp0.env"
set "ENV_EXAMPLE=%~dp0.env.example"
set "ROTATE_SCRIPT=%~dp0rotate_token.py"
set "SERVER_SCRIPT=%~dp0server.py"

rem 1. Initialize virtual environment if missing
if not exist "%VENV_PY%" (
    echo [SETUP] Creating virtual environment in .venv... 1>&2
    python -m venv "%VENV_DIR%" 1>&2
    if errorlevel 1 (
        echo [ERROR] Failed to create .venv. Ensure Python 3.12+ is in PATH. 1>&2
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
    echo [SETUP] Installing dependencies from requirements.txt... 1>&2
    "%VENV_PY%" -m pip install --upgrade pip 1>&2
    "%VENV_PY%" -m pip install -r "%REQ_FILE%" 1>&2
    if errorlevel 1 (
        echo [ERROR] Failed to install requirements.txt. 1>&2
        exit /b 1
    )
    >"%REQ_STAMP%" echo(!REQ_TIME!
)

rem 3. Auto-create .env from .env.example if missing
if not exist "%ENV_FILE%" (
    if exist "%ENV_EXAMPLE%" (
        copy /y "%ENV_EXAMPLE%" "%ENV_FILE%" >nul
        echo [SETUP] Created .env from .env.example. 1>&2
    ) else (
        echo [WARN] Neither .env nor .env.example found at "%~dp0". 1>&2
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
    "%VENV_PY%" "%ROTATE_SCRIPT%" --env-file "%ENV_FILE%" --key MCP_OAUTH_CLIENT_SECRET >nul
    if errorlevel 1 (
        echo [ERROR] Failed to initialize MCP_OAUTH_CLIENT_SECRET in .env. 1>&2
        exit /b 1
    )
)

rem 6. Start server (pass "stdio" as arg 1 for local MCP clients; defaults to Streamable HTTP)
if /i "%~1"=="stdio" (
    "%VENV_PY%" "%SERVER_SCRIPT%" --stdio
) else (
    echo [START] Starting RemoteBuilderMCP at http://%BUILDER_MCP_HOST%:%BUILDER_MCP_PORT% using "%ENV_FILE%"... 1>&2
    "%VENV_PY%" "%SERVER_SCRIPT%"
)

endlocal
