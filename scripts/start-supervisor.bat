@echo off
setlocal enabledelayedexpansion

for %%I in ("%~dp0..") do set "REPO_ROOT=%%~fI\"
cd /d "%REPO_ROOT%"
set "BUILDER_MCP_DIR=%REPO_ROOT%"
set "PYTHONPATH=%REPO_ROOT%src;%PYTHONPATH%"

set "PYTHON_EXE=python"
if exist "%REPO_ROOT%.venv\Scripts\python.exe" set "PYTHON_EXE=%REPO_ROOT%.venv\Scripts\python.exe"

set "MCP_HOST=127.0.0.1"
set "MCP_PORT=8765"
set "MCP_DRAIN_TIMEOUT=15.0"

echo [supervisor] Starting drain/reload supervisor on http://%MCP_HOST%:%MCP_PORT% ...
"%PYTHON_EXE%" "%REPO_ROOT%scripts\drain_supervisor.py" --host "%MCP_HOST%" --port "%MCP_PORT%" --drain-timeout "%MCP_DRAIN_TIMEOUT%" --python "%PYTHON_EXE%" %*
