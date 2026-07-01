@echo off
REM Convenience wrapper for Windows. Real logic is in run_all.py.
setlocal
set DIR=%~dp0
python "%DIR%run_all.py" %*
endlocal
