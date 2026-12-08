@echo off
setlocal DisableDelayedExpansion
pushd "%~dp0" || exit /b 1
where.exe python.exe >nul 2>nul
if errorlevel 1 goto python_launcher
python -B -E -s -m aidefender.desktop "%~1"
goto finish

:python_launcher
py -3 -B -E -s -m aidefender.desktop "%~1"

:finish
set "AIDEFENDER_EXIT=%ERRORLEVEL%"
popd
if "%AIDEFENDER_EXIT%"=="0" exit /b 0
echo AI-Defender needs Python 3.11 or newer with Tcl/Tk enabled.
echo https://www.python.org/downloads/windows/
pause
exit /b %AIDEFENDER_EXIT%
