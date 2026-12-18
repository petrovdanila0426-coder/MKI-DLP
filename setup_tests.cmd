@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" python -m venv .venv
if not exist ".venv\Scripts\python.exe" goto bad
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto bad
echo Test environment is ready.
exit /b
:bad
echo Installation failed. See messages above.
pause
exit /b 1
