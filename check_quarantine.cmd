@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Please run setup_tests.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -B -m unittest discover -s tests -p test_quarantine.py -v
pause
