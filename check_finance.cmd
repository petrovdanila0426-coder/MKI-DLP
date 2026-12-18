@echo off
cd /d "%~dp0"
python -B -S -m unittest discover -s tests -p test_finance.py -v
pause
