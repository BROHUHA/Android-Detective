@echo off
cd /d "%~dp0"

set "PYTHON_EXE=C:\Users\abinb\AppData\Local\Python\pythoncore-3.14-64\python.exe"
if not exist "%PYTHON_EXE%" (
    set "PYTHON_EXE=python"
)

echo Starting Android Detective at http://127.0.0.1:5000 ...
start "" http://127.0.0.1:5000
"%PYTHON_EXE%" app.py
pause
