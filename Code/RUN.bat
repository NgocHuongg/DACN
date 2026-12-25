@echo off
setlocal
set "PYTHONDONTWRITEBYTECODE=1"
if exist "%~dp0.venv\Scripts\pythonw.exe" (
    start "" "%~dp0.venv\Scripts\pythonw.exe" "%~dp0fcg_shield.py" %*
    exit /b
)
if exist "%~dp0..\.venv\Scripts\pythonw.exe" (
    start "" "%~dp0..\.venv\Scripts\pythonw.exe" "%~dp0fcg_shield.py" %*
    exit /b
)
where python >nul 2>&1
if errorlevel 1 (
    echo Khong tim thay Python. Xem README.md de cai dat.
    pause
    exit /b 1
)
python "%~dp0fcg_shield.py" %*
if errorlevel 1 pause

