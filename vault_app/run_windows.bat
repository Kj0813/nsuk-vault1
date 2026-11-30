@echo off
title Encrypted Personal Data Vault
cd /d "%~dp0"

echo.
echo  ========================================================
echo   Encrypted Personal Data Vault - Starting...
echo  ========================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo  [ERROR] Python is not in PATH.
    echo  Install Python 3.11+ from https://www.python.org/downloads/
    echo  and tick "Add Python to PATH".
    pause
    exit /b 1
)

echo  Installing / updating required packages...
python -m pip install -r requirements.txt --quiet
if errorlevel 1 (
    echo  [ERROR] Could not install packages. Check your internet connection.
    pause
    exit /b 1
)

echo.
echo  Starting server at http://127.0.0.1:5000
echo  Press Ctrl+C to stop the server.
echo.
python app.py
pause
