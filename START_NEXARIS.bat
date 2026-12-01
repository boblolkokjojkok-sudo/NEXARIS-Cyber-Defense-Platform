@echo off
setlocal
cd /d "%~dp0"
title NEXARIS Cyber Defense Platform

if exist ".venv\Scripts\pythonw.exe" (
    start "NEXARIS" ".venv\Scripts\pythonw.exe" "NEXARIS_LAUNCHER.py"
    exit /b 0
)

where py >nul 2>&1
if errorlevel 1 (
    echo NEXARIS requires Python 3.13.
    echo Please install Python 3.13 and dependencies first.
    pause
    exit /b 1
)

start "NEXARIS" py -3.13 NEXARIS_LAUNCHER.py
exit /b 0
