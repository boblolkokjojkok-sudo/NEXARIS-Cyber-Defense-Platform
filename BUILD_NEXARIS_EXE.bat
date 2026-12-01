@echo off
setlocal
cd /d "%~dp0"
title Build NEXARIS EXE

echo NEXARIS // Windows EXE Builder
echo.

if exist ".venv\Scripts\python.exe" (
    set "PY=.venv\Scripts\python.exe"
) else (
    where py >nul 2>&1
    if errorlevel 1 (
        echo [ERROR] Python launcher not found.
        pause
        exit /b 1
    )
    set "PY=py -3.13"
)

%PY% -m pip install pyinstaller
if errorlevel 1 (
    echo [ERROR] PyInstaller installation failed.
    pause
    exit /b 1
)

%PY% -m PyInstaller --noconfirm --clean --windowed --name NEXARIS NEXARIS_LAUNCHER.py
if errorlevel 1 (
    echo [ERROR] EXE build failed.
    pause
    exit /b 1
)

echo.
echo [OK] Build completed.
echo EXE: dist\NEXARIS\NEXARIS.exe
echo.
pause
