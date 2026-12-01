@echo off
setlocal
cd /d "%~dp0"
title NEXARIS Project Cleaner

echo.
echo ========================================
echo   NEXARIS PROJECT CLEANER
echo ========================================
echo.
echo [1] Safe dry-run  - inspect disposable cache
echo [2] Safe cleanup  - delete disposable cache
echo [3] Deep dry-run  - inspect cache + build environments
echo [4] Deep cleanup  - delete cache + .venv/build/dist
echo [0] Exit
echo.
choice /c 12340 /n /m "Select: "
if errorlevel 5 exit /b 0
if errorlevel 4 goto deep_apply
if errorlevel 3 goto deep_dry
if errorlevel 2 goto safe_apply
goto safe_dry

:safe_dry
py -3.13 tools\project_cleaner.py
goto done
:safe_apply
py -3.13 tools\project_cleaner.py --apply
goto done
:deep_dry
py -3.13 tools\project_cleaner.py --deep
goto done
:deep_apply
py -3.13 tools\project_cleaner.py --deep --apply
goto done
:done
echo.
pause
